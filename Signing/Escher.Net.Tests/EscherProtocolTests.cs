using System.Text;
using System.Text.RegularExpressions;

namespace Escher.Net.Tests;

/// <summary>Protocol-level checks that complement the official vectors (spec sections and audit checklist items).</summary>
public class EscherProtocolTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 7, 10, 0, TimeSpan.Zero);

    private static EscherConfig Config(FixedTimeProvider? clock = null, EscherHashAlgorithm algorithm = EscherHashAlgorithm.Sha256) => new()
    {
        CredentialScope = TestKeys.Scope,
        HashAlgorithm = algorithm,
        TimeProvider = clock ?? new FixedTimeProvider(Now),
    };

    private static EscherRequest NewRequest(string method = "POST", string url = "/api/items?b=2&a=1", string body = "{\"x\":1}") =>
        new(method, url, [new("Host", "api.example.com"), new("Content-Type", "application/json")], Encoding.UTF8.GetBytes(body));

    private static string Canonical(string url, params KeyValuePair<string, string>[] headers)
    {
        var signer = new EscherSigner(Config(), TestKeys.Client);
        var request = new EscherRequest("GET", url, headers.Length == 0 ? [new("host", "h")] : headers, ReadOnlyMemory<byte>.Empty);
        return signer.ComputeSignature(request, request.Headers.Select(h => h.Key), Now).CanonicalRequest;
    }

    // ------------------------------------------------------------------ canonicalization (§2.1)

    [Test]
    [Arguments("", "/")]
    [Arguments("/", "/")]
    [Arguments("/a/./b/../c//d/", "/a/c/d/")]
    [Arguments("/a/b/..", "/a")]
    [Arguments("/../../x", "/x")]
    [Arguments("/%7euser/%c3%a1/%2f", "/~user/%C3%A1/%2F")]
    [Arguments("/a b/á", "/a%20b/%C3%A1")]
    [Arguments("/keep/:@!$&'()*+,;=", "/keep/:@!$&'()*+,;=")]
    [Arguments("/100%", "/100%25")]
    public async Task Path_is_normalized(string path, string expected)
    {
        var lines = Canonical(path).Split('\n');
        await Assert.That(lines[1]).IsEqualTo(expected);
    }

    [Test]
    [Arguments("/?b=2&a=1", "a=1&b=2")]
    [Arguments("/?k=v2&k=v1&k=v1", "k=v1&k=v1&k=v2")]
    [Arguments("/?empty=&flag", "empty=&flag=")]
    [Arguments("/?q=a+b&p=%2B", "p=%2B&q=a%20b")]
    [Arguments("/?q=árvíztűrő", "q=%C3%A1rv%C3%ADzt%C5%B1r%C5%91")]
    [Arguments("/?q=!*'()", "q=%21%2A%27%28%29")]
    [Arguments("/?q=%7e%41", "q=~A")]
    [Arguments("/?a&&b=1", "a=&b=1")]
    [Arguments("/", "")]
    public async Task Query_is_encoded_and_sorted(string url, string expected)
    {
        var lines = Canonical(url).Split('\n');
        await Assert.That(lines[2]).IsEqualTo(expected);
    }

    [Test]
    public async Task Headers_are_lowercased_trimmed_merged_and_sorted()
    {
        var canonical = Canonical("/",
            new("Host", " h "),
            new("X-B", "  two   words  "),
            new("x-a", "\"keep   inner\"   outer   x"),
            new("X-B", "second"));

        var lines = canonical.Split('\n');
        await Assert.That(lines[3]).IsEqualTo("host:h");
        await Assert.That(lines[4]).IsEqualTo("x-a:\"keep   inner\" outer x");
        await Assert.That(lines[5]).IsEqualTo("x-b:two words,second");
        await Assert.That(lines[6]).IsEqualTo("");
        await Assert.That(lines[7]).IsEqualTo("host;x-a;x-b");
    }

    [Test]
    public async Task Only_requested_headers_are_signed()
    {
        var signer = new EscherSigner(Config(), TestKeys.Client);
        var request = NewRequest();
        request.AddHeader("X-Not-Signed", "value");

        var result = signer.SignRequest(request, ["content-type"]);

        await Assert.That(result.Details.SignedHeaders).IsEqualTo("content-type;host;x-escher-date");
        await Assert.That(result.Details.CanonicalRequest).DoesNotContain("x-not-signed");
    }

    // ------------------------------------------------------------------ signature and header format (§2.2, §2.3)

    [Test]
    public async Task Sign_adds_date_and_well_formed_auth_header()
    {
        var signer = new EscherSigner(Config(), TestKeys.Client);
        var request = NewRequest();

        var result = signer.SignRequest(request);

        await Assert.That(request.GetHeader("X-Escher-Date")).IsEqualTo("20261210T071000Z");
        await Assert.That(result.Details.StringToSign.Split('\n')[0..3])
            .IsEquivalentTo(new[] { "ESR-HMAC-SHA256", "20261210T071000Z", "20261210/" + TestKeys.Scope });
        await Assert.That(Regex.IsMatch(request.GetHeader("X-Escher-Auth")!,
                @"^ESR-HMAC-SHA256 Credential=client-key/20261210/eu-vienna/escher-net/escher_request, SignedHeaders=host;x-escher-date, Signature=[0-9a-f]{64}$"))
            .IsTrue();
    }

    [Test]
    public async Task Sha512_produces_512_bit_signature_and_authenticates()
    {
        var config = Config(algorithm: EscherHashAlgorithm.Sha512);
        var request = NewRequest();
        var result = new EscherSigner(config, TestKeys.Client).SignRequest(request);

        await Assert.That(result.AuthHeaderValue).StartsWith("ESR-HMAC-SHA512 ");
        await Assert.That(result.Details.Signature.Length).IsEqualTo(128);

        var auth = await new EscherAuthenticator(Config(), new InMemoryEscherKeyStore(TestKeys.Client)).AuthenticateAsync(request);
        await Assert.That(auth.HashAlgorithm).IsEqualTo(EscherHashAlgorithm.Sha512);
    }

    [Test]
    public async Task Http_date_header_uses_rfc1123()
    {
        var config = Config();
        config.DateHeaderName = "Date";
        var request = NewRequest();

        new EscherSigner(config, TestKeys.Client).SignRequest(request);

        await Assert.That(request.GetHeader("Date")).IsEqualTo("Thu, 10 Dec 2026 07:10:00 GMT");
        await Assert.That(await Authenticate(request, config)).IsEqualTo("client-key");
    }

    [Test]
    public async Task Existing_date_header_is_the_signing_date()
    {
        var request = NewRequest();
        request.AddHeader("X-Escher-Date", "20261210T070000Z");

        var result = new EscherSigner(Config(), TestKeys.Client).SignRequest(request);

        await Assert.That(result.DateHeaderAdded).IsFalse();
        await Assert.That(result.Details.Date).IsEqualTo(new DateTimeOffset(2026, 12, 10, 7, 0, 0, TimeSpan.Zero));
    }

    [Test]
    public async Task Missing_host_header_is_rejected_when_signing()
    {
        var request = new EscherRequest("GET", "/", [], ReadOnlyMemory<byte>.Empty);
        await Assert.That(() => new EscherSigner(Config(), TestKeys.Client).SignRequest(request))
            .Throws<EscherException>().WithMessage("The host header is missing");
    }

    [Test]
    public async Task Credentials_ToString_does_not_leak_the_secret()
    {
        await Assert.That(TestKeys.Client.ToString()).DoesNotContain(TestKeys.Client.Secret);
    }

    // ------------------------------------------------------------------ verification

    public static IEnumerable<Func<(string Name, Func<EscherRequest, EscherRequest> Tamper)>> Tamperings()
    {
        yield return () => ("method", r => Copy(r, method: "PUT"));
        yield return () => ("path", r => Copy(r, url: "/api/other?b=2&a=1"));
        yield return () => ("query value", r => Copy(r, url: "/api/items?b=3&a=1"));
        yield return () => ("extra query parameter", r => Copy(r, url: "/api/items?b=2&a=1&c=3"));
        yield return () => ("body", r => Copy(r, body: "{\"x\":2}"));
        yield return () => ("signed header", r => Copy(r, headers: r.Headers.Select(h =>
            h.Key == "Content-Type" ? new KeyValuePair<string, string>(h.Key, "text/plain") : h)));
        yield return () => ("host", r => Copy(r, headers: r.Headers.Select(h =>
            h.Key == "Host" ? new KeyValuePair<string, string>(h.Key, "evil.example.com") : h)));
        yield return () => ("signature", r => Copy(r, headers: r.Headers.Select(h =>
            h.Key == "X-Escher-Auth" ? new KeyValuePair<string, string>(h.Key, h.Value[..^1] + (h.Value[^1] == '0' ? '1' : '0')) : h)));
    }

    [Test]
    [MethodDataSource(nameof(Tamperings))]
    public async Task Tampering_breaks_the_signature(string name, Func<EscherRequest, EscherRequest> tamper)
    {
        var request = NewRequest();
        new EscherSigner(Config(), TestKeys.Client).SignRequest(request, ["content-type"]);
        await Assert.That(await Authenticate(request)).IsEqualTo("client-key");

        var tampered = tamper(request);

        await Assert.That(async () => await Authenticate(tampered)).Throws<EscherException>().WithMessage("The signatures do not match");
    }

    [Test]
    public async Task Changing_an_unsigned_header_is_allowed()
    {
        var request = NewRequest();
        new EscherSigner(Config(), TestKeys.Client).SignRequest(request);
        request.AddHeader("X-Trace-Id", "added-by-a-proxy");

        await Assert.That(await Authenticate(request)).IsEqualTo("client-key");
    }

    [Test]
    [Arguments(-900, true)]
    [Arguments(-901, false)]
    [Arguments(899, true)]
    [Arguments(900, false)]
    public async Task Clock_skew_window_is_enforced(int serverOffsetSeconds, bool accepted)
    {
        var request = NewRequest();
        new EscherSigner(Config(), TestKeys.Client).SignRequest(request);
        var serverConfig = Config(new FixedTimeProvider(Now.AddSeconds(serverOffsetSeconds)));

        if (accepted)
            await Assert.That(await Authenticate(request, serverConfig)).IsEqualTo("client-key");
        else
            await Assert.That(async () => await Authenticate(request, serverConfig))
                .Throws<EscherException>().WithMessage("The request date is not within the accepted time range");
    }

    [Test]
    public async Task Mandatory_signed_headers_are_enforced()
    {
        var request = NewRequest();
        new EscherSigner(Config(), TestKeys.Client).SignRequest(request);
        var authenticator = new EscherAuthenticator(Config(), new InMemoryEscherKeyStore(TestKeys.Client));

        await Assert.That(async () => await authenticator.AuthenticateAsync(request, ["Content-Type"]))
            .Throws<EscherException>().WithMessage("The Content-Type header is not signed");
    }

    [Test]
    public async Task Wrong_secret_and_unknown_key_are_rejected()
    {
        var request = NewRequest();
        new EscherSigner(Config(), TestKeys.Client with { Secret = "wrong" }).SignRequest(request);
        await Assert.That(async () => await Authenticate(request)).Throws<EscherException>().WithMessage("The signatures do not match");

        var unknown = NewRequest();
        new EscherSigner(Config(), TestKeys.Unknown).SignRequest(unknown);
        await Assert.That(async () => await Authenticate(unknown)).Throws<EscherException>().WithMessage("Invalid Escher key");
    }

    [Test]
    public async Task Auth_header_with_trailing_newline_is_rejected()
    {
        var request = NewRequest();
        new EscherSigner(Config(), TestKeys.Client).SignRequest(request);
        var index = request.Headers.FindIndex(h => h.Key == "X-Escher-Auth");
        request.Headers[index] = new(request.Headers[index].Key, request.Headers[index].Value + "\nX: y");

        await Assert.That(async () => await Authenticate(request)).Throws<EscherException>().WithMessage("Invalid auth header format");
    }

    // ------------------------------------------------------------------ presigned URLs (§3)

    [Test]
    public async Task Presigned_url_round_trips_and_expires()
    {
        var clock = new FixedTimeProvider(Now);
        var url = new Uri(new EscherSigner(Config(clock), TestKeys.Client)
            .PresignUrl("https://files.example.com:8443/report.pdf?version=2#page=3", TimeSpan.FromHours(1)));

        await Assert.That(url.Fragment).IsEqualTo("#page=3");
        await Assert.That(url.Query).Contains("X-Escher-Expires=3600");

        EscherRequest Received() => new("GET", url.PathAndQuery, [new("Host", "files.example.com:8443")]);
        var authenticator = new EscherAuthenticator(Config(clock), new InMemoryEscherKeyStore(TestKeys.Client));

        var result = await authenticator.AuthenticateAsync(Received());
        await Assert.That(result.IsPresignedUrl).IsTrue();

        clock.Advance(TimeSpan.FromHours(1) + EscherConfig.DefaultClockSkew);
        await Assert.That(async () => await authenticator.AuthenticateAsync(Received()))
            .Throws<EscherException>().WithMessage("The request date is not within the accepted time range");
    }

    [Test]
    public async Task Presigned_url_can_be_disabled()
    {
        var url = new Uri(new EscherSigner(Config(), TestKeys.Client).PresignUrl("https://h/x"));
        var authenticator = new EscherAuthenticator(Config(), new InMemoryEscherKeyStore(TestKeys.Client)) { AllowPresignedUrls = false };
        var request = new EscherRequest("GET", url.PathAndQuery, [new("Host", "h")]);

        await Assert.That(authenticator.HasCredentials(request)).IsFalse();
        await Assert.That(async () => await authenticator.AuthenticateAsync(request))
            .Throws<EscherException>().WithMessage("The x-escher-date header is missing");
    }

    // ------------------------------------------------------------------ helpers

    private static async Task<string> Authenticate(EscherRequest request, EscherConfig? config = null) =>
        (await new EscherAuthenticator(config ?? Config(), new InMemoryEscherKeyStore(TestKeys.Client)).AuthenticateAsync(request)).AccessKeyId;

    private static EscherRequest Copy(EscherRequest r, string? method = null, string? url = null, string? body = null,
        IEnumerable<KeyValuePair<string, string>>? headers = null) =>
        new(method ?? r.Method, url ?? r.Url, headers ?? r.Headers, body is null ? r.Body : Encoding.UTF8.GetBytes(body));
}
