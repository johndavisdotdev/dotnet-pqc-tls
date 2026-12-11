namespace Escher.Net.Tests;

/// <summary>
/// Direct tests for audit checklist items (https://escherauth.io/checklist.html) that the official vectors only cover
/// indirectly. Known answers below were produced by the escher-js 4.0.3 reference implementation, not by Escher.Net.
/// </summary>
public class AuditChecklistTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 7, 10, 0, TimeSpan.Zero);

    private static EscherSignatureDetails Compute(string method, string url, EscherConfig? config = null)
    {
        var request = new EscherRequest(method, url, [new("Host", "h")], ReadOnlyMemory<byte>.Empty);
        return new EscherSigner(config ?? new EscherConfig { CredentialScope = TestKeys.Scope }, TestKeys.Client)
            .ComputeSignature(request, ["host"], Now);
    }

    // "Is it correctly parsing request URI into path and query?"
    [Test]
    [Arguments("/a/b?x=1&y=2", "/a/b", "x=1&y=2")]
    [Arguments("/a/b", "/a/b", "")]
    [Arguments("/a?", "/a", "")]
    [Arguments("/a?b?c=d", "/a", "b%3Fc=d")]
    public async Task Request_uri_is_split_into_path_and_query(string url, string path, string query)
    {
        var lines = Compute("GET", url).CanonicalRequest.Split('\n');
        await Assert.That(lines[1]).IsEqualTo(path);
        await Assert.That(lines[2]).IsEqualTo(query);
    }

    // "Is it upper casing the HTTP method?"
    [Test]
    public async Task Http_method_is_upper_cased()
    {
        var lower = Compute("post", "/");
        var upper = Compute("POST", "/");

        await Assert.That(lower.CanonicalRequest.Split('\n')[0]).IsEqualTo("POST");
        await Assert.That(lower.Signature).IsEqualTo(upper.Signature);
    }

    // "Must URL encode query keys"
    [Test]
    public async Task Query_keys_are_encoded()
    {
        var lines = Compute("GET", "/?á=1&b c=2&k/x=3&~ok-._=4").CanonicalRequest.Split('\n');
        await Assert.That(lines[2]).IsEqualTo("%C3%A1=1&b%20c=2&k%2Fx=3&~ok-._=4");
    }

    // "Must format the date correctly: ISO8601, GMT/UTC timezone"
    [Test]
    public async Task Dates_are_converted_to_utc_before_formatting()
    {
        // 02:00 on Dec 11 in +05:30 is 20:30 on Dec 10 in UTC: both the time and the day must change.
        var local = new DateTimeOffset(2026, 12, 11, 2, 0, 0, TimeSpan.FromHours(5.5));
        var config = new EscherConfig { CredentialScope = TestKeys.Scope, TimeProvider = new FixedTimeProvider(local) };
        var request = new EscherRequest("GET", "/", [new("Host", "h")], ReadOnlyMemory<byte>.Empty);

        var result = new EscherSigner(config, TestKeys.Client).SignRequest(request);

        await Assert.That(result.DateHeaderValue).IsEqualTo("20261210T203000Z");
        await Assert.That(result.Details.StringToSign.Split('\n')[1..3])
            .IsEquivalentTo(new[] { "20261210T203000Z", "20261210/" + TestKeys.Scope });
        await Assert.That(result.AuthHeaderValue).Contains("Credential=client-key/20261210/");

        var server = new EscherConfig { CredentialScope = TestKeys.Scope, TimeProvider = new FixedTimeProvider(local.ToUniversalTime()) };
        var auth = await new EscherAuthenticator(server, new InMemoryEscherKeyStore(TestKeys.Client)).AuthenticateAsync(request);
        await Assert.That(auth.RequestDate).IsEqualTo(local);
    }

    // "Must calculate a signing key correctly: hash combine the credential scope, must NOT use hexdigest"
    [Test]
    [Arguments(EscherHashAlgorithm.Sha256, "888c8e9037105841b180788e2bb4ea23ab7dcc944c5c2e5619d09a4e650755a7")]
    [Arguments(EscherHashAlgorithm.Sha512, "b12121b608ca7aa4d28d56e5bb24217bb16eb4322d1f227cfb5bd60407964a3d2e080b6baa729dafbe7f73aa117451e968a437164ddca621ee36f1f5768a0b9d")]
    public async Task Signing_key_matches_the_reference_implementation(EscherHashAlgorithm algorithm, string expectedHex)
    {
        var key = EscherCrypto.SigningKey(algorithm, "ESR", "kat-secret-0123456789", "20261210", "eu-vienna/escher-net/escher_request");

        await Assert.That(Convert.ToHexStringLower(key)).IsEqualTo(expectedHex);
        // Binary digest, not its hex text: 32/64 bytes rather than 64/128 ASCII characters.
        await Assert.That(key.Length).IsEqualTo(algorithm == EscherHashAlgorithm.Sha256 ? 32 : 64);
    }

    // "Client must provide default constants"
    [Test]
    public async Task Client_defaults_match_the_specification()
    {
        var config = new EscherConfig();
        await Assert.That(config.AlgoPrefix).IsEqualTo("ESR");
        await Assert.That(config.VendorKey).IsEqualTo("Escher");
        await Assert.That(config.HashAlgorithm).IsEqualTo(EscherHashAlgorithm.Sha256);
        await Assert.That(config.AuthHeaderName).IsEqualTo("X-Escher-Auth");
        await Assert.That(config.DateHeaderName).IsEqualTo("X-Escher-Date");
        await Assert.That(config.ClockSkew).IsEqualTo(TimeSpan.FromSeconds(900));

        // Presigned URLs default to 86400 seconds (spec §3).
        var signer = new EscherSigner(new EscherConfig { CredentialScope = TestKeys.Scope }, TestKeys.Client);
        await Assert.That(signer.PresignUrl("https://h/x")).Contains("X-Escher-Expires=86400&");
    }
}
