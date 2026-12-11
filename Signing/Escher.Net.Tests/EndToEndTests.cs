using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Escher.Net.Server;
using Microsoft.Extensions.DependencyInjection;

namespace Escher.Net.Tests;

/// <summary>
/// HttpClient + <see cref="EscherSigningHandler"/> talking over a real socket to Kestrel + <see cref="EscherAuthenticationHandler"/>.
/// </summary>
public class EndToEndTests
{
    // ------------------------------------------------------------------ happy paths

    [Test]
    public async Task Signed_get_is_authenticated_and_identity_reaches_the_endpoint()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client);

        var response = await client.GetAsync("/api/whoami");

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(await response.Content.ReadAsStringAsync()).IsEqualTo("client-key|SHA256|false");
    }

    [Test]
    public async Task Signed_post_body_is_verified_and_still_readable_by_the_endpoint()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client, headersToSign: ["content-type"]);

        var response = await client.PostAsync("/api/echo", new StringContent("{\"name\":\"árvíztűrő ❤\"}", Encoding.UTF8, "application/json"));

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(await response.Content.ReadAsStringAsync())
            .IsEqualTo("application/json; charset=utf-8|{\"name\":\"árvíztűrő ❤\"}");
    }

    [Test]
    public async Task Large_streamed_body_is_verified()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client);
        var payload = new string('x', 1_000_000);

        var response = await client.PostAsync("/api/echo", new StreamContent(new MemoryStream(Encoding.ASCII.GetBytes(payload))));

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That((await response.Content.ReadAsStringAsync()).Length).IsEqualTo(payload.Length + 1);
    }

    [Test]
    public async Task Unusual_paths_and_queries_canonicalize_identically_on_both_sides()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client);

        var response = await client.GetAsync("/api/files/árvíztűrő tükör/a+b(c)!*'~/%7Ex.txt?q=hello world&emoji=❤&plus=a%2Bb&empty=&k=v2&k=v1");

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(await response.Content.ReadAsStringAsync()).StartsWith("GET árvíztűrő tükör/a+b(c)!*'~/~x.txt|");
    }

    [Test]
    public async Task Put_and_delete_without_body_are_authenticated()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client);

        var put = await client.PutAsync("/api/files/a.txt", content: null);
        var delete = await client.DeleteAsync("/api/files/a.txt");

        await Assert.That(put.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(delete.StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    [Test]
    public async Task Sha512_signatures_are_accepted()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client, c => c.HashAlgorithm = EscherHashAlgorithm.Sha512);

        var body = await client.GetStringAsync("/api/whoami");

        await Assert.That(body).IsEqualTo("client-key|SHA512|false");
    }

    [Test]
    public async Task Multi_valued_signed_header_matches_what_goes_on_the_wire()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client, headersToSign: ["x-tags", "accept"]);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/whoami");
        request.Headers.Add("X-Tags", ["alpha", "beta", "gamma"]);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/plain"));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json", 0.5));

        var response = await client.SendAsync(request);

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    [Test]
    public async Task Aws4_compatible_configuration_works_end_to_end()
    {
        // Escher's AWS4 compatibility mode: Authorization + Date headers and the AWS4 prefix.
        static void Aws(EscherConfig c)
        {
            c.AlgoPrefix = "AWS4";
            c.VendorKey = "AWS4";
            c.AuthHeaderName = "Authorization";
            c.DateHeaderName = "Date";
        }

        await using var server = await EscherTestServer.StartAsync(o =>
        {
            o.AlgoPrefix = "AWS4";
            o.VendorKey = "AWS4";
            o.AuthHeaderName = "Authorization";
            o.DateHeaderName = "Date";
        });
        using var client = server.CreateClient(TestKeys.Client, Aws);

        var response = await client.GetAsync("/api/whoami");

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(response.RequestMessage!.Headers.NonValidated["Authorization"].ToString()).StartsWith("AWS4-HMAC-SHA256 Credential=client-key/");
        await Assert.That(response.RequestMessage.Headers.NonValidated.Contains("Date")).IsTrue();
    }

    [Test]
    public async Task Bearer_tokens_on_a_shared_Authorization_header_are_left_to_other_schemes()
    {
        await using var server = await EscherTestServer.StartAsync(o =>
        {
            o.AlgoPrefix = "AWS4";
            o.AuthHeaderName = "Authorization";
            o.DateHeaderName = "Date";
        });
        using var anonymous = server.CreateAnonymousClient();
        anonymous.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "eyJhbGciOi...");

        var response = await anonymous.GetAsync("/api/whoami");

        // NoResult rather than Fail: the challenge carries no Escher error.
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
        await Assert.That(response.Headers.WwwAuthenticate.ToString()).IsEqualTo("AWS4-HMAC-SHA256");
    }

    [Test]
    public async Task Works_with_IHttpClientFactory()
    {
        await using var server = await EscherTestServer.StartAsync();
        var services = new ServiceCollection();
        var signer = new EscherSigner(new EscherConfig { CredentialScope = TestKeys.Scope }, TestKeys.Client);
        services.AddHttpClient("escher", c => c.BaseAddress = server.BaseAddress)
            .AddHttpMessageHandler(() => new EscherSigningHandler(signer));
        await using var provider = services.BuildServiceProvider();

        var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient("escher");
        var body = await client.GetStringAsync("/api/whoami");

        await Assert.That(body).IsEqualTo("client-key|SHA256|false");
    }

    [Test]
    public async Task Validated_event_can_map_keys_to_roles()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var admin = server.CreateClient(TestKeys.Admin);
        using var client = server.CreateClient(TestKeys.Client);

        await Assert.That((await admin.GetAsync("/api/admin")).StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That((await client.GetAsync("/api/admin")).StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
    }

    [Test]
    public async Task Anonymous_endpoints_are_unaffected()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var anonymous = server.CreateAnonymousClient();

        await Assert.That(await anonymous.GetStringAsync("/public")).IsEqualTo("anyone");
    }

    // ------------------------------------------------------------------ rejections

    [Test]
    public async Task Unsigned_request_gets_a_401_challenge()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var anonymous = server.CreateAnonymousClient();

        var response = await anonymous.GetAsync("/api/whoami");

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
        await Assert.That(response.Headers.WwwAuthenticate.ToString()).IsEqualTo("ESR-HMAC-SHA256");
    }

    public static IEnumerable<Func<(string Case, Action<HttpRequestMessage> Tamper)>> ManInTheMiddle()
    {
        yield return () => ("body replaced", r => r.Content = new StringContent("{\"amount\":1000000}", Encoding.UTF8, "application/json"));
        yield return () => ("query changed", r => r.RequestUri = new Uri(r.RequestUri!.ToString().Replace("amount=1", "amount=9")));
        yield return () => ("path changed", r => r.RequestUri = new Uri(r.RequestUri!.ToString().Replace("/api/echo", "/api/echo/")));
        yield return () => ("signed header changed", r => r.Content!.Headers.ContentType = new MediaTypeHeaderValue("text/plain"));
    }

    [Test]
    [MethodDataSource(nameof(ManInTheMiddle))]
    public async Task Modified_requests_are_rejected(string @case, Action<HttpRequestMessage> tamper)
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client, headersToSign: ["content-type"], afterSigning: new TamperingHandler(tamper));

        var response = await client.PostAsync("/api/echo?amount=1", new StringContent("{\"amount\":1}", Encoding.UTF8, "application/json"));

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
        await Assert.That(ErrorOf(response)).IsEqualTo("The signatures do not match");
    }

    [Test]
    public async Task Http2_body_without_length_headers_is_still_hashed()
    {
        // Sign an empty-body POST, then attach a body that carries neither Content-Length nor Transfer-Encoding
        // (legal in HTTP/2). The server must hash what the endpoint will read, not assume the body is empty.
        await using var server = await EscherTestServer.StartAsync(http2Only: true);
        using var client = server.CreateClient(TestKeys.Client, afterSigning: new TamperingHandler(r =>
        {
            r.Version = HttpVersion.Version20;
            r.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
            r.Content = new StreamContent(new NonSeekableStream(Encoding.UTF8.GetBytes("{\"amount\":1000000}")));
        }));
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/echo")
        {
            Content = new ByteArrayContent([]),
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };

        var response = await client.SendAsync(request);

        await Assert.That(response.Version).IsEqualTo(HttpVersion.Version20);
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
        await Assert.That(ErrorOf(response)).IsEqualTo("The signatures do not match");
    }

    [Test]
    public async Task Http2_signed_body_without_length_headers_is_accepted()
    {
        await using var server = await EscherTestServer.StartAsync(http2Only: true);
        using var client = server.CreateClient(TestKeys.Client, afterSigning: new TamperingHandler(r =>
        {
            // Same bytes that were signed, re-sent without any length information.
            var bytes = r.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult();
            r.Content = new StreamContent(new NonSeekableStream(bytes));
        }));
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/echo")
        {
            Content = new StringContent("signed body"),
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };

        var response = await client.SendAsync(request);

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(await response.Content.ReadAsStringAsync()).IsEqualTo("|signed body");
    }

    [Test]
    public async Task Changed_method_is_rejected()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client, afterSigning: new TamperingHandler(r => r.Method = HttpMethod.Delete));

        var response = await client.PutAsync("/api/files/a.txt", content: null);

        await Assert.That(ErrorOf(response)).IsEqualTo("The signatures do not match");
    }

    [Test]
    public async Task Wrong_secret_is_rejected()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client with { Secret = "not-the-secret" });

        var response = await client.GetAsync("/api/whoami");

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
        await Assert.That(ErrorOf(response)).IsEqualTo("The signatures do not match");
    }

    [Test]
    public async Task Unknown_key_is_rejected()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Unknown);

        var response = await client.GetAsync("/api/whoami");

        await Assert.That(ErrorOf(response)).IsEqualTo("Invalid Escher key");
    }

    [Test]
    public async Task Wrong_credential_scope_is_rejected()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client, c => c.CredentialScope = "eu-vienna/other-service/escher_request");

        var response = await client.GetAsync("/api/whoami");

        await Assert.That(ErrorOf(response)).IsEqualTo("Invalid Credential Scope");
    }

    [Test]
    public async Task Skewed_client_clock_is_rejected()
    {
        await using var server = await EscherTestServer.StartAsync();
        using var client = server.CreateClient(TestKeys.Client, c => c.TimeProvider = new OffsetTimeProvider(TimeSpan.FromMinutes(-20)));

        var response = await client.GetAsync("/api/whoami");

        await Assert.That(ErrorOf(response)).IsEqualTo("The request date is not within the accepted time range");
    }

    [Test]
    public async Task Server_mandatory_signed_headers_are_enforced()
    {
        await using var server = await EscherTestServer.StartAsync(o => o.MandatorySignedHeaders.Add("content-type"));
        using var lax = server.CreateClient(TestKeys.Client);
        using var strict = server.CreateClient(TestKeys.Client, headersToSign: ["content-type"]);
        HttpContent Body() => new StringContent("{}", Encoding.UTF8, "application/json");

        var rejected = await lax.PostAsync("/api/echo", Body());
        var accepted = await strict.PostAsync("/api/echo", Body());

        await Assert.That(ErrorOf(rejected)).IsEqualTo("The content-type header is not signed");
        await Assert.That(accepted.StatusCode).IsEqualTo(HttpStatusCode.OK);
    }

    [Test]
    public async Task Oversized_bodies_are_not_buffered()
    {
        await using var server = await EscherTestServer.StartAsync(o => o.MaxBufferedBodySize = 16);
        using var client = server.CreateClient(TestKeys.Client);

        var response = await client.PostAsync("/api/echo", new StringContent(new string('x', 17)));

        await Assert.That(ErrorOf(response)).IsEqualTo("The request body is too large to be authenticated");
    }

    [Test]
    public async Task Error_details_can_be_hidden()
    {
        await using var server = await EscherTestServer.StartAsync(o => o.IncludeErrorDetails = false);
        using var client = server.CreateClient(TestKeys.Unknown);

        var response = await client.GetAsync("/api/whoami");

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
        await Assert.That(response.Headers.WwwAuthenticate.ToString()).IsEqualTo("ESR-HMAC-SHA256");
    }

    // ------------------------------------------------------------------ presigned URLs

    [Test]
    public async Task Presigned_url_grants_temporary_access_without_any_headers()
    {
        await using var server = await EscherTestServer.StartAsync();
        var signer = new EscherSigner(new EscherConfig { CredentialScope = TestKeys.Scope }, TestKeys.Client);
        var url = signer.PresignUrl(new Uri(server.BaseAddress, "/api/whoami?download=1"), TimeSpan.FromMinutes(5));
        using var browser = server.CreateAnonymousClient();

        var response = await browser.GetAsync(url);

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(await response.Content.ReadAsStringAsync()).IsEqualTo("client-key|SHA256|true");
    }

    [Test]
    public async Task Expired_presigned_url_is_rejected()
    {
        await using var server = await EscherTestServer.StartAsync();
        var past = new OffsetTimeProvider(-TimeSpan.FromHours(2));
        var signer = new EscherSigner(new EscherConfig { CredentialScope = TestKeys.Scope, TimeProvider = past }, TestKeys.Client);
        var url = signer.PresignUrl(new Uri(server.BaseAddress, "/api/whoami"), TimeSpan.FromHours(1));
        using var browser = server.CreateAnonymousClient();

        var response = await browser.GetAsync(url);

        await Assert.That(ErrorOf(response)).IsEqualTo("The request date is not within the accepted time range");
    }

    [Test]
    public async Task Presigned_url_query_cannot_be_altered()
    {
        await using var server = await EscherTestServer.StartAsync();
        var signer = new EscherSigner(new EscherConfig { CredentialScope = TestKeys.Scope }, TestKeys.Client);
        var url = signer.PresignUrl(new Uri(server.BaseAddress, "/api/files/report.pdf?version=1"));
        using var browser = server.CreateAnonymousClient();

        var response = await browser.GetAsync(url.Replace("version=1", "version=2"));

        await Assert.That(ErrorOf(response)).IsEqualTo("The signatures do not match");
    }

    [Test]
    public async Task Presigned_urls_can_be_disabled()
    {
        await using var server = await EscherTestServer.StartAsync(o => o.AllowPresignedUrls = false);
        var signer = new EscherSigner(new EscherConfig { CredentialScope = TestKeys.Scope }, TestKeys.Client);
        using var browser = server.CreateAnonymousClient();

        var response = await browser.GetAsync(signer.PresignUrl(new Uri(server.BaseAddress, "/api/whoami")));

        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
        await Assert.That(response.Headers.WwwAuthenticate.ToString()).IsEqualTo("ESR-HMAC-SHA256");
    }

    // ------------------------------------------------------------------ helpers

    /// <summary>The Escher error message from <c>WWW-Authenticate: ESR-HMAC-SHA256 error="...", error_description="..."</c>.</summary>
    private static string? ErrorOf(HttpResponseMessage response)
    {
        var header = response.Headers.WwwAuthenticate.ToString();
        const string marker = "error_description=\"";
        var start = header.IndexOf(marker, StringComparison.Ordinal);
        if (start < 0)
            return null;
        start += marker.Length;
        return header[start..header.LastIndexOf('"')];
    }
}
