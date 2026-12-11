using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace Escher.Net.Tests;

/// <summary>
/// Runs every case of the official, language-independent Escher test suite
/// (https://github.com/emartech/escher-test-suite) against this implementation.
/// </summary>
public class EscherTestSuiteTests
{
    private static readonly string VectorDirectory = Path.Combine(AppContext.BaseDirectory, "TestVectors");

    /// <summary>
    /// Cases that check run-time type validation of JavaScript arguments ("mandatorySignedHeaders must be an array of
    /// strings"). The C# signature (<c>IEnumerable&lt;string&gt;?</c>) makes these states unrepresentable.
    /// </summary>
    private static readonly HashSet<string> NotApplicable =
    [
        "authenticate-error-mandatoryheaders-not-array.json",
        "authenticate-error-mandatoryheaders-not-array-of-strings.json",
    ];

    /// <summary>The 40 official vectors.</summary>
    public static IEnumerable<string> OfficialCases() =>
        Directory.EnumerateFiles(VectorDirectory, "*.json").Select(Path.GetFileName).Order(StringComparer.Ordinal)!;

    /// <summary>
    /// Extra known-answer vectors in the same format, generated with the escher-js 4.0.3 reference implementation
    /// (not with Escher.Net). They cover what the official suite lacks: SHA512, a lower-case method, encoded query keys.
    /// </summary>
    public static IEnumerable<string> AdditionalCases() =>
        Directory.EnumerateFiles(Path.Combine(VectorDirectory, "additional"), "*.json")
            .Select(f => "additional/" + Path.GetFileName(f)).Order(StringComparer.Ordinal);

    public static IEnumerable<string> AllCases() => OfficialCases().Concat(AdditionalCases());

    private static bool Is(string file, string prefix) => Path.GetFileName(file).StartsWith(prefix, StringComparison.Ordinal);

    public static IEnumerable<string> SignRequestCases() => AllCases().Where(f => Is(f, "signrequest-"));

    public static IEnumerable<string> ValidSignRequestCases() => SignRequestCases().Where(f => Load(f)["expected"]!["error"] is null);

    public static IEnumerable<string> PresignUrlCases() => AllCases().Where(f => Is(f, "presignurl-"));

    public static IEnumerable<string> AuthenticateCases() =>
        AllCases().Where(f => Is(f, "authenticate-") && !NotApplicable.Contains(f));

    [Test]
    public async Task Every_vector_in_the_suite_is_exercised()
    {
        var all = AllCases().ToList();
        var covered = SignRequestCases().Concat(PresignUrlCases()).Concat(AuthenticateCases()).Concat(NotApplicable).ToHashSet();

        await Assert.That(OfficialCases().Count()).IsEqualTo(40);
        await Assert.That(AdditionalCases().Count()).IsEqualTo(4);
        await Assert.That(all.Where(f => !covered.Contains(f)).ToList()).IsEmpty();
        await Assert.That(NotApplicable.All(all.Contains)).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(SignRequestCases))]
    public async Task SignRequest(string file)
    {
        var test = Load(file);
        var config = Config(test);
        var signer = new EscherSigner(config, Credentials(test));
        var request = Request(test["request"]!);
        var headersToSign = Strings(test["headersToSign"]);

        if (test["expected"]!["error"]?.GetValue<string>() is { } error)
        {
            await Assert.That(() => signer.SignRequest(request, headersToSign)).Throws<EscherException>().WithMessage(error);
            return;
        }

        signer.SignRequest(request, headersToSign);
        var expected = Request(test["expected"]!["request"]!);
        await Assert.That(NormalizedHeaders(request)).IsEquivalentTo(NormalizedHeaders(expected));

        // Intermediate values are computed over exactly the listed headers (see the custom-config case description).
        var expectedNode = test["expected"]!;
        var details = signer.ComputeSignature(Request(test["request"]!), headersToSign, config.TimeProvider.GetUtcNow());
        if (expectedNode["canonicalizedRequest"]?.GetValue<string>() is { } canonical)
            await Assert.That(details.CanonicalRequest).IsEqualTo(canonical);
        if (expectedNode["stringToSign"]?.GetValue<string>() is { } stringToSign)
            await Assert.That(details.StringToSign).IsEqualTo(stringToSign);
        if (expectedNode["authHeader"]?.GetValue<string>() is { } authHeader)
            await Assert.That(details.AuthHeaderValue).IsEqualTo(authHeader);
    }

    /// <summary>The reference runner's "reverse" check: what the signer produces must authenticate.</summary>
    [Test]
    [MethodDataSource(nameof(ValidSignRequestCases))]
    public async Task SignedRequest_authenticates(string file)
    {
        var test = Load(file);
        var config = Config(test);
        var credentials = Credentials(test);
        var keyDb = new Dictionary<string, string> { [credentials.AccessKeyId] = credentials.Secret, ["some_other_apikey"] = "some_other_secret" };

        var signed = Request(test["expected"]!["request"]!);
        var key = EscherAuthenticator.Authenticate(config, signed, id => keyDb.GetValueOrDefault(id));

        await Assert.That(key).IsEqualTo(credentials.AccessKeyId);
    }

    [Test]
    [MethodDataSource(nameof(PresignUrlCases))]
    public async Task PresignUrl(string file)
    {
        var test = Load(file);
        var signer = new EscherSigner(Config(test), Credentials(test));
        var expires = TimeSpan.FromSeconds(long.Parse(test["request"]!["expires"]!.ToString(), CultureInfo.InvariantCulture));

        var url = signer.PresignUrl(test["request"]!["url"]!.GetValue<string>(), expires);

        await Assert.That(url).IsEqualTo(test["expected"]!["url"]!.GetValue<string>());
    }

    [Test]
    [MethodDataSource(nameof(AuthenticateCases))]
    public async Task Authenticate(string file)
    {
        var test = Load(file);
        var config = Config(test);
        var keyDb = test["keyDb"]!.AsArray().ToDictionary(e => e![0]!.GetValue<string>(), e => e![1]!.GetValue<string>());
        var request = Request(test["request"]!);
        var mandatory = test["mandatorySignedHeaders"] is JsonArray ? Strings(test["mandatorySignedHeaders"]) : null;

        string Run() => EscherAuthenticator.Authenticate(config, request, id => keyDb.GetValueOrDefault(id), mandatory);

        if (test["expected"]!["error"]?.GetValue<string>() is { } error)
        {
            await Assert.That(Run).Throws<EscherException>().WithMessage(error);
            return;
        }

        await Assert.That(Run()).IsEqualTo(test["expected"]!["apiKey"]!.GetValue<string>());
    }

    // ------------------------------------------------------------------ JSON -> model

    private static JsonObject Load(string file) => JsonNode.Parse(File.ReadAllText(Path.Combine(VectorDirectory, file)))!.AsObject();

    private static EscherConfig Config(JsonObject test)
    {
        var c = test["config"]!;
        string? S(string name) => c[name]?.GetValue<string>();
        var date = DateTimeOffset.Parse(S("date")!, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
        return new EscherConfig
        {
            CredentialScope = S("credentialScope") ?? "escher_request",
            AlgoPrefix = S("algoPrefix") ?? EscherConfig.DefaultAlgoPrefix,
            VendorKey = S("vendorKey") ?? EscherConfig.DefaultVendorKey,
            HashAlgorithm = S("hashAlgo") == "SHA512" ? EscherHashAlgorithm.Sha512 : EscherHashAlgorithm.Sha256,
            AuthHeaderName = S("authHeaderName") ?? EscherConfig.DefaultAuthHeaderName,
            DateHeaderName = S("dateHeaderName") ?? EscherConfig.DefaultDateHeaderName,
            ClockSkew = c["clockSkew"] is { } skew ? TimeSpan.FromSeconds(skew.GetValue<int>()) : EscherConfig.DefaultClockSkew,
            TimeProvider = new FixedTimeProvider(date),
        };
    }

    // A missing apiSecret is a test case of its own ("Invalid Escher key"), hence the null-forgiving operator.
    private static EscherCredentials Credentials(JsonObject test) =>
        new(test["config"]!["accessKeyId"]?.GetValue<string>() ?? "", test["config"]!["apiSecret"]?.GetValue<string>()!);

    private static EscherRequest Request(JsonNode node)
    {
        var headers = node["headers"]?.AsArray().Select(h => new KeyValuePair<string, string>(h![0]!.GetValue<string>(), h[1]!.ToString())) ?? [];
        // Careful: a bare null converts implicitly (via byte[]) to an *empty* ReadOnlyMemory, not to a null one.
        var body = node["body"]?.GetValue<string>() is { } text ? new ReadOnlyMemory<byte>(Encoding.UTF8.GetBytes(text)) : (ReadOnlyMemory<byte>?)null;
        return new EscherRequest(node["method"]!.GetValue<string>(), node["url"]!.GetValue<string>(), headers, body);
    }

    private static List<string> Strings(JsonNode? node) => node?.AsArray().Select(n => n!.GetValue<string>()).ToList() ?? [];

    private static List<string> NormalizedHeaders(EscherRequest request) =>
        request.Headers
            .GroupBy(h => h.Key.Trim().ToLowerInvariant())
            .Select(g => g.Key + ":" + string.Join(',', g.Select(h => h.Value.Trim())))
            .Order(StringComparer.Ordinal)
            .ToList();
}
