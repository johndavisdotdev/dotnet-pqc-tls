namespace PqcCurl;

/// <summary>
/// The curl argument conventions ConsoleAppFramework does not have: bundled short flags, and options that may be
/// given more than once (CAF keeps only the last occurrence, so the repeatable ones are collected here).
/// </summary>
internal static class CurlArguments
{
    /// <summary>Short options that take a value, e.g. <c>-H value</c> or <c>-Hvalue</c>.</summary>
    private const string ShortWithValue = "HdXouAEmw";

    /// <summary>Short options that are flags, and may be bundled: <c>-sSL</c>.</summary>
    private const string ShortFlags = "vViIsSfLGOk";

    /// <summary>Long options that take a value (so their value is never mistaken for an option).</summary>
    private static readonly HashSet<string> LongWithValue = new(StringComparer.Ordinal)
    {
        "--request", "--header", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--output", "--user",
        "--user-agent", "--write-out", "--max-time", "--connect-timeout", "--max-redirs", "--cacert", "--cert", "--key",
        "--pass",
    };

    /// <summary>Splits bundled short options into one token per option, as curl reads them.</summary>
    public static string[] Expand(string[] args)
    {
        var result = new List<string>(args.Length);
        for (int i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg == "--")
            {
                result.AddRange(args.AsSpan(i));
                break;
            }
            if (TakesValue(arg) && i + 1 < args.Length)
            {
                result.Add(arg);
                result.Add(args[++i]);
                continue;
            }
            if (arg.Length > 2 && arg[0] == '-' && arg[1] != '-' && TryExpand(arg, result))
            {
                continue;
            }
            result.Add(arg);
        }
        return [.. result];
    }

    private static bool TryExpand(string arg, List<string> result)
    {
        var expanded = new List<string>();
        for (int j = 1; j < arg.Length; j++)
        {
            char c = arg[j];
            if (ShortWithValue.Contains(c))
            {
                expanded.Add("-" + c);
                if (j + 1 < arg.Length)
                {
                    expanded.Add(arg[(j + 1)..]);
                }
                result.AddRange(expanded);
                return true;
            }
            if (!ShortFlags.Contains(c))
            {
                return false;   // not curl bundling (a negative number, a typo): leave it for the parser to judge
            }
            expanded.Add("-" + c);
        }
        result.AddRange(expanded);
        return true;
    }

    private static bool TakesValue(string arg) =>
        (arg.Length == 2 && arg[0] == '-' && ShortWithValue.Contains(arg[1])) || LongWithValue.Contains(arg);

    public static bool WantsVersion(string[] args)
    {
        foreach (var option in Options(args))
        {
            if (option.Name is "-V" or "--version")
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Every value of the named options, in command-line order (e.g. all <c>-H</c>s).</summary>
    public static List<string> All(IReadOnlyList<string> args, string shortName, string longName)
    {
        var values = new List<string>();
        foreach (var option in Options(args))
        {
            if (option.Value is not null && (option.Name == shortName || option.Name == longName))
            {
                values.Add(option.Value);
            }
        }
        return values;
    }

    /// <summary>The <c>-d</c> family, in command-line order, each with the option it came from.</summary>
    public static List<(string Option, string Value)> Data(IReadOnlyList<string> args)
    {
        var values = new List<(string, string)>();
        foreach (var option in Options(args))
        {
            if (option.Value is not null && option.Name is "-d" or "--data" or "--data-raw" or "--data-binary" or "--data-urlencode")
            {
                values.Add((option.Name == "-d" ? "--data" : option.Name, option.Value));
            }
        }
        return values;
    }

    private static IEnumerable<(string Name, string? Value)> Options(IReadOnlyList<string> args)
    {
        for (int i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg == "--")
            {
                yield break;
            }
            if (TakesValue(arg))
            {
                yield return (arg, i + 1 < args.Count ? args[++i] : null);
            }
            else if (arg.StartsWith('-'))
            {
                yield return (arg, null);
            }
        }
    }
}
