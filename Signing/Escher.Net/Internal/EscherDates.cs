using System.Globalization;

namespace Escher.Net;

internal static class EscherDates
{
    private const string LongDateFormat = "yyyyMMdd'T'HHmmss'Z'";

    /// <summary>ISO 8601 basic format in UTC, e.g. <c>20141022T120000Z</c> (spec §2.2.2).</summary>
    public static string ToLongDate(DateTimeOffset date) => date.UtcDateTime.ToString(LongDateFormat, CultureInfo.InvariantCulture);

    /// <summary>Date part of the long date, e.g. <c>20141022</c> (spec §2.2.3).</summary>
    public static string ToShortDate(DateTimeOffset date) => date.UtcDateTime.ToString("yyyyMMdd", CultureInfo.InvariantCulture);

    /// <summary>RFC 1123 date, used when the date header is the standard HTTP <c>Date</c> header.</summary>
    public static string ToHttpDate(DateTimeOffset date) => date.UtcDateTime.ToString("r", CultureInfo.InvariantCulture);

    public static string ToHeaderValue(EscherConfig config, DateTimeOffset date) =>
        config.UsesHttpDateHeader ? ToHttpDate(date) : ToLongDate(date);

    public static DateTimeOffset ParseLongDate(string value)
    {
        if (DateTimeOffset.TryParseExact(value, LongDateFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date))
            return date;
        throw new EscherException("Invalid date header, expected format is: 20151104T092022Z");
    }

    public static DateTimeOffset ParseHeaderValue(EscherConfig config, string value) =>
        config.UsesHttpDateHeader ? ParseHttpDate(value) : ParseLongDate(value.Trim());

    private static readonly string[] HttpDateFormats =
    [
        "dd MMM yyyy HH:mm:ss 'GMT'",
        "d MMM yyyy HH:mm:ss 'GMT'",
    ];

    /// <summary>
    /// Parses an RFC 1123 date. The weekday is ignored on purpose: the shared test suite (taken from the AWS4 suite)
    /// contains dates such as "Mon, 09 Sep 2011", whose weekday is wrong but which other implementations accept.
    /// </summary>
    public static DateTimeOffset ParseHttpDate(string value)
    {
        var trimmed = value.Trim();
        var comma = trimmed.IndexOf(',');
        if (comma >= 0)
            trimmed = trimmed[(comma + 1)..].Trim();
        if (DateTimeOffset.TryParseExact(trimmed, HttpDateFormats, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date))
            return date;
        throw new EscherException("Invalid date header, expected format is: Fri, 09 Sep 2011 23:36:00 GMT");
    }
}
