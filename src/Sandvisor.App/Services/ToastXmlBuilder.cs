using System.Globalization;
using System.Text;

namespace Sandvisor.App.Services;

/// <summary>
/// Builds Native AOT-safe Windows 11 <c>ToastGeneric</c> XML payloads and activation argument strings.
/// </summary>
public static class ToastXmlBuilder
{
    public const string ProgressTitleKey = "progressTitle";
    public const string ProgressValueKey = "progressValue";
    public const string ProgressValueStringKey = "progressValueString";
    public const string ProgressStatusKey = "progressStatus";
    public const string IndeterminateProgressValue = "indeterminate";

    private const string OpenAppArguments = "action=open-app";
    private const string OpenSandboxPrefix = "action=open-sandbox&sandboxId=";

    public static string BuildLaunchArguments(string? sandboxIdToOpen)
    {
        if (string.IsNullOrWhiteSpace(sandboxIdToOpen))
        {
            return OpenAppArguments;
        }

        return OpenSandboxPrefix + Uri.EscapeDataString(sandboxIdToOpen.Trim());
    }

    public static bool TryParseSandboxIdFromArguments(string? arguments, out string? sandboxId)
    {
        sandboxId = null;
        if (string.IsNullOrWhiteSpace(arguments))
        {
            return false;
        }

        ReadOnlySpan<char> remaining = arguments.AsSpan().Trim();
        while (!remaining.IsEmpty)
        {
            int separatorIndex = remaining.IndexOfAny('&', ';');
            ReadOnlySpan<char> pair = separatorIndex >= 0 ? remaining[..separatorIndex] : remaining;
            remaining = separatorIndex >= 0 ? remaining[(separatorIndex + 1)..] : ReadOnlySpan<char>.Empty;

            int equalsIndex = pair.IndexOf('=');
            if (equalsIndex <= 0)
            {
                continue;
            }

            ReadOnlySpan<char> key = pair[..equalsIndex].Trim();
            if (!key.Equals("sandboxId", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string rawValue = pair[(equalsIndex + 1)..].Trim().ToString();
            if (string.IsNullOrWhiteSpace(rawValue))
            {
                return false;
            }

            try
            {
                string decoded = Uri.UnescapeDataString(rawValue).Trim();
                if (!string.IsNullOrWhiteSpace(decoded))
                {
                    sandboxId = decoded;
                    return true;
                }
            }
            catch (UriFormatException)
            {
                sandboxId = rawValue;
                return true;
            }
        }

        return false;
    }

    public static string FormatProgressValue(double progressValue, bool isIndeterminate)
    {
        if (isIndeterminate || double.IsNaN(progressValue) || double.IsInfinity(progressValue))
        {
            return IndeterminateProgressValue;
        }

        double clamped = Math.Clamp(progressValue, 0.0, 1.0);
        return clamped.ToString("0.###", CultureInfo.InvariantCulture);
    }

    public static string BuildStandardToastXml(
        string title,
        string message,
        NativeNotificationSeverity severity,
        string? sandboxIdToOpen = null)
    {
        string safeTitle = EscapeXml(title ?? string.Empty);
        string safeMessage = EscapeXml(string.IsNullOrEmpty(message) ? (title ?? string.Empty) : message);
        string launchArgs = EscapeXml(BuildLaunchArguments(sandboxIdToOpen));

        var xml = new StringBuilder(384);
        xml.Append("<toast launch=\"").Append(launchArgs).Append("\">");
        xml.Append("<visual><binding template=\"ToastGeneric\">");
        xml.Append("<text hint-maxLines=\"2\">").Append(safeTitle).Append("</text>");
        if (!string.IsNullOrEmpty(safeMessage))
        {
            xml.Append("<text>").Append(safeMessage).Append("</text>");
        }

        xml.Append("</binding></visual>");
        if (severity == NativeNotificationSeverity.Info)
        {
            xml.Append("<audio silent=\"true\" />");
        }

        xml.Append("</toast>");
        return xml.ToString();
    }

    public static string BuildProgressToastXml(string title, string? sandboxIdToOpen = null)
    {
        string safeTitle = EscapeXml(title ?? string.Empty);
        string launchArgs = EscapeXml(BuildLaunchArguments(sandboxIdToOpen));

        var xml = new StringBuilder(384);
        xml.Append("<toast launch=\"").Append(launchArgs).Append("\">");
        xml.Append("<visual><binding template=\"ToastGeneric\">");
        xml.Append("<text hint-maxLines=\"1\">").Append(safeTitle).Append("</text>");
        xml.Append("<progress title=\"{").Append(ProgressTitleKey).Append("}\" ");
        xml.Append("value=\"{").Append(ProgressValueKey).Append("}\" ");
        xml.Append("valueStringOverride=\"{").Append(ProgressValueStringKey).Append("}\" ");
        xml.Append("status=\"{").Append(ProgressStatusKey).Append("}\" />");
        xml.Append("</binding></visual>");
        xml.Append("<audio silent=\"true\" />");
        xml.Append("</toast>");
        return xml.ToString();
    }

    internal static string EscapeXml(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var builder = new StringBuilder(value.Length + 16);
        for (int i = 0; i < value.Length; i++)
        {
            char ch = value[i];
            switch (ch)
            {
                case '&':
                    builder.Append("&amp;");
                    break;
                case '<':
                    builder.Append("&lt;");
                    break;
                case '>':
                    builder.Append("&gt;");
                    break;
                case '"':
                    builder.Append("&quot;");
                    break;
                case '\'':
                    builder.Append("&apos;");
                    break;
                default:
                    if (ch >= 0x20 || ch is '\t' or '\r' or '\n')
                    {
                        builder.Append(ch);
                    }

                    break;
            }
        }

        return builder.ToString();
    }
}
