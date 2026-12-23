using System.Globalization;
using System.Text;
using Sandvisor.Core.Models;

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

    public const string ActionOpenApp = "open-app";
    public const string ActionOpenSandbox = "open-sandbox";
    public const string ActionOpenUpdates = "open-updates";
    public const string ActionOpenSoftwareJob = "open-software-job";
    public const string ActionCancelOp = "cancel-op";

    private const string OpenAppArguments = "action=open-app";
    private const string OpenUpdatesArguments = "action=open-updates";
    private const string OpenSoftwareJobPrefix = "action=open-software-job&opId=";
    private const string OpenSandboxPrefix = "action=open-sandbox&sandboxId=";
    private const string CancelOpPrefix = "action=cancel-op&opId=";

    public static string BuildLaunchArguments(string? sandboxIdToOpen)
    {
        if (string.IsNullOrWhiteSpace(sandboxIdToOpen))
        {
            return OpenAppArguments;
        }

        return OpenSandboxPrefix + Uri.EscapeDataString(sandboxIdToOpen.Trim());
    }

    public static string BuildOpenUpdatesArguments() => OpenUpdatesArguments;

    public static string BuildOpenSoftwareJobArguments(string templateId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);
        return OpenSoftwareJobPrefix + Uri.EscapeDataString(templateId.Trim());
    }

    public static string BuildCancelOpArguments(string operationId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationId);
        return CancelOpPrefix + Uri.EscapeDataString(operationId.Trim());
    }

    public static ToastActivationPayload ParseActivationArguments(string? arguments)
    {
        if (string.IsNullOrWhiteSpace(arguments))
        {
            return new ToastActivationPayload(ActionOpenApp);
        }

        string action = ActionOpenApp;
        string? sandboxId = null;
        string? operationId = null;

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
            string rawValue = pair[(equalsIndex + 1)..].Trim().ToString();
            if (string.IsNullOrWhiteSpace(rawValue))
            {
                continue;
            }

            string decoded;
            try
            {
                decoded = Uri.UnescapeDataString(rawValue).Trim();
            }
            catch (UriFormatException)
            {
                decoded = rawValue;
            }

            if (key.Equals("action", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(decoded))
            {
                action = decoded;
            }
            else if (key.Equals("sandboxId", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(decoded))
            {
                sandboxId = decoded;
            }
            else if (key.Equals("opId", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(decoded))
            {
                operationId = decoded;
            }
        }

        if (!string.IsNullOrWhiteSpace(sandboxId) && string.Equals(action, ActionOpenApp, StringComparison.OrdinalIgnoreCase))
        {
            action = ActionOpenSandbox;
        }

        return new ToastActivationPayload(action, sandboxId, operationId);
    }

    public static bool TryParseSandboxIdFromArguments(string? arguments, out string? sandboxId)
    {
        ToastActivationPayload payload = ParseActivationArguments(arguments);
        sandboxId = payload.SandboxId;
        return !string.IsNullOrWhiteSpace(sandboxId);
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
        return BuildCustomActionToastXml(title, message, severity, BuildLaunchArguments(sandboxIdToOpen));
    }

    public static string BuildCustomActionToastXml(
        string title,
        string message,
        NativeNotificationSeverity severity,
        string launchArguments)
    {
        string safeTitle = EscapeXml(title ?? string.Empty);
        string safeMessage = EscapeXml(string.IsNullOrEmpty(message) ? (title ?? string.Empty) : message);
        string launchArgs = EscapeXml(string.IsNullOrWhiteSpace(launchArguments) ? OpenAppArguments : launchArguments);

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

    public static string BuildProgressToastXml(
        string title,
        string? sandboxIdToOpen = null,
        string? cancelActionLabel = null,
        string? cancelOperationId = null)
    {
        string safeTitle = EscapeXml(title ?? string.Empty);
        string launchArgs = EscapeXml(BuildLaunchArguments(sandboxIdToOpen));

        var xml = new StringBuilder(512);
        xml.Append("<toast duration=\"long\" launch=\"").Append(launchArgs).Append("\">");
        xml.Append("<visual><binding template=\"ToastGeneric\">");
        xml.Append("<text hint-maxLines=\"1\">").Append(safeTitle).Append("</text>");
        xml.Append("<progress title=\"{").Append(ProgressTitleKey).Append("}\" ");
        xml.Append("value=\"{").Append(ProgressValueKey).Append("}\" ");
        xml.Append("valueStringOverride=\"{").Append(ProgressValueStringKey).Append("}\" ");
        xml.Append("status=\"{").Append(ProgressStatusKey).Append("}\" />");
        xml.Append("</binding></visual>");
        if (!string.IsNullOrWhiteSpace(cancelActionLabel) && !string.IsNullOrWhiteSpace(cancelOperationId))
        {
            string safeLabel = EscapeXml(cancelActionLabel);
            string cancelArgs = EscapeXml(BuildCancelOpArguments(cancelOperationId));
            xml.Append("<actions><action content=\"").Append(safeLabel)
                .Append("\" arguments=\"").Append(cancelArgs)
                .Append("\" activationType=\"foreground\" /></actions>");
        }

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
