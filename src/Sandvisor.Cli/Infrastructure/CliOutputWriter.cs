using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Cli.Infrastructure;

internal sealed class CliOutputWriter
{
    public const int SchemaVersion = 1;

    private readonly CliRuntimeEnvironment _env;
    private readonly CliGlobalOptions _globals;

    public CliOutputWriter(CliRuntimeEnvironment env, CliGlobalOptions globals)
    {
        _env = env;
        _globals = globals;
    }

    public TextWriter Stdout => _env.Stdout;

    public TextWriter Stderr => _env.Stderr;

    public bool IsJson => _globals.IsJson;

    public bool IsQuiet => _globals.IsQuiet;

    public void WriteJsonSuccess<TData>(
        string command,
        TData data,
        JsonTypeInfo<TData> dataTypeInfo,
        IReadOnlyList<string>? warnings = null)
    {
        var buffer = new ArrayBufferWriter<byte>(512);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteBoolean("ok", true);
            writer.WriteNumber("schemaVersion", SchemaVersion);
            writer.WriteString("command", command);
            writer.WritePropertyName("data");
            JsonSerializer.Serialize(writer, data, dataTypeInfo);

            if (warnings is { Count: > 0 })
            {
                writer.WritePropertyName("warnings");
                writer.WriteStartArray();
                for (int i = 0; i < warnings.Count; i++)
                {
                    if (!string.IsNullOrWhiteSpace(warnings[i]))
                    {
                        writer.WriteStringValue(warnings[i]);
                    }
                }

                writer.WriteEndArray();
            }

            writer.WriteEndObject();
        }

        _env.Stdout.WriteLine(Encoding.UTF8.GetString(buffer.WrittenSpan));
    }

    public int WriteResult<TData>(
        string command,
        TData data,
        JsonTypeInfo<TData> dataTypeInfo,
        Action writeHuman,
        Action? writeQuiet = null,
        IReadOnlyList<string>? warnings = null,
        int exitCode = CliExitCodes.Success)
    {
        if (_globals.IsJson)
        {
            WriteJsonSuccess(command, data, dataTypeInfo, warnings);
            return exitCode;
        }

        WriteWarnings(warnings);
        if (_globals.IsQuiet)
        {
            writeQuiet?.Invoke();
            return exitCode;
        }

        writeHuman();
        return exitCode;
    }

    public void WriteError(CliErrorPayload error)
    {
        if (_globals.IsJson)
        {
            var envelope = new CliErrorEnvelope(Ok: false, SchemaVersion: SchemaVersion, Error: error);
            string json = JsonSerializer.Serialize(envelope, CliJsonContext.Default.CliErrorEnvelope);
            _env.Stderr.WriteLine(json);
            return;
        }

        _env.Stderr.WriteLine(
            $"Error [{DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(error.Code)}]: {DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(error.Message)}");
        if (!string.IsNullOrWhiteSpace(error.Hint))
        {
            _env.Stderr.WriteLine($"Hint: {DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(error.Hint)}");
        }
    }

    public void WriteWarning(string? warning)
    {
        if (string.IsNullOrWhiteSpace(warning) || _globals.IsJson || _globals.IsQuiet)
        {
            return;
        }

        _env.Stderr.WriteLine($"Warning: {DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(warning)}");
    }

    public void WriteWarnings(IReadOnlyList<string>? warnings)
    {
        if (warnings is null || warnings.Count == 0 || _globals.IsJson || _globals.IsQuiet)
        {
            return;
        }

        for (int i = 0; i < warnings.Count; i++)
        {
            WriteWarning(warnings[i]);
        }
    }

    public void WriteDiagnosticNotice(string message)
    {
        if (string.IsNullOrWhiteSpace(message) || _globals.IsJson || _globals.IsQuiet)
        {
            return;
        }

        _env.Stderr.WriteLine(DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(message));
    }

    public void WriteProgress(string message)
    {
        if (string.IsNullOrWhiteSpace(message) || _globals.IsJson || _globals.IsQuiet)
        {
            return;
        }

        _env.Stderr.WriteLine(DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(message));
    }

    public void EnsureConfirmed(
        bool hasYesFlag,
        string actionDescription,
        string commandName,
        bool requireExplicitYesEvenInteractive = false,
        bool defaultYesInInteractive = false)
    {
        if (hasYesFlag)
        {
            return;
        }

        if (requireExplicitYesEvenInteractive || !_globals.CanPromptInteractively(_env))
        {
            throw CliException.ConfirmationRequired(actionDescription, command: commandName);
        }

        string promptSuffix = defaultYesInInteractive ? "[Y/n]" : "[y/N]";
        _env.Stderr.Write($"Confirm {actionDescription}? {promptSuffix} ");
        _env.Stderr.Flush();

        string? answer = _env.Stdin.ReadLine()?.Trim();
        bool confirmed = string.IsNullOrEmpty(answer)
            ? defaultYesInInteractive
            : answer.Equals("y", StringComparison.OrdinalIgnoreCase)
                || answer.Equals("yes", StringComparison.OrdinalIgnoreCase);

        if (!confirmed)
        {
            throw CliException.Canceled("Action cancelled by user.", command: commandName);
        }
    }
}
