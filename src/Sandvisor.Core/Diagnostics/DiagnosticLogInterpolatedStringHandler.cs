using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;

namespace Sandvisor.Core.Diagnostics;

/// <summary>
/// Zero-allocation interpolated string handler for diagnostic debug logging.
/// Short-circuits immediately when <see cref="DiagnosticLogSeverity.Debug"/> is disabled so
/// disabled calls perform zero string formatting and zero heap allocations.
/// Formats all interpolated values using <see cref="CultureInfo.InvariantCulture"/>.
/// </summary>
[InterpolatedStringHandler]
public ref struct DiagnosticLogInterpolatedStringHandler
{
    private StringBuilder? _builder;

    public DiagnosticLogInterpolatedStringHandler(
        int literalLength,
        int formattedCount,
        bool isEnabled,
        out bool shouldAppend)
    {
        if (!isEnabled)
        {
            _builder = null;
            shouldAppend = false;
            return;
        }

        _builder = new StringBuilder(literalLength + (formattedCount * 16));
        shouldAppend = true;
    }

    public DiagnosticLogInterpolatedStringHandler(
        int literalLength,
        int formattedCount,
        IDiagnosticSink? sink,
        out bool shouldAppend)
        : this(literalLength, formattedCount, sink is not null && sink.IsEnabled(DiagnosticLogSeverity.Debug), out shouldAppend)
    {
    }

    public readonly bool IsEnabled => _builder is not null;

    public void AppendLiteral(string value)
    {
        _builder?.Append(value);
    }

    public void AppendFormatted<T>(T value)
    {
        if (_builder is null || value is null)
        {
            return;
        }

        if (value is IFormattable formattable)
        {
            _builder.Append(formattable.ToString(null, CultureInfo.InvariantCulture));
        }
        else
        {
            _builder.Append(value.ToString());
        }
    }

    public void AppendFormatted<T>(T value, string? format)
    {
        if (_builder is null || value is null)
        {
            return;
        }

        if (value is IFormattable formattable)
        {
            _builder.Append(formattable.ToString(format, CultureInfo.InvariantCulture));
        }
        else
        {
            _builder.Append(value.ToString());
        }
    }

    public void AppendFormatted(string? value)
    {
        if (_builder is not null && value is not null)
        {
            _builder.Append(value);
        }
    }

    public void AppendFormatted(ReadOnlySpan<char> value)
    {
        _builder?.Append(value);
    }

    public readonly string ToStringAndClear()
    {
        return _builder?.ToString() ?? string.Empty;
    }
}
