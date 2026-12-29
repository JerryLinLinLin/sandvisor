using CommunityToolkit.Mvvm.ComponentModel;

namespace Sandvisor.App.ViewModels;

public readonly record struct InspectorColumnSpec(double BaseWidth, double MinWidth, double FlexWeight);

/// <summary>
/// Native AOT-safe observable column-width layout for a single Behavior Inspector table.
/// Auto-fits cleanly to the current viewport until the user drags any column divider,
/// after which exact user widths are preserved and horizontal scrolling engages when needed.
/// </summary>
public sealed partial class InspectorTableColumnWidths : ObservableObject
{
    private const double HorizontalPaddingPx = 24.0;
    private const double MaxColumnWidthPx = 1600.0;

    private readonly InspectorColumnSpec[] _specs;
    private double _lastViewportWidth = 860.0;

    public event EventHandler? LayoutChanged;

    public InspectorTableColumnWidths(params InspectorColumnSpec[] specs)
    {
        if (specs.Length is 0 or > 8)
        {
            throw new ArgumentOutOfRangeException(nameof(specs), "Table layout supports between 1 and 8 columns.");
        }

        _specs = specs;
        AutoFit(_lastViewportWidth);
    }

    public int ColumnCount => _specs.Length;

    public bool HasUserResized { get; private set; }

    public double ViewportWidth => _lastViewportWidth;

    [ObservableProperty]
    public partial double Col0 { get; set; }

    [ObservableProperty]
    public partial double Col1 { get; set; }

    [ObservableProperty]
    public partial double Col2 { get; set; }

    [ObservableProperty]
    public partial double Col3 { get; set; }

    [ObservableProperty]
    public partial double Col4 { get; set; }

    [ObservableProperty]
    public partial double Col5 { get; set; }

    [ObservableProperty]
    public partial double Col6 { get; set; }

    [ObservableProperty]
    public partial double Col7 { get; set; }

    [ObservableProperty]
    public partial double TotalWidth { get; set; }

    public double GetWidth(int columnIndex)
    {
        return columnIndex switch
        {
            0 => Col0,
            1 => Col1,
            2 => Col2,
            3 => Col3,
            4 => Col4,
            5 => Col5,
            6 => Col6,
            7 => Col7,
            _ => 0,
        };
    }

    public double GetMinWidth(int columnIndex)
    {
        return columnIndex >= 0 && columnIndex < _specs.Length
            ? _specs[columnIndex].MinWidth
            : 40.0;
    }

    public void AutoFit(double viewportWidth)
    {
        if (double.IsNaN(viewportWidth) || double.IsInfinity(viewportWidth) || viewportWidth < 120.0)
        {
            return;
        }

        double roundedViewport = Math.Round(viewportWidth, 1);
        bool viewportChanged = Math.Abs(_lastViewportWidth - roundedViewport) >= 0.5;
        _lastViewportWidth = roundedViewport;
        if (HasUserResized)
        {
            if (viewportChanged)
            {
                LayoutChanged?.Invoke(this, EventArgs.Empty);
            }

            return;
        }

        double available = Math.Max(200.0, roundedViewport - HorizontalPaddingPx);
        double fixedSum = 0;
        double flexWeightSum = 0;

        for (int i = 0; i < _specs.Length; i++)
        {
            if (_specs[i].FlexWeight > 0)
            {
                flexWeightSum += _specs[i].FlexWeight;
            }
            else
            {
                fixedSum += _specs[i].BaseWidth;
            }
        }

        double remainingForFlex = Math.Max(0, available - fixedSum);
        bool anyColumnChanged = false;
        for (int i = 0; i < _specs.Length; i++)
        {
            InspectorColumnSpec spec = _specs[i];
            double computed = spec.FlexWeight > 0 && flexWeightSum > 0
                ? Math.Max(spec.MinWidth, remainingForFlex * (spec.FlexWeight / flexWeightSum))
                : Math.Max(spec.MinWidth, spec.BaseWidth);

            double rounded = Math.Round(computed, 1);
            if (Math.Abs(GetWidth(i) - rounded) >= 0.05)
            {
                SetColumnWidth(i, rounded);
                anyColumnChanged = true;
            }
        }

        UpdateTotalWidth();
        if (anyColumnChanged || viewportChanged)
        {
            LayoutChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    public void ResizeColumn(int columnIndex, double delta)
    {
        if (columnIndex < 0 || columnIndex >= _specs.Length || double.IsNaN(delta) || double.IsInfinity(delta))
        {
            return;
        }

        HasUserResized = true;
        double current = GetWidth(columnIndex);
        double clamped = Math.Clamp(Math.Round(current + delta, 1), _specs[columnIndex].MinWidth, MaxColumnWidthPx);
        if (Math.Abs(current - clamped) < 0.05)
        {
            return;
        }

        SetColumnWidth(columnIndex, clamped);
        UpdateTotalWidth();
        LayoutChanged?.Invoke(this, EventArgs.Empty);
    }

    public void ResetToAutoFit()
    {
        HasUserResized = false;
        AutoFit(_lastViewportWidth);
    }

    private void SetColumnWidth(int columnIndex, double width)
    {
        switch (columnIndex)
        {
            case 0:
                Col0 = width;
                break;
            case 1:
                Col1 = width;
                break;
            case 2:
                Col2 = width;
                break;
            case 3:
                Col3 = width;
                break;
            case 4:
                Col4 = width;
                break;
            case 5:
                Col5 = width;
                break;
            case 6:
                Col6 = width;
                break;
            case 7:
                Col7 = width;
                break;
        }
    }

    private void UpdateTotalWidth()
    {
        double sum = HorizontalPaddingPx;
        for (int i = 0; i < _specs.Length; i++)
        {
            sum += GetWidth(i);
        }

        TotalWidth = Math.Round(sum, 1);
    }
}
