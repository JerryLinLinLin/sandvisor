using System.Diagnostics;
using System.Globalization;
using Avalonia;
using Avalonia.Styling;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.App.ViewModels;

public sealed partial class UnsupportedOsViewModel : ObservableObject
{
    public const string SystemRequirementsUrl = "https://github.com/JerryLinLinLin/sandvisor#system-requirements";

    private readonly HostPrerequisiteItem _osCheck;

    public UnsupportedOsViewModel(HostPrerequisiteItem? osCheck = null)
    {
        _osCheck = osCheck ?? HostPrerequisiteEvaluator.CheckWindowsVersion();
        IsDarkTheme = Application.Current?.ActualThemeVariant == ThemeVariant.Dark;
    }

    public event Action? RequestClose;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLightTheme))]
    public partial bool IsDarkTheme { get; set; }

    public bool IsLightTheme => !IsDarkTheme;

    public string CurrentSystemDisplay => FormatCurrentSystemDisplay(_osCheck);

    [RelayCommand]
    private void ToggleTheme()
    {
        IsDarkTheme = !IsDarkTheme;
        App.ApplyThemeMode(IsDarkTheme ? AppThemeMode.Dark : AppThemeMode.Light);
    }

    [RelayCommand]
    private void OpenRequirements()
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = SystemRequirementsUrl,
                UseShellExecute = true,
            });
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            AppDiagnostics.Warning("UnsupportedOs", $"Failed to open requirements URL '{SystemRequirementsUrl}'.", ex);
        }
    }

    [RelayCommand]
    private void Close()
    {
        RequestClose?.Invoke();
    }

    internal static string FormatCurrentSystemDisplay(HostPrerequisiteItem osCheck)
    {
        ArgumentNullException.ThrowIfNull(osCheck);

        string displayName = !string.IsNullOrWhiteSpace(osCheck.OsDisplayName)
            ? osCheck.OsDisplayName.Trim()
            : (osCheck.OsBuildNumber is > 0 and < HostPrerequisiteEvaluator.Windows11MinBuild ? "Windows 10" : "Windows");

        if (osCheck.Reason == PrerequisiteReason.WindowsUnsupportedArchitecture
            && !string.IsNullOrWhiteSpace(osCheck.DetectedArchitecture))
        {
            return osCheck.OsBuildNumber > 0
                ? string.Create(CultureInfo.InvariantCulture, $"{displayName} ({osCheck.DetectedArchitecture}, {osCheck.OsBuildNumber})")
                : string.Create(CultureInfo.InvariantCulture, $"{displayName} ({osCheck.DetectedArchitecture})");
        }

        if (osCheck.OsBuildNumber > 0)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{displayName} ({osCheck.OsBuildNumber})");
        }

        return displayName;
    }
}
