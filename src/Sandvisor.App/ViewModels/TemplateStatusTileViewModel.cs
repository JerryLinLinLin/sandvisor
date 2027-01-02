using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.App.Localization;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// What the user can currently do with a template that is being edited by hand.
/// </summary>
public enum TemplateEditorState
{
    /// <summary>Nothing is running for this template.</summary>
    None = 0,

    /// <summary>The editor is starting, or its Windows is restarting.</summary>
    Opening = 1,

    /// <summary>The desktop window is open.</summary>
    DesktopOpen = 2,

    /// <summary>The desktop window was closed, but the editor still runs in the background.</summary>
    DesktopClosed = 3,

    /// <summary>The template is being locked.</summary>
    Locking = 4,
}

/// <summary>
/// Why an app on the Apps page cannot be started right now.
/// </summary>
public enum AppUnavailableReason
{
    None = 0,
    TemplateBeingEdited = 1,
    TemplateNotLocked = 2,
    TemplateUpdating = 3,
    TemplateLocking = 4,
}

public enum TemplateStatusKind
{
    Creating = 0,
    Cloning = 1,
    Opening = 2,
    Editing = 3,
    NotLocked = 4,
    Locking = 5,
    CheckFailed = 6,
    Checking = 7,
    NewApps = 8,
}

/// <summary>
/// A tile on the Apps page that stands for a template and the next step it needs from the user.
/// </summary>
public sealed partial class TemplateStatusTileViewModel : ObservableObject
{
    public TemplateStatusTileViewModel(string key, string templateId, string templateName, TemplateStatusKind kind, int newAppsCount)
    {
        Key = key;
        TemplateId = templateId;
        TemplateName = templateName;
        Kind = kind;
        NewAppsCount = newAppsCount;
    }

    /// <summary>
    /// Gets the value that stays the same while the tile moves through its states, so polling updates it in place.
    /// </summary>
    public string Key { get; }

    public string TemplateId { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    public partial string TemplateName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    [NotifyPropertyChangedFor(nameof(Tooltip))]
    [NotifyPropertyChangedFor(nameof(IconKind))]
    [NotifyPropertyChangedFor(nameof(IsBusy))]
    [NotifyPropertyChangedFor(nameof(HasBlueDot))]
    [NotifyPropertyChangedFor(nameof(HasWarnDot))]
    [NotifyPropertyChangedFor(nameof(IsStatusAccent))]
    [NotifyPropertyChangedFor(nameof(IsStatusWarn))]
    public partial TemplateStatusKind Kind { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title))]
    public partial int NewAppsCount { get; set; }

    public string Title => Kind == TemplateStatusKind.NewApps
        ? Loc.FormatApp("Apps.NewAppsFoundFormat", NewAppsCount)
        : TemplateName;

    public string StatusText => Kind switch
    {
        TemplateStatusKind.Creating => Loc.Instance.LibraryTemplateBuildProgressTitleFallback,
        TemplateStatusKind.Cloning => Loc.Instance.LibraryTemplateCloningStatus,
        TemplateStatusKind.Opening => Loc.Instance.AppsTemplateOpeningStatus,
        TemplateStatusKind.Editing => Loc.Instance.AppsTemplateEditingStatus,
        TemplateStatusKind.NotLocked => Loc.Instance.AppsTemplateNotLockedStatus,
        TemplateStatusKind.Locking => Loc.Instance.AppsTemplateLockingStatus,
        TemplateStatusKind.CheckFailed => Loc.Instance.AppsTemplateCheckFailedStatus,
        TemplateStatusKind.Checking => Loc.Instance.AppsTemplateCheckingStatus,
        _ => TemplateName,
    };

    public string? Tooltip => Kind switch
    {
        TemplateStatusKind.Editing => Loc.Instance.AppsTemplateEditingTooltip,
        TemplateStatusKind.NotLocked => Loc.Instance.AppsTemplateNotLockedTooltip,
        TemplateStatusKind.CheckFailed => Loc.Instance.AppsTemplateCheckFailedTooltip,
        TemplateStatusKind.NewApps => Loc.Instance.AppsNewAppsFoundTooltip,
        _ => null,
    };

    public IconKind IconKind => Kind is TemplateStatusKind.NewApps or TemplateStatusKind.CheckFailed or TemplateStatusKind.Checking
        ? IconKind.Package
        : IconKind.Monitor;

    public bool IsBusy => Kind is TemplateStatusKind.Creating
        or TemplateStatusKind.Cloning
        or TemplateStatusKind.Opening
        or TemplateStatusKind.Locking
        or TemplateStatusKind.Checking;

    public bool HasBlueDot => Kind is TemplateStatusKind.Editing or TemplateStatusKind.NewApps;

    public bool HasWarnDot => Kind is TemplateStatusKind.NotLocked or TemplateStatusKind.CheckFailed;

    public bool IsStatusAccent => IsBusy || Kind == TemplateStatusKind.Editing;

    public bool IsStatusWarn => HasWarnDot;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(Tooltip));
    }
}
