using System.ComponentModel;
using Avalonia;
using Avalonia.Threading;
using Sandvisor.Core.Localization;

namespace Sandvisor.App.Localization;

/// <summary>
/// Native AOT-safe compiled-binding localization facade exposing strongly-typed
/// string properties across all loaded localization catalogs. Subscribes to
/// <see cref="SandvisorLocalizer.LanguageChanged"/> so live language switches
/// refresh the entire Avalonia visual tree instantaneously without restarting.
/// </summary>
public sealed partial class Loc : INotifyPropertyChanged
{
    public static Loc Instance { get; } = new();

    public event PropertyChangedEventHandler? PropertyChanged;

    private Loc()
    {
        SandvisorLocalizer.LanguageChanged += OnLanguageChanged;
    }

    // ---------- Core Catalog Properties ----------

    public string AppTitle => SandvisorLocalizer.Get("App.Title");

    public string NavSandboxes => SandvisorLocalizer.Get("Nav.Sandboxes");
    public string NavSettings => SandvisorLocalizer.Get("Nav.Settings");

    public string StandbyReady => SandvisorLocalizer.Get("Standby.Ready");
    public string StandbyPreparing => SandvisorLocalizer.Get("Standby.Preparing");
    public string StandbyDisabled => SandvisorLocalizer.Get("Standby.Disabled");

    public string HomeBrowseFile => SandvisorLocalizer.Get("Home.BrowseFile");
    public string HomeBrowseFolder => SandvisorLocalizer.Get("Home.BrowseFolder");
    public string HomePrefAfterClose => SandvisorLocalizer.Get("Home.PrefAfterClose");
    public string HomePrefAutoClean => SandvisorLocalizer.Get("Home.PrefAutoClean");
    public string HomePrefKeepData => SandvisorLocalizer.Get("Home.PrefKeepData");
    public string HomePrefNetwork => SandvisorLocalizer.Get("Home.PrefNetwork");
    public string HomePrefOffline => SandvisorLocalizer.Get("Home.PrefOffline");
    public string HomePrefInternetOnly => SandvisorLocalizer.Get("Home.PrefInternetOnly");
    public string HomePrefCustomNet => SandvisorLocalizer.Get("Home.PrefCustomNet");
    public string HomePrefEnvironment => SandvisorLocalizer.Get("Home.PrefEnvironment");
    public string HomeEnvCleanSystem => SandvisorLocalizer.Get("Home.EnvCleanSystem");
    public string HomeShelfTitle => SandvisorLocalizer.Get("Home.ShelfTitle");
    public string HomeShelfEmpty => SandvisorLocalizer.Get("Home.ShelfEmpty");
    public string PathActionInstaller => SandvisorLocalizer.Get("PathAction.Installer");

    public string SandboxesLaunch => SandvisorLocalizer.Get("Sandboxes.Launch");
    public string SandboxesStop => SandvisorLocalizer.Get("Sandboxes.Stop");
    public string SandboxesSnapshot => SandvisorLocalizer.Get("Sandboxes.Snapshot");
    public string SandboxesRollback => SandvisorLocalizer.Get("Sandboxes.Rollback");
    public string SandboxesCompact => SandvisorLocalizer.Get("Sandboxes.Compact");
    public string SandboxesDelete => SandvisorLocalizer.Get("Sandboxes.Delete");
    public string SandboxesSectionLifecycle => SandvisorLocalizer.Get("Sandboxes.SectionLifecycle");
    public string SandboxesSectionResources => SandvisorLocalizer.Get("Sandboxes.SectionResources");
    public string SandboxesSectionNetwork => SandvisorLocalizer.Get("Sandboxes.SectionNetwork");
    public string SandboxesSectionShares => SandvisorLocalizer.Get("Sandboxes.SectionShares");
    public string SandboxesSectionSnapshots => SandvisorLocalizer.Get("Sandboxes.SectionSnapshots");
    public string SandboxesCpuCores => SandvisorLocalizer.Get("Sandboxes.CpuCores");
    public string SandboxesMemoryLimitMb => SandvisorLocalizer.Get("Sandboxes.MemoryLimitMb");
    public string SandboxesMemoryOvercommit => SandvisorLocalizer.Get("Sandboxes.MemoryOvercommit");
    public string SandboxesGpuEnable => SandvisorLocalizer.Get("Sandboxes.GpuEnable");
    public string SandboxesClipboard => SandvisorLocalizer.Get("Sandboxes.Clipboard");
    public string SandboxesClipboardDisabled => SandvisorLocalizer.Get("Sandboxes.ClipboardDisabled");
    public string SandboxesClipboardHostToGuest => SandvisorLocalizer.Get("Sandboxes.ClipboardHostToGuest");
    public string SandboxesClipboardBidirectional => SandvisorLocalizer.Get("Sandboxes.ClipboardBidirectional");
    public string SandboxesAudioOutput => SandvisorLocalizer.Get("Sandboxes.AudioOutput");
    public string SandboxesMicrophone => SandvisorLocalizer.Get("Sandboxes.Microphone");
    public string SandboxesPrinters => SandvisorLocalizer.Get("Sandboxes.Printers");
    public string SandboxesReadOnly => SandvisorLocalizer.Get("Sandboxes.ReadOnly");
    public string SandboxesReadWrite => SandvisorLocalizer.Get("Sandboxes.ReadWrite");
    public string SandboxesSaveChanges => SandvisorLocalizer.Get("Sandboxes.SaveChanges");

    public string TemplatesSealed => SandvisorLocalizer.Get("Templates.Sealed");
    public string TemplatesEditable => SandvisorLocalizer.Get("Templates.Editable");

    public string BaseImagesSelectIso => SandvisorLocalizer.Get("BaseImages.SelectIso");
    public string BaseImagesInspectIso => SandvisorLocalizer.Get("BaseImages.InspectIso");
    public string BaseImagesBuildImage => SandvisorLocalizer.Get("BaseImages.BuildImage");
    public string BaseImagesEditionSupported => SandvisorLocalizer.Get("BaseImages.EditionSupported");
    public string BaseImagesEditionUnsupported => SandvisorLocalizer.Get("BaseImages.EditionUnsupported");

    public string SettingsTitle => SandvisorLocalizer.Get("Settings.Title");
    public string SettingsLanguage => SandvisorLocalizer.Get("Settings.Language");
    public string SettingsLanguageAuto => SandvisorLocalizer.Get("Settings.LanguageAuto");
    public string SettingsLanguageEnUs => SandvisorLocalizer.Get("Settings.LanguageEnUs");
    public string SettingsLanguageZhCn => SandvisorLocalizer.Get("Settings.LanguageZhCn");
    public string SettingsWarmStandby => SandvisorLocalizer.Get("Settings.WarmStandby");
    public string SettingsSave => SandvisorLocalizer.Get("Settings.Save");

    public string CommonRefresh => SandvisorLocalizer.Get("Common.Refresh");
    public string CommonCancel => SandvisorLocalizer.Get("Common.Cancel");
    public string CommonError => SandvisorLocalizer.Get("Common.Error");

    public string TipHomeLifecycle => SandvisorLocalizer.Get("Tip.HomeLifecycle");
    public string TipHomeNetwork => SandvisorLocalizer.Get("Tip.HomeNetwork");
    public string TipSandboxesMemoryOvercommit => SandvisorLocalizer.Get("Tip.SandboxesMemoryOvercommit");
    public string TipSandboxesColdDiscard => SandvisorLocalizer.Get("Tip.SandboxesColdDiscard");
    public string TipSandboxesGpu => SandvisorLocalizer.Get("Tip.SandboxesGpu");
    public string TipSandboxesShares => SandvisorLocalizer.Get("Tip.SandboxesShares");
    public string TipBaseImagesSupported => SandvisorLocalizer.Get("Tip.BaseImagesSupported");
    public string TipBaseImagesUnsupported => SandvisorLocalizer.Get("Tip.BaseImagesUnsupported");
    public string TipNetworkWhitelist => SandvisorLocalizer.Get("Tip.NetworkWhitelist");
    public string TipNetworkPortMappings => SandvisorLocalizer.Get("Tip.NetworkPortMappings");
    public string TipSettingsWarmStandby => SandvisorLocalizer.Get("Tip.SettingsWarmStandby");
    public string TipSettingsDataRoot => SandvisorLocalizer.Get("Tip.SettingsDataRoot");
    public string TipSettingsGracePeriod => SandvisorLocalizer.Get("Tip.SettingsGracePeriod");
    public string TipSettingsContextMenu => SandvisorLocalizer.Get("Tip.SettingsContextMenu");

    // ---------- App Catalog Properties (Localization/AppLocales/*.json) ----------

    public string NavHome => GetApp("Nav.Home");
    public string NavLibrary => GetApp("Nav.Library");
    public string NavToggleSidebar => GetApp("Nav.ToggleSidebar");

    public string TopbarNewSandbox => GetApp("Topbar.NewSandbox");
    public string TopbarQuickLangToggle => GetApp("Topbar.QuickLangToggle");
    public string TopbarQuickLangTooltip => GetApp("Topbar.QuickLangTooltip");
    public string TopbarMinimize => GetApp("Topbar.Minimize");
    public string TopbarMaximize => GetApp("Topbar.Maximize");
    public string TopbarClose => GetApp("Topbar.Close");

    public string TrayOpenApp => GetApp("Tray.OpenApp");
    public string TrayExitApp => GetApp("Tray.ExitApp");

    public string StandbyOffline => GetApp("Standby.Offline");
    public string StandbyNoBaseImage => GetApp("Standby.NoBaseImage");
    public string StandbyStandingBy => GetApp("Standby.StandingBy");
    public string StandbyFailed => GetApp("Standby.Failed");
    public string StandbyFailedShort => GetApp("Standby.FailedShort");
    public string StandbyReadyTooltip => GetApp("Standby.ReadyTooltip");
    public string StandbyWarmingTooltip => GetApp("Standby.WarmingTooltip");
    public string StandbyFailedTooltip => GetApp("Standby.FailedTooltip");
    public string StandbyIdleTooltip => GetApp("Standby.IdleTooltip");
    public string StandbyDisabledTooltip => GetApp("Standby.DisabledTooltip");
    public string StandbyOfflineTooltip => GetApp("Standby.OfflineTooltip");

    public string SidebarBusyLaunching => GetApp("Sidebar.BusyLaunching");
    public string SidebarBusyStarting => GetApp("Sidebar.BusyStarting");
    public string SidebarBusyClosing => GetApp("Sidebar.BusyClosing");
    public string SidebarBusySaving => GetApp("Sidebar.BusySaving");
    public string SidebarBusySnapshot => GetApp("Sidebar.BusySnapshot");
    public string SidebarBusyRestoring => GetApp("Sidebar.BusyRestoring");
    public string SidebarBusyCompacting => GetApp("Sidebar.BusyCompacting");
    public string SidebarBusyDeleting => GetApp("Sidebar.BusyDeleting");
    public string SidebarBusyBuildingImage => GetApp("Sidebar.BusyBuildingImage");
    public string SidebarBusyDeletingImage => GetApp("Sidebar.BusyDeletingImage");
    public string SidebarBusyCreatingTemplate => GetApp("Sidebar.BusyCreatingTemplate");
    public string SidebarBusyOpeningTemplate => GetApp("Sidebar.BusyOpeningTemplate");
    public string SidebarBusyEditingTemplate => GetApp("Sidebar.BusyEditingTemplate");
    public string SidebarBusyFinalizingTemplate => GetApp("Sidebar.BusyFinalizingTemplate");
    public string SidebarBusyCloningTemplate => GetApp("Sidebar.BusyCloningTemplate");
    public string SidebarBusyDeletingTemplate => GetApp("Sidebar.BusyDeletingTemplate");

    public string HomeDropTitle => GetApp("Home.DropTitle");
    public string HomeLaunchStepPreparing => GetApp("Home.LaunchStepPreparing");
    public string HomeLaunchStepCopying => GetApp("Home.LaunchStepCopying");
    public string HomeLaunchStepVpn => GetApp("Home.LaunchStepVpn");
    public string HomeLaunchStepSharing => GetApp("Home.LaunchStepSharing");
    public string HomeLaunchStepLaunching => GetApp("Home.LaunchStepLaunching");
    public string HomeBrowseFileTooltip => GetApp("Home.BrowseFileTooltip");
    public string HomeBrowseFolderTooltip => GetApp("Home.BrowseFolderTooltip");
    public string HomePastePathTooltip => GetApp("Home.PastePathTooltip");
    public string HomeTarget => GetApp("Home.Target");
    public string HomeTargetNewSandbox => GetApp("Home.TargetNew");
    public string HomeTargetExisting => GetApp("Home.TargetExisting");
    public string HomePickSandbox => GetApp("Home.PickSandbox");
    public string HomeNoExistingSandboxes => GetApp("Home.NoExistingSandboxes");
    public string HomeOpenFileInSandboxTooltip => GetApp("Home.OpenFileInSandboxTooltip");
    public string HomeClipboardEmpty => GetApp("Home.ClipboardEmpty");
    public string HomePendingTargetTitle => GetApp("Home.PendingTargetTitle");
    public string HomeLaunchSelectedTarget => GetApp("Home.LaunchSelectedTarget");
    public string HomeSandboxesTooltip => GetApp("Home.SandboxesTooltip");

    public string SandboxesAllTitle => GetApp("Sandboxes.AllTitle");
    public string SandboxesSelectHint => GetApp("Sandboxes.SelectHint");
    public string SandboxesStatusRunning => GetApp("Sandboxes.StatusRunning");
    public string SandboxesStatusSaved => GetApp("Sandboxes.StatusSaved");
    public string SandboxesStatusHibernated => GetApp("Sandboxes.StatusHibernated");
    public string SandboxesStatusStarting => GetApp("Sandboxes.StatusStarting");
    public string SandboxesStatusStopping => GetApp("Sandboxes.StatusStopping");
    public string SandboxesStatusCleaning => GetApp("Sandboxes.StatusCleaning");
    public string SandboxesStatusSavingState => GetApp("Sandboxes.StatusSavingState");
    public string SandboxesStatusCreatingSnapshot => GetApp("Sandboxes.StatusCreatingSnapshot");
    public string SandboxesStatusRestoringSnapshot => GetApp("Sandboxes.StatusRestoringSnapshot");
    public string SandboxesStatusCompacting => GetApp("Sandboxes.StatusCompacting");
    public string SandboxesStatusDeleting => GetApp("Sandboxes.StatusDeleting");
    public string SandboxesNameLabel => GetApp("Sandboxes.NameLabel");
    public string SandboxesTemplateLabel => GetApp("Sandboxes.TemplateLabel");
    public string SandboxesBorderAccentLabel => GetApp("Sandboxes.BorderAccentLabel");
    public string SandboxesPinOnHome => GetApp("Sandboxes.PinOnHome");
    public string SandboxesColdDiscardHint => GetApp("Sandboxes.ColdDiscardHint");
    public string SandboxesGpuDeviceLabel => GetApp("Sandboxes.GpuDeviceLabel");
    public string SandboxesGpuModeDefault => GetApp("Sandboxes.GpuModeDefault");
    public string SandboxesGpuNoDeviceFound => GetApp("Sandboxes.GpuNoDeviceFound");
    public string SandboxesComPorts => GetApp("Sandboxes.ComPorts");
    public string SandboxesHostPathPlaceholder => GetApp("Sandboxes.HostPathPlaceholder");
    public string SandboxesGuestMountPlaceholder => GetApp("Sandboxes.GuestMountPlaceholder");
    public string SandboxesSingleCopy => GetApp("Sandboxes.SingleCopy");
    public string SandboxesPlan9Mode => GetApp("Sandboxes.Plan9Mode");
    public string SandboxesSingleCopyMode => GetApp("Sandboxes.SingleCopyMode");
    public string SandboxesRemove => GetApp("Sandboxes.Remove");
    public string SandboxesRemoveShareTooltip => GetApp("Sandboxes.RemoveShareTooltip");
    public string SandboxesBrowseFolderTooltip => GetApp("Sandboxes.BrowseFolderTooltip");
    public string SandboxesAddShareTooltip => GetApp("Sandboxes.AddShareTooltip");
    public string SandboxesSnapshotNamePlaceholder => GetApp("Sandboxes.SnapshotNamePlaceholder");
    public string SandboxesNoSnapshots => GetApp("Sandboxes.NoSnapshots");
    public string SandboxesNoShares => GetApp("Sandboxes.NoShares");
    public string SandboxesLaunchFocusTooltip => GetApp("Sandboxes.LaunchFocusTooltip");
    public string SandboxesHibernateTooltip => GetApp("Sandboxes.HibernateTooltip");
    public string SandboxesHibernateUnavailableTooltip => GetApp("Sandboxes.HibernateUnavailableTooltip");
    public string SandboxesHibernateUnavailableGpuTooltip => GetApp("Sandboxes.HibernateUnavailableGpuTooltip");
    public string SandboxesHibernateUnavailableSharesTooltip => GetApp("Sandboxes.HibernateUnavailableSharesTooltip");
    public string SandboxesHibernateUnavailablePendingRestartTooltip => GetApp("Sandboxes.HibernateUnavailablePendingRestartTooltip");
    public string SandboxesCreateSnapshotTooltip => GetApp("Sandboxes.CreateSnapshotTooltip");
    public string SandboxesSnapshotStopFirstTooltip => GetApp("Sandboxes.SnapshotStopFirstTooltip");
    public string SandboxesSnapshotPersistentOnlyTooltip => GetApp("Sandboxes.SnapshotPersistentOnlyTooltip");
    public string SandboxesCompactTooltip => GetApp("Sandboxes.CompactTooltip");
    public string SandboxesCompactStopFirstTooltip => GetApp("Sandboxes.CompactStopFirstTooltip");
    public string SandboxesCompactNoDiskTooltip => GetApp("Sandboxes.CompactNoDiskTooltip");
    public string SandboxesDeleteTooltip => GetApp("Sandboxes.DeleteTooltip");
    public string SandboxesRestoreSnapshotTooltip => GetApp("Sandboxes.RestoreSnapshotTooltip");
    public string SandboxesDeleteSnapshotTooltip => GetApp("Sandboxes.DeleteSnapshotTooltip");
    public string SandboxesNewDefaultName => GetApp("Sandboxes.NewDefaultName");
    public string SandboxesLiveAppliedTitle => GetApp("Sandboxes.LiveAppliedTitle");
    public string SandboxesSavedNextBootTitle => GetApp("Sandboxes.SavedNextBootTitle");

    public string NetworkModeAirGappedShort => GetApp("Network.ModeAirGappedShort");
    public string NetworkModeInternetOnlyShort => GetApp("Network.ModeInternetOnlyShort");
    public string NetworkModeStandardNatShort => GetApp("Network.ModeStandardNatShort");
    public string NetworkModeTransparentShort => GetApp("Network.ModeTransparentShort");
    public string NetworkModeAirGappedTitle => GetApp("Network.ModeAirGappedTitle");
    public string NetworkModeAirGappedSub => GetApp("Network.ModeAirGappedSub");
    public string NetworkModeInternetOnlyTitle => GetApp("Network.ModeInternetOnlyTitle");
    public string NetworkModeInternetOnlySub => GetApp("Network.ModeInternetOnlySub");
    public string NetworkModeStandardNatTitle => GetApp("Network.ModeStandardNatTitle");
    public string NetworkModeStandardNatSub => GetApp("Network.ModeStandardNatSub");
    public string NetworkModeTransparentTitle => GetApp("Network.ModeTransparentTitle");
    public string NetworkModeTransparentSub => GetApp("Network.ModeTransparentSub");
    public string NetworkExternalAdapterLabel => GetApp("Network.ExternalAdapterLabel");
    public string NetworkExternalAdapterAuto => GetApp("Network.ExternalAdapterAuto");
    public string NetworkRefreshAdaptersTooltip => GetApp("Network.RefreshAdaptersTooltip");
    public string NetworkWhitelistSectionTitle => GetApp("Network.WhitelistSectionTitle");
    public string NetworkRuleDescPlaceholder => GetApp("Network.RuleDescPlaceholder");
    public string NetworkRemotePrefixPlaceholder => GetApp("Network.RemotePrefixPlaceholder");
    public string NetworkRemotePortsPlaceholder => GetApp("Network.RemotePortsPlaceholder");
    public string NetworkAddRuleTooltip => GetApp("Network.AddRuleTooltip");
    public string NetworkInvalidWhitelistRule => GetApp("Network.InvalidWhitelistRule");
    public string NetworkRemoveRuleTooltip => GetApp("Network.RemoveRuleTooltip");
    public string NetworkNoWhitelistRules => GetApp("Network.NoWhitelistRules");
    public string NetworkPortMappingsSectionTitle => GetApp("Network.PortMappingsSectionTitle");
    public string NetworkGuestPortPlaceholder => GetApp("Network.GuestPortPlaceholder");
    public string NetworkHostPortPlaceholder => GetApp("Network.HostPortPlaceholder");
    public string NetworkAddPortTooltip => GetApp("Network.AddPortTooltip");
    public string NetworkRemovePortTooltip => GetApp("Network.RemovePortTooltip");
    public string NetworkNoPortMappings => GetApp("Network.NoPortMappings");
    public string NetworkApplyPolicy => GetApp("Network.ApplyPolicy");

    public string LibraryTabTemplates => GetApp("Library.TabTemplates");
    public string LibraryTabBaseImages => GetApp("Library.TabBaseImages");
    public string LibraryTemplatesHeaderDesc => GetApp("Library.TemplatesHeaderDesc");
    public string LibraryBaseImagesHeaderDesc => GetApp("Library.BaseImagesHeaderDesc");
    public string LibraryColName => GetApp("Library.ColName");
    public string LibraryColStatus => GetApp("Library.ColStatus");
    public string LibraryColActions => GetApp("Library.ColActions");
    public string LibraryNewTemplate => GetApp("Library.NewTemplate");
    public string LibraryTemplateNameLabel => GetApp("Library.TemplateNameLabel");
    public string LibraryTemplateDescriptionLabel => GetApp("Library.TemplateDescriptionLabel");
    public string LibraryTemplateDescPlaceholder => GetApp("Library.TemplateDescPlaceholder");
    public string LibraryTemplateBaseImageLabel => GetApp("Library.TemplateBaseImageLabel");
    public string LibraryCreateTemplateAction => GetApp("Library.CreateTemplateAction");
    public string LibraryEmptyTemplates => GetApp("Library.EmptyTemplates");
    public string LibraryBaseImageRequired => GetApp("Library.BaseImageRequired");
    public string LibraryMaintainTooltip => GetApp("Library.MaintainTooltip");
    public string LibraryCloneTooltip => GetApp("Library.CloneTooltip");
    public string LibrarySealTooltip => GetApp("Library.SealTooltip");
    public string LibraryDeleteTemplateTooltip => GetApp("Library.DeleteTemplateTooltip");
    public string LibraryTemplateEditButton => GetApp("Library.TemplateEditButton");
    public string LibraryTemplateContinueEditButton => GetApp("Library.TemplateContinueEditButton");
    public string LibraryTemplateReopenEditorTooltip => GetApp("Library.TemplateReopenEditorTooltip");
    public string LibraryTemplateEditBlockedTooltip => GetApp("Library.TemplateEditBlockedTooltip");
    public string LibraryTemplateDeleteBlockedTooltip => GetApp("Library.TemplateDeleteBlockedTooltip");
    public string LibraryTemplateFinalizeButton => GetApp("Library.TemplateFinalizeButton");
    public string LibraryTemplateDraftNotice => GetApp("Library.TemplateDraftNotice");
    public string LibraryTemplateOpeningStatus => GetApp("Library.TemplateOpeningStatus");
    public string LibraryTemplateEditingStatus => GetApp("Library.TemplateEditingStatus");
    public string LibraryTemplateFinalizingStatus => GetApp("Library.TemplateFinalizingStatus");
    public string LibraryTemplateCloningStatus => GetApp("Library.TemplateCloningStatus");
    public string LibraryTemplateDeletingStatus => GetApp("Library.TemplateDeletingStatus");
    public string LibraryBaseImageDeletingStatus => GetApp("Library.BaseImageDeletingStatus");
    public string LibraryBrowseIsoTooltip => GetApp("Library.BrowseIsoTooltip");
    public string LibraryImportIsoButton => GetApp("Library.ImportIsoButton");
    public string LibraryDeleteBaseImageTooltip => GetApp("Library.DeleteBaseImageTooltip");
    public string LibraryDeleteBaseImageBlockedTooltip => GetApp("Library.DeleteBaseImageBlockedTooltip");
    public string LibraryIsoPathPlaceholder => GetApp("Library.IsoPathPlaceholder");
    public string LibraryImageNamePlaceholder => GetApp("Library.ImageNamePlaceholder");
    public string LibraryBuildProgressTitle => GetApp("Library.BuildProgressTitle");
    public string LibraryBuildCompleted => GetApp("Library.BuildCompleted");
    public string LibraryEditionRequired => GetApp("Library.EditionRequired");
    public string LibraryEmptyBaseImages => GetApp("Library.EmptyBaseImages");
    public string LibraryIsoInspectedTitle => GetApp("Library.IsoInspectedTitle");

    public string SettingsAppearanceLabel => GetApp("Settings.AppearanceLabel");
    public string SettingsThemeSystem => GetApp("Settings.ThemeSystem");
    public string SettingsThemeLight => GetApp("Settings.ThemeLight");
    public string SettingsThemeDark => GetApp("Settings.ThemeDark");
    public string SettingsToggleThemeTooltip => GetApp("Settings.ToggleThemeTooltip");
    public string SettingsDefaultNetworkLabel => GetApp("Settings.DefaultNetworkLabel");
    public string SettingsDefaultLifecycleLabel => GetApp("Settings.DefaultLifecycleLabel");
    public string SettingsDefaultTemplateLabel => GetApp("Settings.DefaultTemplateLabel");
    public string SettingsDefaultDropLocationLabel => GetApp("Settings.DefaultDropLocationLabel");
    public string SettingsDefaultDropLocationSub => GetApp("Settings.DefaultDropLocationSub");
    public string SettingsDropLocationDownloads => GetApp("Settings.DropLocationDownloads");
    public string SettingsDropLocationDesktop => GetApp("Settings.DropLocationDesktop");
    public string SettingsGracePeriodLabel => GetApp("Settings.GracePeriodLabel");
    public string SettingsStorageLocationLabel => GetApp("Settings.StorageLocationLabel");
    public string SettingsChangeFolderTooltip => GetApp("Settings.ChangeFolderTooltip");
    public string SettingsExplorerMenuLabel => GetApp("Settings.ExplorerMenuLabel");
    public string SettingsContextMenuEnabledSub => GetApp("Settings.ContextMenuEnabledSub");
    public string SettingsContextMenuDisabledSub => GetApp("Settings.ContextMenuDisabledSub");
    public string SettingsContextMenuUnavailableSub => GetApp("Settings.ContextMenuUnavailableSub");
    public string SettingsContextMenuEnabledStatus => GetApp("Settings.ContextMenuEnabledStatus");
    public string SettingsContextMenuDisabledStatus => GetApp("Settings.ContextMenuDisabledStatus");
    public string SettingsContextMenuUpdateFailed => GetApp("Settings.ContextMenuUpdateFailed");
    public string SettingsSavedStatus => GetApp("Settings.SavedStatus");

    public string WizardTitle => GetApp("Wizard.Title");
    public string WizardStep1 => GetApp("Wizard.Step1");
    public string WizardStep2 => GetApp("Wizard.Step2");
    public string WizardStep3 => GetApp("Wizard.Step3");
    public string WizardNameLabel => GetApp("Wizard.NameLabel");
    public string WizardCloseBehaviorLabel => GetApp("Wizard.CloseBehaviorLabel");
    public string WizardAutoCleanTitle => GetApp("Wizard.AutoCleanTitle");
    public string WizardAutoCleanDesc => GetApp("Wizard.AutoCleanDesc");
    public string WizardKeepDataTitle => GetApp("Wizard.KeepDataTitle");
    public string WizardKeepDataDesc => GetApp("Wizard.KeepDataDesc");
    public string WizardStartingSystemLabel => GetApp("Wizard.StartingSystemLabel");
    public string WizardNetworkAccessLabel => GetApp("Wizard.NetworkAccessLabel");
    public string WizardClipboardLabel => GetApp("Wizard.ClipboardLabel");
    public string WizardPerfProfileLabel => GetApp("Wizard.PerfProfileLabel");
    public string WizardPerfLightTitle => GetApp("Wizard.PerfLightTitle");
    public string WizardPerfBalancedTitle => GetApp("Wizard.PerfBalancedTitle");
    public string WizardPerfHighTitle => GetApp("Wizard.PerfHighTitle");
    public string WizardSummaryNameLabel => GetApp("Wizard.SummaryNameLabel");
    public string WizardSummaryLifecycleLabel => GetApp("Wizard.SummaryLifecycleLabel");
    public string WizardSummaryNetworkLabel => GetApp("Wizard.SummaryNetworkLabel");
    public string WizardSummaryResourcesLabel => GetApp("Wizard.SummaryResourcesLabel");
    public string WizardBorderColorLabel => GetApp("Wizard.BorderColorLabel");
    public string WizardBack => GetApp("Wizard.Back");
    public string WizardContinue => GetApp("Wizard.Continue");
    public string WizardCreate => GetApp("Wizard.Create");
    public string WizardCreateAndLaunch => GetApp("Wizard.CreateAndLaunch");

    public string DialogOk => GetApp("Dialog.Ok");
    public string DialogHostInstalledTitle => GetApp("Dialog.HostInstalledTitle");
    public string DialogHostInstalledUseInstaller => GetApp("Dialog.HostInstalledUseInstaller");
    public string DialogHostInstalledRunAnyway => GetApp("Dialog.HostInstalledRunAnyway");
    public string DialogRestartTitle => GetApp("Dialog.RestartTitle");
    public string DialogRestartNextBoot => GetApp("Dialog.RestartNextBoot");
    public string DialogRestartNow => GetApp("Dialog.RestartNow");
    public string DialogDeleteSandboxTitle => GetApp("Dialog.DeleteSandboxTitle");
    public string DialogRestoreSnapshotTitle => GetApp("Dialog.RestoreSnapshotTitle");
    public string DialogRestoreSnapshotAction => GetApp("Dialog.RestoreSnapshotAction");
    public string DialogDeleteSnapshotTitle => GetApp("Dialog.DeleteSnapshotTitle");
    public string DialogDeleteTemplateTitle => GetApp("Dialog.DeleteTemplateTitle");
    public string DialogDeleteBaseImageTitle => GetApp("Dialog.DeleteBaseImageTitle");
    public string DialogErrorTitle => GetApp("Dialog.ErrorTitle");

    public string ServiceOfflineOperationBlocked => GetApp("Service.OfflineOperationBlocked");
    public string ServiceEmptyResponse => GetApp("Service.EmptyResponse");
    public string StatusReady => GetApp("Status.Ready");

    public string NavBaseImages => GetApp("Nav.BaseImages");
    public string NavTemplates => GetApp("Nav.Templates");
    public string NavActivity => GetApp("Nav.Activity");

    public string ActivityTitle => GetApp("Activity.Title");
    public string ActivityFilterAll => GetApp("Activity.FilterAll");
    public string ActivityFilterActive => GetApp("Activity.FilterActive");
    public string ActivityFilterIssues => GetApp("Activity.FilterIssues");
    public string ActivityClear => GetApp("Activity.Clear");
    public string ActivityCopy => GetApp("Activity.Copy");
    public string ActivityCopiedToast => GetApp("Activity.CopiedToast");
    public string ActivityEmpty => GetApp("Activity.Empty");
    public string ActivityInProgressTag => GetApp("Activity.InProgressTag");
    public string ActivityCategorySystem => GetApp("Activity.CategorySystem");
    public string ActivityCategorySandbox => GetApp("Activity.CategorySandbox");
    public string ActivityCategoryTemplate => GetApp("Activity.CategoryTemplate");
    public string ActivityCategoryImage => GetApp("Activity.CategoryImage");
    public string ActivityCategoryNetwork => GetApp("Activity.CategoryNetwork");
    public string ActivityCategoryStandby => GetApp("Activity.CategoryStandby");

    public string HomeCustomNetTitle => GetApp("Home.CustomNetTitle");
    public string HomeCustomNetSubtitle => GetApp("Home.CustomNetSubtitle");
    public string HomeCustomNetApply => GetApp("Home.CustomNetApply");
    public string HomeCustomNetSummaryNat => GetApp("Home.CustomNetSummaryNat");
    public string HomeCustomNetSummaryBridge => GetApp("Home.CustomNetSummaryBridge");
    public string HomeExistingRunning => GetApp("Home.ExistingRunning");
    public string HomeExistingStopped => GetApp("Home.ExistingStopped");

    public string SandboxesTemporaryRunningTag => GetApp("Sandboxes.TemporaryRunningTag");
    public string SandboxesTemporaryReadOnlyHint => GetApp("Sandboxes.TemporaryReadOnlyHint");

    public string SettingsSectionGeneral => GetApp("Settings.SectionGeneral");
    public string SettingsSectionSandboxDefaults => GetApp("Settings.SectionSandboxDefaults");
    public string SettingsSectionSystem => GetApp("Settings.SectionSystem");
    public string SettingsDefaultResourcesLabel => GetApp("Settings.DefaultResourcesLabel");
    public string SettingsDefaultGpuLabel => GetApp("Settings.DefaultGpuLabel");
    public string SettingsDefaultGpuTooltip => GetApp("Settings.DefaultGpuTooltip");
    public string SettingsDefaultClipboardLabel => GetApp("Settings.DefaultClipboardLabel");
    public string SettingsDefaultBorderColorLabel => GetApp("Settings.DefaultBorderColorLabel");
    public string SettingsServiceStatusLabel => GetApp("Settings.ServiceStatusLabel");
    public string SettingsServiceConnected => GetApp("Settings.ServiceConnected");
    public string SettingsServiceDisconnected => GetApp("Settings.ServiceDisconnected");

    public string DialogMaintenanceClosedTitle => GetApp("Dialog.MaintenanceClosedTitle");
    public string DialogMaintenanceSealNow => GetApp("Dialog.MaintenanceSealNow");
    public string DialogMaintenanceKeepRunning => GetApp("Dialog.MaintenanceKeepRunning");

    public string LibraryIsoFileTypeFilter => GetApp("Library.IsoFileTypeFilter");
    public string LibraryDefaultBaseImageName => GetApp("Library.DefaultBaseImageName");
    public string NetworkProtocolAny => GetApp("Network.ProtocolAny");
    public string SandboxesLiveChangeBorderAccent => GetApp("Sandboxes.LiveChangeBorderAccent");
    public string SandboxesLiveChangeNetworkAcl => GetApp("Sandboxes.LiveChangeNetworkAcl");
    public string SandboxesLiveChangeSharedFolders => GetApp("Sandboxes.LiveChangeSharedFolders");
    public string SandboxesLiveChangeBehaviorMonitoring => GetApp("Sandboxes.LiveChangeBehaviorMonitoring");
    public string SandboxesBehaviorMonitoringLabel => GetApp("Sandboxes.BehaviorMonitoringLabel");
    public string SandboxesBehaviorMonitoringSub => GetApp("Sandboxes.BehaviorMonitoringSub");
    public string ServiceMissingSandboxProfile => GetApp("Service.MissingSandboxProfile");
    public string ServiceMissingSandboxId => GetApp("Service.MissingSandboxId");
    public string ServiceMissingSettingsPayload => GetApp("Service.MissingSettingsPayload");
    public string ServiceMissingNetworkAclPayload => GetApp("Service.MissingNetworkAclPayload");

    public string OnboardingStep1Eyebrow => GetApp("Onboarding.Step1Eyebrow");
    public string OnboardingStep1Title => GetApp("Onboarding.Step1Title");
    public string OnboardingStep1Subtitle => GetApp("Onboarding.Step1Subtitle");
    public string OnboardingDownloadFromMicrosoft => GetApp("Onboarding.DownloadFromMicrosoft");
    public string OnboardingDropIsoTitle => GetApp("Onboarding.DropIsoTitle");
    public string OnboardingDropIsoSubtitle => GetApp("Onboarding.DropIsoSubtitle");
    public string OnboardingBrowseIsoButton => GetApp("Onboarding.BrowseIsoButton");
    public string OnboardingInspectingIso => GetApp("Onboarding.InspectingIso");
    public string OnboardingStep1ReadyTitle => GetApp("Onboarding.Step1ReadyTitle");
    public string OnboardingStep1ReadySubtitle => GetApp("Onboarding.Step1ReadySubtitle");
    public string OnboardingChangeIsoButton => GetApp("Onboarding.ChangeIsoButton");
    public string OnboardingImageNameLabel => GetApp("Onboarding.ImageNameLabel");
    public string OnboardingStartBuildButton => GetApp("Onboarding.StartBuildButton");
    public string OnboardingStep2Eyebrow => GetApp("Onboarding.Step2Eyebrow");
    public string OnboardingStep2Title => GetApp("Onboarding.Step2Title");
    public string OnboardingStep2Subtitle => GetApp("Onboarding.Step2Subtitle");
    public string OnboardingStep3Eyebrow => GetApp("Onboarding.Step3Eyebrow");
    public string OnboardingStep3Title => GetApp("Onboarding.Step3Title");
    public string OnboardingStep3Subtitle => GetApp("Onboarding.Step3Subtitle");
    public string OnboardingStep3BuildingTitle => GetApp("Onboarding.Step3BuildingTitle");
    public string OnboardingStep3BuildingSubtitle => GetApp("Onboarding.Step3BuildingSubtitle");
    public string OnboardingTemplateConceptLead => GetApp("Onboarding.TemplateConceptLead");
    public string OnboardingTemplateConceptBody => GetApp("Onboarding.TemplateConceptBody");
    public string OnboardingTemplateCleanTitle => GetApp("Onboarding.TemplateCleanTitle");
    public string OnboardingTemplateCleanDesc => GetApp("Onboarding.TemplateCleanDesc");
    public string OnboardingTemplateCustomTitle => GetApp("Onboarding.TemplateCustomTitle");
    public string OnboardingTemplateCustomDesc => GetApp("Onboarding.TemplateCustomDesc");
    public string OnboardingTemplateNameLabel => GetApp("Onboarding.TemplateNameLabel");
    public string OnboardingTemplateNamePlaceholder => GetApp("Onboarding.TemplateNamePlaceholder");
    public string OnboardingTemplateDescLabel => GetApp("Onboarding.TemplateDescLabel");
    public string OnboardingTemplateDescPlaceholder => GetApp("Onboarding.TemplateDescPlaceholder");
    public string OnboardingCreateDefaultTemplateButton => GetApp("Onboarding.CreateDefaultTemplateButton");
    public string OnboardingCreateTemplateButton => GetApp("Onboarding.CreateTemplateButton");
    public string OnboardingStep4Title => GetApp("Onboarding.Step4Title");
    public string OnboardingStep4Subtitle => GetApp("Onboarding.Step4Subtitle");
    public string OnboardingSummaryBaseImage => GetApp("Onboarding.SummaryBaseImage");
    public string OnboardingSummaryDefaultTemplate => GetApp("Onboarding.SummaryDefaultTemplate");
    public string OnboardingSummaryWarmStandby => GetApp("Onboarding.SummaryWarmStandby");
    public string OnboardingEnterHomeButton => GetApp("Onboarding.EnterHomeButton");
    public string OnboardingSkipButton => GetApp("Onboarding.SkipButton");
    public string OnboardingCompleteToastTitle => GetApp("Onboarding.CompleteToastTitle");
    public string OnboardingCompleteToastBody => GetApp("Onboarding.CompleteToastBody");

    public string LibraryIsoNoSupportedEditions => GetApp("Library.IsoNoSupportedEditions");

    public string SettingsToastPositionLabel => GetApp("Settings.ToastPositionLabel");
    public string SettingsToastPosBottomRight => GetApp("Settings.ToastPosBottomRight");
    public string SettingsToastPosTopRight => GetApp("Settings.ToastPosTopRight");
    public string SettingsToastPosBottomLeft => GetApp("Settings.ToastPosBottomLeft");
    public string SettingsToastPosTopLeft => GetApp("Settings.ToastPosTopLeft");
    public string SettingsAnimationsLabel => GetApp("Settings.AnimationsLabel");
    public string SettingsAnimationsSub => GetApp("Settings.AnimationsSub");

    public string SandboxesApplyingSettings => GetApp("Sandboxes.ApplyingSettings");
    public string SandboxesApplyingNetwork => GetApp("Sandboxes.ApplyingNetwork");
    public string SandboxesApplyingShares => GetApp("Sandboxes.ApplyingShares");
    public string SandboxesApplyingTemplate => GetApp("Sandboxes.ApplyingTemplate");
    public string SandboxesRestartRequiredBannerFallback => GetApp("Sandboxes.RestartRequiredBannerFallback");
    public string SandboxesTemplateTooltip => GetApp("Sandboxes.TemplateTooltip");
    public string SandboxesTemplateStopFirstTooltip => GetApp("Sandboxes.TemplateStopFirstTooltip");
    public string SandboxesTemplateDeleteSnapshotsFirstTooltip => GetApp("Sandboxes.TemplateDeleteSnapshotsFirstTooltip");

    public string DialogSwitchTemplateTitle => GetApp("Dialog.SwitchTemplateTitle");
    public string DialogSwitchTemplateAction => GetApp("Dialog.SwitchTemplateAction");

    public string ActivityDetailTitle => GetApp("Activity.DetailTitle");
    public string ActivityDetailTimeLabel => GetApp("Activity.DetailTimeLabel");
    public string ActivityDetailCategoryLabel => GetApp("Activity.DetailCategoryLabel");
    public string ActivityDetailSeverityLabel => GetApp("Activity.DetailSeverityLabel");
    public string ActivityDetailTargetLabel => GetApp("Activity.DetailTargetLabel");
    public string ActivityDetailSummaryLabel => GetApp("Activity.DetailSummaryLabel");
    public string ActivityDetailDiagnosticLabel => GetApp("Activity.DetailDiagnosticLabel");
    public string ActivityDetailCopyTooltip => GetApp("Activity.DetailCopyTooltip");
    public string ActivityDetailCloseTooltip => GetApp("Activity.DetailCloseTooltip");
    public string ActivityDetailCopiedToast => GetApp("Activity.DetailCopiedToast");
    public string ActivitySeverityInfo => GetApp("Activity.SeverityInfo");
    public string ActivitySeveritySuccess => GetApp("Activity.SeveritySuccess");
    public string ActivitySeverityWarning => GetApp("Activity.SeverityWarning");
    public string ActivitySeverityError => GetApp("Activity.SeverityError");

    public string SettingsSectionDiagnostics => GetApp("Settings.SectionDiagnostics");
    public string SettingsLogLevelLabel => GetApp("Settings.LogLevelLabel");
    public string SettingsLogLevelSub => GetApp("Settings.LogLevelSub");
    public string SettingsLogLevelStandard => GetApp("Settings.LogLevelStandard");
    public string SettingsLogLevelDebug => GetApp("Settings.LogLevelDebug");
    public string SettingsDiagnosticsBundleLabel => GetApp("Settings.DiagnosticsBundleLabel");
    public string SettingsDiagnosticsBundleSub => GetApp("Settings.DiagnosticsBundleSub");
    public string SettingsExportDiagnosticsButton => GetApp("Settings.ExportDiagnosticsButton");
    public string SettingsExportDiagnosticsTitle => GetApp("Settings.ExportDiagnosticsTitle");
    public string SettingsExportDiagnosticsOfflineTitle => GetApp("Settings.ExportDiagnosticsOfflineTitle");
    public string SettingsSectionAbout => GetApp("Settings.SectionAbout");
    public string SettingsAboutDescription => GetApp("Settings.AboutDescription");

    public string NavInspector => GetApp("Nav.Inspector");
    public string SettingsSectionTemplateDefaults => GetApp("Settings.SectionTemplateDefaults");
    public string TipSettingsTemplateDefaults => GetApp("Tip.SettingsTemplateDefaults");

    public string SandboxesTabStatus => GetApp("Sandboxes.TabStatus");
    public string SandboxesStatusOverviewTitle => GetApp("Sandboxes.StatusOverviewTitle");
    public string SandboxesOpenInInspector => GetApp("Sandboxes.OpenInInspector");
    public string SandboxesKpiProcesses => GetApp("Sandboxes.KpiProcesses");
    public string SandboxesKpiFiles => GetApp("Sandboxes.KpiFiles");
    public string SandboxesKpiRegistry => GetApp("Sandboxes.KpiRegistry");
    public string SandboxesKpiNetwork => GetApp("Sandboxes.KpiNetwork");
    public string SandboxesProcessTreeTitle => GetApp("Sandboxes.ProcessTreeTitle");
    public string SandboxesProcessTreeEmpty => GetApp("Sandboxes.ProcessTreeEmpty");

    public string InspectorSandboxPlaceholder => GetApp("Inspector.SandboxPlaceholder");
    public string InspectorOfflineScan => GetApp("Inspector.OfflineScan");
    public string InspectorOfflineScanning => GetApp("Inspector.OfflineScanning");
    public string InspectorOfflineScanTooltip => GetApp("Inspector.OfflineScanTooltip");
    public string InspectorOfflineScanStopFirstTooltip => GetApp("Inspector.OfflineScanStopFirstTooltip");
    public string InspectorOfflineScanUnavailableTooltip => GetApp("Inspector.OfflineScanUnavailableTooltip");
    public string InspectorExportAllArtifacts => GetApp("Inspector.ExportAllArtifacts");
    public string InspectorExportAllTooltip => GetApp("Inspector.ExportAllTooltip");
    public string InspectorNoExtractableArtifactsTooltip => GetApp("Inspector.NoExtractableArtifactsTooltip");
    public string InspectorExportArtifactsTitle => GetApp("Inspector.ExportArtifactsTitle");
    public string InspectorDumpMemory => GetApp("Inspector.DumpMemory");
    public string InspectorDumpMemoryTitle => GetApp("Inspector.DumpMemoryTitle");
    public string InspectorExportSingleArtifact => GetApp("Inspector.ExportSingleArtifact");

    public string InspectorTabGraph => GetApp("Inspector.TabGraph");
    public string InspectorTabProcessTree => GetApp("Inspector.TabProcessTree");
    public string InspectorTabFiles => GetApp("Inspector.TabFiles");
    public string InspectorTabRegistry => GetApp("Inspector.TabRegistry");
    public string InspectorTabNetwork => GetApp("Inspector.TabNetwork");

    public string InspectorGraphFilterProcesses => GetApp("Inspector.GraphFilterProcesses");
    public string InspectorGraphFilterFiles => GetApp("Inspector.GraphFilterFiles");
    public string InspectorGraphFilterRegistry => GetApp("Inspector.GraphFilterRegistry");
    public string InspectorGraphFilterNetwork => GetApp("Inspector.GraphFilterNetwork");
    public string InspectorGraphResetLayout => GetApp("Inspector.GraphResetLayout");
    public string InspectorGraphEmpty => GetApp("Inspector.GraphEmpty");

    public string InspectorSearchPlaceholder => GetApp("Inspector.SearchPlaceholder");
    public string InspectorFilterAll => GetApp("Inspector.FilterAll");
    public string InspectorFilterRunning => GetApp("Inspector.FilterRunning");
    public string InspectorFilterExited => GetApp("Inspector.FilterExited");
    public string InspectorFilterExtractable => GetApp("Inspector.FilterExtractable");
    public string InspectorFilterPersistence => GetApp("Inspector.FilterPersistence");
    public string InspectorFilterBlocked => GetApp("Inspector.FilterBlocked");
    public string InspectorFilterAllowed => GetApp("Inspector.FilterAllowed");
    public string InspectorTableEmpty => GetApp("Inspector.TableEmpty");

    public string InspectorColSeq => GetApp("Inspector.ColSeq");
    public string InspectorColPid => GetApp("Inspector.ColPid");
    public string InspectorColProcessName => GetApp("Inspector.ColProcessName");
    public string InspectorColParentPid => GetApp("Inspector.ColParentPid");
    public string InspectorColStatus => GetApp("Inspector.ColStatus");
    public string InspectorColStartedAt => GetApp("Inspector.ColStartedAt");
    public string InspectorColTime => GetApp("Inspector.ColTime");
    public string InspectorColAction => GetApp("Inspector.ColAction");
    public string InspectorColPath => GetApp("Inspector.ColPath");
    public string InspectorColSourceProcess => GetApp("Inspector.ColSourceProcess");
    public string InspectorColSize => GetApp("Inspector.ColSize");
    public string InspectorColArtifact => GetApp("Inspector.ColArtifact");
    public string InspectorColRegistryKey => GetApp("Inspector.ColRegistryKey");
    public string InspectorColProtocol => GetApp("Inspector.ColProtocol");
    public string InspectorColDestination => GetApp("Inspector.ColDestination");

    public string InspectorFileActionCreated => GetApp("Inspector.FileActionCreated");
    public string InspectorFileActionModified => GetApp("Inspector.FileActionModified");
    public string InspectorFileActionDeleted => GetApp("Inspector.FileActionDeleted");
    public string InspectorFileActionRenamed => GetApp("Inspector.FileActionRenamed");
    public string InspectorRegActionSetValue => GetApp("Inspector.RegActionSetValue");
    public string InspectorRegActionCreateKey => GetApp("Inspector.RegActionCreateKey");
    public string InspectorRegActionDeleteValue => GetApp("Inspector.RegActionDeleteValue");
    public string InspectorRegActionDeleteKey => GetApp("Inspector.RegActionDeleteKey");
    public string InspectorArtifactExtractable => GetApp("Inspector.ArtifactExtractable");
    public string InspectorArtifactUnavailable => GetApp("Inspector.ArtifactUnavailable");
    public string InspectorPersistenceTag => GetApp("Inspector.PersistenceTag");
    public string InspectorProcessRunning => GetApp("Inspector.ProcessRunning");
    public string InspectorProcessExited => GetApp("Inspector.ProcessExited");
    public string InspectorNetworkBlocked => GetApp("Inspector.NetworkBlocked");
    public string InspectorNetworkAllowed => GetApp("Inspector.NetworkAllowed");

    public string InspectorPageEmpty => GetApp("Inspector.PageEmpty");
    public string InspectorPreviousPageTooltip => GetApp("Inspector.PreviousPageTooltip");
    public string InspectorNextPageTooltip => GetApp("Inspector.NextPageTooltip");

    public string InspectorDetailProcessTitle => GetApp("Inspector.DetailProcessTitle");
    public string InspectorDetailFileTitle => GetApp("Inspector.DetailFileTitle");
    public string InspectorDetailRegistryTitle => GetApp("Inspector.DetailRegistryTitle");
    public string InspectorDetailNetworkTitle => GetApp("Inspector.DetailNetworkTitle");
    public string InspectorDetailCopy => GetApp("Inspector.DetailCopy");
    public string InspectorDetailCopiedToast => GetApp("Inspector.DetailCopiedToast");
    public string InspectorDetailCloseTooltip => GetApp("Inspector.DetailCloseTooltip");
    public string InspectorDetailCommandLineLabel => GetApp("Inspector.DetailCommandLineLabel");
    public string InspectorDetailImagePathLabel => GetApp("Inspector.DetailImagePathLabel");
    public string InspectorDetailExitedAtLabel => GetApp("Inspector.DetailExitedAtLabel");
    public string InspectorDetailPathAndHashLabel => GetApp("Inspector.DetailPathAndHashLabel");
    public string InspectorDetailRegistryValueLabel => GetApp("Inspector.DetailRegistryValueLabel");
    public string InspectorDetailValueNameLabel => GetApp("Inspector.DetailValueNameLabel");
    public string InspectorDetailDomainLabel => GetApp("Inspector.DetailDomainLabel");
    public string InspectorDetailPortLabel => GetApp("Inspector.DetailPortLabel");
    public string InspectorDetailBytesSentLabel => GetApp("Inspector.DetailBytesSentLabel");
    public string InspectorDetailEndpointLabel => GetApp("Inspector.DetailEndpointLabel");

    public string SettingsSectionBehaviorAnalysis => GetApp("Settings.SectionBehaviorAnalysis");
    public string SettingsEnableBehaviorMonitoringLabel => GetApp("Settings.EnableBehaviorMonitoringLabel");
    public string TipSettingsBehaviorMonitoring => GetApp("Tip.SettingsBehaviorMonitoring");
    public string SettingsMaxTelemetryStorageLabel => GetApp("Settings.MaxTelemetryStorageLabel");
    public string TipSettingsMaxTelemetryStorage => GetApp("Tip.SettingsMaxTelemetryStorage");
    public string InspectorTabArtifacts => GetApp("Inspector.TabArtifacts");
    public string InspectorColFileName => GetApp("Inspector.ColFileName");
    public string InspectorColLastWrite => GetApp("Inspector.ColLastWrite");
    public string InspectorColExtractAction => GetApp("Inspector.ColExtractAction");
    public string InspectorFilterDiskScan => GetApp("Inspector.FilterDiskScan");
    public string InspectorArtifactExtractButton => GetApp("Inspector.ArtifactExtractButton");
    public string InspectorDetailArtifactTitle => GetApp("Inspector.DetailArtifactTitle");
    public string InspectorGraphResetZoomTooltip => GetApp("Inspector.GraphResetZoomTooltip");
    public string InspectorMonitoringDisabledBanner => GetApp("Inspector.MonitoringDisabledBanner");
    public string InspectorMonitoringOpenSettings => GetApp("Inspector.MonitoringOpenSettings");
    public string InspectorMonitoringOpenSandbox => GetApp("Inspector.MonitoringOpenSandbox");
    public string InspectorEmptySandboxesTitle => GetApp("Inspector.EmptySandboxesTitle");
    public string InspectorEmptySandboxesDesc => GetApp("Inspector.EmptySandboxesDesc");
    public string InspectorEmptySandboxesAction => GetApp("Inspector.EmptySandboxesAction");
    public string InspectorDetailProcessPathLabel => GetApp("Inspector.DetailProcessPathLabel");
    public string InspectorDetailViewDetails => GetApp("Inspector.DetailViewDetails");

    public string SandboxesCollapseListTooltip => GetApp("Sandboxes.CollapseListTooltip");
    public string SandboxesExpandListTooltip => GetApp("Sandboxes.ExpandListTooltip");
    public string SandboxesTempBadgeTooltip => GetApp("Sandboxes.TempBadgeTooltip");
    public string SandboxesSavedStateBadgeTooltip => GetApp("Sandboxes.SavedStateBadgeTooltip");
    public string TipSandboxesBehaviorMonitoring => GetApp("Sandboxes.TipBehaviorMonitoring");
    public string SandboxesTempPersistentOnlyTooltip => GetApp("Sandboxes.TempPersistentOnlyTooltip");
    public string SandboxesTempNetworkModeTooltip => GetApp("Sandboxes.TempNetworkModeTooltip");
    public string SandboxesTempVpnNetworkModeTooltip => GetApp("Sandboxes.TempVpnNetworkModeTooltip");
    public string SandboxesTempPortForwardingTooltip => GetApp("Sandboxes.TempPortForwardingTooltip");
    public string SandboxesTempSingleCopyTooltip => GetApp("Sandboxes.TempSingleCopyTooltip");
    public string SandboxesTempDevicesTooltip => GetApp("Sandboxes.TempDevicesTooltip");
    public string SandboxesTempSnapshotsUnavailableTitle => GetApp("Sandboxes.TempSnapshotsUnavailableTitle");
    public string SandboxesTempSnapshotsUnavailableDesc => GetApp("Sandboxes.TempSnapshotsUnavailableDesc");

    public string InspectorTreeExpandAllTooltip => GetApp("Inspector.TreeExpandAllTooltip");
    public string InspectorTreeCollapseAllTooltip => GetApp("Inspector.TreeCollapseAllTooltip");
    public string InspectorTreeExpandNodeTooltip => GetApp("Inspector.TreeExpandNodeTooltip");
    public string InspectorTreeCollapseNodeTooltip => GetApp("Inspector.TreeCollapseNodeTooltip");
    public string InspectorProvRemoteThread => GetApp("Inspector.ProvRemoteThread");
    public string InspectorProvWmi => GetApp("Inspector.ProvWmi");
    public string InspectorProvService => GetApp("Inspector.ProvService");
    public string InspectorProvScheduledTask => GetApp("Inspector.ProvScheduledTask");
    public string InspectorProvPpidSpoofed => GetApp("Inspector.ProvPpidSpoofed");
    public string InspectorDetailCreationMethodLabel => GetApp("Inspector.DetailCreationMethodLabel");
    public string InspectorDetailCreatorPidLabel => GetApp("Inspector.DetailCreatorPidLabel");

    public string InspectorFilterButton => GetApp("Inspector.FilterButton");
    public string InspectorFilterDialogTitle => GetApp("Inspector.FilterDialogTitle");
    public string InspectorFilterDialogTip => GetApp("Inspector.FilterDialogTip");
    public string InspectorFilterLogicAnd => GetApp("Inspector.FilterLogicAnd");
    public string InspectorFilterLogicOr => GetApp("Inspector.FilterLogicOr");
    public string InspectorFilterLogicChipAnd => GetApp("Inspector.FilterLogicChipAnd");
    public string InspectorFilterLogicChipOr => GetApp("Inspector.FilterLogicChipOr");
    public string InspectorFilterLogicToggleTooltip => GetApp("Inspector.FilterLogicToggleTooltip");
    public string InspectorFilterAddCondition => GetApp("Inspector.FilterAddCondition");
    public string InspectorFilterAddConditionTooltip => GetApp("Inspector.FilterAddConditionTooltip");
    public string InspectorFilterClear => GetApp("Inspector.FilterClear");
    public string InspectorFilterClearTooltip => GetApp("Inspector.FilterClearTooltip");
    public string InspectorFilterApply => GetApp("Inspector.FilterApply");
    public string InspectorFilterColumnTooltip => GetApp("Inspector.FilterColumnTooltip");
    public string InspectorFilterColumnResetTooltip => GetApp("Inspector.FilterColumnResetTooltip");
    public string InspectorFilterOpenMultiTooltip => GetApp("Inspector.FilterOpenMultiTooltip");
    public string InspectorFilterRemoveChipTooltip => GetApp("Inspector.FilterRemoveChipTooltip");
    public string InspectorFilterValuePlaceholder => GetApp("Inspector.FilterValuePlaceholder");
    public string InspectorFilterOpEquals => GetApp("Inspector.FilterOpEquals");
    public string InspectorFilterOpNotEquals => GetApp("Inspector.FilterOpNotEquals");
    public string InspectorFilterOpContains => GetApp("Inspector.FilterOpContains");
    public string InspectorFilterOpNotContains => GetApp("Inspector.FilterOpNotContains");
    public string InspectorFilterOpStartsWith => GetApp("Inspector.FilterOpStartsWith");
    public string InspectorFilterOpGreaterThan => GetApp("Inspector.FilterOpGreaterThan");
    public string InspectorFilterOpLessThan => GetApp("Inspector.FilterOpLessThan");
    public string InspectorFilterFieldCommandLine => GetApp("Inspector.FilterFieldCommandLine");
    public string InspectorFilterFieldCreation => GetApp("Inspector.FilterFieldCreation");
    public string InspectorFilterFieldExtractable => GetApp("Inspector.FilterFieldExtractable");
    public string InspectorFilterFieldSource => GetApp("Inspector.FilterFieldSource");
    public string InspectorFilterFieldValueName => GetApp("Inspector.FilterFieldValueName");
    public string InspectorFilterFieldPersistence => GetApp("Inspector.FilterFieldPersistence");
    public string InspectorFilterFieldPort => GetApp("Inspector.FilterFieldPort");
    public string InspectorFilterSourceLive => GetApp("Inspector.FilterSourceLive");
    public string InspectorFilterNormalTag => GetApp("Inspector.FilterNormalTag");
    public string InspectorFilterUnavailableTag => GetApp("Inspector.FilterUnavailableTag");
    public string InspectorFilterPresetDelete => GetApp("Inspector.FilterPresetDelete");

    public string CommonClose => GetApp("Common.Close");
    public string SettingsViewLicensesButton => GetApp("Settings.ViewLicensesButton");
    public string SettingsLicensesModalTitle => GetApp("Settings.LicensesModalTitle");
    public string SettingsLicensesUnavailable => GetApp("Settings.LicensesUnavailable");

    public string NetworkModeVpnTunnelShort => GetApp("Network.ModeVpnTunnelShort");
    public string NetworkModeVpnTunnelTitle => GetApp("Network.ModeVpnTunnelTitle");
    public string NetworkModeVpnTunnelSub => GetApp("Network.ModeVpnTunnelSub");
    public string NetworkVpnAdapterLabel => GetApp("Network.VpnAdapterLabel");
    public string NetworkRefreshVpnAdaptersTooltip => GetApp("Network.RefreshVpnAdaptersTooltip");
    public string NetworkVpnNoAdaptersFound => GetApp("Network.VpnNoAdaptersFound");
    public string NetworkVpnAdapterDisconnectedShort => GetApp("Network.VpnAdapterDisconnectedShort");
    public string NetworkVpnAdapterNotFoundShort => GetApp("Network.VpnAdapterNotFoundShort");
    public string NetworkVpnStatusConnected => GetApp("Network.VpnStatusConnected");
    public string NetworkVpnStatusConnectedSplitTunnel => GetApp("Network.VpnStatusConnectedSplitTunnel");
    public string NetworkVpnStatusDisconnected => GetApp("Network.VpnStatusDisconnected");
    public string NetworkVpnStatusMissing => GetApp("Network.VpnStatusMissing");
    public string NetworkVpnWarningTitle => GetApp("Network.VpnWarningTitle");
    public string TipNetworkVpnTunnel => GetApp("Tip.NetworkVpnTunnel");

    public string HomeCustomNetSummaryVpn => GetApp("Home.CustomNetSummaryVpn");
    public string HomeCustomNetShortVpn => GetApp("Home.CustomNetShortVpn");
    public string SandboxesLiveChangeVpnTunnel => GetApp("Sandboxes.LiveChangeVpnTunnel");

    public string StandbyBaseImageOutdated => GetApp("Standby.BaseImageOutdated");
    public string StandbyBaseImageOutdatedTooltip => GetApp("Standby.BaseImageOutdatedTooltip");
    public string StandbyTemplatesOutdated => GetApp("Standby.TemplatesOutdated");
    public string StandbyTemplatesOutdatedTooltip => GetApp("Standby.TemplatesOutdatedTooltip");
    public string HomeOutdatedOverlayTitle => GetApp("Home.OutdatedOverlayTitle");
    public string HomeOutdatedOverlayDesc => GetApp("Home.OutdatedOverlayDesc");
    public string HomeOutdatedOverlayAction => GetApp("Home.OutdatedOverlayAction");
    public string HomeOutdatedTemplatesOverlayTitle => GetApp("Home.OutdatedTemplatesOverlayTitle");
    public string HomeOutdatedTemplatesOverlayDesc => GetApp("Home.OutdatedTemplatesOverlayDesc");
    public string HomeOutdatedTemplatesOverlayAction => GetApp("Home.OutdatedTemplatesOverlayAction");
    public string HomeOutdatedRowTooltip => GetApp("Home.OutdatedRowTooltip");
    public string LibraryBaseImageOutdatedSubtitle => GetApp("Library.BaseImageOutdatedSubtitle");
    public string LibraryDeleteOutdatedBaseImageTooltip => GetApp("Library.DeleteOutdatedBaseImageTooltip");
    public string LibraryDeleteOutdatedBaseImageRunningTooltip => GetApp("Library.DeleteOutdatedBaseImageRunningTooltip");
    public string LibraryTemplateOutdatedSubtitle => GetApp("Library.TemplateOutdatedSubtitle");
    public string LibraryTemplateOutdatedActionBlockedTooltip => GetApp("Library.TemplateOutdatedActionBlockedTooltip");
    public string LibraryDeleteOutdatedTemplateTooltip => GetApp("Library.DeleteOutdatedTemplateTooltip");
    public string LibraryDeleteOutdatedTemplateRunningTooltip => GetApp("Library.DeleteOutdatedTemplateRunningTooltip");
    public string LibraryNewTemplateNoCompatibleImageTooltip => GetApp("Library.NewTemplateNoCompatibleImageTooltip");
    public string LibraryNewTemplateBuildInProgressTooltip => GetApp("Library.NewTemplateBuildInProgressTooltip");
    public string LibraryTemplateBuildProgressTitleFallback => GetApp("Library.TemplateBuildProgressTitleFallback");
    public string LibraryTemplateBuildReadyFallback => GetApp("Library.TemplateBuildReadyFallback");
    public string LibraryTemplateBuildCanceledToast => GetApp("Library.TemplateBuildCanceledToast");
    public string LibraryTemplateBuildCanceling => GetApp("Library.TemplateBuildCanceling");
    public string SandboxesStatusOutdated => GetApp("Sandboxes.StatusOutdated");
    public string SandboxesOutdatedIconTooltip => GetApp("Sandboxes.OutdatedIconTooltip");
    public string SandboxesOutdatedDetailBanner => GetApp("Sandboxes.OutdatedDetailBanner");
    public string SandboxesOutdatedActionBlockedTooltip => GetApp("Sandboxes.OutdatedActionBlockedTooltip");
    public string SandboxesNewSandboxNoCompatibleTemplateTooltip => GetApp("Sandboxes.NewSandboxNoCompatibleTemplateTooltip");

    public string NotifyStartingTitle => GetApp("Notify.StartingTitle");
    public string NotifyStartedTitle => GetApp("Notify.StartedTitle");
    public string NotifyFailedTitle => GetApp("Notify.FailedTitle");
    public string NotifyAgentUnresponsiveBody => GetApp("Notify.AgentUnresponsiveBody");

    public string HomeNoTemplateOverlayTitle => GetApp("Home.NoTemplateOverlayTitle");
    public string HomeNoTemplateOverlayDesc => GetApp("Home.NoTemplateOverlayDesc");
    public string HomeNoTemplateOverlayAction => GetApp("Home.NoTemplateOverlayAction");
    public string HomeBuildingBaseImageOverlayTitle => GetApp("Home.BuildingBaseImageOverlayTitle");
    public string HomeBuildingBaseImageOverlayDesc => GetApp("Home.BuildingBaseImageOverlayDesc");
    public string HomeBuildingBaseImageOverlayAction => GetApp("Home.BuildingBaseImageOverlayAction");
    public string HomeBuildingTemplateOverlayTitle => GetApp("Home.BuildingTemplateOverlayTitle");
    public string HomeBuildingTemplateOverlayDesc => GetApp("Home.BuildingTemplateOverlayDesc");
    public string HomeBuildingTemplateOverlayAction => GetApp("Home.BuildingTemplateOverlayAction");
    public string HomeNoBaseImageOverlayTitle => GetApp("Home.NoBaseImageOverlayTitle");
    public string HomeNoBaseImageOverlayDesc => GetApp("Home.NoBaseImageOverlayDesc");
    public string HomeNoBaseImageOverlayAction => GetApp("Home.NoBaseImageOverlayAction");
    public string HomeNoTemplatesPlaceholder => GetApp("Home.NoTemplatesPlaceholder");
    public string StandbyNoTemplates => GetApp("Standby.NoTemplates");

    public string AgentUnresponsiveShort => GetApp("Agent.UnresponsiveShort");
    public string AgentUnresponsiveStatusLabel => GetApp("Agent.UnresponsiveStatusLabel");
    public string AgentUnresponsiveRowTooltip => GetApp("Agent.UnresponsiveRowTooltip");
    public string AgentForceStop => GetApp("Agent.ForceStop");
    public string AgentForceStopTooltip => GetApp("Agent.ForceStopTooltip");
    public string AgentRestartSandbox => GetApp("Agent.RestartSandbox");
    public string AgentBannerTitle => GetApp("Agent.BannerTitle");
    public string AgentBannerPersistentDesc => GetApp("Agent.BannerPersistentDesc");
    public string AgentBannerTemporaryDesc => GetApp("Agent.BannerTemporaryDesc");
    public string AgentUnavailableControlTooltip => GetApp("Agent.UnavailableControlTooltip");
    public string AgentInspectorBanner => GetApp("Agent.InspectorBanner");
    public string AgentInspectorOpenSandbox => GetApp("Agent.InspectorOpenSandbox");

    public string SandboxesAdminViewTooltip => GetApp("Sandboxes.AdminViewTooltip");
    public string CommonElevationCancelled => GetApp("Common.ElevationCancelled");

    public string SettingsSidebarMicaLabel => GetApp("Settings.SidebarMicaLabel");
    public string SettingsSidebarMicaSub => GetApp("Settings.SidebarMicaSub");
    public string TipHomeClipboard => GetApp("Tip.HomeClipboard");
    public string StatusPopoverQuickLaunchLabel => GetApp("StatusPopover.QuickLaunchLabel");
    public string StatusPopoverServiceLabel => GetApp("StatusPopover.ServiceLabel");
    public string StatusPopoverViewActivity => GetApp("StatusPopover.ViewActivity");
    public string StatusPopoverViewDetails => GetApp("StatusPopover.ViewDetails");
    public string StatusPopoverUnavailable => GetApp("StatusPopover.Unavailable");
    public string StatusPopoverPaused => GetApp("StatusPopover.Paused");
    public string StatusPopoverReady => GetApp("StatusPopover.Ready");

    public string SettingsSectionUpdates => GetApp("Settings.SectionUpdates");
    public string UpdateChannelLabel => GetApp("Update.ChannelLabel");
    public string UpdateChannelStable => GetApp("Update.ChannelStable");
    public string UpdateChannelPrerelease => GetApp("Update.ChannelPrerelease");
    public string UpdateChannelTip => GetApp("Update.ChannelTip");
    public string UpdateAutoCheckLabel => GetApp("Update.AutoCheckLabel");
    public string UpdateAutoDownloadLabel => GetApp("Update.AutoDownloadLabel");
    public string UpdateAutoDownloadTip => GetApp("Update.AutoDownloadTip");
    public string UpdateCheckNow => GetApp("Update.CheckNow");
    public string UpdateCheckingButton => GetApp("Update.CheckingButton");
    public string UpdateAvailableTitle => GetApp("Update.AvailableTitle");
    public string UpdateReadyTitle => GetApp("Update.ReadyTitle");
    public string UpdatePrereleaseBadge => GetApp("Update.PrereleaseBadge");
    public string UpdateDownloadAction => GetApp("Update.DownloadAction");
    public string UpdateRestartAction => GetApp("Update.RestartAction");
    public string UpdateReleaseNotes => GetApp("Update.ReleaseNotes");
    public string UpdateSkipAction => GetApp("Update.SkipAction");
    public string UpdateRetryAction => GetApp("Update.RetryAction");
    public string UpdateOpenReleasesPage => GetApp("Update.OpenReleasesPage");
    public string UpdateReadyRunningTip => GetApp("Update.ReadyRunningTip");
    public string UpdateTierBShort => GetApp("Update.TierBShort");
    public string UpdateTierBFullTip => GetApp("Update.TierBFullTip");
    public string UpdateDisabledTip => GetApp("Update.DisabledTip");
    public string SettingsSearchPlaceholder => GetApp("Settings.SearchPlaceholder");
    public string SettingsSearchClearTooltip => GetApp("Settings.SearchClearTooltip");
    public string SettingsSearchEmptyTitle => GetApp("Settings.SearchEmptyTitle");
    public string SettingsSearchClearButton => GetApp("Settings.SearchClearButton");
    public string SettingsAboutRepoTooltip => GetApp("Settings.AboutRepoTooltip");
    public string SettingsAutoStartLabel => GetApp("Settings.AutoStartLabel");
    public string SettingsAutoStartSub => GetApp("Settings.AutoStartSub");
    public string SettingsAutoStartEnabledStatus => GetApp("Settings.AutoStartEnabledStatus");
    public string SettingsAutoStartDisabledStatus => GetApp("Settings.AutoStartDisabledStatus");
    public string SettingsPrivacyPolicyButton => GetApp("Settings.PrivacyPolicyButton");
    public string SettingsPrivacyPolicyTooltip => GetApp("Settings.PrivacyPolicyTooltip");
    public string HomePrefBehaviorMonitoring => GetApp("Home.PrefBehaviorMonitoring");
    public string HomePrefGpu => GetApp("Home.PrefGpu");
    public string HomeFileAccess => GetApp("Home.FileAccess");
    public string HomeFileAccessAuto => GetApp("Home.FileAccessAuto");
    public string HomeFileAccessCopy => GetApp("Home.FileAccessCopy");
    public string HomeFileAccessReadOnly => GetApp("Home.FileAccessReadOnly");
    public string HomeFileAccessReadWrite => GetApp("Home.FileAccessReadWrite");
    public string TipHomeFileAccess => GetApp("Tip.HomeFileAccess");
    public string HomeRwShareIndicatorTooltip => GetApp("Home.RwShareIndicatorTooltip");
    public string HomeLaunchContinueInBackground => GetApp("Home.LaunchContinueInBackground");
    public string HomeLaunchCancelling => GetApp("Home.LaunchCancelling");
    public string HomeCopyCancelledToast => GetApp("Home.CopyCancelledToast");
    public string HomePlan9RestartTitle => GetApp("Home.Plan9RestartTitle");
    public string HomePlan9RestartAction => GetApp("Home.Plan9RestartAction");
    public string HomePlan9SwitchToCopyAction => GetApp("Home.Plan9SwitchToCopyAction");
    public string HomeSavedStatePlan9Title => GetApp("Home.SavedStatePlan9Title");
    public string HomeSavedStatePlan9StartFreshAction => GetApp("Home.SavedStatePlan9StartFreshAction");

    public string LaunchOptionsTitle => GetApp("LaunchOptions.Title");
    public string LaunchOptionsSingleFileLabel => GetApp("LaunchOptions.SingleFileLabel");
    public string LaunchOptionsSingleFolderLabel => GetApp("LaunchOptions.SingleFolderLabel");
    public string LaunchOptionsTargetSection => GetApp("LaunchOptions.TargetSection");
    public string LaunchOptionsTargetNewDisposable => GetApp("LaunchOptions.TargetNewDisposable");
    public string LaunchOptionsTargetNewPersistent => GetApp("LaunchOptions.TargetNewPersistent");
    public string LaunchOptionsTargetExisting => GetApp("LaunchOptions.TargetExisting");
    public string LaunchOptionsDeliverySection => GetApp("LaunchOptions.DeliverySection");
    public string TipLaunchOptionsFileAccess => GetApp("Tip.LaunchOptionsFileAccess");
    public string LaunchOptionsDeliveryAutoDesc => GetApp("LaunchOptions.DeliveryAutoDesc");
    public string LaunchOptionsDeliveryCopyShort => GetApp("LaunchOptions.DeliveryCopyShort");
    public string LaunchOptionsDeliveryCopyDesc => GetApp("LaunchOptions.DeliveryCopyDesc");
    public string LaunchOptionsDeliveryMapRoShort => GetApp("LaunchOptions.DeliveryMapRoShort");
    public string LaunchOptionsDeliveryMapRoDesc => GetApp("LaunchOptions.DeliveryMapRoDesc");
    public string LaunchOptionsDeliveryMapRwShort => GetApp("LaunchOptions.DeliveryMapRwShort");
    public string LaunchOptionsDeliveryMapRwDesc => GetApp("LaunchOptions.DeliveryMapRwDesc");
    public string LaunchOptionsApplyAllLabel => GetApp("LaunchOptions.ApplyAllLabel");
    public string LaunchOptionsDeliveryCustomPlaceholder => GetApp("LaunchOptions.DeliveryCustomPlaceholder");
    public string LaunchOptionsSingleFileRwNotice => GetApp("LaunchOptions.SingleFileRwNotice");
    public string LaunchOptionsMixedFilesClampedNotice => GetApp("LaunchOptions.MixedFilesClampedNotice");
    public string LaunchOptionsItemsSection => GetApp("LaunchOptions.ItemsSection");
    public string LaunchOptionsRwWarningBody => GetApp("LaunchOptions.RwWarningBody");
    public string LaunchOptionsDriveRootRwWarning => GetApp("LaunchOptions.DriveRootRwWarning");
    public string LaunchOptionsSensitivePathBlockedTitle => GetApp("LaunchOptions.SensitivePathBlockedTitle");
    public string LaunchOptionsSavedStateMapNotice => GetApp("LaunchOptions.SavedStateMapNotice");
    public string LaunchOptionsPlan9RestartNotice => GetApp("LaunchOptions.Plan9RestartNotice");
    public string LaunchOptionsSwitchToCopyAction => GetApp("LaunchOptions.SwitchToCopyAction");
    public string LaunchOptionsConfirmLaunch => GetApp("LaunchOptions.ConfirmLaunch");
    public string LaunchOptionsConfirmOpenInSandbox => GetApp("LaunchOptions.ConfirmOpenInSandbox");
    public string LaunchOptionsConfirmRwLaunch => GetApp("LaunchOptions.ConfirmRwLaunch");
    public string LaunchOptionsConfirmRestartAndMap => GetApp("LaunchOptions.ConfirmRestartAndMap");
    public string LaunchOptionsConfirmStartFreshAndMap => GetApp("LaunchOptions.ConfirmStartFreshAndMap");
    public string LaunchOptionsConfirmRestartRwAndMap => GetApp("LaunchOptions.ConfirmRestartRwAndMap");
    public string LaunchOptionsConfirmStartFreshRwAndMap => GetApp("LaunchOptions.ConfirmStartFreshRwAndMap");

    public string SandboxesSessionMountsSection => GetApp("Sandboxes.SessionMountsSection");
    public string TipSandboxesSessionMounts => GetApp("Tip.SandboxesSessionMounts");
    public string SandboxesSessionMountsEmpty => GetApp("Sandboxes.SessionMountsEmpty");
    public string SandboxesSessionMountRoTooltip => GetApp("Sandboxes.SessionMountRoTooltip");
    public string SandboxesSessionMountRwTooltip => GetApp("Sandboxes.SessionMountRwTooltip");
    public string SandboxesSessionMountUnmount => GetApp("Sandboxes.SessionMountUnmount");
    public string SandboxesSessionMountUnmounting => GetApp("Sandboxes.SessionMountUnmounting");
    public string SandboxesSessionMountConfirmUnmountRw => GetApp("Sandboxes.SessionMountConfirmUnmountRw");
    public string SandboxesBrowseFileTooltip => GetApp("Sandboxes.BrowseFileTooltip");
    public string SandboxesSingleFileReadOnlyHint => GetApp("Sandboxes.SingleFileReadOnlyHint");

    public string EnvSetupTitle => GetApp("EnvSetup.Title");
    public string EnvSetupSubtitle => GetApp("EnvSetup.Subtitle");
    public string EnvSetupRowOs => GetApp("EnvSetup.RowOs");
    public string EnvSetupRowVirtualization => GetApp("EnvSetup.RowVirtualization");
    public string EnvSetupRowVmp => GetApp("EnvSetup.RowVmp");
    public string EnvSetupStatusEnabled => GetApp("EnvSetup.StatusEnabled");
    public string EnvSetupStatusNotEnabled => GetApp("EnvSetup.StatusNotEnabled");
    public string EnvSetupStatusDisabled => GetApp("EnvSetup.StatusDisabled");
    public string EnvSetupStatusUnsupported => GetApp("EnvSetup.StatusUnsupported");
    public string EnvSetupStatusPendingRestart => GetApp("EnvSetup.StatusPendingRestart");
    public string EnvSetupStatusReady => GetApp("EnvSetup.StatusReady");
    public string EnvSetupEnableVmpAction => GetApp("EnvSetup.EnableVmpAction");
    public string EnvSetupEnableServicesAction => GetApp("EnvSetup.EnableServicesAction");
    public string EnvSetupRecheckAction => GetApp("EnvSetup.RecheckAction");
    public string EnvSetupEnablingTitle => GetApp("EnvSetup.EnablingTitle");
    public string EnvSetupEnablingSubtitle => GetApp("EnvSetup.EnablingSubtitle");
    public string EnvSetupRebootTitle => GetApp("EnvSetup.RebootTitle");
    public string EnvSetupRebootSubtitle => GetApp("EnvSetup.RebootSubtitle");
    public string EnvSetupRestartLater => GetApp("EnvSetup.RestartLater");
    public string EnvSetupRestartNow => GetApp("EnvSetup.RestartNow");
    public string EnvSetupRestartConfirmTitle => GetApp("EnvSetup.RestartConfirmTitle");
    public string EnvSetupRestartConfirmMessage => GetApp("EnvSetup.RestartConfirmMessage");
    public string EnvSetupRestartInitiatedToastTitle => GetApp("EnvSetup.RestartInitiatedToastTitle");
    public string EnvSetupRestartInitiatedToastBody => GetApp("EnvSetup.RestartInitiatedToastBody");
    public string EnvSetupHotRecoveredToastTitle => GetApp("EnvSetup.HotRecoveredToastTitle");
    public string EnvSetupHotRecoveredToastBody => GetApp("EnvSetup.HotRecoveredToastBody");
    public string EnvSetupBiosTitle => GetApp("EnvSetup.BiosTitle");
    public string EnvSetupBiosSubtitle => GetApp("EnvSetup.BiosSubtitle");
    public string EnvSetupBiosStep1 => GetApp("EnvSetup.BiosStep1");
    public string EnvSetupBiosStep2 => GetApp("EnvSetup.BiosStep2");
    public string EnvSetupBiosStep3 => GetApp("EnvSetup.BiosStep3");
    public string EnvSetupNestedTitle => GetApp("EnvSetup.NestedTitle");
    public string EnvSetupNestedSubtitle => GetApp("EnvSetup.NestedSubtitle");
    public string EnvSetupNestedStep1 => GetApp("EnvSetup.NestedStep1");
    public string EnvSetupNestedStep2 => GetApp("EnvSetup.NestedStep2");
    public string EnvSetupNestedStep3 => GetApp("EnvSetup.NestedStep3");
    public string EnvSetupRepairTitle => GetApp("EnvSetup.RepairTitle");
    public string EnvSetupRepairSubtitle => GetApp("EnvSetup.RepairSubtitle");
    public string EnvSetupRepairStep1 => GetApp("EnvSetup.RepairStep1");
    public string EnvSetupRepairStep2 => GetApp("EnvSetup.RepairStep2");
    public string EnvSetupRepairStep3 => GetApp("EnvSetup.RepairStep3");

    public string HomeEnvNotReadyTitle => GetApp("Home.EnvNotReadyTitle");
    public string HomeEnvNotReadyDesc => GetApp("Home.EnvNotReadyDesc");
    public string HomeEnvNotReadyAction => GetApp("Home.EnvNotReadyAction");
    public string HomeEnvRebootTitle => GetApp("Home.EnvRebootTitle");
    public string HomeEnvRebootDesc => GetApp("Home.EnvRebootDesc");
    public string HomeEnvRebootAction => GetApp("Home.EnvRebootAction");
    public string HomeEnvBiosTitle => GetApp("Home.EnvBiosTitle");
    public string HomeEnvBiosDesc => GetApp("Home.EnvBiosDesc");
    public string HomeEnvConfiguringTitle => GetApp("Home.EnvConfiguringTitle");
    public string HomeEnvConfiguringDesc => GetApp("Home.EnvConfiguringDesc");
    public string HomeEnvConfiguringAction => GetApp("Home.EnvConfiguringAction");
    public string HomeEnvBlockedTooltip => GetApp("Home.EnvBlockedTooltip");

    public string StandbyEnvNotReady => GetApp("Standby.EnvNotReady");
    public string StandbyEnvNotReadyTooltip => GetApp("Standby.EnvNotReadyTooltip");
    public string StandbyEnvRebootPending => GetApp("Standby.EnvRebootPending");
    public string StandbyEnvRebootPendingTooltip => GetApp("Standby.EnvRebootPendingTooltip");
    public string StandbyEnvConfiguring => GetApp("Standby.EnvConfiguring");
    public string StandbyEnvConfiguringTooltip => GetApp("Standby.EnvConfiguringTooltip");

    public string UnsupportedOsTitle => GetApp("UnsupportedOs.Title");
    public string UnsupportedOsSubtitle => GetApp("UnsupportedOs.Subtitle");
    public string UnsupportedOsCurrentSystem => GetApp("UnsupportedOs.CurrentSystem");
    public string UnsupportedOsRequirement => GetApp("UnsupportedOs.Requirement");
    public string UnsupportedOsRequirementValue => GetApp("UnsupportedOs.RequirementValue");
    public string UnsupportedOsViewRequirements => GetApp("UnsupportedOs.ViewRequirements");

    public static bool HasAppKey(string? key) => AppStrings.HasKey(key);

    public static string GetApp(string key) => AppStrings.Get(key);

    public static string FormatApp(string key, params object?[] args) => AppStrings.Format(key, args);

    public static string FormatAppOrFallback(string? key, IReadOnlyList<string>? args, string fallback) =>
        AppStrings.FormatOrFallback(key, args, fallback);

    private void OnLanguageChanged()
    {
        if (Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
            return;
        }

        Dispatcher.UIThread.Post(() =>
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty)));
    }
}
