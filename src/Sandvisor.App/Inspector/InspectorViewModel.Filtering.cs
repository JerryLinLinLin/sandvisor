using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    private sealed class TabFilterState
    {
        public TelemetryFilterLogic Logic { get; set; } = TelemetryFilterLogic.And;

        public List<TelemetryFilterCondition> Conditions { get; } = [];
    }

    private readonly Dictionary<TelemetryPageTab, TabFilterState> _tabFilterStates = new()
    {
        [TelemetryPageTab.ProcessTree] = new TabFilterState(),
        [TelemetryPageTab.Artifacts] = new TabFilterState(),
        [TelemetryPageTab.Files] = new TabFilterState(),
        [TelemetryPageTab.Registry] = new TabFilterState(),
        [TelemetryPageTab.Network] = new TabFilterState(),
        [TelemetryPageTab.Api] = new TabFilterState(),
        [TelemetryPageTab.SecuritySignals] = new TabFilterState(),
    };

    private readonly Dictionary<TelemetryPageTab, IReadOnlyList<InspectorFilterFieldOption>> _tabFilterFields = [];
    private readonly Dictionary<TelemetryPageTab, IReadOnlyList<InspectorFilterPresetItem>> _tabFilterPresets = [];
    private IReadOnlyList<InspectorFilterOperatorOption> _textOperators = [];
    private IReadOnlyList<InspectorFilterOperatorOption> _numericOperators = [];
    private IReadOnlyList<InspectorFilterOperatorOption> _enumOperators = [];

    private TelemetryPageTab _columnFilterTab = TelemetryPageTab.ProcessTree;
    private InspectorFilterFieldOption? _columnFilterField;

    // ---------- Active Tab Filter Chips Bar Properties ----------

    public ObservableCollection<InspectorActiveFilterChip> ActiveTabFilterChips { get; } = [];

    public bool HasActiveTabFilters => ActiveTabFilterChips.Count > 0;

    public int ActiveTabFilterCount => ActiveTabFilterChips.Count;

    public string ActiveTabFilterCountText => ActiveTabFilterCount.ToString(CultureInfo.InvariantCulture);

    public TelemetryFilterLogic ActiveTabFilterLogic => ActiveTableTab is TelemetryPageTab tableTab
        && _tabFilterStates.TryGetValue(tableTab, out TabFilterState? state)
            ? state.Logic
            : TelemetryFilterLogic.And;

    public bool IsActiveTabFilterLogicAnd => ActiveTabFilterLogic == TelemetryFilterLogic.And;

    public bool IsActiveTabFilterLogicOr => ActiveTabFilterLogic == TelemetryFilterLogic.Or;

    public string ActiveTabFilterLogicLabel => ActiveTabFilterLogic == TelemetryFilterLogic.Or
        ? Loc.Instance.InspectorFilterLogicChipOr
        : Loc.Instance.InspectorFilterLogicChipAnd;

    // ---------- Per-Column Active Filter Funnel Indicators ----------

    public bool IsProcColPidFiltered => IsColumnActivelyFiltered(TelemetryPageTab.ProcessTree, "Pid");

    public bool IsProcColNameFiltered => IsColumnActivelyFiltered(TelemetryPageTab.ProcessTree, "ImageName");

    public bool IsProcColParentFiltered => IsColumnActivelyFiltered(TelemetryPageTab.ProcessTree, "Ppid");

    public bool IsProcColStatusFiltered => IsColumnActivelyFiltered(TelemetryPageTab.ProcessTree, "Status");

    public bool IsArtColNameFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Artifacts, "FileName");

    public bool IsArtColPathFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Artifacts, "Path");

    public bool IsArtColProcessFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Artifacts, "Process");

    public bool IsArtColSizeFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Artifacts, "Size");

    public bool IsArtColExtractFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Artifacts, "Extractable");

    public bool IsFileColActionFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Files, "Action");

    public bool IsFileColPathFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Files, "Path");

    public bool IsFileColProcessFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Files, "Process");

    public bool IsFileColSizeFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Files, "Size");

    public bool IsRegColActionFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Registry, "Action");

    public bool IsRegColKeyFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Registry, "KeyPath");

    public bool IsRegColProcessFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Registry, "Process");

    public bool IsNetColProtocolFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Network, "Protocol");

    public bool IsNetColDestFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Network, "Destination");

    public bool IsNetColProcessFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Network, "Process");

    public bool IsNetColStatusFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Network, "Status");

    public bool IsApiColProcessFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Api, "Process");

    public bool IsApiColCategoryFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Api, "Category");

    public bool IsApiColApiFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Api, "Api");

    public bool IsApiColArgumentsFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Api, "Arguments");

    public bool IsApiColResultFiltered => IsColumnActivelyFiltered(TelemetryPageTab.Api, "Result");

    public bool IsSigColSeverityFiltered => IsColumnActivelyFiltered(TelemetryPageTab.SecuritySignals, "Severity");

    public bool IsSigColCodeFiltered => IsColumnActivelyFiltered(TelemetryPageTab.SecuritySignals, "SignalCode");

    public bool IsSigColCategoryFiltered => IsColumnActivelyFiltered(TelemetryPageTab.SecuritySignals, "Category");

    public bool IsSigColSummaryFiltered => IsColumnActivelyFiltered(TelemetryPageTab.SecuritySignals, "Summary");

    public bool IsSigColProcessFiltered => IsColumnActivelyFiltered(TelemetryPageTab.SecuritySignals, "Process");

    public bool IsSigColTrustFiltered => IsColumnActivelyFiltered(TelemetryPageTab.SecuritySignals, "TrustLevel");

    // ---------- Single-Column Filter Popover State ----------

    [ObservableProperty]
    public partial bool IsColumnFilterPopoverOpen { get; set; }

    [ObservableProperty]
    public partial string ColumnFilterTitle { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsColumnFilterTextOrNumeric))]
    public partial bool IsColumnFilterEnum { get; set; }

    public bool IsColumnFilterTextOrNumeric => !IsColumnFilterEnum;

    public ObservableCollection<InspectorColumnPopoverCheckItem> ColumnFilterEnumItems { get; } = [];

    public ObservableCollection<InspectorFilterOperatorOption> ColumnFilterOperators { get; } = [];

    [ObservableProperty]
    public partial InspectorFilterOperatorOption? ColumnFilterSelectedOperator { get; set; }

    [ObservableProperty]
    public partial string ColumnFilterValueText { get; set; }

    // ---------- Compact Global Multi-Condition Filter Dialog State ----------

    [ObservableProperty]
    public partial bool IsFilterDialogOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDraftFilterLogicAnd))]
    [NotifyPropertyChangedFor(nameof(IsDraftFilterLogicOr))]
    public partial TelemetryFilterLogic DraftFilterLogic { get; set; }

    public bool IsDraftFilterLogicAnd => DraftFilterLogic == TelemetryFilterLogic.And;

    public bool IsDraftFilterLogicOr => DraftFilterLogic == TelemetryFilterLogic.Or;

    public ObservableCollection<InspectorFilterRuleRow> DraftFilterRules { get; } = [];

    public ObservableCollection<InspectorFilterPresetItem> ActiveTabPresets { get; } = [];

    public bool HasActiveTabPresets => ActiveTabPresets.Count > 0;

    // ---------- Public Programmatic Filter API ----------

    public TelemetryFilterGroup? GetTabFilterGroup(TelemetryPageTab tab)
    {
        if (!_tabFilterStates.TryGetValue(tab, out TabFilterState? state) || state.Conditions.Count == 0)
        {
            return null;
        }

        return new TelemetryFilterGroup(state.Logic, [.. state.Conditions]);
    }

    public bool HasActiveFilterForTab(TelemetryPageTab tab)
    {
        return _tabFilterStates.TryGetValue(tab, out TabFilterState? state) && state.Conditions.Count > 0;
    }

    public void SetTabFilterGroup(TelemetryPageTab tab, TelemetryFilterGroup? filterGroup)
    {
        if (!_tabFilterStates.TryGetValue(tab, out TabFilterState? state))
        {
            return;
        }

        state.Logic = filterGroup?.Logic ?? TelemetryFilterLogic.And;
        state.Conditions.Clear();
        if (filterGroup?.Conditions is not null)
        {
            for (int i = 0; i < filterGroup.Conditions.Count; i++)
            {
                TelemetryFilterCondition cond = filterGroup.Conditions[i];
                if (!string.IsNullOrWhiteSpace(cond.Field) && !string.IsNullOrWhiteSpace(cond.Value))
                {
                    state.Conditions.Add(new TelemetryFilterCondition(
                        cond.Field.Trim(),
                        cond.Operator,
                        cond.Value.Trim()));
                }
            }
        }

        ApplyCommittedFilterChange(tab);
    }

    public void ClearTabFilters(TelemetryPageTab tab)
    {
        SetTabFilterGroup(tab, null);
    }

    public void OpenColumnFilter(TelemetryPageTab tab, string fieldKey)
    {
        InspectorFilterFieldOption? field = FindFieldOption(tab, fieldKey);
        if (field is null)
        {
            return;
        }

        IsFilterDialogOpen = false;
        _columnFilterTab = tab;
        _columnFilterField = field;
        ColumnFilterTitle = field.Label;
        IsColumnFilterEnum = field.IsEnum;

        TabFilterState state = _tabFilterStates[tab];
        List<TelemetryFilterCondition> existing = [];
        for (int i = 0; i < state.Conditions.Count; i++)
        {
            if (string.Equals(state.Conditions[i].Field, field.FieldKey, StringComparison.OrdinalIgnoreCase))
            {
                existing.Add(state.Conditions[i]);
            }
        }

        ColumnFilterEnumItems.Clear();
        ColumnFilterOperators.Clear();

        if (field.IsEnum)
        {
            HashSet<string> equalsValues = new(StringComparer.OrdinalIgnoreCase);
            HashSet<string> notEqualsValues = new(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < existing.Count; i++)
            {
                if (existing[i].Operator == TelemetryFilterOperator.Equals)
                {
                    equalsValues.Add(existing[i].Value);
                }
                else if (existing[i].Operator == TelemetryFilterOperator.NotEquals)
                {
                    notEqualsValues.Add(existing[i].Value);
                }
            }

            bool hasPositive = equalsValues.Count > 0;
            bool hasNegativeOnly = !hasPositive && notEqualsValues.Count > 0;

            for (int i = 0; i < field.EnumOptions.Count; i++)
            {
                InspectorFilterEnumOption opt = field.EnumOptions[i];
                bool isChecked = hasPositive
                    ? equalsValues.Contains(opt.Value)
                    : hasNegativeOnly && !notEqualsValues.Contains(opt.Value);
                ColumnFilterEnumItems.Add(new InspectorColumnPopoverCheckItem(opt.Value, () => opt.Label, isChecked));
            }

            ColumnFilterSelectedOperator = null;
            ColumnFilterValueText = string.Empty;
        }
        else
        {
            IReadOnlyList<InspectorFilterOperatorOption> ops = GetOperatorsForKind(field.Kind);
            for (int i = 0; i < ops.Count; i++)
            {
                ColumnFilterOperators.Add(ops[i]);
            }

            if (existing.Count > 0)
            {
                TelemetryFilterCondition first = existing[0];
                InspectorFilterOperatorOption? matchedOp = null;
                for (int i = 0; i < ColumnFilterOperators.Count; i++)
                {
                    if (ColumnFilterOperators[i].Operator == first.Operator)
                    {
                        matchedOp = ColumnFilterOperators[i];
                        break;
                    }
                }

                ColumnFilterSelectedOperator = matchedOp ?? (ColumnFilterOperators.Count > 0 ? ColumnFilterOperators[0] : null);
                ColumnFilterValueText = first.Value;
            }
            else
            {
                ColumnFilterSelectedOperator = ColumnFilterOperators.Count > 0 ? ColumnFilterOperators[0] : null;
                ColumnFilterValueText = string.Empty;
            }
        }

        IsColumnFilterPopoverOpen = true;
    }

    // ---------- Column Popover Commands ----------

    [RelayCommand]
    private void CloseColumnFilterPopover()
    {
        IsColumnFilterPopoverOpen = false;
    }

    [RelayCommand]
    private void ResetColumnFilter()
    {
        if (_columnFilterField is null || !_tabFilterStates.TryGetValue(_columnFilterTab, out TabFilterState? state))
        {
            IsColumnFilterPopoverOpen = false;
            return;
        }

        string fieldKey = _columnFilterField.FieldKey;
        state.Conditions.RemoveAll(c => string.Equals(c.Field, fieldKey, StringComparison.OrdinalIgnoreCase));
        IsColumnFilterPopoverOpen = false;
        ApplyCommittedFilterChange(_columnFilterTab);
    }

    [RelayCommand]
    private void ApplyColumnFilter()
    {
        if (_columnFilterField is null || !_tabFilterStates.TryGetValue(_columnFilterTab, out TabFilterState? state))
        {
            IsColumnFilterPopoverOpen = false;
            return;
        }

        InspectorFilterFieldOption field = _columnFilterField;
        state.Conditions.RemoveAll(c => string.Equals(c.Field, field.FieldKey, StringComparison.OrdinalIgnoreCase));

        if (field.IsEnum)
        {
            List<string> checkedValues = [];
            List<string> uncheckedValues = [];
            for (int i = 0; i < ColumnFilterEnumItems.Count; i++)
            {
                InspectorColumnPopoverCheckItem item = ColumnFilterEnumItems[i];
                if (item.IsChecked)
                {
                    checkedValues.Add(item.Value);
                }
                else
                {
                    uncheckedValues.Add(item.Value);
                }
            }

            if (checkedValues.Count > 0 && checkedValues.Count < ColumnFilterEnumItems.Count)
            {
                if (checkedValues.Count == 1)
                {
                    state.Conditions.Add(new TelemetryFilterCondition(
                        field.FieldKey,
                        TelemetryFilterOperator.Equals,
                        checkedValues[0]));
                }
                else if (state.Conditions.Count == 0)
                {
                    state.Logic = TelemetryFilterLogic.Or;
                    for (int i = 0; i < checkedValues.Count; i++)
                    {
                        state.Conditions.Add(new TelemetryFilterCondition(
                            field.FieldKey,
                            TelemetryFilterOperator.Equals,
                            checkedValues[i]));
                    }
                }
                else if (state.Logic == TelemetryFilterLogic.And && IsClosedEnumField(field.FieldKey))
                {
                    for (int i = 0; i < uncheckedValues.Count; i++)
                    {
                        state.Conditions.Add(new TelemetryFilterCondition(
                            field.FieldKey,
                            TelemetryFilterOperator.NotEquals,
                            uncheckedValues[i]));
                    }
                }
                else
                {
                    state.Logic = TelemetryFilterLogic.Or;
                    for (int i = 0; i < checkedValues.Count; i++)
                    {
                        state.Conditions.Add(new TelemetryFilterCondition(
                            field.FieldKey,
                            TelemetryFilterOperator.Equals,
                            checkedValues[i]));
                    }
                }
            }
        }
        else
        {
            string trimmed = ColumnFilterValueText.Trim();
            if (!string.IsNullOrEmpty(trimmed))
            {
                TelemetryFilterOperator op = ColumnFilterSelectedOperator?.Operator
                    ?? (field.Kind == InspectorFilterFieldKind.Numeric
                        ? TelemetryFilterOperator.Equals
                        : TelemetryFilterOperator.Contains);
                state.Conditions.Add(new TelemetryFilterCondition(field.FieldKey, op, trimmed));
            }
        }

        IsColumnFilterPopoverOpen = false;
        ApplyCommittedFilterChange(_columnFilterTab);
    }

    [RelayCommand]
    private void OpenGlobalFilterFromPopover()
    {
        IsColumnFilterPopoverOpen = false;
        OpenGlobalFilterDialog();
    }

    // ---------- Global Multi-Condition Filter Dialog Commands ----------

    [RelayCommand]
    private void OpenGlobalFilterDialog()
    {
        if (ActiveTableTab is not TelemetryPageTab tableTab
            || !_tabFilterStates.TryGetValue(tableTab, out TabFilterState? state))
        {
            return;
        }

        IsColumnFilterPopoverOpen = false;
        DraftFilterLogic = state.Logic;

        IReadOnlyList<InspectorFilterFieldOption> fields = _tabFilterFields[tableTab];
        DraftFilterRules.Clear();
        if (state.Conditions.Count > 0)
        {
            for (int i = 0; i < state.Conditions.Count; i++)
            {
                DraftFilterRules.Add(new InspectorFilterRuleRow(fields, GetOperatorsForKind, state.Conditions[i]));
            }
        }
        else
        {
            DraftFilterRules.Add(new InspectorFilterRuleRow(fields, GetOperatorsForKind));
        }

        RebuildActiveTabPresets(tableTab);
        IsFilterDialogOpen = true;
    }

    [RelayCommand]
    private void CloseGlobalFilterDialog()
    {
        IsFilterDialogOpen = false;
    }

    [RelayCommand]
    private void SetDraftFilterLogicAnd()
    {
        DraftFilterLogic = TelemetryFilterLogic.And;
    }

    [RelayCommand]
    private void SetDraftFilterLogicOr()
    {
        DraftFilterLogic = TelemetryFilterLogic.Or;
    }

    [RelayCommand]
    private void AddDraftFilterRule()
    {
        if (ActiveTableTab is not TelemetryPageTab tableTab
            || !_tabFilterFields.TryGetValue(tableTab, out IReadOnlyList<InspectorFilterFieldOption>? fields))
        {
            return;
        }

        DraftFilterRules.Add(new InspectorFilterRuleRow(fields, GetOperatorsForKind));
    }

    [RelayCommand]
    private void RemoveDraftFilterRule(InspectorFilterRuleRow? row)
    {
        if (row is null)
        {
            return;
        }

        DraftFilterRules.Remove(row);
    }

    [RelayCommand]
    private void ClearDraftFilterRules()
    {
        if (ActiveTableTab is not TelemetryPageTab tableTab
            || !_tabFilterStates.TryGetValue(tableTab, out TabFilterState? state))
        {
            IsFilterDialogOpen = false;
            return;
        }

        DraftFilterRules.Clear();
        DraftFilterLogic = TelemetryFilterLogic.And;
        state.Logic = TelemetryFilterLogic.And;
        state.Conditions.Clear();
        IsFilterDialogOpen = false;
        ApplyCommittedFilterChange(tableTab);
    }

    [RelayCommand]
    private void ApplyFilterPreset(InspectorFilterPresetItem? preset)
    {
        if (preset is null
            || ActiveTableTab is not TelemetryPageTab tableTab
            || !_tabFilterStates.TryGetValue(tableTab, out TabFilterState? state))
        {
            return;
        }

        state.Logic = preset.Logic;
        state.Conditions.Clear();
        for (int i = 0; i < preset.Conditions.Count; i++)
        {
            state.Conditions.Add(preset.Conditions[i]);
        }

        IsFilterDialogOpen = false;
        ApplyCommittedFilterChange(tableTab);
    }

    [RelayCommand]
    private void ApplyGlobalFilterDialog()
    {
        if (ActiveTableTab is not TelemetryPageTab tableTab
            || !_tabFilterStates.TryGetValue(tableTab, out TabFilterState? state))
        {
            IsFilterDialogOpen = false;
            return;
        }

        state.Logic = DraftFilterLogic;
        state.Conditions.Clear();
        for (int i = 0; i < DraftFilterRules.Count; i++)
        {
            TelemetryFilterCondition? condition = DraftFilterRules[i].ToCondition();
            if (condition is not null)
            {
                state.Conditions.Add(condition);
            }
        }

        IsFilterDialogOpen = false;
        ApplyCommittedFilterChange(tableTab);
    }

    // ---------- Active Filter Chips Bar Commands ----------

    [RelayCommand]
    private void RemoveFilterChip(InspectorActiveFilterChip? chip)
    {
        if (chip is null || !_tabFilterStates.TryGetValue(chip.TableTab, out TabFilterState? state))
        {
            return;
        }

        if (chip.Index >= 0 && chip.Index < state.Conditions.Count)
        {
            state.Conditions.RemoveAt(chip.Index);
            ApplyCommittedFilterChange(chip.TableTab);
        }
    }

    [RelayCommand]
    private void ToggleActiveTabFilterLogic()
    {
        if (ActiveTableTab is not TelemetryPageTab tableTab
            || !_tabFilterStates.TryGetValue(tableTab, out TabFilterState? state)
            || state.Conditions.Count < 2)
        {
            return;
        }

        state.Logic = state.Logic == TelemetryFilterLogic.And
            ? TelemetryFilterLogic.Or
            : TelemetryFilterLogic.And;
        ApplyCommittedFilterChange(tableTab);
    }

    [RelayCommand]
    private void ClearActiveTabFilters()
    {
        if (ActiveTableTab is not TelemetryPageTab tableTab
            || !_tabFilterStates.TryGetValue(tableTab, out TabFilterState? state)
            || state.Conditions.Count == 0)
        {
            return;
        }

        state.Logic = TelemetryFilterLogic.And;
        state.Conditions.Clear();
        ApplyCommittedFilterChange(tableTab);
    }

    // ---------- Internal Metadata & Sync Helpers ----------

    private void InitializeFilteringMetadata()
    {
        var opEquals = new InspectorFilterOperatorOption(TelemetryFilterOperator.Equals, () => Loc.Instance.InspectorFilterOpEquals);
        var opNotEquals = new InspectorFilterOperatorOption(TelemetryFilterOperator.NotEquals, () => Loc.Instance.InspectorFilterOpNotEquals);
        var opContains = new InspectorFilterOperatorOption(TelemetryFilterOperator.Contains, () => Loc.Instance.InspectorFilterOpContains);
        var opNotContains = new InspectorFilterOperatorOption(TelemetryFilterOperator.NotContains, () => Loc.Instance.InspectorFilterOpNotContains);
        var opStartsWith = new InspectorFilterOperatorOption(TelemetryFilterOperator.StartsWith, () => Loc.Instance.InspectorFilterOpStartsWith);
        var opGreaterThan = new InspectorFilterOperatorOption(TelemetryFilterOperator.GreaterThan, () => Loc.Instance.InspectorFilterOpGreaterThan);
        var opLessThan = new InspectorFilterOperatorOption(TelemetryFilterOperator.LessThan, () => Loc.Instance.InspectorFilterOpLessThan);

        _textOperators = [opContains, opNotContains, opEquals, opNotEquals, opStartsWith];
        _numericOperators = [opEquals, opNotEquals, opGreaterThan, opLessThan];
        _enumOperators = [opEquals, opNotEquals];

        // 1. ProcessTree fields & presets
        _tabFilterFields[TelemetryPageTab.ProcessTree] =
        [
            new InspectorFilterFieldOption("Pid", InspectorFilterFieldKind.Numeric, () => Loc.Instance.InspectorColPid),
            new InspectorFilterFieldOption("ImageName", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColProcessName),
            new InspectorFilterFieldOption("Ppid", InspectorFilterFieldKind.Numeric, () => Loc.Instance.InspectorColParentPid),
            new InspectorFilterFieldOption(
                "Status",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorColStatus,
                [
                    new InspectorFilterEnumOption("Alive", () => Loc.Instance.InspectorFilterRunning),
                    new InspectorFilterEnumOption("Exited", () => Loc.Instance.InspectorFilterExited),
                ]),
            new InspectorFilterFieldOption("CommandLine", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorFilterFieldCommandLine),
            new InspectorFilterFieldOption(
                "CreationMethod",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorFilterFieldCreation,
                [
                    new InspectorFilterEnumOption("RemoteThread", () => Loc.Instance.InspectorProvRemoteThread),
                    new InspectorFilterEnumOption("Wmi", () => Loc.Instance.InspectorProvWmi),
                    new InspectorFilterEnumOption("Service", () => Loc.Instance.InspectorProvService),
                    new InspectorFilterEnumOption("ScheduledTask", () => Loc.Instance.InspectorProvScheduledTask),
                    new InspectorFilterEnumOption("PpidSpoofed", () => Loc.Instance.InspectorProvPpidSpoofed),
                ]),
            new InspectorFilterFieldOption(
                "Detections",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorEventsSubSignals,
                [
                    new InspectorFilterEnumOption("WithDetections", () => Loc.Instance.InspectorProcessFilterWithSignals),
                ]),
        ];

        _tabFilterPresets[TelemetryPageTab.ProcessTree] =
        [
            new InspectorFilterPresetItem(
                "WithDetections",
                IconKind.AlertTriangle,
                () => Loc.Instance.InspectorProcessFilterWithSignals,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Detections", TelemetryFilterOperator.Equals, "WithDetections")]),
            new InspectorFilterPresetItem(
                "Running",
                IconKind.Activity,
                () => Loc.Instance.InspectorFilterRunning,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Status", TelemetryFilterOperator.Equals, "Alive")]),
            new InspectorFilterPresetItem(
                "Exited",
                IconKind.Clock,
                () => Loc.Instance.InspectorFilterExited,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Status", TelemetryFilterOperator.Equals, "Exited")]),
            new InspectorFilterPresetItem(
                "RemoteThread",
                IconKind.Shield,
                () => Loc.Instance.InspectorProvRemoteThread,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("CreationMethod", TelemetryFilterOperator.Equals, "RemoteThread")]),
        ];

        // 2. Artifacts fields & presets
        _tabFilterFields[TelemetryPageTab.Artifacts] =
        [
            new InspectorFilterFieldOption("FileName", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColFileName),
            new InspectorFilterFieldOption("Path", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColPath),
            new InspectorFilterFieldOption("Process", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColSourceProcess),
            new InspectorFilterFieldOption("Size", InspectorFilterFieldKind.Numeric, () => Loc.Instance.InspectorColSize),
            new InspectorFilterFieldOption(
                "Extractable",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorFilterFieldExtractable,
                [
                    new InspectorFilterEnumOption("true", () => Loc.Instance.InspectorFilterExtractable),
                    new InspectorFilterEnumOption("false", () => Loc.Instance.InspectorFilterUnavailableTag),
                ]),
            new InspectorFilterFieldOption(
                "Source",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorFilterFieldSource,
                [
                    new InspectorFilterEnumOption("LiveKernel", () => Loc.Instance.InspectorFilterSourceLive),
                    new InspectorFilterEnumOption("UserApiHook", () => Loc.Instance.InspectorFilterSourceMemoryCapture),
                    new InspectorFilterEnumOption("DiskDiff", () => Loc.Instance.InspectorFilterDiskScan),
                ]),
        ];

        _tabFilterPresets[TelemetryPageTab.Artifacts] =
        [
            new InspectorFilterPresetItem(
                "Extractable",
                IconKind.Download,
                () => Loc.Instance.InspectorFilterExtractable,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Extractable", TelemetryFilterOperator.Equals, "true")]),
            new InspectorFilterPresetItem(
                "MemoryCapture",
                IconKind.Code,
                () => Loc.Instance.InspectorFilterSourceMemoryCapture,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Source", TelemetryFilterOperator.Equals, "UserApiHook")]),
            new InspectorFilterPresetItem(
                "DiskScan",
                IconKind.Disc,
                () => Loc.Instance.InspectorFilterDiskScan,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Source", TelemetryFilterOperator.Equals, "DiskDiff")]),
        ];

        // 3. Files fields & presets
        _tabFilterFields[TelemetryPageTab.Files] =
        [
            new InspectorFilterFieldOption(
                "Action",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorColAction,
                [
                    new InspectorFilterEnumOption("Created", () => Loc.Instance.InspectorFileActionCreated),
                    new InspectorFilterEnumOption("Modified", () => Loc.Instance.InspectorFileActionModified),
                    new InspectorFilterEnumOption("Deleted", () => Loc.Instance.InspectorFileActionDeleted),
                    new InspectorFilterEnumOption("Renamed", () => Loc.Instance.InspectorFileActionRenamed),
                ]),
            new InspectorFilterFieldOption("Path", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColPath),
            new InspectorFilterFieldOption("Process", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColSourceProcess),
            new InspectorFilterFieldOption("Size", InspectorFilterFieldKind.Numeric, () => Loc.Instance.InspectorColSize),
            new InspectorFilterFieldOption(
                "Extractable",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorFilterFieldExtractable,
                [
                    new InspectorFilterEnumOption("true", () => Loc.Instance.InspectorFilterExtractable),
                    new InspectorFilterEnumOption("false", () => Loc.Instance.InspectorFilterUnavailableTag),
                ]),
        ];

        _tabFilterPresets[TelemetryPageTab.Files] =
        [
            new InspectorFilterPresetItem(
                "Created",
                IconKind.Plus,
                () => Loc.Instance.InspectorFileActionCreated,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "Created")]),
            new InspectorFilterPresetItem(
                "Deleted",
                IconKind.Trash,
                () => Loc.Instance.InspectorFileActionDeleted,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "Deleted")]),
            new InspectorFilterPresetItem(
                "Extractable",
                IconKind.Download,
                () => Loc.Instance.InspectorFilterExtractable,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Extractable", TelemetryFilterOperator.Equals, "true")]),
        ];

        // 4. Registry fields & presets
        _tabFilterFields[TelemetryPageTab.Registry] =
        [
            new InspectorFilterFieldOption(
                "Action",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorColAction,
                [
                    new InspectorFilterEnumOption("SetValue", () => Loc.Instance.InspectorRegActionSetValue),
                    new InspectorFilterEnumOption("CreateKey", () => Loc.Instance.InspectorRegActionCreateKey),
                    new InspectorFilterEnumOption("DeleteValue", () => Loc.Instance.InspectorRegActionDeleteValue),
                    new InspectorFilterEnumOption("DeleteKey", () => Loc.Instance.InspectorRegActionDeleteKey),
                ]),
            new InspectorFilterFieldOption("KeyPath", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColRegistryKey),
            new InspectorFilterFieldOption("Process", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColSourceProcess),
            new InspectorFilterFieldOption("ValueName", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorFilterFieldValueName),
            new InspectorFilterFieldOption(
                "Persistence",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorFilterFieldPersistence,
                [
                    new InspectorFilterEnumOption("true", () => Loc.Instance.InspectorPersistenceTag),
                    new InspectorFilterEnumOption("false", () => Loc.Instance.InspectorFilterNormalTag),
                ]),
        ];

        _tabFilterPresets[TelemetryPageTab.Registry] =
        [
            new InspectorFilterPresetItem(
                "Persistence",
                IconKind.Shield,
                () => Loc.Instance.InspectorPersistenceTag,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Persistence", TelemetryFilterOperator.Equals, "true")]),
            new InspectorFilterPresetItem(
                "SetValue",
                IconKind.File,
                () => Loc.Instance.InspectorRegActionSetValue,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "SetValue")]),
            new InspectorFilterPresetItem(
                "Delete",
                IconKind.Trash,
                () => Loc.Instance.InspectorFilterPresetDelete,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Action", TelemetryFilterOperator.Contains, "Delete")]),
        ];

        // 5. Network fields & presets
        _tabFilterFields[TelemetryPageTab.Network] =
        [
            new InspectorFilterFieldOption(
                "Protocol",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorColProtocol,
                [
                    new InspectorFilterEnumOption("TCP", () => "TCP"),
                    new InspectorFilterEnumOption("UDP", () => "UDP"),
                    new InspectorFilterEnumOption("DNS", () => "DNS"),
                ]),
            new InspectorFilterFieldOption("Destination", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColDestination),
            new InspectorFilterFieldOption("Process", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColSourceProcess),
            new InspectorFilterFieldOption(
                "Status",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorColStatus,
                [
                    new InspectorFilterEnumOption("Blocked", () => Loc.Instance.InspectorFilterBlocked),
                    new InspectorFilterEnumOption("Allowed", () => Loc.Instance.InspectorFilterAllowed),
                ]),
            new InspectorFilterFieldOption("Port", InspectorFilterFieldKind.Numeric, () => Loc.Instance.InspectorFilterFieldPort),
        ];

        _tabFilterPresets[TelemetryPageTab.Network] =
        [
            new InspectorFilterPresetItem(
                "Blocked",
                IconKind.Ban,
                () => Loc.Instance.InspectorFilterBlocked,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Status", TelemetryFilterOperator.Equals, "Blocked")]),
            new InspectorFilterPresetItem(
                "Allowed",
                IconKind.Globe,
                () => Loc.Instance.InspectorFilterAllowed,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Status", TelemetryFilterOperator.Equals, "Allowed")]),
            new InspectorFilterPresetItem(
                "DNS",
                IconKind.Network,
                () => "DNS",
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Protocol", TelemetryFilterOperator.Equals, "DNS")]),
        ];

        // 6. API fields & presets (4 zero-overlap API categories: Memory & Injection, Crypto, Script, System)
        _tabFilterFields[TelemetryPageTab.Api] =
        [
            new InspectorFilterFieldOption(
                "Category",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorColApiCategory,
                [
                    new InspectorFilterEnumOption("Memory", () => Loc.Instance.InspectorApiCatMemoryInjection),
                    new InspectorFilterEnumOption("Crypto", () => Loc.Instance.InspectorApiCatCrypto),
                    new InspectorFilterEnumOption("Script", () => Loc.Instance.InspectorApiCatScript),
                    new InspectorFilterEnumOption("System", () => Loc.Instance.InspectorApiCatSystem),
                ]),
            new InspectorFilterFieldOption("Api", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColApiName),
            new InspectorFilterFieldOption("Process", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColSourceProcess),
            new InspectorFilterFieldOption("Pid", InspectorFilterFieldKind.Numeric, () => Loc.Instance.InspectorColPid),
            new InspectorFilterFieldOption("Arguments", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColApiArguments),
            new InspectorFilterFieldOption("Result", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColApiResult),
            new InspectorFilterFieldOption("Module", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorDetailModuleLabel),
            new InspectorFilterFieldOption("Caller", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorDetailCallerLabel),
            new InspectorFilterFieldOption(
                "CallerTier",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorDetailCallerTierLabel,
                [
                    new InspectorFilterEnumOption("0", () => Loc.Instance.InspectorApiCallerTierSystem),
                    new InspectorFilterEnumOption("1", () => Loc.Instance.InspectorApiCallerTierApp),
                    new InspectorFilterEnumOption("2", () => Loc.Instance.InspectorApiCallerTierUnbacked),
                ]),
            new InspectorFilterFieldOption(
                "Flagged",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorApiFlaggedFilter,
                [
                    new InspectorFilterEnumOption("true", () => Loc.Instance.InspectorApiFlaggedFilter),
                    new InspectorFilterEnumOption("false", () => Loc.Instance.InspectorFilterNormalTag),
                ]),
            new InspectorFilterFieldOption("Time", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColTime),
        ];

        _tabFilterPresets[TelemetryPageTab.Api] =
        [
            new InspectorFilterPresetItem(
                "FlaggedOnly",
                IconKind.AlertTriangle,
                () => Loc.Instance.InspectorApiFlaggedFilter,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Flagged", TelemetryFilterOperator.Equals, "true")]),
            new InspectorFilterPresetItem(
                "Crypto",
                IconKind.Lock,
                () => Loc.Instance.InspectorApiCatCrypto,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Category", TelemetryFilterOperator.Equals, "Crypto")]),
            new InspectorFilterPresetItem(
                "MemoryInjection",
                IconKind.Activity,
                () => Loc.Instance.InspectorApiCatMemoryInjection,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Category", TelemetryFilterOperator.Equals, "Memory")]),
            new InspectorFilterPresetItem(
                "System",
                IconKind.Shield,
                () => Loc.Instance.InspectorApiCatSystem,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("Category", TelemetryFilterOperator.Equals, "System")]),
            new InspectorFilterPresetItem(
                "UnbackedCaller",
                IconKind.AlertTriangle,
                () => Loc.Instance.InspectorApiPresetUnbackedCaller,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("CallerTier", TelemetryFilterOperator.Equals, "2")]),
        ];

        // 7. Security Signals fields & presets
        _tabFilterFields[TelemetryPageTab.SecuritySignals] =
        [
            new InspectorFilterFieldOption(
                "Severity",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorColSignalSeverity,
                [
                    new InspectorFilterEnumOption("Critical", () => Loc.Instance.InspectorSeverityCritical),
                    new InspectorFilterEnumOption("High", () => Loc.Instance.InspectorSeverityHigh),
                    new InspectorFilterEnumOption("Medium", () => Loc.Instance.InspectorSeverityMedium),
                    new InspectorFilterEnumOption("Low", () => Loc.Instance.InspectorSeverityLow),
                    new InspectorFilterEnumOption("Info", () => Loc.Instance.InspectorSeverityInfo),
                ]),
            new InspectorFilterFieldOption("SignalCode", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColSignalCode),
            new InspectorFilterFieldOption("Category", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColSignalCategory),
            new InspectorFilterFieldOption("Summary", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColSignalSummary),
            new InspectorFilterFieldOption("Process", InspectorFilterFieldKind.Text, () => Loc.Instance.InspectorColSourceProcess),
            new InspectorFilterFieldOption("Pid", InspectorFilterFieldKind.Numeric, () => Loc.Instance.InspectorColPid),
            new InspectorFilterFieldOption(
                "TrustLevel",
                InspectorFilterFieldKind.Enum,
                () => Loc.Instance.InspectorColSignalTrust,
                [
                    new InspectorFilterEnumOption("HostVerified", () => Loc.Instance.InspectorTrustHostVerified),
                    new InspectorFilterEnumOption("GuestReported", () => Loc.Instance.InspectorTrustGuestReported),
                ]),
        ];

        _tabFilterPresets[TelemetryPageTab.SecuritySignals] =
        [
            new InspectorFilterPresetItem(
                "CriticalHigh",
                IconKind.AlertTriangle,
                () => Loc.Instance.InspectorSeverityHigh,
                TelemetryFilterLogic.Or,
                [
                    new TelemetryFilterCondition("Severity", TelemetryFilterOperator.Equals, "Critical"),
                    new TelemetryFilterCondition("Severity", TelemetryFilterOperator.Equals, "High"),
                ]),
            new InspectorFilterPresetItem(
                "HostVerified",
                IconKind.Shield,
                () => Loc.Instance.InspectorTrustHostVerified,
                TelemetryFilterLogic.And,
                [new TelemetryFilterCondition("TrustLevel", TelemetryFilterOperator.Equals, "HostVerified")]),
        ];

        SyncActiveTabFilterState();
    }

    private void RefreshFilteringLocalizedText()
    {
        for (int i = 0; i < _textOperators.Count; i++)
        {
            _textOperators[i].RefreshLocalizedText();
        }

        for (int i = 0; i < _numericOperators.Count; i++)
        {
            _numericOperators[i].RefreshLocalizedText();
        }

        for (int i = 0; i < _enumOperators.Count; i++)
        {
            _enumOperators[i].RefreshLocalizedText();
        }

        foreach (IReadOnlyList<InspectorFilterFieldOption> fields in _tabFilterFields.Values)
        {
            for (int i = 0; i < fields.Count; i++)
            {
                fields[i].RefreshLocalizedText();
            }
        }

        foreach (IReadOnlyList<InspectorFilterPresetItem> presets in _tabFilterPresets.Values)
        {
            for (int i = 0; i < presets.Count; i++)
            {
                presets[i].RefreshLocalizedText();
            }
        }

        if (_columnFilterField is not null)
        {
            ColumnFilterTitle = _columnFilterField.Label;
        }

        for (int i = 0; i < ColumnFilterEnumItems.Count; i++)
        {
            ColumnFilterEnumItems[i].RefreshLocalizedText();
        }

        for (int i = 0; i < DraftFilterRules.Count; i++)
        {
            DraftFilterRules[i].RefreshLocalizedText();
        }

        SyncActiveTabFilterState();
    }

    private void ClearTabFilterStateSilent(TelemetryPageTab tab)
    {
        if (_tabFilterStates.TryGetValue(tab, out TabFilterState? state))
        {
            state.Logic = TelemetryFilterLogic.And;
            state.Conditions.Clear();
        }
    }

    private void SetTabFilterGroupSilent(TelemetryPageTab tab, TelemetryFilterGroup? filterGroup)
    {
        if (!_tabFilterStates.TryGetValue(tab, out TabFilterState? state))
        {
            return;
        }

        state.Logic = filterGroup?.Logic ?? TelemetryFilterLogic.And;
        state.Conditions.Clear();
        if (filterGroup?.Conditions is not null)
        {
            for (int i = 0; i < filterGroup.Conditions.Count; i++)
            {
                TelemetryFilterCondition cond = filterGroup.Conditions[i];
                if (!string.IsNullOrWhiteSpace(cond.Field) && !string.IsNullOrWhiteSpace(cond.Value))
                {
                    state.Conditions.Add(new TelemetryFilterCondition(
                        cond.Field.Trim(),
                        cond.Operator,
                        cond.Value.Trim()));
                }
            }
        }
    }

    private void SyncActiveTabFilterState()
    {
        ActiveTabFilterChips.Clear();
        if (ActiveTableTab is TelemetryPageTab tableTab
            && _tabFilterStates.TryGetValue(tableTab, out TabFilterState? state))
        {
            string logicLabel = state.Logic == TelemetryFilterLogic.Or
                ? Loc.Instance.InspectorFilterLogicChipOr
                : Loc.Instance.InspectorFilterLogicChipAnd;

            for (int i = 0; i < state.Conditions.Count; i++)
            {
                TelemetryFilterCondition cond = state.Conditions[i];
                string display = FormatFilterChipDisplay(tableTab, cond);
                ActiveTabFilterChips.Add(new InspectorActiveFilterChip(i, tableTab, cond, display, logicLabel));
            }

            RebuildActiveTabPresets(tableTab);
        }
        else
        {
            ActiveTabPresets.Clear();
            OnPropertyChanged(nameof(HasActiveTabPresets));
        }

        NotifyActiveTabFilterSummary();
        NotifyColumnFilterIndicators();
    }

    private void ApplyCommittedFilterChange(TelemetryPageTab tab)
    {
        if (tab == TelemetryPageTab.Api
            && _tabFilterStates.TryGetValue(TelemetryPageTab.Api, out TabFilterState? apiState)
            && apiState.Conditions.Exists(static c => string.Equals(c.Field, "Category", StringComparison.OrdinalIgnoreCase)))
        {
            SetActiveApiCategorySilent(InspectorSignalTaxonomy.CategoryAll);
        }

        ResetPageForTab(tab);
        SyncActiveTabFilterState();
        if (tab == TelemetryPageTab.SecuritySignals)
        {
            RebuildDetectionListRows();
            return;
        }

        if (!_suppressTableQuery && ActiveTableTab == tab)
        {
            _activePageQueryTask = LoadTabPageAsync(tab);
        }
    }

    private void RebuildActiveTabPresets(TelemetryPageTab tab)
    {
        ActiveTabPresets.Clear();
        if (_tabFilterPresets.TryGetValue(tab, out IReadOnlyList<InspectorFilterPresetItem>? presets))
        {
            for (int i = 0; i < presets.Count; i++)
            {
                ActiveTabPresets.Add(presets[i]);
            }
        }

        OnPropertyChanged(nameof(HasActiveTabPresets));
    }

    private IReadOnlyList<InspectorFilterOperatorOption> GetOperatorsForKind(InspectorFilterFieldKind kind)
    {
        return kind switch
        {
            InspectorFilterFieldKind.Numeric => _numericOperators,
            InspectorFilterFieldKind.Enum => _enumOperators,
            _ => _textOperators,
        };
    }

    private InspectorFilterFieldOption? FindFieldOption(TelemetryPageTab tab, string fieldKey)
    {
        if (!_tabFilterFields.TryGetValue(tab, out IReadOnlyList<InspectorFilterFieldOption>? fields))
        {
            return null;
        }

        for (int i = 0; i < fields.Count; i++)
        {
            if (string.Equals(fields[i].FieldKey, fieldKey, StringComparison.OrdinalIgnoreCase))
            {
                return fields[i];
            }
        }

        return null;
    }

    private bool IsColumnActivelyFiltered(TelemetryPageTab tab, string fieldKey)
    {
        if (!_tabFilterStates.TryGetValue(tab, out TabFilterState? state))
        {
            return false;
        }

        for (int i = 0; i < state.Conditions.Count; i++)
        {
            if (string.Equals(state.Conditions[i].Field, fieldKey, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsClosedEnumField(string fieldKey)
    {
        return !string.Equals(fieldKey, "CreationMethod", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(fieldKey, "Category", StringComparison.OrdinalIgnoreCase);
    }

    private string FormatFilterChipDisplay(TelemetryPageTab tab, TelemetryFilterCondition condition)
    {
        InspectorFilterFieldOption? field = FindFieldOption(tab, condition.Field);
        string fieldLabel = field?.Label ?? condition.Field;
        string opLabel = FormatOperatorShortLabel(condition.Operator);
        string valueLabel = condition.Value;

        if (field is { IsEnum: true })
        {
            for (int i = 0; i < field.EnumOptions.Count; i++)
            {
                if (string.Equals(field.EnumOptions[i].Value, condition.Value, StringComparison.OrdinalIgnoreCase))
                {
                    valueLabel = field.EnumOptions[i].Label;
                    break;
                }
            }
        }

        if (condition.Operator == TelemetryFilterOperator.Equals
            && string.Equals(fieldLabel, valueLabel, StringComparison.OrdinalIgnoreCase))
        {
            return valueLabel;
        }

        return $"{fieldLabel} {opLabel} {valueLabel}";
    }

    private static string FormatOperatorShortLabel(TelemetryFilterOperator op)
    {
        return op switch
        {
            TelemetryFilterOperator.Equals => Loc.Instance.InspectorFilterOpEquals,
            TelemetryFilterOperator.NotEquals => Loc.Instance.InspectorFilterOpNotEquals,
            TelemetryFilterOperator.Contains => Loc.Instance.InspectorFilterOpContains,
            TelemetryFilterOperator.NotContains => Loc.Instance.InspectorFilterOpNotContains,
            TelemetryFilterOperator.StartsWith => Loc.Instance.InspectorFilterOpStartsWith,
            TelemetryFilterOperator.GreaterThan => Loc.Instance.InspectorFilterOpGreaterThan,
            TelemetryFilterOperator.LessThan => Loc.Instance.InspectorFilterOpLessThan,
            _ => "=",
        };
    }

    private void NotifyActiveTabFilterSummary()
    {
        OnPropertyChanged(nameof(HasActiveTabFilters));
        OnPropertyChanged(nameof(ActiveTabFilterCount));
        OnPropertyChanged(nameof(ActiveTabFilterCountText));
        OnPropertyChanged(nameof(ActiveTabFilterLogic));
        OnPropertyChanged(nameof(IsActiveTabFilterLogicAnd));
        OnPropertyChanged(nameof(IsActiveTabFilterLogicOr));
        OnPropertyChanged(nameof(ActiveTabFilterLogicLabel));
    }

    private void NotifyColumnFilterIndicators()
    {
        OnPropertyChanged(nameof(IsProcColPidFiltered));
        OnPropertyChanged(nameof(IsProcColNameFiltered));
        OnPropertyChanged(nameof(IsProcColParentFiltered));
        OnPropertyChanged(nameof(IsProcColStatusFiltered));
        OnPropertyChanged(nameof(IsArtColNameFiltered));
        OnPropertyChanged(nameof(IsArtColPathFiltered));
        OnPropertyChanged(nameof(IsArtColProcessFiltered));
        OnPropertyChanged(nameof(IsArtColSizeFiltered));
        OnPropertyChanged(nameof(IsArtColExtractFiltered));
        OnPropertyChanged(nameof(IsFileColActionFiltered));
        OnPropertyChanged(nameof(IsFileColPathFiltered));
        OnPropertyChanged(nameof(IsFileColProcessFiltered));
        OnPropertyChanged(nameof(IsFileColSizeFiltered));
        OnPropertyChanged(nameof(IsRegColActionFiltered));
        OnPropertyChanged(nameof(IsRegColKeyFiltered));
        OnPropertyChanged(nameof(IsRegColProcessFiltered));
        OnPropertyChanged(nameof(IsNetColProtocolFiltered));
        OnPropertyChanged(nameof(IsNetColDestFiltered));
        OnPropertyChanged(nameof(IsNetColProcessFiltered));
        OnPropertyChanged(nameof(IsNetColStatusFiltered));
        OnPropertyChanged(nameof(IsApiColProcessFiltered));
        OnPropertyChanged(nameof(IsApiColCategoryFiltered));
        OnPropertyChanged(nameof(IsApiColApiFiltered));
        OnPropertyChanged(nameof(IsApiColArgumentsFiltered));
        OnPropertyChanged(nameof(IsApiColResultFiltered));
        OnPropertyChanged(nameof(IsSigColSeverityFiltered));
        OnPropertyChanged(nameof(IsSigColCodeFiltered));
        OnPropertyChanged(nameof(IsSigColCategoryFiltered));
        OnPropertyChanged(nameof(IsSigColSummaryFiltered));
        OnPropertyChanged(nameof(IsSigColProcessFiltered));
        OnPropertyChanged(nameof(IsSigColTrustFiltered));
    }
}
