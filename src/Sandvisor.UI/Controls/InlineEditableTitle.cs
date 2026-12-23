using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Metadata;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;

namespace Sandvisor.UI.Controls;

public sealed class InlineRenameRequestedEventArgs(string newText) : EventArgs
{
    public string NewText { get; } = newText;

    /// <summary>
    /// Optional asynchronous handler returning <c>true</c> when the rename succeeded
    /// or <c>false</c> when it failed or was canceled.
    /// </summary>
    public Task<bool>? CommitTask { get; set; }
}

/// <summary>
/// Inline click-to-edit title control implementing the guided-frame hover + external confirm
/// pattern: silent plain text at rest, instant hairline frame + trailing edit cue on hover,
/// focused input box + external right-aligned confirm checkmark button in edit mode (Enter or
/// checkmark commits; Escape or focus loss cancels cleanly with zero layout shift).
/// </summary>
[PseudoClasses(":editable", ":display-hover", ":editing", ":dirty", ":saving", ":error")]
[TemplatePart("PART_DisplayChrome", typeof(Border))]
[TemplatePart("PART_DisplayText", typeof(TextBlock))]
[TemplatePart("PART_InputChrome", typeof(Border))]
[TemplatePart("PART_Editor", typeof(TextBox))]
[TemplatePart("PART_ConfirmButton", typeof(Button))]
public sealed class InlineEditableTitle : TemplatedControl
{
    public const int DefaultMaxLength = 120;

    public static readonly StyledProperty<string> TextProperty =
        AvaloniaProperty.Register<InlineEditableTitle, string>(nameof(Text), string.Empty);

    public static readonly StyledProperty<object?> EntityKeyProperty =
        AvaloniaProperty.Register<InlineEditableTitle, object?>(nameof(EntityKey));

    public static readonly StyledProperty<bool> IsEditableProperty =
        AvaloniaProperty.Register<InlineEditableTitle, bool>(nameof(IsEditable), true);

    public static readonly StyledProperty<bool> IsEditingProperty =
        AvaloniaProperty.Register<InlineEditableTitle, bool>(nameof(IsEditing), false);

    public static readonly StyledProperty<bool> IsSavingProperty =
        AvaloniaProperty.Register<InlineEditableTitle, bool>(nameof(IsSaving), false);

    public static readonly StyledProperty<int> MaxLengthProperty =
        AvaloniaProperty.Register<InlineEditableTitle, int>(nameof(MaxLength), DefaultMaxLength);

    public static readonly StyledProperty<double> TextOpacityProperty =
        AvaloniaProperty.Register<InlineEditableTitle, double>(nameof(TextOpacity), 1.0);

    public static readonly StyledProperty<TextTrimming> TextTrimmingProperty =
        AvaloniaProperty.Register<InlineEditableTitle, TextTrimming>(
            nameof(TextTrimming),
            TextTrimming.CharacterEllipsis);

    public static readonly StyledProperty<string?> HoverTooltipProperty =
        AvaloniaProperty.Register<InlineEditableTitle, string?>(nameof(HoverTooltip));

    public static readonly StyledProperty<string?> ConfirmTooltipProperty =
        AvaloniaProperty.Register<InlineEditableTitle, string?>(nameof(ConfirmTooltip));

    public static readonly StyledProperty<string?> EmptyErrorMessageProperty =
        AvaloniaProperty.Register<InlineEditableTitle, string?>(nameof(EmptyErrorMessage));

    private Border? _displayChrome;
    private TextBlock? _displayText;
    private Border? _inputChrome;
    private TextBox? _editor;
    private Button? _confirmButton;

    private string _originalText = string.Empty;
    private bool _isDisplayHovered;
    private bool _hasError;
    private bool _suppressBlurCancel;
    private int _editGeneration;

    public event EventHandler<InlineRenameRequestedEventArgs>? RenameRequested;

    static InlineEditableTitle()
    {
        EntityKeyProperty.Changed.AddClassHandler<InlineEditableTitle>(
            static (control, args) =>
            {
                if (!Equals(args.OldValue, args.NewValue))
                {
                    control.ResetForEntitySwitch();
                }
            });

        IsEditableProperty.Changed.AddClassHandler<InlineEditableTitle>(
            static (control, _) =>
            {
                if (!control.IsEditable)
                {
                    control._isDisplayHovered = false;
                    if (control.IsEditing && !control.IsSaving)
                    {
                        control.CancelEdit();
                    }
                }

                control.UpdatePseudoClasses();
                control.UpdateDisplayTooltip();
            });

        IsEditingProperty.Changed.AddClassHandler<InlineEditableTitle>(
            static (control, _) => control.UpdatePseudoClasses());

        IsSavingProperty.Changed.AddClassHandler<InlineEditableTitle>(
            static (control, _) => control.UpdatePseudoClasses());

        TextProperty.Changed.AddClassHandler<InlineEditableTitle>(
            static (control, _) => control.UpdateDisplayTooltip());

        HoverTooltipProperty.Changed.AddClassHandler<InlineEditableTitle>(
            static (control, _) => control.UpdateDisplayTooltip());
    }

    public InlineEditableTitle()
    {
        UpdatePseudoClasses();
    }

    public string Text
    {
        get => GetValue(TextProperty);
        set => SetValue(TextProperty, value);
    }

    public object? EntityKey
    {
        get => GetValue(EntityKeyProperty);
        set => SetValue(EntityKeyProperty, value);
    }

    public bool IsEditable
    {
        get => GetValue(IsEditableProperty);
        set => SetValue(IsEditableProperty, value);
    }

    public bool IsEditing
    {
        get => GetValue(IsEditingProperty);
        set => SetValue(IsEditingProperty, value);
    }

    public bool IsSaving
    {
        get => GetValue(IsSavingProperty);
        set => SetValue(IsSavingProperty, value);
    }

    public int MaxLength
    {
        get => GetValue(MaxLengthProperty);
        set => SetValue(MaxLengthProperty, value);
    }

    public double TextOpacity
    {
        get => GetValue(TextOpacityProperty);
        set => SetValue(TextOpacityProperty, value);
    }

    public TextTrimming TextTrimming
    {
        get => GetValue(TextTrimmingProperty);
        set => SetValue(TextTrimmingProperty, value);
    }

    public string? HoverTooltip
    {
        get => GetValue(HoverTooltipProperty);
        set => SetValue(HoverTooltipProperty, value);
    }

    public string? ConfirmTooltip
    {
        get => GetValue(ConfirmTooltipProperty);
        set => SetValue(ConfirmTooltipProperty, value);
    }

    public string? EmptyErrorMessage
    {
        get => GetValue(EmptyErrorMessageProperty);
        set => SetValue(EmptyErrorMessageProperty, value);
    }

    public string EditorText
    {
        get => _editor?.Text ?? string.Empty;
        set
        {
            if (_editor is not null)
            {
                _editor.Text = value;
            }
        }
    }

    public TextBlock? DisplayTextBlock => _displayText;

    public bool BeginEdit()
    {
        if (!IsEditable || IsEditing || IsSaving)
        {
            return false;
        }

        _editGeneration++;
        int generation = _editGeneration;
        _originalText = Text ?? string.Empty;
        _isDisplayHovered = false;
        _hasError = false;
        _suppressBlurCancel = false;

        if (_editor is not null)
        {
            _editor.Text = _originalText;
            _editor.IsEnabled = true;
        }

        IsEditing = true;
        UpdateDirtyAndErrorState();
        UpdateInputErrorTooltip();

        if (_editor is not null)
        {
            _editor.Focus();
            _editor.SelectAll();

            Dispatcher.UIThread.Post(
                () =>
                {
                    if (generation == _editGeneration && IsEditing && !IsSaving && _editor is not null)
                    {
                        _editor.Focus();
                        if (string.Equals(_editor.Text, _originalText, StringComparison.Ordinal))
                        {
                            _editor.SelectAll();
                        }
                    }
                },
                DispatcherPriority.Input);
        }

        return true;
    }

    public void CancelEdit()
    {
        if (!IsEditing || IsSaving)
        {
            return;
        }

        _editGeneration++;
        _hasError = false;
        _suppressBlurCancel = false;
        _isDisplayHovered = false;

        if (_editor is not null)
        {
            _editor.Text = _originalText;
            _editor.IsEnabled = true;
        }

        IsEditing = false;
        UpdateDirtyAndErrorState();
        UpdateInputErrorTooltip();
    }

    public async Task<bool> CommitEditAsync()
    {
        if (!IsEditing || IsSaving)
        {
            return false;
        }

        string raw = _editor?.Text ?? string.Empty;
        if (!TryNormalizeName(raw, MaxLength, out string normalized))
        {
            _hasError = true;
            UpdatePseudoClasses();
            UpdateInputErrorTooltip();
            _editor?.Focus();
            return false;
        }

        if (string.Equals(normalized, _originalText, StringComparison.Ordinal))
        {
            CancelEdit();
            return true;
        }

        _hasError = false;
        UpdateInputErrorTooltip();

        EventHandler<InlineRenameRequestedEventArgs>? handler = RenameRequested;
        if (handler is null)
        {
            Text = normalized;
            _originalText = normalized;
            IsEditing = false;
            UpdateDirtyAndErrorState();
            return true;
        }

        int generation = _editGeneration;
        var args = new InlineRenameRequestedEventArgs(normalized);
        IsSaving = true;
        if (_editor is not null)
        {
            _editor.IsEnabled = false;
        }

        try
        {
            handler.Invoke(this, args);
            bool committed = args.CommitTask is null
                || await args.CommitTask;

            if (generation != _editGeneration)
            {
                return committed;
            }

            if (committed)
            {
                _originalText = normalized;
            }
            else if (_editor is not null)
            {
                _editor.Text = _originalText;
            }

            return committed;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (generation == _editGeneration && _editor is not null)
            {
                _editor.Text = _originalText;
            }

            return false;
        }
        finally
        {
            if (generation == _editGeneration)
            {
                IsSaving = false;
                _suppressBlurCancel = false;
                _isDisplayHovered = false;
                if (_editor is not null)
                {
                    _editor.IsEnabled = true;
                }

                IsEditing = false;
                UpdateDirtyAndErrorState();
                UpdateInputErrorTooltip();
            }
        }
    }

    protected override void OnApplyTemplate(TemplateAppliedEventArgs e)
    {
        base.OnApplyTemplate(e);

        DetachTemplateHandlers();

        _displayChrome = e.NameScope.Find<Border>("PART_DisplayChrome");
        _displayText = e.NameScope.Find<TextBlock>("PART_DisplayText");
        _inputChrome = e.NameScope.Find<Border>("PART_InputChrome");
        _editor = e.NameScope.Find<TextBox>("PART_Editor");
        _confirmButton = e.NameScope.Find<Button>("PART_ConfirmButton");

        if (_displayChrome is not null)
        {
            _displayChrome.PointerEntered += OnDisplayPointerEntered;
            _displayChrome.PointerExited += OnDisplayPointerExited;
            _displayChrome.PointerPressed += OnDisplayPointerPressed;
        }

        if (_editor is not null)
        {
            _editor.TextChanged += OnEditorTextChanged;
            _editor.KeyDown += OnEditorKeyDown;
            _editor.LostFocus += OnEditorLostFocus;
        }

        if (_confirmButton is not null)
        {
            _confirmButton.AddHandler(PointerPressedEvent, OnConfirmPointerPressed, RoutingStrategies.Tunnel);
            _confirmButton.AddHandler(PointerReleasedEvent, OnConfirmPointerReleased, RoutingStrategies.Tunnel, handledEventsToo: true);
            _confirmButton.PointerCaptureLost += OnConfirmPointerCaptureLost;
            _confirmButton.Click += OnConfirmClick;
        }

        UpdatePseudoClasses();
        UpdateDisplayTooltip();
        UpdateInputErrorTooltip();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        _isDisplayHovered = false;
        if (IsEditing && !IsSaving)
        {
            CancelEdit();
        }
        else
        {
            UpdatePseudoClasses();
        }
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);

        if (!e.Handled && !IsEditing && IsEditable && (e.Key == Key.Enter || e.Key == Key.F2))
        {
            e.Handled = BeginEdit();
        }
    }

    private void DetachTemplateHandlers()
    {
        if (_displayChrome is not null)
        {
            _displayChrome.PointerEntered -= OnDisplayPointerEntered;
            _displayChrome.PointerExited -= OnDisplayPointerExited;
            _displayChrome.PointerPressed -= OnDisplayPointerPressed;
        }

        if (_editor is not null)
        {
            _editor.TextChanged -= OnEditorTextChanged;
            _editor.KeyDown -= OnEditorKeyDown;
            _editor.LostFocus -= OnEditorLostFocus;
        }

        if (_confirmButton is not null)
        {
            _confirmButton.RemoveHandler(PointerPressedEvent, OnConfirmPointerPressed);
            _confirmButton.RemoveHandler(PointerReleasedEvent, OnConfirmPointerReleased);
            _confirmButton.PointerCaptureLost -= OnConfirmPointerCaptureLost;
            _confirmButton.Click -= OnConfirmClick;
        }
    }

    private void ResetForEntitySwitch()
    {
        if (!IsEditing && !IsSaving && !_isDisplayHovered && !_hasError && !_suppressBlurCancel)
        {
            return;
        }

        _editGeneration++;
        _hasError = false;
        _suppressBlurCancel = false;
        _isDisplayHovered = false;
        _originalText = Text ?? string.Empty;

        if (_editor is not null)
        {
            _editor.Text = _originalText;
            _editor.IsEnabled = true;
        }

        IsSaving = false;
        IsEditing = false;
        UpdateDirtyAndErrorState();
        UpdateInputErrorTooltip();
    }

    private void OnDisplayPointerEntered(object? sender, PointerEventArgs e)
    {
        if (!IsEditable || IsEditing)
        {
            return;
        }

        _isDisplayHovered = true;
        UpdatePseudoClasses();
    }

    private void OnDisplayPointerExited(object? sender, PointerEventArgs e)
    {
        if (_isDisplayHovered)
        {
            _isDisplayHovered = false;
            UpdatePseudoClasses();
        }
    }

    private void OnDisplayPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!IsEditable || IsEditing || IsSaving)
        {
            return;
        }

        if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            e.Handled = true;
            _ = BeginEdit();
        }
    }

    private void OnEditorTextChanged(object? sender, TextChangedEventArgs e)
    {
        if (!IsEditing)
        {
            return;
        }

        if (_hasError && TryNormalizeName(_editor?.Text, MaxLength, out _))
        {
            _hasError = false;
            UpdateInputErrorTooltip();
        }

        UpdateDirtyAndErrorState();
    }

    private void OnEditorKeyDown(object? sender, KeyEventArgs e)
    {
        if (!IsEditing)
        {
            return;
        }

        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            _ = CommitEditAsync();
        }
        else if (e.Key == Key.Escape)
        {
            e.Handled = true;
            CancelEdit();
        }
    }

    private void OnEditorLostFocus(object? sender, RoutedEventArgs e)
    {
        if (!IsEditing || IsSaving || _suppressBlurCancel)
        {
            return;
        }

        CancelEdit();
    }

    private void OnConfirmPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            _suppressBlurCancel = true;
        }
    }

    private void OnConfirmPointerReleased(object? sender, PointerReleasedEventArgs e)
    {
        ReleaseConfirmBlurSuppression();
    }

    private void OnConfirmPointerCaptureLost(object? sender, PointerCaptureLostEventArgs e)
    {
        ReleaseConfirmBlurSuppression();
    }

    private void ReleaseConfirmBlurSuppression()
    {
        if (!_suppressBlurCancel)
        {
            return;
        }

        int generation = _editGeneration;
        Dispatcher.UIThread.Post(
            () =>
            {
                if (generation != _editGeneration)
                {
                    return;
                }

                _suppressBlurCancel = false;
                if (IsEditing && !IsSaving && _editor is not null && !_editor.IsFocused)
                {
                    _editor.Focus();
                }
            },
            DispatcherPriority.Input);
    }

    private void OnConfirmClick(object? sender, RoutedEventArgs e)
    {
        e.Handled = true;
        _suppressBlurCancel = false;
        _ = CommitEditAsync();
    }

    private void UpdateDirtyAndErrorState()
    {
        bool isDirty = IsEditing
            && TryNormalizeName(_editor?.Text, MaxLength, out string normalized)
            && !string.Equals(normalized, _originalText, StringComparison.Ordinal);

        PseudoClasses.Set(":dirty", isDirty);
        UpdatePseudoClasses();
    }

    private void UpdatePseudoClasses()
    {
        bool editable = IsEditable;
        bool editing = IsEditing;
        PseudoClasses.Set(":editable", editable);
        PseudoClasses.Set(":display-hover", editable && !editing && _isDisplayHovered);
        PseudoClasses.Set(":editing", editing);
        PseudoClasses.Set(":saving", IsSaving);
        PseudoClasses.Set(":error", editing && _hasError);
    }

    private void UpdateDisplayTooltip()
    {
        if (_displayChrome is null)
        {
            return;
        }

        string? tip = IsEditable
            ? (!string.IsNullOrWhiteSpace(HoverTooltip) ? HoverTooltip : Text)
            : Text;
        ToolTip.SetTip(_displayChrome, string.IsNullOrWhiteSpace(tip) ? null : tip);
    }

    private void UpdateInputErrorTooltip()
    {
        if (_inputChrome is null)
        {
            return;
        }

        string? tip = _hasError && !string.IsNullOrWhiteSpace(EmptyErrorMessage)
            ? EmptyErrorMessage
            : null;
        ToolTip.SetTip(_inputChrome, tip);
    }

    private static bool TryNormalizeName(string? raw, int maxLength, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalized = string.Empty;
            return false;
        }

        string trimmed = raw.Trim();
        int limit = maxLength > 0 ? maxLength : DefaultMaxLength;
        if (trimmed.Length == 0 || trimmed.Length > limit)
        {
            normalized = string.Empty;
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            if (char.IsControl(trimmed[i]))
            {
                normalized = string.Empty;
                return false;
            }
        }

        normalized = trimmed;
        return true;
    }
}
