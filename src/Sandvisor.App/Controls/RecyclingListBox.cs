using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Templates;
using Avalonia.Layout;

namespace Sandvisor.App.Controls;

/// <summary>
/// High-performance <see cref="ListBox"/> preserving each realized <see cref="ListBoxItem"/>'s
/// <see cref="DataTemplate"/> visual subtree across virtualized container recycles.
/// Standard Avalonia <see cref="ListBox"/> clears <c>Content</c> on recycle, causing
/// <c>ContentPresenter</c> to detach, destroy, and rebuild the entire row template on every
/// scrollbar thumb jump. <see cref="RecyclingListBox"/> keeps native selection and virtualization
/// intact while swapping only the row's <c>DataContext</c> when a container is reused for the
/// same item type.
/// </summary>
public sealed class RecyclingListBox : ListBox
{
    private const string ContentPresenterPartName = "PART_ContentPresenter";

    private static readonly FuncControlTemplate<RecyclingListBoxItem> s_itemTemplate = new(
        static (owner, scope) =>
        {
            var presenter = new RecyclingRowPresenter
            {
                Name = ContentPresenterPartName,
            };
            scope.Register(ContentPresenterPartName, presenter);
            presenter.Bind(
                RecyclingRowPresenter.HorizontalContentAlignmentProperty,
                owner.GetObservable(ContentControl.HorizontalContentAlignmentProperty));
            presenter.Bind(
                RecyclingRowPresenter.VerticalContentAlignmentProperty,
                owner.GetObservable(ContentControl.VerticalContentAlignmentProperty));
            presenter.Bind(
                RecyclingRowPresenter.PaddingProperty,
                owner.GetObservable(Decorator.PaddingProperty));
            return presenter;
        });

    protected override Type StyleKeyOverride => typeof(ListBox);

    protected override Control CreateContainerForItemOverride(object? item, int index, object? recycleKey)
    {
        return new RecyclingListBoxItem(this, s_itemTemplate);
    }

    protected override void PrepareContainerForItemOverride(Control container, object? item, int index)
    {
        base.PrepareContainerForItemOverride(container, item, index);

        if (container is RecyclingListBoxItem recyclingItem)
        {
            recyclingItem.ApplyRecycledItem(item, ItemTemplate);
        }
    }

    protected override void ClearContainerForItemOverride(Control element)
    {
        if (element is RecyclingListBoxItem recyclingItem)
        {
            recyclingItem.BeginRecycle();
        }

        base.ClearContainerForItemOverride(element);

        if (element is RecyclingListBoxItem recycled)
        {
            recycled.EndRecycle();
        }
    }

    internal static void ClearPooledItemContent(Control container)
    {
        if (container is RecyclingListBoxItem recyclingItem)
        {
            recyclingItem.ClearPooledContent();
        }
    }

    internal IDataTemplate? ResolveItemTemplate(object? item, IDataTemplate? explicitTemplate)
    {
        if (explicitTemplate is not null && explicitTemplate.Match(item))
        {
            return explicitTemplate;
        }

        if (DataTemplates.Count > 0)
        {
            for (int i = 0; i < DataTemplates.Count; i++)
            {
                IDataTemplate candidate = DataTemplates[i];
                if (candidate.Match(item))
                {
                    return candidate;
                }
            }
        }

        return explicitTemplate;
    }

    private sealed class RecyclingListBoxItem : ListBoxItem
    {
        private readonly RecyclingListBox _owner;
        private RecyclingRowPresenter? _presenter;
        private bool _isRecycling;

        public RecyclingListBoxItem(
            RecyclingListBox owner,
            FuncControlTemplate<RecyclingListBoxItem> template)
        {
            _owner = owner;
            Template = template;
        }

        protected override Type StyleKeyOverride => typeof(ListBoxItem);

        public void BeginRecycle()
        {
            _isRecycling = true;
        }

        public void EndRecycle()
        {
            _isRecycling = false;
            _presenter?.ClearDirectControlContent();
        }

        public void ClearPooledContent()
        {
            _presenter?.ClearContent();
        }

        public void AddOwnedLogicalChild(Control child)
        {
            if (!LogicalChildren.Contains(child))
            {
                LogicalChildren.Add(child);
            }
        }

        public void RemoveOwnedLogicalChild(Control child)
        {
            LogicalChildren.Remove(child);
        }

        public void ApplyRecycledItem(object? item, IDataTemplate? explicitTemplate)
        {
            if (_presenter is null)
            {
                return;
            }

            if (item is null)
            {
                _presenter.ClearContent();
                return;
            }

            IDataTemplate? template = _owner.ResolveItemTemplate(item, explicitTemplate);
            _presenter.SetItem(item, template);
        }

        protected override void OnApplyTemplate(TemplateAppliedEventArgs e)
        {
            base.OnApplyTemplate(e);

            // Populate presenter strictly AFTER TemplatedControl.ApplyTemplatedParent has run so
            // DataTemplate row controls keep TemplatedParent == null (preserving UI Automation peers
            // and matching stock ContentPresenter logical-tree semantics).
            _presenter = e.NameScope.Find<RecyclingRowPresenter>(ContentPresenterPartName);
            _presenter?.AttachOwner(this);

            if (!_isRecycling && Content is not null)
            {
                ApplyRecycledItem(Content, ContentTemplate ?? _owner.ItemTemplate);
            }
        }

        protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
        {
            base.OnAttachedToVisualTree(e);
            if (!_isRecycling && Content is not null)
            {
                ApplyRecycledItem(Content, ContentTemplate ?? _owner.ItemTemplate);
            }
        }

        protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
        {
            _presenter?.ClearContent();
            base.OnDetachedFromVisualTree(e);
        }
    }

    private sealed class RecyclingRowPresenter : Control
    {
        public static readonly StyledProperty<HorizontalAlignment> HorizontalContentAlignmentProperty =
            ContentControl.HorizontalContentAlignmentProperty.AddOwner<RecyclingRowPresenter>();

        public static readonly StyledProperty<VerticalAlignment> VerticalContentAlignmentProperty =
            ContentControl.VerticalContentAlignmentProperty.AddOwner<RecyclingRowPresenter>();

        public static readonly StyledProperty<Thickness> PaddingProperty =
            Decorator.PaddingProperty.AddOwner<RecyclingRowPresenter>();

        private RecyclingListBoxItem? _ownerItem;
        private Control? _child;
        private IDataTemplate? _childTemplate;
        private Type? _childItemType;
        private bool _ownsLogicalChild;

        static RecyclingRowPresenter()
        {
            AffectsMeasure<RecyclingRowPresenter>(
                HorizontalContentAlignmentProperty,
                VerticalContentAlignmentProperty,
                PaddingProperty);
        }

        public HorizontalAlignment HorizontalContentAlignment
        {
            get => GetValue(HorizontalContentAlignmentProperty);
            set => SetValue(HorizontalContentAlignmentProperty, value);
        }

        public VerticalAlignment VerticalContentAlignment
        {
            get => GetValue(VerticalContentAlignmentProperty);
            set => SetValue(VerticalContentAlignmentProperty, value);
        }

        public Thickness Padding
        {
            get => GetValue(PaddingProperty);
            set => SetValue(PaddingProperty, value);
        }

        public void AttachOwner(RecyclingListBoxItem ownerItem)
        {
            _ownerItem = ownerItem;
        }

        public void SetItem(object item, IDataTemplate? template)
        {
            if (item is Control directControl)
            {
                // ContentControl already attaches direct Control content to RecyclingListBoxItem.LogicalChildren.
                ReplaceChild(directControl, template: null, itemType: null, addToLogicalTree: false);
                return;
            }

            Type itemType = item.GetType();
            if (_child is not null
                && ReferenceEquals(_childTemplate, template)
                && _childItemType == itemType)
            {
                // Fast path: keep the entire visual subtree attached and swap only DataContext.
                if (!ReferenceEquals(_child.DataContext, item))
                {
                    _child.DataContext = item;
                }

                return;
            }

            Control? built = template?.Build(item);
            if (built is not null)
            {
                built.DataContext = item;
                ReplaceChild(built, template, itemType, addToLogicalTree: true);
                return;
            }

            var fallback = new TextBlock { Text = item.ToString() ?? string.Empty };
            ReplaceChild(fallback, template: null, itemType: null, addToLogicalTree: true);
        }

        public void ClearDirectControlContent()
        {
            if (_child is not null && !_ownsLogicalChild)
            {
                ReplaceChild(null, template: null, itemType: null, addToLogicalTree: false);
            }
        }

        public void ClearContent()
        {
            if (_child is not null)
            {
                if (_ownsLogicalChild)
                {
                    _child.DataContext = null;
                }
                else
                {
                    ReplaceChild(null, template: null, itemType: null, addToLogicalTree: false);
                }
            }
        }

        protected override Size MeasureOverride(Size availableSize)
        {
            if (_child is null)
            {
                return default;
            }

            Thickness padding = Padding;
            Size inner = availableSize.Deflate(padding);
            _child.Measure(inner);
            return _child.DesiredSize.Inflate(padding);
        }

        protected override Size ArrangeOverride(Size finalSize)
        {
            if (_child is not null)
            {
                Thickness padding = Padding;
                Rect rect = new Rect(finalSize).Deflate(padding);
                _child.Arrange(rect);
            }

            return finalSize;
        }

        private void ReplaceChild(Control? next, IDataTemplate? template, Type? itemType, bool addToLogicalTree)
        {
            if (ReferenceEquals(_child, next))
            {
                _childTemplate = template;
                _childItemType = itemType;
                return;
            }

            if (_child is not null)
            {
                VisualChildren.Remove(_child);
                if (_ownsLogicalChild)
                {
                    _child.DataContext = null;
                    _ownerItem?.RemoveOwnedLogicalChild(_child);
                }
            }

            _child = next;
            _childTemplate = template;
            _childItemType = itemType;
            _ownsLogicalChild = false;

            if (next is not null)
            {
                if (addToLogicalTree && _ownerItem is not null && next.Parent is null)
                {
                    _ownerItem.AddOwnedLogicalChild(next);
                    _ownsLogicalChild = true;
                }

                VisualChildren.Add(next);
            }

            InvalidateMeasure();
        }
    }
}
