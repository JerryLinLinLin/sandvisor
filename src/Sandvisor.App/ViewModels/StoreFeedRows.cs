namespace Sandvisor.App.ViewModels;

/// <summary>
/// Base type for heterogeneous rows rendered inside the virtualized Software Store <c>ListBox</c>.
/// </summary>
public abstract class StoreFeedRow;

public sealed class StoreAppPairRow : StoreFeedRow
{
    public StoreAppPairRow(
        StoreAppCardViewModel left,
        StoreAppCardViewModel? right,
        bool isSingleColumn)
    {
        Left = left;
        Right = right;
        IsSingleColumn = isSingleColumn;
    }

    public StoreAppCardViewModel Left { get; }

    public StoreAppCardViewModel? Right { get; }

    public bool IsSingleColumn { get; }

    public bool IsTwoColumn => !IsSingleColumn;

    public bool HasRight => Right is not null && !IsSingleColumn;
}

public sealed class StoreDirectWingetRow : StoreFeedRow
{
    public StoreDirectWingetRow(TemplateSoftwareModalViewModel owner)
    {
        Owner = owner;
    }

    public TemplateSoftwareModalViewModel Owner { get; }
}

public sealed class StoreCommunityHeaderRow : StoreFeedRow
{
    public StoreCommunityHeaderRow(TemplateSoftwareModalViewModel owner)
    {
        Owner = owner;
    }

    public TemplateSoftwareModalViewModel Owner { get; }
}

public sealed class StoreCommunityPackageRow : StoreFeedRow
{
    public StoreCommunityPackageRow(CommunityPackageItemViewModel package)
    {
        Package = package;
    }

    public CommunityPackageItemViewModel Package { get; }
}

public sealed class StoreDockSpacerRow : StoreFeedRow;
