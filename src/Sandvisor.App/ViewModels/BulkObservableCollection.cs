using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// <see cref="ObservableCollection{T}"/> subclass supporting atomic single-event
/// <see cref="ReplaceAll"/> updates so loading 500-row telemetry pages, filtering,
/// sorting, and process tree expand/collapse emit a single <c>Reset</c> instead of
/// 501 individual <c>Add</c>/<c>Clear</c> notifications into virtualized list controls.
/// </summary>
public sealed class BulkObservableCollection<T> : ObservableCollection<T>
{
    private static readonly PropertyChangedEventArgs s_countChangedArgs = new("Count");
    private static readonly PropertyChangedEventArgs s_indexerChangedArgs = new("Item[]");
    private static readonly NotifyCollectionChangedEventArgs s_resetArgs = new(NotifyCollectionChangedAction.Reset);

    public void ReplaceAll(IReadOnlyList<T> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        CheckReentrancy();

        if (Items.Count == 0 && items.Count == 0)
        {
            return;
        }

        Items.Clear();
        if (Items is List<T> list && list.Capacity < items.Count)
        {
            list.Capacity = items.Count;
        }

        for (int i = 0; i < items.Count; i++)
        {
            Items.Add(items[i]);
        }

        OnPropertyChanged(s_countChangedArgs);
        OnPropertyChanged(s_indexerChangedArgs);
        OnCollectionChanged(s_resetArgs);
    }
}
