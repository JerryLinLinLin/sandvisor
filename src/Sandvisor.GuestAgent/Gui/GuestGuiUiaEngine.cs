using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using Sandvisor.Core.Models;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Com;
using Windows.Win32.System.Variant;
using Windows.Win32.UI.Accessibility;

namespace Sandvisor.GuestAgent.Gui;

internal sealed record UiaSnapshotResult(
    string SnapshotId,
    IReadOnlyList<GuiElementNode> Elements,
    int ElementCount,
    bool Truncated,
    string? TruncateReason,
    IReadOnlyList<string> Warnings);

internal sealed record UiaActionOutcome(
    bool Success,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    string? UsedMethod = null,
    GuiPoint? ResolvedPoint = null,
    long RootHwnd = 0,
    bool FallbackToInput = false,
    bool NeedClearBeforeInput = false);

internal sealed record UiaWaitProbeResult(
    bool Matched,
    GuiWindowInfo? MatchedWindow = null,
    GuiElementNode? MatchedElement = null);

/// <summary>
/// Dedicated STA-threaded Windows UI Automation engine built on CsWin32 unmanaged COM vtables
/// (Native AOT safe with BuiltInComInteropSupport=false). Uses IUIAutomationTreeWalker +
/// IUIAutomationCacheRequest with strict node, depth, and wall-clock budgets.
/// </summary>
internal sealed unsafe class GuestGuiUiaEngine : IDisposable
{
    private const int DefaultMaxDepth = 6;
    private const int MinMaxDepth = 1;
    private const int MaxAllowedDepth = 16;
    private const int DefaultMaxNodes = 200;
    private const int MinMaxNodes = 1;
    private const int MaxAllowedNodes = 1000;
    private const int MaxNameLength = 256;
    private const int MaxValueLength = 512;
    private const int SnapshotRingCapacity = 4;
    private const int SnapshotTimeBudgetMs = 4000;
    private const int WaitProbeTimeBudgetMs = 2000;
    private const int WaitProbeMaxDepth = 8;
    private const int WaitProbeMaxNodes = 300;
    private const uint UiaConnectionTimeoutMs = 2000u;
    private const uint UiaTransactionTimeoutMs = 5000u;
    private const int RpcEChangedMode = unchecked((int)0x80010106);

    private sealed class CachedElementEntry
    {
        public required string Ref { get; init; }
        public required IUIAutomationElement* Element { get; init; }
        public required int[] RuntimeId { get; init; }
        public required UIA_CONTROLTYPE_ID ControlTypeId { get; init; }
        public required long RootHwnd { get; init; }
        public required long ElementHwnd { get; init; }
        public required GuiRect LastRect { get; init; }
        public required string? Name { get; init; }
    }

    private sealed class SnapshotSlot
    {
        public required string SnapshotId { get; init; }
        public required Dictionary<string, CachedElementEntry> Entries { get; init; }
    }

    private readonly BlockingCollection<Action> _staQueue = new();
    private readonly Thread _staThread;
    private readonly ManualResetEventSlim _readyEvent = new(initialState: false);
    private readonly LinkedList<SnapshotSlot> _snapshotRing = new();

    private Exception? _initException;
    private IUIAutomation2* _uia2;
    private IUIAutomationTreeWalker* _controlWalker;
    private IUIAutomationCacheRequest* _cacheRequest;
    private long _snapshotCounter;
    private int _disposed;

    public GuestGuiUiaEngine()
    {
        _staThread = new Thread(StaThreadLoop)
        {
            IsBackground = true,
            Name = "GuestGuiUiaSta",
        };
        _staThread.SetApartmentState(ApartmentState.STA);
        _staThread.Start();
        _readyEvent.Wait();

        if (_initException is not null)
        {
            Dispose();
            throw new InvalidOperationException(
                $"Failed to initialize Windows UI Automation engine: {_initException.Message}",
                _initException);
        }
    }

    public UiaSnapshotResult TakeSnapshot(
        long? targetHwnd,
        int? maxDepth,
        int? maxNodes,
        CancellationToken cancellationToken = default)
    {
        return InvokeOnSta(() => TakeSnapshotOnSta(targetHwnd, maxDepth, maxNodes), cancellationToken);
    }

    public UiaActionOutcome ExecuteElementClick(
        string? snapshotId,
        string elementRef,
        string button,
        bool doubleClick,
        string method,
        CancellationToken cancellationToken = default)
    {
        return InvokeOnSta(
            () => ExecuteElementClickOnSta(snapshotId, elementRef, button, doubleClick, method),
            cancellationToken);
    }

    public UiaActionOutcome ExecuteElementType(
        string? snapshotId,
        string elementRef,
        string text,
        bool clear,
        string method,
        bool needFocus = false,
        CancellationToken cancellationToken = default)
    {
        return InvokeOnSta(
            () => ExecuteElementTypeOnSta(snapshotId, elementRef, text, clear, method, needFocus),
            cancellationToken);
    }

    public UiaActionOutcome ExecuteElementScroll(
        string? snapshotId,
        string elementRef,
        int delta,
        bool horizontal,
        string method,
        CancellationToken cancellationToken = default)
    {
        return InvokeOnSta(
            () => ExecuteElementScrollOnSta(snapshotId, elementRef, delta, horizontal, method),
            cancellationToken);
    }

    public UiaWaitProbeResult ProbeWait(GuiCommandRequest request, CancellationToken cancellationToken = default)
    {
        return InvokeOnSta(() => ProbeWaitOnSta(request), cancellationToken);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            _staQueue.CompleteAdding();
        }
        catch (ObjectDisposedException)
        {
        }

        bool joined = true;
        if (_staThread.IsAlive && Thread.CurrentThread != _staThread)
        {
            joined = _staThread.Join(TimeSpan.FromSeconds(6));
        }

        _readyEvent.Dispose();
        if (joined)
        {
            _staQueue.Dispose();
        }
    }

    private T InvokeOnSta<T>(Func<T> work, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        if (Thread.CurrentThread == _staThread)
        {
            return work();
        }

        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            _staQueue.Add(() =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    tcs.TrySetCanceled(cancellationToken);
                    return;
                }

                try
                {
                    tcs.TrySetResult(work());
                }
                catch (Exception ex)
                {
                    tcs.TrySetException(ex);
                }
            }, cancellationToken);
        }
        catch (InvalidOperationException ex)
        {
            throw new ObjectDisposedException(nameof(GuestGuiUiaEngine), ex);
        }

        return tcs.Task.WaitAsync(cancellationToken).GetAwaiter().GetResult();
    }

    private void StaThreadLoop()
    {
        bool comInitialized = false;
        try
        {
            HRESULT hr = PInvoke.CoInitializeEx(null, COINIT.COINIT_APARTMENTTHREADED);
            if (hr.Succeeded)
            {
                comInitialized = true;
            }
            else if (hr.Value != RpcEChangedMode)
            {
                Marshal.ThrowExceptionForHR(hr.Value);
            }

            Guid clsid = typeof(CUIAutomation8).GUID;
            Guid iid = IUIAutomation2.IID_Guid;
            void* pUia = null;
            hr = PInvoke.CoCreateInstance(&clsid, null, CLSCTX.CLSCTX_INPROC_SERVER, &iid, &pUia);
            if (hr.Failed || pUia is null)
            {
                Marshal.ThrowExceptionForHR(hr.Failed ? hr.Value : unchecked((int)0x80004005));
            }

            _uia2 = (IUIAutomation2*)pUia;
            try
            {
                _uia2->ConnectionTimeout = UiaConnectionTimeoutMs;
                _uia2->TransactionTimeout = UiaTransactionTimeoutMs;
            }
            catch (COMException)
            {
            }

            _controlWalker = _uia2->ControlViewWalker;
            if (_controlWalker is null)
            {
                throw new InvalidOperationException("IUIAutomation2.ControlViewWalker returned null.");
            }

            _cacheRequest = CreateStandardCacheRequest(_uia2);
        }
        catch (Exception ex)
        {
            _initException = ex;
            ReleaseStaComResources();
            if (comInitialized)
            {
                PInvoke.CoUninitialize();
            }

            _readyEvent.Set();
            return;
        }

        _readyEvent.Set();

        try
        {
            foreach (Action workItem in _staQueue.GetConsumingEnumerable())
            {
                workItem();
            }
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            ReleaseAllSnapshotsOnSta();
            ReleaseStaComResources();
            if (comInitialized)
            {
                PInvoke.CoUninitialize();
            }
        }
    }

    private void ReleaseStaComResources()
    {
        if (_cacheRequest is not null)
        {
            _cacheRequest->Release();
            _cacheRequest = null;
        }

        if (_controlWalker is not null)
        {
            _controlWalker->Release();
            _controlWalker = null;
        }

        if (_uia2 is not null)
        {
            _uia2->Release();
            _uia2 = null;
        }
    }

    private void ReleaseAllSnapshotsOnSta()
    {
        foreach (SnapshotSlot slot in _snapshotRing)
        {
            ReleaseSnapshotSlot(slot);
        }

        _snapshotRing.Clear();
    }

    private static void ReleaseSnapshotSlot(SnapshotSlot slot)
    {
        foreach (CachedElementEntry entry in slot.Entries.Values)
        {
            if (entry.Element is not null)
            {
                entry.Element->Release();
            }
        }

        slot.Entries.Clear();
    }

    private static IUIAutomationCacheRequest* CreateStandardCacheRequest(IUIAutomation2* uia)
    {
        IUIAutomationCacheRequest* req = uia->CreateCacheRequest();
        if (req is null)
        {
            throw new InvalidOperationException("IUIAutomation2.CreateCacheRequest returned null.");
        }

        try
        {
            req->TreeScope = TreeScope.TreeScope_Element;
            req->AddProperty(UIA_PROPERTY_ID.UIA_NamePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_AutomationIdPropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_ClassNamePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_ControlTypePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_BoundingRectanglePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_IsEnabledPropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_IsKeyboardFocusablePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_NativeWindowHandlePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_IsOffscreenPropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_IsPasswordPropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_RuntimeIdPropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_ValueValuePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_ToggleToggleStatePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_SelectionItemIsSelectedPropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_ExpandCollapseExpandCollapseStatePropertyId);

            req->AddPattern(UIA_PATTERN_ID.UIA_InvokePatternId);
            req->AddPattern(UIA_PATTERN_ID.UIA_ValuePatternId);
            req->AddPattern(UIA_PATTERN_ID.UIA_TogglePatternId);
            req->AddPattern(UIA_PATTERN_ID.UIA_SelectionItemPatternId);
            req->AddPattern(UIA_PATTERN_ID.UIA_ExpandCollapsePatternId);
            req->AddPattern(UIA_PATTERN_ID.UIA_ScrollPatternId);
            req->AddPattern(UIA_PATTERN_ID.UIA_WindowPatternId);
            return req;
        }
        catch
        {
            req->Release();
            throw;
        }
    }

    private UiaSnapshotResult TakeSnapshotOnSta(long? targetHwnd, int? requestedMaxDepth, int? requestedMaxNodes)
    {
        int maxDepth = Math.Clamp(requestedMaxDepth ?? DefaultMaxDepth, MinMaxDepth, MaxAllowedDepth);
        int maxNodes = Math.Clamp(requestedMaxNodes ?? DefaultMaxNodes, MinMaxNodes, MaxAllowedNodes);
        var warnings = new List<string>();
        var rootHwnds = new List<nint>();

        if (targetHwnd is long explicitRaw && explicitRaw != 0)
        {
            nint hwnd = (nint)explicitRaw;
            if (!GuestGuiWindowManager.IsValidWindow(hwnd))
            {
                throw new InvalidOperationException($"Window handle 0x{explicitRaw:X} is no longer valid.");
            }

            rootHwnds.Add(hwnd);
            IReadOnlyList<GuiWindowInfo> popups = GuestGuiWindowManager.FindOwnedAndSamePidPopups(hwnd);
            for (int i = 0; i < popups.Count; i++)
            {
                nint popupHwnd = (nint)popups[i].Hwnd;
                if (!rootHwnds.Contains(popupHwnd))
                {
                    rootHwnds.Add(popupHwnd);
                }
            }
        }
        else
        {
            GuiWindowInfo? fg = GuestGuiWindowManager.GetForegroundWindowInfo();
            if (fg is not null && fg.Hwnd != 0 && GuestGuiWindowManager.IsValidWindow((nint)fg.Hwnd))
            {
                nint fgHwnd = (nint)fg.Hwnd;
                rootHwnds.Add(fgHwnd);
                IReadOnlyList<GuiWindowInfo> popups = GuestGuiWindowManager.FindOwnedAndSamePidPopups(fgHwnd);
                for (int i = 0; i < popups.Count; i++)
                {
                    nint popupHwnd = (nint)popups[i].Hwnd;
                    if (!rootHwnds.Contains(popupHwnd))
                    {
                        rootHwnds.Add(popupHwnd);
                    }
                }
            }
            else
            {
                IReadOnlyList<GuiWindowInfo> visible = GuestGuiWindowManager.EnumerateWindows(includeAll: false);
                for (int i = 0; i < visible.Count && rootHwnds.Count < 8; i++)
                {
                    if (!visible[i].Minimized)
                    {
                        rootHwnds.Add((nint)visible[i].Hwnd);
                    }
                }
            }
        }

        long snapshotNum = Interlocked.Increment(ref _snapshotCounter);
        string snapshotId = string.Create(CultureInfo.InvariantCulture, $"snap-{snapshotNum}");
        var entries = new Dictionary<string, CachedElementEntry>(StringComparer.OrdinalIgnoreCase);
        var roots = new List<GuiElementNode>(rootHwnds.Count);
        var sw = Stopwatch.StartNew();
        int nodeCount = 0;
        bool truncated = false;
        string? truncateReason = null;

        try
        {
            for (int i = 0; i < rootHwnds.Count; i++)
            {
                if (sw.ElapsedMilliseconds >= SnapshotTimeBudgetMs)
                {
                    truncated = true;
                    truncateReason ??= "time-budget";
                    break;
                }

                if (nodeCount >= maxNodes)
                {
                    truncated = true;
                    truncateReason ??= "max-nodes";
                    break;
                }

                nint hwnd = rootHwnds[i];
                if (GuestGuiWindowManager.IsHungWindow(hwnd))
                {
                    warnings.Add($"Skipped unresponsive window 0x{hwnd.ToInt64():X} during UIA traversal.");
                    continue;
                }

                IUIAutomationElement* rootElem = TryElementFromHandleBuildCache(hwnd);
                if (rootElem is null)
                {
                    continue;
                }

                GuiElementNode? node = WalkElement(
                    rootElem,
                    rootHwnd: hwnd.ToInt64(),
                    depth: 0,
                    maxDepth,
                    maxNodes,
                    sw,
                    SnapshotTimeBudgetMs,
                    entries,
                    ref nodeCount,
                    ref truncated,
                    ref truncateReason);

                if (node is not null)
                {
                    roots.Add(node);
                }
            }

            var slot = new SnapshotSlot { SnapshotId = snapshotId, Entries = entries };
            _snapshotRing.AddLast(slot);
            while (_snapshotRing.Count > SnapshotRingCapacity && _snapshotRing.First is not null)
            {
                SnapshotSlot evicted = _snapshotRing.First.Value;
                _snapshotRing.RemoveFirst();
                ReleaseSnapshotSlot(evicted);
            }

            return new UiaSnapshotResult(
                SnapshotId: snapshotId,
                Elements: roots,
                ElementCount: nodeCount,
                Truncated: truncated,
                TruncateReason: truncateReason,
                Warnings: warnings);
        }
        catch
        {
            foreach (CachedElementEntry entry in entries.Values)
            {
                if (entry.Element is not null)
                {
                    entry.Element->Release();
                }
            }

            throw;
        }
    }

    private IUIAutomationElement* TryElementFromHandleBuildCache(nint hwnd)
    {
        try
        {
            return _uia2->ElementFromHandleBuildCache(new HWND(hwnd), _cacheRequest);
        }
        catch (COMException)
        {
            return null;
        }
    }

    private IUIAutomationElement* TryGetFirstChildBuildCache(IUIAutomationElement* element)
    {
        try
        {
            return _controlWalker->GetFirstChildElementBuildCache(element, _cacheRequest);
        }
        catch (COMException)
        {
            return null;
        }
    }

    private IUIAutomationElement* TryGetNextSiblingBuildCache(IUIAutomationElement* element)
    {
        try
        {
            return _controlWalker->GetNextSiblingElementBuildCache(element, _cacheRequest);
        }
        catch (COMException)
        {
            return null;
        }
    }

    private GuiElementNode? WalkElement(
        IUIAutomationElement* element,
        long rootHwnd,
        int depth,
        int maxDepth,
        int maxNodes,
        Stopwatch sw,
        int budgetMs,
        Dictionary<string, CachedElementEntry> entries,
        ref int nodeCount,
        ref bool truncated,
        ref string? truncateReason)
    {
        bool ownedByCache = false;
        try
        {
            if (sw.ElapsedMilliseconds >= budgetMs)
            {
                truncated = true;
                truncateReason ??= "time-budget";
                return null;
            }

            if (nodeCount >= maxNodes)
            {
                truncated = true;
                truncateReason ??= "max-nodes";
                return null;
            }

            nodeCount++;
            string elementRef = string.Create(CultureInfo.InvariantCulture, $"e{nodeCount}");

            UIA_CONTROLTYPE_ID controlTypeId = TryGet(() => element->CachedControlType);
            string? name = TruncateString(ReadCachedBstr(element, isAutomationId: false, isClassName: false), MaxNameLength);
            string? automationId = TruncateString(ReadCachedBstr(element, isAutomationId: true, isClassName: false), MaxNameLength);
            string? className = TruncateString(ReadCachedBstr(element, isAutomationId: false, isClassName: true), 128);

            RECT nativeRect = TryGet(() => element->CachedBoundingRectangle);
            var rect = new GuiRect(
                nativeRect.left,
                nativeRect.top,
                Math.Max(0, nativeRect.right - nativeRect.left),
                Math.Max(0, nativeRect.bottom - nativeRect.top));

            bool enabled = TryGet(() => element->CachedIsEnabled) != 0;
            bool focusable = TryGet(() => element->CachedIsKeyboardFocusable) != 0;
            long elemHwnd = TryGet(() => (nint)element->CachedNativeWindowHandle.Value).ToInt64();

            bool isPassword = ReadCachedBoolProperty(element, UIA_PROPERTY_ID.UIA_IsPasswordPropertyId);
            string? value = isPassword
                ? null
                : TruncateString(ReadCachedStringProperty(element, UIA_PROPERTY_ID.UIA_ValueValuePropertyId), MaxValueLength);

            string? toggleState = ReadCachedToggleState(element);
            bool? isSelected = ReadCachedNullableBoolProperty(element, UIA_PROPERTY_ID.UIA_SelectionItemIsSelectedPropertyId);
            string? expandState = ReadCachedExpandCollapseState(element);
            List<string>? patterns = CollectCachedPatterns(element);
            int[] runtimeId = ReadCachedRuntimeId(element);

            entries[elementRef] = new CachedElementEntry
            {
                Ref = elementRef,
                Element = element,
                RuntimeId = runtimeId,
                ControlTypeId = controlTypeId,
                RootHwnd = rootHwnd,
                ElementHwnd = elemHwnd != 0 ? elemHwnd : rootHwnd,
                LastRect = rect,
                Name = name,
            };
            ownedByCache = true;

            List<GuiElementNode>? children = null;
            if (depth < maxDepth)
            {
                IUIAutomationElement* child = TryGetFirstChildBuildCache(element);
                while (child is not null)
                {
                    if (sw.ElapsedMilliseconds >= budgetMs)
                    {
                        child->Release();
                        truncated = true;
                        truncateReason ??= "time-budget";
                        break;
                    }

                    if (nodeCount >= maxNodes)
                    {
                        child->Release();
                        truncated = true;
                        truncateReason ??= "max-nodes";
                        break;
                    }

                    IUIAutomationElement* nextSibling = TryGetNextSiblingBuildCache(child);

                    GuiElementNode? childNode;
                    try
                    {
                        childNode = WalkElement(
                            child,
                            rootHwnd,
                            depth + 1,
                            maxDepth,
                            maxNodes,
                            sw,
                            budgetMs,
                            entries,
                            ref nodeCount,
                            ref truncated,
                            ref truncateReason);
                    }
                    catch
                    {
                        if (nextSibling is not null)
                        {
                            nextSibling->Release();
                        }

                        throw;
                    }

                    if (childNode is not null)
                    {
                        children ??= [];
                        children.Add(childNode);
                    }

                    child = nextSibling;
                }
            }
            else
            {
                try
                {
                    IUIAutomationElement* probeChild = _controlWalker->GetFirstChildElement(element);
                    if (probeChild is not null)
                    {
                        probeChild->Release();
                        truncated = true;
                        truncateReason ??= "max-depth";
                    }
                }
                catch (COMException)
                {
                }
            }

            return new GuiElementNode(
                Ref: elementRef,
                ControlType: FormatControlType(controlTypeId),
                Name: name,
                AutomationId: automationId,
                ClassName: className,
                Rect: rect,
                Enabled: enabled,
                Focusable: focusable,
                Value: value,
                ToggleState: toggleState,
                IsSelected: isSelected,
                ExpandCollapseState: expandState,
                Patterns: patterns is { Count: > 0 } ? patterns : null,
                Hwnd: elemHwnd,
                Children: children);
        }
        finally
        {
            if (!ownedByCache && element is not null)
            {
                element->Release();
            }
        }
    }

    private bool TryResolveAndVerifyEntry(
        string? snapshotId,
        string elementRef,
        out CachedElementEntry? entry,
        out GuiRect liveRect,
        out string? errorCode,
        out string? errorMessage)
    {
        entry = null;
        liveRect = default;
        errorCode = null;
        errorMessage = null;

        SnapshotSlot? slot = null;
        if (string.IsNullOrWhiteSpace(snapshotId))
        {
            slot = _snapshotRing.Last?.Value;
        }
        else
        {
            for (LinkedListNode<SnapshotSlot>? node = _snapshotRing.Last; node is not null; node = node.Previous)
            {
                if (string.Equals(node.Value.SnapshotId, snapshotId.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    slot = node.Value;
                    break;
                }
            }
        }

        if (slot is null)
        {
            errorCode = IpcErrorCodes.StaleElementRef;
            errorMessage = string.IsNullOrWhiteSpace(snapshotId)
                ? "No UI snapshot is cached yet. Run 'sandvisor gui snapshot <sandbox>' first."
                : $"Snapshot '{snapshotId}' has expired or does not exist. Take a fresh 'gui snapshot'.";
            return false;
        }

        if (!slot.Entries.TryGetValue(elementRef.Trim(), out CachedElementEntry? candidate))
        {
            errorCode = IpcErrorCodes.StaleElementRef;
            errorMessage = $"Element reference '{elementRef}' was not found in snapshot '{slot.SnapshotId}'.";
            return false;
        }

        if (candidate.RootHwnd != 0 && !GuestGuiWindowManager.IsValidWindow((nint)candidate.RootHwnd))
        {
            errorCode = IpcErrorCodes.StaleElementRef;
            errorMessage = $"Window for element '{elementRef}' is no longer open. Take a fresh 'gui snapshot'.";
            return false;
        }

        if (candidate.Element is null)
        {
            errorCode = IpcErrorCodes.StaleElementRef;
            errorMessage = $"Element reference '{elementRef}' is no longer available.";
            return false;
        }

        try
        {
            if (candidate.RuntimeId.Length > 0)
            {
                int[] liveRuntimeId = ReadLiveRuntimeId(candidate.Element);
                if (liveRuntimeId.Length == 0 || !liveRuntimeId.AsSpan().SequenceEqual(candidate.RuntimeId))
                {
                    errorCode = IpcErrorCodes.StaleElementRef;
                    errorMessage = $"Element '{elementRef}' is stale (RuntimeId changed or element closed). Take a fresh 'gui snapshot'.";
                    return false;
                }
            }

            UIA_CONTROLTYPE_ID liveControlType = candidate.Element->CurrentControlType;
            if (liveControlType != candidate.ControlTypeId)
            {
                errorCode = IpcErrorCodes.StaleElementRef;
                errorMessage = $"Element '{elementRef}' is stale (control type changed or unavailable). Take a fresh 'gui snapshot'.";
                return false;
            }

            BOOL liveEnabled = candidate.Element->CurrentIsEnabled;
            if (liveEnabled == 0)
            {
                errorCode = IpcErrorCodes.StaleElementRef;
                errorMessage = $"Element '{elementRef}' is currently disabled or unavailable.";
                return false;
            }

            RECT bounds = candidate.Element->CurrentBoundingRectangle;
            int w = Math.Max(0, bounds.right - bounds.left);
            int h = Math.Max(0, bounds.bottom - bounds.top);
            liveRect = new GuiRect(bounds.left, bounds.top, w, h);
        }
        catch (COMException)
        {
            errorCode = IpcErrorCodes.StaleElementRef;
            errorMessage = $"Element '{elementRef}' is no longer available in the UI tree. Take a fresh 'gui snapshot'.";
            return false;
        }

        entry = candidate;
        return true;
    }

    private UiaActionOutcome ExecuteElementClickOnSta(
        string? snapshotId,
        string elementRef,
        string button,
        bool doubleClick,
        string method)
    {
        if (!TryResolveAndVerifyEntry(snapshotId, elementRef, out CachedElementEntry? entry, out GuiRect liveRect, out string? errCode, out string? errMsg)
            || entry is null)
        {
            return new UiaActionOutcome(false, errCode, errMsg);
        }

        var center = new GuiPoint(liveRect.X + (liveRect.Width / 2), liveRect.Y + (liveRect.Height / 2));
        bool isLeftSingle = string.Equals(button, GuiMouseButtons.Left, StringComparison.OrdinalIgnoreCase) && !doubleClick;
        bool wantUia = !string.Equals(method, GuiInputMethods.Input, StringComparison.OrdinalIgnoreCase);

        if (isLeftSingle && wantUia)
        {
            if (TryInvokePattern(entry.Element))
            {
                return new UiaActionOutcome(true, UsedMethod: "uia-invoke", ResolvedPoint: center, RootHwnd: entry.RootHwnd);
            }

            if (TryTogglePattern(entry.Element))
            {
                return new UiaActionOutcome(true, UsedMethod: "uia-toggle", ResolvedPoint: center, RootHwnd: entry.RootHwnd);
            }

            if (TrySelectPattern(entry.Element))
            {
                return new UiaActionOutcome(true, UsedMethod: "uia-select", ResolvedPoint: center, RootHwnd: entry.RootHwnd);
            }

            if (TryExpandCollapsePattern(entry.Element))
            {
                return new UiaActionOutcome(true, UsedMethod: "uia-expand-collapse", ResolvedPoint: center, RootHwnd: entry.RootHwnd);
            }

            if (string.Equals(method, GuiInputMethods.Uia, StringComparison.OrdinalIgnoreCase))
            {
                return new UiaActionOutcome(
                    false,
                    IpcErrorCodes.InvalidArgument,
                    $"Element '{elementRef}' does not support UIA Invoke, Toggle, SelectionItem, or ExpandCollapse patterns.");
            }
        }
        else if (string.Equals(method, GuiInputMethods.Uia, StringComparison.OrdinalIgnoreCase))
        {
            return new UiaActionOutcome(
                false,
                IpcErrorCodes.InvalidArgument,
                "UIA pattern click only supports single left click; use --method auto or --method input for right/middle/double click.");
        }

        if (liveRect.Width <= 0 || liveRect.Height <= 0)
        {
            return new UiaActionOutcome(
                false,
                IpcErrorCodes.InvalidArgument,
                $"Element '{elementRef}' has an empty bounding rectangle and cannot be clicked by coordinates.");
        }

        return new UiaActionOutcome(
            true,
            ResolvedPoint: center,
            RootHwnd: entry.RootHwnd,
            FallbackToInput: true);
    }

    private UiaActionOutcome ExecuteElementTypeOnSta(
        string? snapshotId,
        string elementRef,
        string text,
        bool clear,
        string method,
        bool needFocus)
    {
        if (!TryResolveAndVerifyEntry(snapshotId, elementRef, out CachedElementEntry? entry, out GuiRect liveRect, out string? errCode, out string? errMsg)
            || entry is null)
        {
            return new UiaActionOutcome(false, errCode, errMsg);
        }

        GuiPoint? center = liveRect.Width > 0 && liveRect.Height > 0
            ? new GuiPoint(liveRect.X + (liveRect.Width / 2), liveRect.Y + (liveRect.Height / 2))
            : null;
        bool wantUia = string.Equals(method, GuiInputMethods.Auto, StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, GuiInputMethods.Uia, StringComparison.OrdinalIgnoreCase);

        if (wantUia && TrySetValuePattern(entry.Element, text, clear, strictUia: string.Equals(method, GuiInputMethods.Uia, StringComparison.OrdinalIgnoreCase)))
        {
            if (needFocus)
            {
                TrySetFocus(entry.Element);
            }

            return new UiaActionOutcome(true, UsedMethod: "uia-value", ResolvedPoint: center, RootHwnd: entry.RootHwnd);
        }

        if (string.Equals(method, GuiInputMethods.Uia, StringComparison.OrdinalIgnoreCase))
        {
            return new UiaActionOutcome(
                false,
                IpcErrorCodes.InvalidArgument,
                $"Element '{elementRef}' does not support a writable UIA ValuePattern.");
        }

        TrySetFocus(entry.Element);
        return new UiaActionOutcome(
            true,
            ResolvedPoint: center,
            RootHwnd: entry.RootHwnd,
            FallbackToInput: true,
            NeedClearBeforeInput: clear);
    }

    private UiaActionOutcome ExecuteElementScrollOnSta(
        string? snapshotId,
        string elementRef,
        int delta,
        bool horizontal,
        string method)
    {
        if (!TryResolveAndVerifyEntry(snapshotId, elementRef, out CachedElementEntry? entry, out GuiRect liveRect, out string? errCode, out string? errMsg)
            || entry is null)
        {
            return new UiaActionOutcome(false, errCode, errMsg);
        }

        GuiPoint? center = liveRect.Width > 0 && liveRect.Height > 0
            ? new GuiPoint(liveRect.X + (liveRect.Width / 2), liveRect.Y + (liveRect.Height / 2))
            : null;
        bool wantUia = !string.Equals(method, GuiInputMethods.Input, StringComparison.OrdinalIgnoreCase);

        if (wantUia && TryScrollPattern(entry.Element, delta, horizontal))
        {
            return new UiaActionOutcome(true, UsedMethod: "uia-scroll", ResolvedPoint: center, RootHwnd: entry.RootHwnd);
        }

        if (string.Equals(method, GuiInputMethods.Uia, StringComparison.OrdinalIgnoreCase))
        {
            return new UiaActionOutcome(
                false,
                IpcErrorCodes.InvalidArgument,
                $"Element '{elementRef}' does not support UIA ScrollPattern.");
        }

        if (center is null)
        {
            return new UiaActionOutcome(
                false,
                IpcErrorCodes.StaleElementRef,
                $"Element '{elementRef}' has an empty bounding rectangle and cannot be scrolled by coordinates.");
        }

        return new UiaActionOutcome(
            true,
            ResolvedPoint: center,
            RootHwnd: entry.RootHwnd,
            FallbackToInput: true);
    }

    private UiaWaitProbeResult ProbeWaitOnSta(GuiCommandRequest request)
    {
        bool wantTitle = !string.IsNullOrWhiteSpace(request.WaitWindowTitle);
        bool wantName = !string.IsNullOrWhiteSpace(request.WaitElementName);
        bool wantAutoId = !string.IsNullOrWhiteSpace(request.WaitAutomationId);

        if (wantTitle && !wantName && !wantAutoId)
        {
            string titleNeedle = request.WaitWindowTitle!.Trim();
            IReadOnlyList<GuiWindowInfo> windows = GuestGuiWindowManager.EnumerateWindows(includeAll: request.IncludeAllWindows);
            for (int i = 0; i < windows.Count; i++)
            {
                if (windows[i].Title.Contains(titleNeedle, StringComparison.OrdinalIgnoreCase))
                {
                    return new UiaWaitProbeResult(Matched: true, MatchedWindow: windows[i]);
                }
            }

            return new UiaWaitProbeResult(Matched: false);
        }

        var rootHwnds = new List<nint>();
        if (request.Hwnd is long explicitHwnd && explicitHwnd != 0)
        {
            if (GuestGuiWindowManager.IsValidWindow((nint)explicitHwnd))
            {
                rootHwnds.Add((nint)explicitHwnd);
            }
        }
        else if (wantTitle)
        {
            string titleNeedle = request.WaitWindowTitle!.Trim();
            IReadOnlyList<GuiWindowInfo> windows = GuestGuiWindowManager.EnumerateWindows(includeAll: request.IncludeAllWindows);
            for (int i = 0; i < windows.Count; i++)
            {
                if (windows[i].Title.Contains(titleNeedle, StringComparison.OrdinalIgnoreCase))
                {
                    rootHwnds.Add((nint)windows[i].Hwnd);
                }
            }
        }
        else
        {
            GuiWindowInfo? fg = GuestGuiWindowManager.GetForegroundWindowInfo();
            if (fg is not null && fg.Hwnd != 0)
            {
                rootHwnds.Add((nint)fg.Hwnd);
            }
        }

        if (rootHwnds.Count == 0)
        {
            return new UiaWaitProbeResult(Matched: false);
        }

        string? nameNeedle = wantName ? request.WaitElementName!.Trim() : null;
        string? autoIdNeedle = wantAutoId ? request.WaitAutomationId!.Trim() : null;
        var sw = Stopwatch.StartNew();
        int visited = 0;

        for (int i = 0; i < rootHwnds.Count && sw.ElapsedMilliseconds < WaitProbeTimeBudgetMs; i++)
        {
            nint hwnd = rootHwnds[i];
            if (GuestGuiWindowManager.IsHungWindow(hwnd))
            {
                continue;
            }

            IUIAutomationElement* root = TryElementFromHandleBuildCache(hwnd);
            if (root is null)
            {
                continue;
            }

            GuiElementNode? matched = FindMatchingElement(root, nameNeedle, autoIdNeedle, depth: 0, sw, ref visited);
            if (matched is not null)
            {
                return new UiaWaitProbeResult(Matched: true, MatchedElement: matched);
            }
        }

        return new UiaWaitProbeResult(Matched: false);
    }

    private GuiElementNode? FindMatchingElement(
        IUIAutomationElement* element,
        string? nameNeedle,
        string? autoIdNeedle,
        int depth,
        Stopwatch sw,
        ref int visited)
    {
        try
        {
            if (visited >= WaitProbeMaxNodes || sw.ElapsedMilliseconds >= WaitProbeTimeBudgetMs)
            {
                return null;
            }

            visited++;
            string? name = ReadCachedBstr(element, isAutomationId: false, isClassName: false);
            string? autoId = ReadCachedBstr(element, isAutomationId: true, isClassName: false);

            bool nameOk = nameNeedle is null
                || (!string.IsNullOrEmpty(name) && name.Contains(nameNeedle, StringComparison.OrdinalIgnoreCase));
            bool autoIdOk = autoIdNeedle is null
                || (!string.IsNullOrEmpty(autoId) && autoId.Equals(autoIdNeedle, StringComparison.OrdinalIgnoreCase));

            if (nameOk && autoIdOk)
            {
                UIA_CONTROLTYPE_ID controlTypeId = TryGet(() => element->CachedControlType);
                string? className = ReadCachedBstr(element, isAutomationId: false, isClassName: true);
                RECT r = TryGet(() => element->CachedBoundingRectangle);
                bool enabled = TryGet(() => element->CachedIsEnabled) != 0;
                bool focusable = TryGet(() => element->CachedIsKeyboardFocusable) != 0;
                long elemHwnd = TryGet(() => (nint)element->CachedNativeWindowHandle.Value).ToInt64();

                return new GuiElementNode(
                    Ref: string.Empty,
                    ControlType: FormatControlType(controlTypeId),
                    Name: TruncateString(name, MaxNameLength),
                    AutomationId: TruncateString(autoId, MaxNameLength),
                    ClassName: TruncateString(className, 128),
                    Rect: new GuiRect(r.left, r.top, Math.Max(0, r.right - r.left), Math.Max(0, r.bottom - r.top)),
                    Enabled: enabled,
                    Focusable: focusable,
                    Hwnd: elemHwnd);
            }

            if (depth >= WaitProbeMaxDepth)
            {
                return null;
            }

            IUIAutomationElement* child = TryGetFirstChildBuildCache(element);
            while (child is not null)
            {
                if (visited >= WaitProbeMaxNodes || sw.ElapsedMilliseconds >= WaitProbeTimeBudgetMs)
                {
                    child->Release();
                    break;
                }

                IUIAutomationElement* next = TryGetNextSiblingBuildCache(child);

                GuiElementNode? found;
                try
                {
                    found = FindMatchingElement(child, nameNeedle, autoIdNeedle, depth + 1, sw, ref visited);
                }
                catch
                {
                    if (next is not null)
                    {
                        next->Release();
                    }

                    throw;
                }

                if (found is not null)
                {
                    if (next is not null)
                    {
                        next->Release();
                    }

                    return found;
                }

                child = next;
            }

            return null;
        }
        finally
        {
            element->Release();
        }
    }

    private static void TrySetFocus(IUIAutomationElement* element)
    {
        try
        {
            element->SetFocus();
        }
        catch (COMException)
        {
        }
    }

    private static bool TryInvokePattern(IUIAutomationElement* element)
    {
        IUIAutomationInvokePattern* pattern = null;
        try
        {
            Guid iid = IUIAutomationInvokePattern.IID_Guid;
            pattern = (IUIAutomationInvokePattern*)element->GetCurrentPatternAs(UIA_PATTERN_ID.UIA_InvokePatternId, &iid);
            if (pattern is null)
            {
                return false;
            }

            pattern->Invoke();
            return true;
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            if (pattern is not null)
            {
                pattern->Release();
            }
        }
    }

    private static bool TryTogglePattern(IUIAutomationElement* element)
    {
        IUIAutomationTogglePattern* pattern = null;
        try
        {
            Guid iid = IUIAutomationTogglePattern.IID_Guid;
            pattern = (IUIAutomationTogglePattern*)element->GetCurrentPatternAs(UIA_PATTERN_ID.UIA_TogglePatternId, &iid);
            if (pattern is null)
            {
                return false;
            }

            pattern->Toggle();
            return true;
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            if (pattern is not null)
            {
                pattern->Release();
            }
        }
    }

    private static bool TrySelectPattern(IUIAutomationElement* element)
    {
        IUIAutomationSelectionItemPattern* pattern = null;
        try
        {
            Guid iid = IUIAutomationSelectionItemPattern.IID_Guid;
            pattern = (IUIAutomationSelectionItemPattern*)element->GetCurrentPatternAs(UIA_PATTERN_ID.UIA_SelectionItemPatternId, &iid);
            if (pattern is null)
            {
                return false;
            }

            pattern->Select();
            return true;
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            if (pattern is not null)
            {
                pattern->Release();
            }
        }
    }

    private static bool TryExpandCollapsePattern(IUIAutomationElement* element)
    {
        IUIAutomationExpandCollapsePattern* pattern = null;
        try
        {
            Guid iid = IUIAutomationExpandCollapsePattern.IID_Guid;
            pattern = (IUIAutomationExpandCollapsePattern*)element->GetCurrentPatternAs(UIA_PATTERN_ID.UIA_ExpandCollapsePatternId, &iid);
            if (pattern is null)
            {
                return false;
            }

            ExpandCollapseState state = pattern->CurrentExpandCollapseState;
            if (state == ExpandCollapseState.ExpandCollapseState_Collapsed)
            {
                pattern->Expand();
            }
            else
            {
                pattern->Collapse();
            }

            return true;
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            if (pattern is not null)
            {
                pattern->Release();
            }
        }
    }

    private static bool TrySetValuePattern(IUIAutomationElement* element, string text, bool clear, bool strictUia)
    {
        IUIAutomationValuePattern* pattern = null;
        try
        {
            Guid iid = IUIAutomationValuePattern.IID_Guid;
            pattern = (IUIAutomationValuePattern*)element->GetCurrentPatternAs(UIA_PATTERN_ID.UIA_ValuePatternId, &iid);
            if (pattern is null)
            {
                return false;
            }

            if (pattern->CurrentIsReadOnly != 0)
            {
                return false;
            }

            string finalText = text;
            if (!clear)
            {
                BSTR existingBstr = default;
                try
                {
                    existingBstr = pattern->CurrentValue;
                    if (existingBstr.Value is not null)
                    {
                        string existing = existingBstr.ToString();
                        if (!string.IsNullOrEmpty(existing))
                        {
                            if (!strictUia)
                            {
                                // Preserve cursor position via SendInput when appending in auto mode.
                                return false;
                            }

                            finalText = existing + text;
                        }
                    }
                }
                catch (COMException)
                {
                }
                finally
                {
                    if (existingBstr.Value is not null)
                    {
                        PInvoke.SysFreeString(existingBstr);
                    }
                }
            }

            fixed (char* textPtr = finalText)
            {
                BSTR bstr = PInvoke.SysAllocString(textPtr);
                if (bstr.Value is null && finalText.Length > 0)
                {
                    return false;
                }

                try
                {
                    pattern->SetValue(bstr);
                    return true;
                }
                finally
                {
                    if (bstr.Value is not null)
                    {
                        PInvoke.SysFreeString(bstr);
                    }
                }
            }
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            if (pattern is not null)
            {
                pattern->Release();
            }
        }
    }

    private static bool TryScrollPattern(IUIAutomationElement* element, int delta, bool horizontal)
    {
        if (delta == 0)
        {
            return true;
        }

        IUIAutomationScrollPattern* pattern = null;
        try
        {
            Guid iid = IUIAutomationScrollPattern.IID_Guid;
            pattern = (IUIAutomationScrollPattern*)element->GetCurrentPatternAs(UIA_PATTERN_ID.UIA_ScrollPatternId, &iid);
            if (pattern is null)
            {
                return false;
            }

            int steps = Math.Abs(Math.Clamp(delta, -20, 20));
            // Align sign with MOUSEEVENTF_WHEEL (+ = up -> SmallDecrement) and MOUSEEVENTF_HWHEEL (+ = right -> SmallIncrement).
            ScrollAmount hAmount = horizontal
                ? (delta > 0 ? ScrollAmount.ScrollAmount_SmallIncrement : ScrollAmount.ScrollAmount_SmallDecrement)
                : ScrollAmount.ScrollAmount_NoAmount;
            ScrollAmount vAmount = horizontal
                ? ScrollAmount.ScrollAmount_NoAmount
                : (delta > 0 ? ScrollAmount.ScrollAmount_SmallDecrement : ScrollAmount.ScrollAmount_SmallIncrement);

            for (int i = 0; i < steps; i++)
            {
                pattern->Scroll(hAmount, vAmount);
            }

            return true;
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            if (pattern is not null)
            {
                pattern->Release();
            }
        }
    }

    private static T TryGet<T>(Func<T> getter)
    {
        try
        {
            return getter();
        }
        catch (COMException)
        {
            return default!;
        }
    }

    private static string? ReadCachedBstr(IUIAutomationElement* element, bool isAutomationId, bool isClassName)
    {
        BSTR bstr = default;
        try
        {
            bstr = isAutomationId
                ? element->CachedAutomationId
                : isClassName
                    ? element->CachedClassName
                    : element->CachedName;

            if (bstr.Value is null)
            {
                return null;
            }

            string value = bstr.ToString();
            return string.IsNullOrEmpty(value) ? null : value;
        }
        catch (COMException)
        {
            return null;
        }
        finally
        {
            if (bstr.Value is not null)
            {
                PInvoke.SysFreeString(bstr);
            }
        }
    }

    private static bool ReadCachedBoolProperty(IUIAutomationElement* element, UIA_PROPERTY_ID propId)
    {
        VARIANT v = default;
        try
        {
            v = element->GetCachedPropertyValue(propId);
            return v.Anonymous.Anonymous.vt == VARENUM.VT_BOOL
                && v.Anonymous.Anonymous.Anonymous.boolVal != 0;
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            _ = PInvoke.VariantClear(&v);
        }
    }

    private static bool? ReadCachedNullableBoolProperty(IUIAutomationElement* element, UIA_PROPERTY_ID propId)
    {
        VARIANT v = default;
        try
        {
            v = element->GetCachedPropertyValue(propId);
            if (v.Anonymous.Anonymous.vt == VARENUM.VT_BOOL)
            {
                return v.Anonymous.Anonymous.Anonymous.boolVal != 0;
            }

            return null;
        }
        catch (COMException)
        {
            return null;
        }
        finally
        {
            _ = PInvoke.VariantClear(&v);
        }
    }

    private static string? ReadCachedStringProperty(IUIAutomationElement* element, UIA_PROPERTY_ID propId)
    {
        VARIANT v = default;
        try
        {
            v = element->GetCachedPropertyValue(propId);
            if (v.Anonymous.Anonymous.vt == VARENUM.VT_BSTR && v.Anonymous.Anonymous.Anonymous.bstrVal.Value is not null)
            {
                string s = v.Anonymous.Anonymous.Anonymous.bstrVal.ToString();
                return string.IsNullOrEmpty(s) ? null : s;
            }

            return null;
        }
        catch (COMException)
        {
            return null;
        }
        finally
        {
            _ = PInvoke.VariantClear(&v);
        }
    }

    private static string? ReadCachedToggleState(IUIAutomationElement* element)
    {
        VARIANT v = default;
        try
        {
            v = element->GetCachedPropertyValue(UIA_PROPERTY_ID.UIA_ToggleToggleStatePropertyId);
            if (v.Anonymous.Anonymous.vt != VARENUM.VT_I4)
            {
                return null;
            }

            return (ToggleState)v.Anonymous.Anonymous.Anonymous.lVal switch
            {
                ToggleState.ToggleState_Off => "off",
                ToggleState.ToggleState_On => "on",
                ToggleState.ToggleState_Indeterminate => "indeterminate",
                _ => null,
            };
        }
        catch (COMException)
        {
            return null;
        }
        finally
        {
            _ = PInvoke.VariantClear(&v);
        }
    }

    private static string? ReadCachedExpandCollapseState(IUIAutomationElement* element)
    {
        VARIANT v = default;
        try
        {
            v = element->GetCachedPropertyValue(UIA_PROPERTY_ID.UIA_ExpandCollapseExpandCollapseStatePropertyId);
            if (v.Anonymous.Anonymous.vt != VARENUM.VT_I4)
            {
                return null;
            }

            return (ExpandCollapseState)v.Anonymous.Anonymous.Anonymous.lVal switch
            {
                ExpandCollapseState.ExpandCollapseState_Collapsed => "collapsed",
                ExpandCollapseState.ExpandCollapseState_Expanded => "expanded",
                ExpandCollapseState.ExpandCollapseState_PartiallyExpanded => "partially-expanded",
                ExpandCollapseState.ExpandCollapseState_LeafNode => "leaf",
                _ => null,
            };
        }
        catch (COMException)
        {
            return null;
        }
        finally
        {
            _ = PInvoke.VariantClear(&v);
        }
    }

    private static List<string>? CollectCachedPatterns(IUIAutomationElement* element)
    {
        List<string>? list = null;
        CheckCachedPattern(element, UIA_PATTERN_ID.UIA_InvokePatternId, "Invoke", ref list);
        CheckCachedPattern(element, UIA_PATTERN_ID.UIA_ValuePatternId, "Value", ref list);
        CheckCachedPattern(element, UIA_PATTERN_ID.UIA_TogglePatternId, "Toggle", ref list);
        CheckCachedPattern(element, UIA_PATTERN_ID.UIA_SelectionItemPatternId, "SelectionItem", ref list);
        CheckCachedPattern(element, UIA_PATTERN_ID.UIA_ExpandCollapsePatternId, "ExpandCollapse", ref list);
        CheckCachedPattern(element, UIA_PATTERN_ID.UIA_ScrollPatternId, "Scroll", ref list);
        CheckCachedPattern(element, UIA_PATTERN_ID.UIA_WindowPatternId, "Window", ref list);
        return list;
    }

    private static void CheckCachedPattern(
        IUIAutomationElement* element,
        UIA_PATTERN_ID patternId,
        string name,
        ref List<string>? list)
    {
        try
        {
            IUnknown* unk = element->GetCachedPattern(patternId);
            if (unk is not null)
            {
                unk->Release();
                list ??= [];
                list.Add(name);
            }
        }
        catch (COMException)
        {
        }
    }

    private static int[] ReadCachedRuntimeId(IUIAutomationElement* element)
    {
        VARIANT v = default;
        try
        {
            v = element->GetCachedPropertyValue(UIA_PROPERTY_ID.UIA_RuntimeIdPropertyId);
            VARENUM vt = v.Anonymous.Anonymous.vt;
            if ((vt & VARENUM.VT_ARRAY) != 0 && (vt & ~VARENUM.VT_ARRAY) == VARENUM.VT_I4)
            {
                return ReadIntSafeArray(v.Anonymous.Anonymous.Anonymous.parray);
            }

            return [];
        }
        catch (COMException)
        {
            return [];
        }
        finally
        {
            _ = PInvoke.VariantClear(&v);
        }
    }

    private static int[] ReadLiveRuntimeId(IUIAutomationElement* element)
    {
        SAFEARRAY* sa = null;
        try
        {
            sa = element->GetRuntimeId();
            return sa is not null ? ReadIntSafeArray(sa) : [];
        }
        catch (COMException)
        {
            return [];
        }
        finally
        {
            if (sa is not null)
            {
                _ = PInvoke.SafeArrayDestroy(sa);
            }
        }
    }

    private static int[] ReadIntSafeArray(SAFEARRAY* sa)
    {
        if (sa is null)
        {
            return [];
        }

        int lbound = 0;
        int ubound = -1;
        if (PInvoke.SafeArrayGetLBound(sa, 1u, &lbound).Failed
            || PInvoke.SafeArrayGetUBound(sa, 1u, &ubound).Failed
            || ubound < lbound)
        {
            return [];
        }

        int count = ubound - lbound + 1;
        if (count <= 0 || count > 64)
        {
            return [];
        }

        void* dataPtr = null;
        if (PInvoke.SafeArrayAccessData(sa, &dataPtr).Failed || dataPtr is null)
        {
            return [];
        }

        try
        {
            int[] result = new int[count];
            new ReadOnlySpan<int>(dataPtr, count).CopyTo(result);
            return result;
        }
        finally
        {
            _ = PInvoke.SafeArrayUnaccessData(sa);
        }
    }

    private static string? TruncateString(string? value, int maxLen)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        return value.Length <= maxLen ? value : value[..maxLen];
    }

    private static string FormatControlType(UIA_CONTROLTYPE_ID id)
    {
        return id switch
        {
            UIA_CONTROLTYPE_ID.UIA_ButtonControlTypeId => "Button",
            UIA_CONTROLTYPE_ID.UIA_CalendarControlTypeId => "Calendar",
            UIA_CONTROLTYPE_ID.UIA_CheckBoxControlTypeId => "CheckBox",
            UIA_CONTROLTYPE_ID.UIA_ComboBoxControlTypeId => "ComboBox",
            UIA_CONTROLTYPE_ID.UIA_EditControlTypeId => "Edit",
            UIA_CONTROLTYPE_ID.UIA_HyperlinkControlTypeId => "Hyperlink",
            UIA_CONTROLTYPE_ID.UIA_ImageControlTypeId => "Image",
            UIA_CONTROLTYPE_ID.UIA_ListItemControlTypeId => "ListItem",
            UIA_CONTROLTYPE_ID.UIA_ListControlTypeId => "List",
            UIA_CONTROLTYPE_ID.UIA_MenuControlTypeId => "Menu",
            UIA_CONTROLTYPE_ID.UIA_MenuBarControlTypeId => "MenuBar",
            UIA_CONTROLTYPE_ID.UIA_MenuItemControlTypeId => "MenuItem",
            UIA_CONTROLTYPE_ID.UIA_ProgressBarControlTypeId => "ProgressBar",
            UIA_CONTROLTYPE_ID.UIA_RadioButtonControlTypeId => "RadioButton",
            UIA_CONTROLTYPE_ID.UIA_ScrollBarControlTypeId => "ScrollBar",
            UIA_CONTROLTYPE_ID.UIA_SliderControlTypeId => "Slider",
            UIA_CONTROLTYPE_ID.UIA_SpinnerControlTypeId => "Spinner",
            UIA_CONTROLTYPE_ID.UIA_StatusBarControlTypeId => "StatusBar",
            UIA_CONTROLTYPE_ID.UIA_TabControlTypeId => "Tab",
            UIA_CONTROLTYPE_ID.UIA_TabItemControlTypeId => "TabItem",
            UIA_CONTROLTYPE_ID.UIA_TextControlTypeId => "Text",
            UIA_CONTROLTYPE_ID.UIA_ToolBarControlTypeId => "ToolBar",
            UIA_CONTROLTYPE_ID.UIA_ToolTipControlTypeId => "ToolTip",
            UIA_CONTROLTYPE_ID.UIA_TreeControlTypeId => "Tree",
            UIA_CONTROLTYPE_ID.UIA_TreeItemControlTypeId => "TreeItem",
            UIA_CONTROLTYPE_ID.UIA_CustomControlTypeId => "Custom",
            UIA_CONTROLTYPE_ID.UIA_GroupControlTypeId => "Group",
            UIA_CONTROLTYPE_ID.UIA_ThumbControlTypeId => "Thumb",
            UIA_CONTROLTYPE_ID.UIA_DataGridControlTypeId => "DataGrid",
            UIA_CONTROLTYPE_ID.UIA_DataItemControlTypeId => "DataItem",
            UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId => "Document",
            UIA_CONTROLTYPE_ID.UIA_SplitButtonControlTypeId => "SplitButton",
            UIA_CONTROLTYPE_ID.UIA_WindowControlTypeId => "Window",
            UIA_CONTROLTYPE_ID.UIA_PaneControlTypeId => "Pane",
            UIA_CONTROLTYPE_ID.UIA_HeaderControlTypeId => "Header",
            UIA_CONTROLTYPE_ID.UIA_HeaderItemControlTypeId => "HeaderItem",
            UIA_CONTROLTYPE_ID.UIA_TableControlTypeId => "Table",
            UIA_CONTROLTYPE_ID.UIA_TitleBarControlTypeId => "TitleBar",
            UIA_CONTROLTYPE_ID.UIA_SeparatorControlTypeId => "Separator",
            UIA_CONTROLTYPE_ID.UIA_AppBarControlTypeId => "AppBar",
            _ => string.Create(CultureInfo.InvariantCulture, $"Control({(int)id})"),
        };
    }
}
