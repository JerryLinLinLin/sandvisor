using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Variant;
using Windows.Win32.UI.Accessibility;

namespace Sandvisor.GuestAgent.Gui;

/// <summary>
/// Shared AOT-safe UI Automation COM helper methods for walking cached element trees and reading cached
/// BSTR / VARIANT properties without duplicating COM cleanup boilerplate across the GUI engine and UAC worker.
/// </summary>
internal static unsafe class UiaComHelpers
{
    public static IUIAutomationElement* TryGetFirstChildBuildCache(
        IUIAutomationTreeWalker* walker,
        IUIAutomationElement* element,
        IUIAutomationCacheRequest* cacheRequest)
    {
        try
        {
            return walker->GetFirstChildElementBuildCache(element, cacheRequest);
        }
        catch (COMException)
        {
            return null;
        }
    }

    public static IUIAutomationElement* TryGetNextSiblingBuildCache(
        IUIAutomationTreeWalker* walker,
        IUIAutomationElement* element,
        IUIAutomationCacheRequest* cacheRequest)
    {
        try
        {
            return walker->GetNextSiblingElementBuildCache(element, cacheRequest);
        }
        catch (COMException)
        {
            return null;
        }
    }

    public static string? ReadCachedBstr(
        IUIAutomationElement* element,
        bool isAutomationId,
        bool isClassName = false,
        bool emptyAsNull = false)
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
            return emptyAsNull && string.IsNullOrEmpty(value) ? null : value;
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

    public static bool ReadCachedBoolProperty(IUIAutomationElement* element, UIA_PROPERTY_ID propertyId)
    {
        VARIANT value = default;
        try
        {
            value = element->GetCachedPropertyValue(propertyId);
            return value.Anonymous.Anonymous.vt == VARENUM.VT_BOOL
                && value.Anonymous.Anonymous.Anonymous.boolVal != 0;
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            _ = PInvoke.VariantClear(&value);
        }
    }
}
