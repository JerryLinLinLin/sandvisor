using System.Globalization;
using System.Text;
using Sandvisor.Core.Detection;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    // These are boot-level kernel observations, including unresolved processes. Keep them
    // independent of the rotating role samples. They establish neither intent nor a chain.
    private long _binaryWrites;
    private long _binaryCreates;
    private long _binaryRenames;
    private long _uninstallWrites;
    private long _autorunWrites;
    private long _serviceWrites;
    private long _taskWrites;
    private long _winlogonWrites;

    private void CountRegistryTarget(string target)
    {
        switch (target)
        {
            case "autorun":
                _autorunWrites++;
                break;
            case "service":
                _serviceWrites++;
                break;
            case "task":
                _taskWrites++;
                break;
            case "winlogon":
                _winlogonWrites++;
                break;
        }
    }

    private void RestoreWorkflows(WorkflowCounts counts)
    {
        // A legacy checkpoint can predate part of the breakdown. Never allocate the
        // historical remainder to a particular class or turn it into observed zeros.
        bool hasOrder = counts.StoreOrder || counts.GeneralOrder;
        if (counts.ProgramBinaryWrites < 0 || counts.ProgramBinaryWrites > _writes
            || counts.ProgramBinaryCreates < 0 || counts.ProgramBinaryCreates > _creates
            || counts.ProgramBinaryRenames < 0 || counts.ProgramBinaryRenames > _renames
            || counts.UserDataDestinations < 0 || counts.OtherDestinations < 0
            || (decimal)counts.UserDataDestinations + counts.OtherDestinations > _otherPathWrites
            || counts.OriginEvictions < 0 || counts.OriginEvictions > _observations
            || (counts.StoreOrder && _browserStoreReads == 0)
            || (hasOrder && (!counts.ObservedSend || _reads == 0
                || _hookCounts.GetValueOrDefault("CryptUnprotectData") is not { Ok: > 0 }))
            || counts.UninstallValueWrites < 0 || counts.UninstallValueWrites > _observations
            || counts.AutorunWrites < 0 || counts.ServiceWrites < 0 || counts.TaskWrites < 0 || counts.WinlogonWrites < 0
            || (decimal)counts.AutorunWrites + counts.ServiceWrites + counts.TaskWrites + counts.WinlogonWrites
                > _persistenceWrites)
        {
            _loss = true;
            return;
        }

        _binaryWrites = counts.ProgramBinaryWrites;
        _binaryCreates = counts.ProgramBinaryCreates;
        _binaryRenames = counts.ProgramBinaryRenames;
        _userDataDestinations = counts.UserDataDestinations;
        _otherDestinations = counts.OtherDestinations;
        _origins.Evictions = counts.OriginEvictions;
        _observedSend = counts.ObservedSend;
        _historicalStoreOrder = counts.StoreOrder;
        _historicalGeneralOrder = counts.GeneralOrder;
        _timingConflict = counts.TimingConflict;
        _uninstallWrites = counts.UninstallValueWrites;
        _autorunWrites = counts.AutorunWrites;
        _serviceWrites = counts.ServiceWrites;
        _taskWrites = counts.TaskWrites;
        _winlogonWrites = counts.WinlogonWrites;
    }

    private void AppendWorkflows(StringBuilder output, int limit = int.MaxValue)
    {
        int start = output.Length;
        if (_binaryWrites != 0 || _uninstallWrites != 0 || _binaryCreates != 0 || _binaryRenames != 0)
        {
            output.Append("All actors, independent rows. ");
            output.Append(CultureInfo.InvariantCulture,
                $"Program Files binary writes>={_binaryWrites} uninstall value sets>={_uninstallWrites}");
            if (_binaryCreates != 0 || _binaryRenames != 0)
            {
                output.Append(CultureInfo.InvariantCulture,
                    $" binary creates>={_binaryCreates} binary rename destinations>={_binaryRenames}");
            }

            output.Append('\n');
            if (output.Length > limit)
            {
                output.Length = start;
            }
        }

        if (_persistenceWrites != 0)
        {
            start = output.Length;
            long unclassified = _persistenceWrites - _autorunWrites - _serviceWrites - _taskWrites - _winlogonWrites;
            output.Append(CultureInfo.InvariantCulture,
                $"Key rows (autorun/service/task/winlogon/unclassified)={_autorunWrites}/{_serviceWrites}/{_taskWrites}/{_winlogonWrites}/{unclassified}");
            output.Append(". Effective changes unknown.\n");
            if (output.Length > limit)
            {
                output.Length = start;
            }
        }
    }
}
