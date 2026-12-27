namespace Sandvisor.Analysis;

/// <summary>Local file and the expected SHA-256 from an independently approved manifest.</summary>
public sealed record SuricataInput(string Path, string Sha256);

/// <summary>
/// Trusted host configuration only. Never accept executable, rules, YAML or pins from a guest or an IPC client.
/// Use an audited self-contained offline configuration with only regular eve.json alert and total stats output.
/// </summary>
public sealed record SuricataRequest(
    Guid Run, Guid Epoch, SuricataInput Capture, SuricataInput Executable, SuricataInput Configuration,
    SuricataInput Rules, bool Enabled = false, int TimeoutSeconds = 30);

/// <summary>
/// Evaluated counts loaded signatures. Complete describes inspection of this capture only.
/// Only complete receipts can support attribution. Alert lines contain network identifiers, not packet data.
/// </summary>
public sealed record SuricataResult(
    Guid Run, Guid Epoch, string CaptureSha256, string RulesSha256, string Status, string Reason,
    int Packets, int Evaluated, IReadOnlyList<string> AlertLines);
