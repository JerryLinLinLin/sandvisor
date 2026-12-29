namespace Sandvisor.Core.Detection;

/// <summary>Allowlisted suffix classes. A name never establishes the format of the copy.</summary>
public enum LaunchSuffixHint
{
    Unknown,
    Executable,
    PowerShell,
    Batch,
    JavaScript,
    VisualBasicScript,
    WindowsScript,
    HtmlApplication,
    Pdf,
    OfficeOpenXml,
    OfficeMacroEnabled,
    LegacyOffice,
    RichText,
    InstallerDatabase,
    ShellLink,
    Zip,
    Cabinet,
    SevenZip,
    Rar,
}

public enum LaunchHeaderKind
{
    Unknown,
    Dos,
    Pe,
    TextPrefix,
    Pdf,
    CompoundFile,
    RichText,
    ShellLink,
    Zip,
    Cabinet,
    SevenZip,
    Rar,
}

public enum LaunchInspectionStatus
{
    HeaderOnly,
    SectionTable,
    Lexical,
    Incomplete,
    Unsupported,
    LimitExceeded,
    Unavailable,
}

/// <summary>File declarations only. Actual mappings and the loaded runtime are unknown.</summary>
public sealed record LaunchPeLayout(
    int Sections,
    int ExecutableSections,
    int WritableExecutableSections,
    bool Dll,
    bool ClrDirectoryDeclared,
    bool? EntryInExecutableSection);

/// <summary>Literal command terms in a bounded PowerShell source, independent of AMSI and runtime effects.</summary>
public sealed record LaunchScriptTerms(bool ContentRead, bool ContentWrite, bool WebRequest, bool ProcessStart, bool Archive);

/// <summary>Host observations from the same authorized handle used for delivery. Contains no source text.</summary>
public sealed record LaunchStaticEvidence(
    LaunchSuffixHint Suffix,
    LaunchHeaderKind Header,
    LaunchInspectionStatus Status,
    LaunchPeLayout? Pe = null,
    LaunchScriptTerms? Script = null);
