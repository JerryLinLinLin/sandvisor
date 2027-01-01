using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

/// <summary>
/// Covers how software installed by hand in the template editor is found: reading it from the stopped template's
/// disk, comparing it with the previous check, and keeping that information through every way a template is locked.
/// </summary>
public sealed class TemplateDiskSoftwareIntegrationTests : ServiceOrchestratorTestBase
{
    private const string StartMenu = @"C:\ProgramData\Microsoft\Windows\Start Menu\Programs";
    private const string UserDesktop = @"C:\Users\guest\Desktop";
    private const string EditedTemplateId = "tpl-disk-check";

    [Fact]
    public void DiskScanFindsInstalledAndPortableAppsAndIgnoresEverythingElse()
    {
        var disk = new GuestDiskFixture(Path.Combine(TempRoot, "disk"));
        disk.AddMachineProgram(
            "Contoso",
            ("DisplayName", "Contoso Studio 2.1"),
            ("DisplayVersion", "2.1.0"),
            ("Publisher", "Contoso"),
            ("InstallLocation", @"%ProgramFiles%\Contoso"));
        disk.Add32BitProgram(
            "Legacy",
            ("DisplayName", "Legacy Tool"),
            ("DisplayIcon", @"C:\Program Files (x86)\Legacy\legacy.exe,0"));
        disk.AddUserProgram(
            "Chat",
            ("DisplayName", "Chat"),
            ("DisplayIcon", @"%LOCALAPPDATA%\Chat\chat.exe"));
        disk.AddMachineProgram("Part", ("DisplayName", "Contoso Language Pack"), ("ParentKeyName", "Contoso"));
        disk.AddMachineProgram("NoName", ("Publisher", "Contoso"));
        disk.AddMachineProgram("Agent", ("DisplayName", "Guest Helper"), ("InstallLocation", @"C:\Helper\"));
        disk.AddMachineProgram("WebView", ("DisplayName", "Microsoft Edge WebView2 Runtime"));
        disk.WriteHives();

        disk.AddFile(@"C:\Program Files\Contoso\bin\studio.exe");
        disk.AddFile(@"C:\Program Files\Contoso\docs.exe");
        disk.AddFile(@"C:\Program Files (x86)\Legacy\legacy.exe");
        disk.AddFile(@"C:\Users\guest\AppData\Local\Chat\chat.exe");
        disk.AddFile(@"C:\Tools\viewer.exe");
        disk.AddFile(@"C:\Program Files\播放器\播放器.exe");
        disk.AddFile(@"C:\Windows\System32\notepad.exe");

        disk.AddShortcut($@"{StartMenu}\Contoso\Contoso Studio.lnk", @"C:\Program Files\Contoso\bin\studio.exe");
        disk.AddShortcut($@"{StartMenu}\Contoso\Contoso Samples.lnk", @"C:\Program Files\Contoso\docs.exe");
        disk.AddShortcut($@"{StartMenu}\Contoso\Uninstall Contoso Studio.lnk", @"C:\Program Files\Contoso\unins000.exe");
        disk.AddShortcut($@"{UserDesktop}\Viewer.lnk", @"C:\Tools\viewer.exe");
        disk.AddShortcut($@"{UserDesktop}\Notes.lnk", @"C:\Windows\System32\notepad.exe");
        disk.AddShortcut($@"{UserDesktop}\Deleted App.lnk", @"C:\Tools\deleted.exe");

        // An installer on a Chinese system moved this shortcut after creating it: the full path is in code page 936
        // and the relative path no longer points anywhere.
        disk.AddShortcut(
            $@"{StartMenu}\播放器.lnk",
            target: null,
            relativePath: @"..\Program Files\播放器\播放器.exe",
            workingDirectory: @"C:\Program Files\播放器",
            ansiTargetBytes: [.. @"C:\Program Files\"u8, 0xB2, 0xA5, 0xB7, 0xC5, 0xC6, 0xF7, .. @"\x.exe"u8]);

        IReadOnlyList<TemplateSoftwareEntry> found = TemplateSoftwareDiskScanner.ScanVolume(
            disk.VolumeRoot,
            GuestDiskFixture.UserName,
            [@"Helper\"],
            TestContext.Current.CancellationToken);

        Assert.Equal(
            ["Chat", "Contoso Studio 2.1", "Legacy Tool", "Viewer", "播放器"],
            found.Select(static entry => entry.DisplayName).Order(StringComparer.Ordinal));

        TemplateSoftwareEntry studio = found.Single(static entry => entry.DisplayName == "Contoso Studio 2.1");
        Assert.Equal("2.1.0", studio.Version);
        Assert.Equal(new GuestAppLaunchTarget(GuestAppLaunchKind.Shortcut, $@"{StartMenu}\Contoso\Contoso Studio.lnk"), studio.LaunchTarget);
        Assert.True(studio.IsLaunchableGuiApp);

        TemplateSoftwareEntry legacy = found.Single(static entry => entry.DisplayName == "Legacy Tool");
        Assert.Equal(new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files (x86)\Legacy\legacy.exe"), legacy.LaunchTarget);
        Assert.False(legacy.IsLaunchableGuiApp);

        Assert.Equal(TemplateSoftwareSource.Shortcut, found.Single(static entry => entry.DisplayName == "Viewer").Source);
    }

    [Fact]
    public void EveryFoundAppCanBeSavedAndStarted()
    {
        string longName = $"{new string('a', ResourceNameValidator.MaxLength - 1)} {new string('b', 40)}";
        var disk = new GuestDiskFixture(Path.Combine(TempRoot, "disk"));
        disk.AddMachineProgram("Long", ("DisplayName", longName));
        disk.AddMachineProgram("Lines", ("DisplayName", "Two\r\nLines"));
        disk.WriteHives();
        disk.AddFile(@"C:\Tools\viewer.exe");
        disk.AddShortcut($@"{UserDesktop}\Viewer.lnk", @"C:\Tools\viewer.exe");
        disk.AddShortcut($@"{UserDesktop}\Cannot{'\u0085'}Start.lnk", @"C:\Tools\viewer.exe");

        IReadOnlyList<TemplateSoftwareEntry> onDisk = TemplateSoftwareDiskScanner.ScanVolume(
            disk.VolumeRoot,
            GuestDiskFixture.UserName,
            [],
            TestContext.Current.CancellationToken);
        IReadOnlyList<TemplateSoftwareEntry> fromGuest = TemplateSoftwareJobCoordinator.SanitizeGuestInventoryEntries(
            [new TemplateSoftwareEntry(longName), new TemplateSoftwareEntry("Two\r\nLines"), new TemplateSoftwareEntry("\u0085")]);

        Assert.Equal(3, onDisk.Count);
        Assert.Equal(2, fromGuest.Count);
        Assert.All(onDisk.Concat(fromGuest), static entry =>
        {
            Assert.True(ResourceNameValidator.TryNormalize(entry.DisplayName, out string saved));
            Assert.Equal(saved, entry.DisplayName);
        });
        Assert.Equal(
            new GuestAppLaunchTarget(GuestAppLaunchKind.Shortcut, $@"{UserDesktop}\Viewer.lnk"),
            Assert.Single(onDisk, static entry => entry.Source == TemplateSoftwareSource.Shortcut).LaunchTarget);
    }

    [Fact]
    public void DiskScanNeverFollowsLinksOutOfTheTemplateDisk()
    {
        string outside = Path.Combine(TempRoot, "host-only");
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "secret.exe"), "host file");

        var disk = new GuestDiskFixture(Path.Combine(TempRoot, "disk"));
        disk.WriteHives();
        disk.AddShortcut(@"C:\Elsewhere\Planted.lnk", @"C:\Jump\secret.exe");
        TestFsHelpers.CreateNtfsJunction(disk.GetHostPath(@"C:\Jump"), outside);
        Directory.CreateDirectory(disk.GetHostPath(StartMenu));
        TestFsHelpers.CreateNtfsJunction(disk.GetHostPath($@"{StartMenu}\Linked"), disk.GetHostPath(@"C:\Elsewhere"));
        disk.AddShortcut($@"{UserDesktop}\Through Junction.lnk", @"C:\Jump\secret.exe");
        disk.AddShortcut($@"{UserDesktop}\Parent Path.lnk", @"C:\..\host-only\secret.exe");
        disk.AddShortcut($@"{UserDesktop}\Device Path.lnk", @"\\?\C:\Windows\explorer.exe");
        disk.AddShortcut($@"{UserDesktop}\Network.lnk", @"\\server\share\tool.exe");

        Assert.Empty(TemplateSoftwareDiskScanner.ScanVolume(
            disk.VolumeRoot,
            GuestDiskFixture.UserName,
            [],
            TestContext.Current.CancellationToken));
    }

    public enum DiskDamage
    {
        MachineHiveUnreadable,
        UserHiveUnreadable,
        MachineHiveChangesLost,
        ProfileFolderIsLink,
    }

    [Theory]
    [InlineData(DiskDamage.MachineHiveUnreadable)]
    [InlineData(DiskDamage.UserHiveUnreadable)]
    [InlineData(DiskDamage.MachineHiveChangesLost)]
    [InlineData(DiskDamage.ProfileFolderIsLink)]
    public void DiskScanFailsInsteadOfReportingAnIncompleteResult(DiskDamage damage)
    {
        var disk = new GuestDiskFixture(Path.Combine(TempRoot, "disk"));
        disk.AddMachineProgram("Contoso", ("DisplayName", "Contoso Studio"));
        disk.WriteHives();
        switch (damage)
        {
            case DiskDamage.MachineHiveUnreadable:
                File.WriteAllBytes(disk.SoftwareHivePath, new byte[8192]);
                break;
            case DiskDamage.UserHiveUnreadable:
                File.WriteAllBytes(disk.UserHivePath, new byte[8192]);
                break;
            case DiskDamage.MachineHiveChangesLost:
                // Windows raises the first sequence number before it writes, and the log with the changes is gone.
                byte[] hive = File.ReadAllBytes(disk.SoftwareHivePath);
                hive[4]++;
                File.WriteAllBytes(disk.SoftwareHivePath, hive);
                File.Delete(disk.SoftwareHivePath + ".LOG1");
                File.Delete(disk.SoftwareHivePath + ".LOG2");
                break;
            case DiskDamage.ProfileFolderIsLink:
                // On a hostile disk the target can be a network share, so the link itself must already stop the scan.
                string profile = Path.GetDirectoryName(disk.UserHivePath)!;
                string elsewhere = Path.Combine(TempRoot, "elsewhere");
                Directory.CreateDirectory(elsewhere);
                Directory.Delete(profile, recursive: true);
                TestFsHelpers.CreateNtfsJunction(profile, elsewhere);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(damage), damage, null);
        }

        Assert.Throws<InvalidDataException>(() => TemplateSoftwareDiskScanner.ScanVolume(
            disk.VolumeRoot,
            GuestDiskFixture.UserName,
            [],
            TestContext.Current.CancellationToken));
    }

    [Fact]
    public void CraftedHiveThatListsOneKeyManyTimesIsReadOnlyOnce()
    {
        const int KeyCount = 40;
        var disk = new GuestDiskFixture(Path.Combine(TempRoot, "disk"));
        for (int i = 0; i < KeyCount; i++)
        {
            disk.AddMachineProgram($"App{i}", ("DisplayName", $"App {i}"), ("Filler", new string('x', 400)));
        }

        disk.WriteHives();

        // Point every entry of the key list (signature, count, then offset and hash per key) at the first key.
        byte[] hive = File.ReadAllBytes(disk.SoftwareHivePath);
        int list = hive.AsSpan().IndexOf(new byte[] { (byte)'l', (byte)'f', KeyCount, 0 });
        Assert.True(list > 0);
        for (int i = 1; i < KeyCount; i++)
        {
            hive.AsSpan(list + 4, 4).CopyTo(hive.AsSpan(list + 4 + (i * 8), 4));
        }

        File.WriteAllBytes(disk.SoftwareHivePath, hive);

        var records = new List<IReadOnlyDictionary<string, string>>();
        Assert.True(OfflineRegistryHiveDiffer.TryReadSubkeyValues(
            disk.VolumeRoot,
            @"Windows\System32\config\SOFTWARE",
            [@"Microsoft\Windows\CurrentVersion\Uninstall"],
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "DisplayName" },
            records,
            TestContext.Current.CancellationToken));
        Assert.Equal(["DisplayName"], Assert.Single(records).Keys);
    }

    [Fact]
    public void DiskComparisonTellsNewAppsFromUpgradesAndKeepsWhatTheDiskCannotShow()
    {
        TemplateSoftwareEntry[] inventory =
        [
            new("7-Zip 24.09 (x64)", "7zip.7zip", "24.09", Source: TemplateSoftwareSource.Store, IconKey: "7zip"),
            new("Python 3.11.9", null, "3.11.9"),
            new("Windows Terminal", "Microsoft.WindowsTerminal", Source: TemplateSoftwareSource.Store),
            new("Old Tool", null),
            new("Chrome", "Google.Chrome", Source: TemplateSoftwareSource.Store, IsNewlyFound: false),
        ];
        TemplateSoftwareEntry[] onDisk =
        [
            new("7-Zip 25.01 (x64)", null, "25.01"),
            new("Python 3.11.9", null, "3.11.9"),
            new("Python 3.12.4", null, "3.12.4"),
            new("Chrome", null),
            new("Contoso Studio", null),
            new("Microsoft OneDrive", null),
            new("Viewer", Source: TemplateSoftwareSource.Shortcut),
            new("Old Viewer", Source: TemplateSoftwareSource.Shortcut),
        ];

        TemplateDiskMergeResult result = TemplateSoftwareMerger.MergeDiskScan(
            inventory,
            onDisk,
            lastSnapshot: ["7-Zip 24.09 (x64)", "Python 3.11.9", "Old Tool", "Old Viewer"],
            markNewlyFound: true);

        Assert.Equal(
            ["Contoso Studio", "Python 3.12.4", "Viewer"],
            result.Inventory.Where(static entry => entry.IsNewlyFound == true).Select(static entry => entry.DisplayName));

        // Upgraded and Store apps keep their WinGet identity. Uninstalled apps disappear.
        TemplateSoftwareEntry sevenZip = result.Inventory.Single(static entry => entry.WingetId == "7zip.7zip");
        Assert.Equal("7zip", sevenZip.IconKey);
        Assert.Contains(result.Inventory, static entry => entry.WingetId == "Microsoft.WindowsTerminal");
        Assert.DoesNotContain(result.Inventory, static entry => entry.DisplayName is "Old Tool" or "Old Viewer");

        // A later check with nothing installed keeps the mark and adds none.
        TemplateDiskMergeResult again = TemplateSoftwareMerger.MergeDiskScan(
            result.Inventory,
            onDisk,
            result.DiskSnapshot,
            markNewlyFound: true);
        Assert.Equal(
            ["Contoso Studio", "Python 3.12.4", "Viewer"],
            again.Inventory.Where(static entry => entry.IsNewlyFound == true).Select(static entry => entry.DisplayName));

        // An in-guest scan whose "winget list" returned nothing must not lose what was known before.
        IReadOnlyList<TemplateSoftwareEntry> rescanned = TemplateSoftwareMerger.MergeGuestScan(
            again.Inventory,
            [
                new("7-Zip 25.01 (x64)", null, "25.01"),
                new("Contoso Studio", null, IconKey: "manual-contoso"),
                new("Contoso Notes", null),
                new("Paint", null, Category: "builtin"),
            ],
            again.DiskSnapshot,
            markNewlyFound: true);
        Assert.Equal("7zip.7zip", rescanned.Single(static entry => entry.DisplayName.StartsWith("7-Zip", StringComparison.Ordinal)).WingetId);
        Assert.True(rescanned.Single(static entry => entry.DisplayName == "Contoso Studio").IsNewlyFound);
        Assert.Contains(rescanned, static entry => entry.DisplayName == "Viewer");

        // A Store app has no uninstall record, so only the in-guest scan can report it as new.
        Assert.True(rescanned.Single(static entry => entry.DisplayName == "Contoso Notes").IsNewlyFound);
        Assert.Null(rescanned.Single(static entry => entry.DisplayName == "Paint").IsNewlyFound);
    }

    [Fact]
    public void GuestScanReportsStoreAppsAsNewOnlyWhenItKnowsWhichOnesWereThereBefore()
    {
        TemplateSoftwareEntry terminal = new("Windows Terminal", "Microsoft.WindowsTerminal", Source: TemplateSoftwareSource.Store);
        TemplateSoftwareEntry git = new("Git", "Git.Git", Source: TemplateSoftwareSource.Store);

        // The first edit ended with a shutdown inside Windows, so only the disk was read and it shows no Store apps.
        IReadOnlyList<TemplateSoftwareEntry> first = TemplateSoftwareMerger.MergeGuestScan(
            [new("Microsoft Edge", null, Category: "builtin")],
            [terminal, git],
            lastSnapshot: ["Microsoft Edge"],
            markNewlyFound: true);
        Assert.All(first, static entry => Assert.Null(entry.IsNewlyFound));

        // "winget list" fails once. The Store app stays, so the next working scan does not take it for a new app.
        IReadOnlyList<TemplateSoftwareEntry> withoutWinget = TemplateSoftwareMerger.MergeGuestScan(
            first,
            [new("Git", null)],
            lastSnapshot: ["Microsoft Edge", "Git"],
            markNewlyFound: true);
        IReadOnlyList<TemplateSoftwareEntry> recovered = TemplateSoftwareMerger.MergeGuestScan(
            withoutWinget,
            [terminal, git, new("Contoso Notes", "Contoso.Notes")],
            lastSnapshot: ["Microsoft Edge", "Git"],
            markNewlyFound: true);
        Assert.Equal("Contoso Notes", Assert.Single(recovered, static entry => entry.IsNewlyFound == true).DisplayName);
    }

    [Fact]
    public void UpgradedRenamedAndRemovedAppsAreRecognizedAcrossChecks()
    {
        string[] before =
        [
            "Contoso Runtime (x64) - 14.38.33135",
            "Contoso Runtime (x86) - 14.38.33135",
            "Contoso SDK 6.0.1",
            "Contoso SDK 8.0.1",
            "Contoso Chat",
            "7-Zip 24.09 (x64)",
        ];
        TemplateSoftwareEntry chat = new("Contoso Chat", "Contoso.Chat", Source: TemplateSoftwareSource.Store);
        TemplateSoftwareEntry sevenZip = new("7-Zip 24.09 (x64)", "7zip.7zip", Source: TemplateSoftwareSource.Store);

        // The in-guest scan recognizes the renamed app by its WinGet ID and the disk check must not report it again.
        IReadOnlyList<TemplateSoftwareEntry> scanned = TemplateSoftwareMerger.MergeGuestScan(
            [chat, sevenZip],
            [chat with { DisplayName = "Contoso Teams" }, sevenZip],
            before,
            markNewlyFound: true);
        TemplateDiskMergeResult upgraded = TemplateSoftwareMerger.MergeDiskScan(
            scanned,
            [
                new("Contoso Runtime (x64) - 14.40.33810", null),
                new("Contoso Runtime (x86) - 14.40.33810", null),
                new("Contoso SDK 6.0.2", null),
                new("Contoso SDK 8.0.2", null),
                new("Contoso Teams", null),
                new("7-Zip 25.01 (x64)", null),
            ],
            before,
            markNewlyFound: true);
        Assert.DoesNotContain(upgraded.Inventory, static entry => entry.IsNewlyFound == true);
        Assert.Contains(upgraded.Inventory, static entry => entry.WingetId == "7zip.7zip");

        // The inventory still has the old name of 7-Zip. It disappears all the same once the app is uninstalled.
        TemplateDiskMergeResult removed = TemplateSoftwareMerger.MergeDiskScan(
            upgraded.Inventory,
            [new("Contoso Teams", null)],
            upgraded.DiskSnapshot,
            markNewlyFound: true);
        Assert.Equal("Contoso.Chat", Assert.Single(removed.Inventory).WingetId);

        // One Python was uninstalled and the other one updated. The names do not show which is which, so both apps stay.
        // When the other one was not updated, it is clear which app has to go.
        TemplateSoftwareEntry[] pythons = [new("Python 3.11.5 (64-bit)"), new("Python 3.12.1 (64-bit)")];
        SandboxAppEntry[] savedPythons =
        [
            .. pythons.Select(static python => new SandboxAppEntry(
                python.DisplayName,
                "S-1-5-21-1-2-3-1001",
                python.DisplayName,
                "tpl",
                GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(null, python.DisplayName))),
        ];
        Assert.Equal(
            savedPythons,
            TemplateSoftwareMerger.RemoveUninstalledApps(savedPythons, "tpl", pythons, [new("Python 3.12.7 (64-bit)")])!);
        Assert.Same(
            savedPythons[1],
            Assert.Single(TemplateSoftwareMerger.RemoveUninstalledApps(savedPythons, "tpl", pythons, [pythons[1]])!));

        // WinGet can list the same software under another ID than before. That is not an uninstall.
        SandboxAppEntry savedNode = new("app-node", "S-1-5-21-1-2-3-1001", "Node.js", "tpl", "OpenJS.NodeJS.LTS", "OpenJS.NodeJS.LTS");
        TemplateSoftwareEntry[] relisted = [new("Contoso Chat", "Contoso.Chat"), new("Node.js", "OpenJS.NodeJS")];
        Assert.Single(TemplateSoftwareMerger.RemoveUninstalledApps(
            [savedNode],
            "tpl",
            [new("Node.js", "OpenJS.NodeJS.LTS")],
            relisted)!);
        Assert.Equal(1, TemplateSoftwareMerger.FindAppEntry(relisted, savedNode.WingetId, savedNode.AppKey, savedNode.DisplayName));

        // Without an earlier check nothing can be called new, but a portable app must still show up.
        TemplateDiskMergeResult firstCheck = TemplateSoftwareMerger.MergeDiskScan(
            previous: null,
            [new("Viewer", Source: TemplateSoftwareSource.Shortcut)],
            lastSnapshot: null,
            markNewlyFound: true);
        Assert.Null(Assert.Single(firstCheck.Inventory).IsNewlyFound);
    }

    [Fact]
    public async Task LockingReportsNewAppsAndAFailedCheckCanBeRetriedAfterTheTemplateIsLocked()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        bool diskReadable = false;
        DiskScan = (_, _, _, _) => diskReadable
            ? Task.FromResult<IReadOnlyList<TemplateSoftwareEntry>>([new("Git", null), new("Contoso Studio", null)])
            : Task.FromException<IReadOnlyList<TemplateSoftwareEntry>>(new InvalidDataException("damaged hive"));
        await SeedEditedTemplateAsync([new("Git", "Git.Git", Source: TemplateSoftwareSource.Store)], ct);

        // The template is locked even though its disk could not be read, and it says that the check is still due.
        SoftwareTemplateRecord locked = await SealTemplateViaPipeAsync(EditedTemplateId, ct);
        Assert.True(locked.IsSealedReadOnly);
        Assert.True(locked.NeedsSoftwareCheck);
        Assert.Single(locked.SoftwareInventory!);

        IpcResponse stillFailing = await RefreshSoftwareAsync(ct);
        Assert.False(stillFailing.Success);
        Assert.True((await ConfigStore.GetTemplateAsync(EditedTemplateId, ct))!.NeedsSoftwareCheck);

        diskReadable = true;
        IpcResponse retried = await RefreshSoftwareAsync(ct);
        Assert.True(retried.Success, retried.ErrorMessage);
        Assert.Null(retried.Template!.NeedsSoftwareCheck);
        Assert.True(retried.Template.IsSealedReadOnly);
        Assert.Equal("Git.Git", retried.Template.SoftwareInventory!.Single(static entry => entry.DisplayName == "Git").WingetId);
        Assert.True(retried.Template.SoftwareInventory!.Single(static entry => entry.DisplayName == "Contoso Studio").IsNewlyFound);

        // The list used for the next comparison stays inside the service.
        Assert.Null(retried.Template.SoftwareDiskSnapshot);
        Assert.All(retried.State!.Templates, static template => Assert.Null(template.SoftwareDiskSnapshot));
        Assert.Equal(
            ["Git", "Contoso Studio"],
            (await ConfigStore.GetTemplateAsync(EditedTemplateId, ct))!.SoftwareDiskSnapshot);

        // A refresh that arrives while the service is still locking the template waits and keeps the result.
        SoftwareTemplateRecord saved = (await ConfigStore.GetTemplateAsync(EditedTemplateId, ct))!;
        await ConfigStore.UpsertTemplateAsync(saved with { IsSealedReadOnly = false }, ct);
        Task<IpcResponse> waiting;
        using (await Orchestrator.RuntimeCoordinator.AcquireSandboxLockAsync(
            SandboxRuntimeCoordinator.GetMaintenanceSandboxId(EditedTemplateId),
            ct))
        {
            waiting = RefreshSoftwareAsync(ct);
            Assert.NotSame(waiting, await Task.WhenAny(waiting, Task.Delay(TimeSpan.FromMilliseconds(500), ct)));
            await ConfigStore.UpsertTemplateAsync(saved with { IsSealedReadOnly = true }, ct);
        }

        Assert.True((await waiting).Success);
        Assert.True((await ConfigStore.GetTemplateAsync(EditedTemplateId, ct))!.IsSealedReadOnly);
    }

    [Fact]
    public async Task UninstallingSoftwareRemovesItsSavedAppsForEveryUserAndNothingElse()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        IReadOnlyList<TemplateSoftwareEntry>? onDisk = null;
        DiskScan = (_, _, _, _) => onDisk is null
            ? Task.FromException<IReadOnlyList<TemplateSoftwareEntry>>(new InvalidDataException("damaged hive"))
            : Task.FromResult(onDisk);
        TemplateSoftwareEntry chat = new("Contoso Chat", "Contoso.Chat", Source: TemplateSoftwareSource.Store);
        TemplateSoftwareEntry sdk6 = new("Contoso SDK 6.0.1", Source: TemplateSoftwareSource.Manual);
        TemplateSoftwareEntry sdk8 = new("Contoso SDK 8.0.1", Source: TemplateSoftwareSource.Manual);
        TemplateSoftwareEntry studio = new("Contoso Studio", Source: TemplateSoftwareSource.Manual);
        await SeedEditedTemplateAsync([chat, sdk6, sdk8, studio], ct);

        await SaveAppAsync("app-chat", chat);
        await SaveAppAsync("app-chat-hidden", chat, ownerSid: "S-1-5-21-1-2-3-1002", isHidden: true);
        await SaveAppAsync("app-studio-renamed", studio, displayName: "Contoso Chat");
        await SaveAppAsync("app-sdk6-renamed", sdk6, displayName: "Old SDK");
        await SaveAppAsync("app-sdk8", sdk8);
        await SaveAppAsync("app-unknown", new TemplateSoftwareEntry("Never In The Inventory"));
        await SaveAppAsync("app-chat-elsewhere", chat, templateId: "tpl-other");

        // A failed check proves nothing, so every app stays.
        _ = await SealTemplateViaPipeAsync(EditedTemplateId, ct);
        Assert.Equal(7, (await ConfigStore.GetStateAsync(ct)).Apps!.Count);

        // Chat is gone, and both SDKs were updated, which changes their names.
        onDisk = [new("Contoso SDK 6.0.2", null), new("Contoso SDK 8.0.2", null), new("Contoso Studio", null)];
        Assert.True((await RefreshSoftwareAsync(ct)).Success);
        Assert.Equal(
            ["app-chat-elsewhere", "app-sdk6-renamed", "app-sdk8", "app-studio-renamed", "app-unknown"],
            (await ConfigStore.GetStateAsync(ct)).Apps!.Select(static app => app.Id).Order(StringComparer.Ordinal));

        // The renamed tile follows its own software, and not the app whose name it has. One SDK was uninstalled and the
        // other one updated. The names do not show which is which, so neither app is removed.
        onDisk = [new("Contoso SDK 8.0.3", null)];
        Assert.True((await RefreshSoftwareAsync(ct)).Success);
        Assert.Equal(
            ["app-chat-elsewhere", "app-sdk6-renamed", "app-sdk8", "app-unknown"],
            (await ConfigStore.GetStateAsync(ct)).Apps!.Select(static app => app.Id).Order(StringComparer.Ordinal));

        Task SaveAppAsync(
            string id,
            TemplateSoftwareEntry software,
            string? displayName = null,
            string ownerSid = "S-1-5-21-1-2-3-1001",
            string templateId = EditedTemplateId,
            bool isHidden = false) => ConfigStore.UpsertAppAsync(
                new SandboxAppEntry(
                    id,
                    ownerSid,
                    displayName ?? software.DisplayName,
                    templateId,
                    GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(software.WingetId, software.DisplayName),
                    software.WingetId,
                    IsHidden: isHidden),
                ct);
    }

    private async Task SeedEditedTemplateAsync(IReadOnlyList<TemplateSoftwareEntry> inventory, CancellationToken cancellationToken)
    {
        await StartServiceStackAsync(cancellationToken);
        await DisableWarmStandbyAsync(cancellationToken);
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-disk-check", "Base", cancellationToken);

        string vhdxPath = Path.Combine(ConfigStore.TemplatesDirectory, $"{EditedTemplateId}.vhdx");
        VhdxManager.CreateDifferencingVhdx(vhdxPath, baseImage.VhdxPath);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string[] names = [.. inventory.Select(static entry => entry.DisplayName)];
        await ConfigStore.UpsertTemplateAsync(
            new SoftwareTemplateRecord(
                Id: EditedTemplateId,
                Name: "Edited",
                Description: string.Empty,
                BaseImageId: baseImage.Id,
                VhdxPath: vhdxPath,
                InstalledSoftware: names,
                IsSealedReadOnly: false,
                CreatedAtUtc: now,
                UpdatedAtUtc: now,
                TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
                SoftwareInventory: inventory,
                SoftwareDiskSnapshot: names,
                NeedsSoftwareCheck: true),
            cancellationToken);
    }

    private Task<IpcResponse> RefreshSoftwareAsync(CancellationToken cancellationToken) => Client.SendAsync(
        new IpcRequest(
            Guid.NewGuid().ToString("N"),
            IpcCommandNames.RefreshTemplateSoftwareInventory,
            TemplateId: EditedTemplateId),
        cancellationToken);
}
