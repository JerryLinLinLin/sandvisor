---
name: sandvisor-live-e2e-regression
description: ONLY load and use this skill when the user explicitly asks to run a comprehensive live end-to-end test, full feature-set test, full-functionality regression test, or pre-release live QA pass by building, installing, and directly operating Sandvisor on the local Windows 11 host. Do NOT load for normal feature development, bug fixes, CI checks, single-feature debugging, general sandvisor CLI usage, or writing automated xUnit test classes (use sandvisor-testing instead).
---

# Sandvisor Live Full-Functionality End-to-End Regression Playbook

Run a hands-on, full-functionality regression pass by building a local unsigned Sandvisor installer from the target commit/branch, installing it directly on this Windows 11 Hyper-V host, and actively operating the real product end-to-end.

## 1. Core Principles

1. **Operate the real installed product — do not substitute xUnit test classes**:
   - Directly drive real `Sandvisor.Service`, `Sandvisor.App.exe`, `sandvisor.exe`, real Hyper-V VMs, GuestAgent, RAIL windows, Desktop UI, Software Store, host VPN adapters, and injected native hooks.
   - Only add automated xUnit regression tests **after** discovering and fixing a genuine generic bug (before opening the PR).
2. **Discover current surfaces dynamically so nothing is missed**:
   - Do not rely on memorized flags or static test scripts. At the start of every run, inspect `git log <last-formal-release>..HEAD`, `docs/feature-list.md`, `AGENTS.md`, and the installed build's own CLI help / embedded skill docs to design concrete live scenarios tailored to the current codebase.
3. **Prioritize the formal-release delta, then cover every major product direction**:
   - Identify the latest **formal (stable) release tag** (`vX.Y.Z`, excluding `-rc.*`/`-beta.*`) and verify **every user-facing PR/change** between that tag and `HEAD` with realistic end-to-end scenarios.
   - Also sweep all baseline functional directions in Section 3 so regressions in pre-existing features never go undetected.
4. **Verify real side effects, not just exit codes**:
   - Inspect service/app/guest logs, Windows Event Logs, hypervisor state (`hcsdiag list`), file integrity across restarts, live process survival across hibernation resume, telemetry drop counters, PE/signature properties, and visually inspect rendered UI/GUI screenshots.
5. **Host safety & clean workspace**:
   - Never touch anything under `C:\ProgramData` outside `C:\ProgramData\Sandvisor` (and `SandvisorUpdates` via Sandvisor itself); never mutate Base Image or Template VHDXs that have children; preserve existing user Base Images (`--keep-data` on uninstall/reinstall unless asked otherwise).
   - Keep all throwaway payloads, scripts, logs, dumps, and screenshots outside the Git repository (scratch directory or `%TEMP%`).
6. **Strict generic-bug triage**:
   - Diagnose every anomaly from primary forensic evidence before editing code.
   - Fix **only** generic, verifiable Sandvisor bugs. Never add machine-specific workarounds and never weaken intentional security, tamper, or anti-evasion detections. Clearly report rejected/out-of-scope observations with evidence.

---

## 2. End-to-End Execution Workflow

1. **Sync & Inspect Host**:
   - Sync a dedicated branch/worktree with `origin/main` (or the requested ref).
   - Assess the local Windows 11 host: elevation/UAC behavior, existing Sandvisor install, preserved Base Images/templates/sandboxes, GPU hardware, active host VPN TUN adapters, and active host keyboard/IME layouts.
2. **Derive the Live Test Plan**:
   - Find the latest formal release tag (`vX.Y.Z`, non-prerelease) and inspect every commit/PR up to `HEAD`.
   - Combine explicit live scenarios for every post-release change with the complete coverage directions in Section 3, figuring out the exact live commands, UI flows, and probes from the current repo and installed build.
3. **Local Unsigned Build & Clean Host Install**:
   - Build an unsigned local installer (`scripts/Build-Installer.ps1 -Version <ver>-local.1`) verifying native hook PE/IC gates and Native AOT publishes pass cleanly.
   - Uninstall any prior installed version preserving user data (`--keep-data`), install the local build, verify CLI/Service version alignment and host health, and provision clearly named temporary test templates/sandboxes (reusing existing compatible Base Images when present).
4. **Execute Full-Functionality Live Tests**:
   - Run all planned delta and baseline scenarios directly on the host across CLI, real Desktop UI, RAIL windows, headless workloads, networking, storage, telemetry/hooking, and diagnostics.
   - Visually inspect captured screenshots and audit logs/event logs/hypervisor state after each stage.
5. **Investigate, Triage & Fix Generic Bugs**:
   - For any failure, hang, leak, corruption, or unexpected signal, gather hard evidence (service/app/guest logs, Event Logs, hypervisor state, minidumps/stacks) and classify strictly into: **Generic Sandvisor Bug (fix)**, **Machine-Specific Environment Quirk (do not hack)**, or **Intentional Security Behavior (preserve)**.
   - Implement clean, minimal fixes following the repository's coding/AOT/upgrade skills and add focused automated regression tests covering each fixed invariant.
6. **Rebuild, Live In-Place Upgrade & Re-Verify on Hardware**:
   - Run the full Release build (`TreatWarningsAsErrors=true`) and non-privileged CI test suite.
   - Build an incremented local installer (`<ver>-local.2`) and perform a **live in-place upgrade** (`--update`) on this host (also testing upgrade and GuestAgent hot-update paths).
   - **Re-run every previously failed scenario and adjacent flows live on real hardware** to confirm the fixes and zero regressions. Repeat Steps 5–6 if anything else surfaces.
7. **Pre-PR Verification, Multi-Round Peer Review, Host Cleanup & Unified PR**:
   - Verify Native AOT `win-x64` publishes cleanly for all affected projects.
   - Run independent read-only peer review (2 rounds for multi-subsystem, lifecycle, security, or interop fixes), critically triage findings, fix confirmed issues, and re-verify until a review round returns 0 concrete defects.
   - Clean up temporary test sandboxes/clones/temp files (reporting what remains on the host), sync with `origin/main`, and open **one unified PR** filling out `.github/PULL_REQUEST_TEMPLATE.md` completely and verifying `ci-gate` passes.

---

## 3. Full-Functionality Coverage Directions

Cover every direction below (adapting specific probes dynamically from `docs/feature-list.md`, `git log`, and the installed build):

1. **Post-Release Delta (Last Formal Release -> `HEAD`)**:
   - Every new feature, setting, protocol change, hook/telemetry rule, UI view/flow, CLI command/flag, and bug fix landed since the previous stable release, exercising both primary user paths and edge/error cases.
2. **Installer, Prerequisites, Upgrades & Update Channels**:
   - Local unsigned installer build & native gates, data-preserving uninstall, clean install, live in-place `--update` upgrade + GuestAgent hot-update, host prerequisite diagnostics, and Stable/Pre-release update feed checks.
3. **Base Images, Templates, Provisioning & Software Store**:
   - Immutable base image reuse and compatibility boundaries; template creation & non-interactive specialization (including guest performance/security toggles), clone/rename/seal/default/delete, and interactive maintenance desktop; real Desktop UI Software Store (curated catalog, live WinGet search, host-side manifest/detail inspection without booting a VM, real silent install/update, uninstalling on the template desktop with its app disappearing from the Apps page, installed inventory & icons, auto-seal, and verifying installed software inside derived sandboxes).
4. **Quick Launch, File Delivery, Startup Acceleration & Shell Integration**:
   - Ephemeral and persistent launches; Warm Standby pre-boot, session priming, fast claim, and replenishment; isolated file copy, single/multi-file read-only Plan 9 mapping, read-only & read-write folder sharing, sensitive host-path blocking, and host-installed executable guidance; universal file associations (executables, scripts, documents, archives, Store/MSIX apps); Windows 11 File Explorer sparse-MSIX context menu, background launch notifications, and clean CLI-to-App cold-start handoff.
5. **Core Virtualization, Lifecycle, Storage & Recovery**:
   - Full Windows 11 guest execution; three-signal exit tracking and ephemeral auto-cleanup; persistent stop/start/restart verifying fast graceful shutdown, zero guest service shutdown hangs, and NTFS file integrity across restarts; guest-initiated OS reboot recovery; snapshots (create, rollback, delete by ID and display name) and offline disk compaction; hibernation saved-state save & resume (confirming zero leaked hypervisor instances, genuine live memory/process survival, telemetry continuity, and safe cold-boot fallback when invalidated); live config updates and temporary session share mounts.
6. **Graphics (GPU-PV), Networking Isolation, VPN Tunnel & Peripherals**:
   - Opt-in GPU-PV acceleration and software-rendering fallback; Offline (adapter-free) mode; Internet-Only isolation (public access allowed; host, private LAN/RFC1918, CGNAT, private IPv6, and peer sandboxes blocked); Custom NAT live ACL allowlists and Layer 2 bridge configuration; Host VPN TUN tunnel routing (when a host VPN adapter is available) with DNS forwarding, kill-switch / leak protection, and zero false-positive tamper alerts; compute/device redirection and clipboard direction enforcement.
7. **Seamless Windows (RAIL), Multi-Sandbox GUI & Guest UAC Automation**:
   - Native RAIL window projection and color-coded security borders; High-DPI scaling and host keyboard/IME layout compatibility (especially non-English/CJK host IMEs against different guest locales); full in-sandbox GUI inspection and driving (session status, window enumeration/control, app launch, waits, UIA snapshots & visually inspected annotated screenshots, mouse/keyboard input, stale-ref protection); concurrent multi-sandbox GUI automation without host cursor hijacking; explicit in-sandbox UAC prompt inspection, deny, and approve (guest-only elevation).
8. **Behavior Telemetry, Deep API Tracing, Stealth & Forensics**:
   - Kernel ETW tracking (process trees with 64-bit start keys, files, registry persistence, network) and zero drop-rate health checks; opt-in C17 deep API tracing across x64, x86/WoW64, non-EXE launchers, and `.NET`/script/TLS/syscall boundaries; in-memory Authenticode stripping, randomized neutral DLL staging, and Zero-Trust anti-tamper self-defense; live process memory dumps; live & offline VHDX + Registry hive diffing and bounded Artifact extraction; CLI and Inspector filter/query parity; benign-workload false-positive auditing.
9. **Desktop Shell, Tray Host, Localization, Diagnostics & CLI/Skills/Privilege Boundaries**:
   - Real running `Sandvisor.App` visual & functional verification across all primary views (Home, Sandboxes, Templates, Base Images, Behavior Inspector, persisted Activity Log, searchable Settings, multi-locale UI & licenses); closing UI into the thin Win32 tray host and status flyout; online (elevated) and offline HMAC-redacted diagnostics export verifying zero personal-data leakage; headless `exec`, background jobs, bidirectional `cp`, embedded AI skill management, and per-user / UAC elevation boundaries.
