---
name: sandvisor-pr-workflow
description: |
  Defines the mandatory pre-PR verification, independent code review and finding
  triage, post-conflict audit after syncing with main, real-app UI state/flow
  visual feedback, and Pull Request formatting workflow for Sandvisor. Use
  whenever preparing, reviewing, syncing, or opening any pull request in this
  repository.
---

# Sandvisor Pull Request Workflow & Verification Standard

Follow this workflow whenever preparing and opening a pull request in Sandvisor. All rules below are tool-agnostic and apply to every coding agent and contributor.

## 1. Local Build & Test Gate (Before Review)

1. Work on a dedicated branch or worktree cut from the latest `origin/main`. Never push feature or bugfix changes directly to `main`.
2. Verify a clean Release build with warnings treated as errors:
   - `dotnet build Sandvisor.slnx -c Release -p:TreatWarningsAsErrors=true --no-incremental`
3. Run the non-privileged integration and headless UI test suite:
   - `dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --no-build --filter "Category!=PrivilegedHyperV"`
4. If the change touches Native AOT interop, `Sandvisor.Setup`, `Sandvisor.ShellExt`, or `Sandvisor.Cli`, also verify Native AOT `win-x64` publishing cleanly with zero warnings.

## 2. Mandatory Pre-PR Independent Review & Critical Triage

After all code changes and automated tests pass — and **before** opening the pull request — run an independent code review pass (use a separate review agent with read-only access to the full branch diff; run **two independent review rounds** for security-boundary, privilege, installer, or major architectural PRs).

The review pass must check:
- **Correctness and edge cases**: Win32 P/Invoke layouts, Native AOT safety, concurrency/locking, resource disposal, and security boundaries.
- **In-scope completeness**: Nothing agreed in scope was omitted, stubbed, or left half-finished.
- **Functional regressions**: Every existing user workflow potentially affected by the change still works end-to-end.

### Critical Triage Rule (Never Accept Review Findings Blindly)

Review agents can report false positives, speculative edge cases, or out-of-scope redesigns. The primary agent **must never blindly accept every finding**:

1. Independently inspect the exact source lines, callers, and runtime behavior for every reported finding.
2. **Fix** every directly verified, in-scope bug or functional regression, add focused regression test coverage, and re-run the build and test suite.
3. **Reject / filter out** false positives, unverified speculation, and out-of-scope suggestions that conflict with the agreed threat model or PR scope.
4. Briefly report to the user which findings were verified and fixed versus rejected (and why).

### Post-Conflict Audit Pass (After Syncing With Updated `main`)

Whenever syncing a branch with upstream `main` (via merge or rebase) requires resolving conflicts because `main` received new updates, re-run the local build and test gate (for code changes) and run **1 independent read-only audit pass** before pushing or merging.

The post-conflict audit pass must explicitly check two things:
1. **Did conflict resolution break anything?**: Verify that no regressions, dropped or overwritten changes (from either `main` or the PR branch), duplicated logic, or subtle semantic defects were introduced while resolving conflicts.
2. **Did the branch divert from the PR's purpose?**: Verify that the resolved diff stays faithful to the PR's original goal and scope, without distorting the intended behavior or accidentally altering newly merged functionality from `main`.

Apply the same Critical Triage Rule above to every reported finding (report only concrete, verifiable issues backed by exact code evidence; zero findings is expected when conflict resolution is clean).

## 3. Mandatory Real-App UI State & Flow Screenshots (When UI Changes)

Whenever a PR modifies any visible desktop or installer UI (views, layouts, styles, theme tokens, icons, dialogs, or interactive flows):

1. **Render real Sandvisor UI screenshots across every affected state and flow step**:
   - Capture the **actual rendered Sandvisor UI** (for example via `SANDVISOR_CAPTURE_SCREENSHOTS` in Avalonia headless UI integration tests, or by capturing the running app).
   - Seeded or mock data inside the real Sandvisor UI is completely acceptable; hand-drawn wireframes, HTML mocks, or text-only descriptions are **not** acceptable as post-implementation verification.
   - Cover the full relevant user flow and states — such as before/after states, step-by-step interaction states, Light and Dark themes, and default plus compact viewport widths where layout changed.
2. **Keep throwaway screenshots out of Git**:
   - Save review screenshots into a gitignored directory (such as `artifacts/ui-review/<branch-slug>/` or the system temp directory). Never commit temporary PR review PNGs into the repository.
3. **Inspect visually first, then present the UI flow directly to the user**:
   - Visually inspect every rendered image yourself before opening the PR to confirm alignment, contrast, truncation, and zero style drift in untouched areas.
   - Once implementation, tests, and review are complete, **present the rendered state/flow screenshots directly to the user** (using your harness's native image/file display tool or attaching the rendered images with clear per-state captions) so the user can review the complete UI flow immediately alongside the PR link.

## 4. Pull Request Formatting & Hygiene

1. Follow [.github/PULL_REQUEST_TEMPLATE.md](../../../.github/PULL_REQUEST_TEMPLATE.md): provide a clear Summary, Verification results (explicitly noting any privileged Hyper-V tests not executed in a non-elevated session), the required AI Assistance Declaration, and completed Checklist items.
2. Keep pull requests focused on one logical change; avoid unrelated refactors or unsolicited style changes to untouched UI views.
3. Never commit personal machine paths, credentials, secrets, or tool-specific local harness settings (such as model-routing preferences) into the repository.
