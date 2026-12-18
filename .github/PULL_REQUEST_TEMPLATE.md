## Summary

<!-- Describe what this PR changes and why. -->

Fixes #

## Verification

<!-- List the builds, integration tests, independent review triage, or manual checks you ran. -->

- [ ] `dotnet build Sandvisor.slnx -c Release -p:TreatWarningsAsErrors=true` succeeds with 0 warnings and 0 errors
- [ ] Non-privileged integration and UI tests pass (`Category!=PrivilegedHyperV`)
- [ ] Independent pre-PR code review completed; findings verified against code and PR scope (false positives and out-of-scope items filtered out)
- [ ] Post-conflict audit pass completed to verify nothing broke and no diversion from the PR's purpose (if merge/rebase conflicts with `main` were resolved)
- [ ] Real Sandvisor UI state/flow screenshots rendered, visually verified (Light/Dark and relevant states), and presented during review handoff (if UI changed; temporary PNGs not committed)

## AI Assistance Declaration (Required)

<!-- Contributors must declare any AI coding agent or LLM assistance used to produce this PR. -->

- **AI Assistance Level**: <!-- None / Assisted / Primarily AI-generated -->
- **Agent Harness / Tool**: <!-- e.g., Claude Code, Cursor, Codex, GitHub Copilot, Antigravity, or None -->
- **Model(s) Used**: <!-- Exact model name(s) and version(s), or N/A -->
- [ ] I have personally reviewed, tested, and understood every line of code in this pull request.

## Checklist

- [ ] All UI locale catalogs (`en-US`, `zh-CN`, `zh-TW`, `ja-JP`) stay in 100% key parity (if UI strings changed)
- [ ] Upgrade and migration rules followed for any persisted state, SQLite schema, or GuestAgent change
- [ ] No personal machine paths, secrets, or harness metadata committed
