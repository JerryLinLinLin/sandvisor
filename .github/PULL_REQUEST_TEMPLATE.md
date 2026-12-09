## Summary

<!-- Describe what this PR changes and why. -->

Fixes #

## Verification

<!-- List the builds, integration tests, or manual checks you ran. Include screenshots for UI changes. -->

- [ ] `dotnet build Sandvisor.slnx -c Release` succeeds with 0 warnings and 0 errors
- [ ] Non-privileged integration and UI tests pass (`Category!=PrivilegedHyperV`)
- [ ] Light and Dark theme screenshots checked (if UI changed)

## AI Assistance Declaration (Required)

<!-- Contributors must declare any AI coding agent or LLM assistance used to produce this PR. -->

- **AI Assistance Level**: <!-- None / Assisted / Primarily AI-generated -->
- **Agent Harness / Tool**: <!-- e.g., Claude Code, Cursor, Codex, GitHub Copilot, Antigravity, or None -->
- **Model(s) Used**: <!-- Exact model name(s) and version(s), or N/A -->
- [ ] I have personally reviewed, tested, and understood every line of code in this pull request.

## Checklist

- [ ] EN and ZH locale catalogs stay in 100% key parity (if UI strings changed)
- [ ] Upgrade and migration rules followed for any persisted state, SQLite schema, or GuestAgent change
- [ ] No personal machine paths, secrets, or harness metadata committed
