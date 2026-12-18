# Contributing to Sandvisor

Thank you for your interest in contributing to Sandvisor.

Before participating, please review the [Code of Conduct](CODE_OF_CONDUCT.md). If you believe you have found a security vulnerability, **do not** open a public issue — follow the private reporting process in [SECURITY.md](SECURITY.md).

## Ways to Contribute

- **Bug Reports**: Use the [Bug Report](https://github.com/JerryLinLinLin/sandvisor/issues/new?template=bug_report.yml) form. Include your Sandvisor version, Windows 11 edition and OS build, minimal reproduction steps, and an optional redacted diagnostics bundle (`Settings -> Export Diagnostics`).
- **Feature Requests**: Use the [Feature Request](https://github.com/JerryLinLinLin/sandvisor/issues/new?template=feature_request.yml) form. For large architectural or UI changes, open an issue to align on the design before investing significant implementation effort.
- **UI Translations**: Contributions improving existing translations or adding new languages are welcome. See the [Adding a New UI Language](DEVELOPMENT.md#adding-a-new-ui-language) section of the Development & Build Guide for file locations and automated key-parity tests.
- **Code and Documentation**: Fork the repository, branch from `main`, and open a focused pull request.

## Pull Request Guidelines

See the [Development & Build Guide](DEVELOPMENT.md) for prerequisites, build commands, test filters, and local installer packaging.

- **Keep changes focused**: Limit each pull request to one logical change. Avoid unrelated refactors or unsolicited visual changes to untouched UI views and shared styles.
- **Verify builds and tests locally**: Ensure `dotnet build Sandvisor.slnx -c Release -p:TreatWarningsAsErrors=true` succeeds with zero warnings and the non-privileged integration and headless UI test suite passes (`Category!=PrivilegedHyperV`).
- **Run an independent pre-PR review and triage critically**: After builds and tests pass, perform an independent code review pass (or spawn an independent read-only review agent when using AI coding assistants; use two rounds for security or major architectural changes). Do not accept review findings blindly — verify each finding against the actual source code and PR scope, fix every verified in-scope defect or regression, and filter out false positives or out-of-scope suggestions.
- **Audit conflict resolutions after syncing with `main`**: Whenever merging or rebasing upstream updates from `main` requires resolving conflicts, re-run the relevant build and test checks (for code changes) and run 1 independent read-only audit pass to verify two things: (1) conflict resolution did not break anything or drop changes from either `main` or the PR branch, and (2) the branch did not divert from the PR's original purpose or scope.
- **Verify and share real UI state screenshots for UI changes**: Whenever a pull request modifies visible UI views, styles, or interactions, render screenshots of Sandvisor's own UI covering each relevant state and flow step (seeded or mock data inside the real application UI is fine; Light and Dark themes and compact widths where relevant). Inspect every image visually, present the UI flow screenshots to the reviewer/user during handoff, and keep temporary review PNGs out of Git.
- **Write high-signal tests**: Prefer real integration tests exercising actual OS, IPC, storage, or UI boundaries over mock-heavy unit tests. Keep tests deterministic, clean up temporary resources in `DisposeAsync`, and never mutate host `HKLM` registry keys or anything under `C:\ProgramData` outside `C:\ProgramData\Sandvisor`.
- **Keep docs and locales in sync**: Internal changes do not require documentation edits on every pull request, but changes affecting user-facing behavior, UI strings, or documentation should keep `docs/`, localized `README*.md` files, and UI locale catalogs synchronized.
- **Complete the PR template and pass CI**: Fill out [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md), keep your branch up to date with `main`, and ensure the required `ci-gate` check passes before merge.

## AI Assistance Policy

Contributors may use AI coding assistants, provided that all of the following conditions are met:

1. **Full Disclosure**: Complete the **AI Assistance Declaration** in [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md), stating the assistance level, agent harness or tool, and exact model(s) used.
2. **Human Ownership**: You must personally review, test, and understand every line of code you submit. Low-effort or unreviewed AI-generated pull requests will be closed.
3. **Repository Hygiene**: Never commit personal machine paths, credentials, or local agent harness metadata to the repository.

## License

By submitting a pull request or other contribution to this repository, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE) (Section 5).
