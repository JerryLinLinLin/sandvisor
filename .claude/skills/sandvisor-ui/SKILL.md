---
name: sandvisor-ui
description: |
  Defines Sandvisor's visual design system, layout geometry, interaction patterns,
  copywriting discipline, and Avalonia UI implementation rules. Use whenever
  designing, building, modifying, or reviewing any view, ViewModel, theme token,
  icon, localization string, or desktop shell interaction in Sandvisor.App.
---

# Sandvisor UI & Interaction Design Standards

## 1. Visual Identity, Design System Module & Theme Tokens

- **Design System Architecture (`src/Sandvisor.UI`)**: Generic theme tokens, base controls (`BrandLogo`, `SvgIcon`, `StatusIcon`, `InfoTip`, `EffectiveVisibilityAnimation`), per-control styles (`Themes/Controls/*.axaml`), and GPU motion rules (`Themes/Motion.axaml`) live in the standalone Native-AOT-compatible `src/Sandvisor.UI` library loaded via `avares://Sandvisor.UI/Themes/SandvisorTheme.axaml`. Domain-specific styles (`OnboardingStyles.axaml`, `InspectorStyles.axaml`) live in `src/Sandvisor.App/Styles/`.
- **Palette & Mica Sidebar**: Apple Pro Blue paired with quiet neutral surfaces — never muddy navy tints in Dark mode.
  - **Window & Sidebar Backdrop**: `MainWindow` enables Windows 11 Mica (`TransparencyLevelHint="Mica"`, `Background="Transparent"`, `TransparencyBackgroundFallback="{DynamicResource RailBgBrush}"`, controlled live via Settings `Mica effect`, default ON) strictly on the left sidebar rail (`Classes="CollapsibleRail MicaSidebarRail"`, `TextOptions.TextRenderingMode="Antialias"` to eliminate ClearType subpixel fringing on transparent Mica, with `Window[ActualTransparencyLevel=None]` theme-reactive solid fallback). The right main stage and top bar stay crisp opaque `MainBgBrush` with a straight vertical hairline divider.
  - **Pure Navigation Sidebar & Fluent NavBtn**: The left rail holds strictly navigation items (`Home`..`Activity` + hairline + `Settings`). `Button.NavBtn` preserves `35px` height, `10,0` padding, and `7px` corner radius, rendering a `3×16px` rounded left accent pill (`PART_SelectionIndicator`), subtle translucent neutral gray fill (`RailSelectedBgBrush`), and primary neutral ink (`InkBrush`).
  - **Unified Compact Control Scale**: Shared `SegTrack`/`SegBtn` (Soft Recessed well: `29px` track, `23px` borderless elevated thumb with micro-shadow, neutral primary ink at `FontWeight="Medium"` for `.Active` and `FontWeight="Normal"` for inactive), `TextBox.Field` (`29px`), `ComboBox.SelectField` (`29px`), and `ToggleButton.FlatToggle` (`32×18`) are reused consistently across Home, Sandboxes, Settings, Activity, and Inspector.
  - **Light**: `#FFFFFF` main canvas, `#F3F5F8` sidebar Mica fallback, `#F6F7FA` subtle wells, `#E5E8EE` / `#CFD5E0` hairlines, `#111827` primary ink, `#0066CC` accent.
  - **Dark**: `#1A1B1E` pure graphite main canvas, `#141517` sidebar Mica fallback, `#222428` subtle wells, `#2A2C32` / `#3A3D46` hairlines, `#F3F4F6` primary ink, `#0A6CD6` button fill / `#4B9EFF` text & icon accent.
- **Flat Neutral Discipline**: Zero gradients, zero gratuitous drop shadows, zero heavy pill capsules. Use elevation (`BoxShadow`) strictly for floating surfaces (`ToastCard`, drawers, popovers, and modal dialogs) and the subtle tactile micro-shadow (`SegActiveShadow`) on active segmented thumbs.
- **Typography**: `Inter, Microsoft YaHei UI, Segoe UI` (`AppFontFamily`); `Cascadia Mono, Consolas` (`MonoFontFamily`) strictly for timestamps, ports, and CIDR/IP metadata.

## 2. Core Restraint: "Say It Once"

Let layout, icon, OR text communicate a fact — **never duplicate the same signal across multiple elements**.

- **No redundant status text**: A green `7px` dot already means ready; do not also print `"Ready"` / `"已就绪"` beside it. A pulsing blue dot already means active; do not also print `"In progress"` / `"进行中"`.
- **No explanatory helper banners**: Do not place instructional subtitle paragraphs or tip lines at the top of list pages (Templates, Base Images, Sandboxes, Activity). If a control needs explanation, put it in a hover `ToolTip` or `InfoTip`.
- **Icon vs. Text action rule**:
  - Common-sense actions (`Edit`, `Clone`, `Delete`, `Start`, `Stop`, `Refresh`, `Copy`, `Browse`) use crisp 1.65px Lucide outline icons (`controls:SvgIcon`) with clear `ToolTip.Tip` text (`ToolTip.ShowOnDisabled="True"` on disabled buttons to explain why).
  - Non-obvious or critical workflow actions (`Finalize` / `完成并锁定`, `New template` / `新建模板`, `Import ISO` / `导入 ISO`) use concise text buttons.

### Settings & Property Row Information Density (`PropRow` Progressive Disclosure)

Settings and property-list pages are **Operate** surfaces optimized for rapid vertical scanning. Every preference or action row follows a strict escalation ladder (start at Tier 0 and escalate only when justified):

- **Hard Invariants (Never Violate)**:
  - **Zero state-in-subtitle (State-Invariant Left Column)**: Left-side copy (title, `InfoTip`, or any permitted second line) must **never** display, mirror, or switch based on the control's current ON/OFF or selected state. The right-side control (`ToggleButton`, `SegTrack`, `ComboBox`, `Slider`, `StatusDot + value`) is the sole source of truth for current state.
  - **Zero tautology**: Never add a subtitle or `InfoTip` that merely paraphrases the title or right-side options.
  - **Disabled / unavailable constraints**: Explain why a control is disabled on the control itself (`ToolTip.ShowOnDisabled="True"`), never by hijacking a left-hand descriptive subtitle (e.g., `Default GPU acceleration`, `Explorer context menu`).
  - **Section-wide scope lives on the header**: When a caveat applies to an entire group (e.g., `Template Editor Defaults`), attach one `InfoTip` to the section header instead of repeating it on every row.
  - **Safety boundary for hover-only `InfoTip`**: Never hide irreversible or data-loss warnings solely inside an `InfoTip`; use explicit confirmation dialogs or visible inline warnings.
- **3-Tier Escalation Ladder for Preference & Action Rows**:
  - **Tier 0 — Title Only (Default)**: Use when the title + right-side options are self-explanatory, OR when the effect is purely visual, immediately observable on screen, and instantly reversible (`Language`, `Appearance`, `Mica effect`, `Notification position`, `AI agent skill`, `Default template`, `Default CPU & memory`, `Default clipboard`, `Default border color`, `Check for updates automatically`).
  - **Tier 1 — Title + `InfoTip` (Default for All Explanatory Copy)**: Use for non-obvious mechanisms, resource/feature trade-offs, scope boundaries, rotation rules, or external OS integration details needed only when deciding or curious (`Animations`, `Launch at sign-in`, `Explorer context menu`, `Default after closing`, `Default network`, `Default drop location`, `Default GPU acceleration`, `Auto-clean delay`, `Default behavior monitoring`, `Max trace storage`, `Background quick launch`, `Log level`, `Max activity history`, `Update channel`, `Pre-download updates`).
  - **Tier 2 — Visible Second Line (`PropSub`, Strictly Restricted)**: Permitted **only** in two narrow cases:
    1. **Unrepresented Current Value**: The right-side control is an action button that cannot display the configured value itself (e.g., `Storage location` displaying `C:\ProgramData\Sandvisor` beside `[Change folder]`, paired with an `InfoTip` for explanation).
    2. **One-Click Side-Effect Action Preview**: An action button row that immediately writes files or triggers a non-obvious external/system action where users benefit from knowing the output or destination *before* clicking (e.g., `Diagnostic bundle` previewing `"Save logs and system diagnostics as a zip file on your Desktop"` beside `[Export diagnostics]`).
- **Distinct Non-Preference Row Types**: Dynamic status summary rows (e.g., `Software Updates` Row 1 showing live phase plus conditional timestamp, download size/links, progress bar, or compatibility blocker) and product identity cards (e.g., `About`) are structural summary rows, not preference rows, and are exempt from preference-row rules.

## 3. Copywriting & Localization (EN + ZH Parity)

- **Plain user language only — zero engineering jargon**:
  - Use `Background quick launch` / `后台快速启动` (never `Warm Standby` / `后台热备` / `预热池`).
  - Use `Auto-clean delay` / `关闭后延迟清理` (never `Exit grace period` / `退出宽限期`).
  - Use `Finalize` / `完成并锁定` (never `Seal read-only` / `只读封印`).
  - Use `Live share` / `实时共享` (never `Plan 9` / `9P2000.L`).
  - Use `Reclaim unused memory` / `自动回收空闲内存` (never `Cold page discard` / `冷内存页回收`).
- **Zero middot (`·`) chains and zero verbose `—` prose lists**: Never join three states as `A · B · C` or `16.4 GB — Windows 11 Pro — 2 templates`. Use structured table columns with icon + number pairs for metrics, and natural single sentences with normal commas when writing a status notice (e.g., `尚未锁定，完成后可用于新建沙盒`).
- **Strict EN/ZH parity**: Every key in `AppLocales/en-US.json` and `zh-CN.json` (and `Core/Localization/Locales/*.json`) must stay 100% matched and dynamically refresh on live language switch without restarting.

## 4. Aligned 3-Column Resource Tables (Templates, Base Images, and Future Lists)

All resource list pages follow the same twin structure:

1. **Top Header**: Section title on the left, single secondary button (`New template`, `Import ISO`) on the right that toggles a collapsible inline creation card (auto-expanded only when the list is empty). No explanatory subtitle.
2. **Table Header & Rows**: Identical fixed `ColumnDefinitions` across header and every row:
   - **Column 1 (`*`) — `Name`**: `15×15` status dot panel + item name + at most one quiet subtitle line (e.g., base image name or edition name when ready; concise status sentence when draft or editing).
   - **Column 2 (`224px` fixed) — `Status`**: Fixed-width horizontal sub-slots holding `[outline icon] N` metrics with tooltips (`[Box] 2`, `[Play] 1`, `[Layers] 2`, muted at `0.40` opacity when `0`, green for active running count) plus right-aligned disk size. During a row operation (`Cloning`, `Finalizing`, `Deleting`), replace this column cleanly with an inline `13px` spinner + status text.
   - **Column 3 (fixed right-aligned) — `Actions`**: Pin a fixed-width icon grid (`30px` slots, `4px` gaps) to the far right edge so `Edit`, `Clone`, and `Delete` sit in razor-straight vertical columns across every row. Any conditional primary text button (`Finalize`) sits to the **left** of the fixed icon grid so icons never shift horizontally.

## 5. Responsive Full-Viewport Adaptation

Design every view like a responsive desktop/web workspace covering compact (`820×560`), default (`1160×700`), maximized (`1920×1080` / `2560×1440`), and high-DPI Windows scaling (`125%–175%`):

- **No narrow center caps on primary workspaces**: Never wrap the main workspace stage in a narrow `MaxWidth="860"` box. Tables, Home, Activity, and Settings expand fluidly across the available window width.
- **Full-height master-detail splits**: Views like `SandboxesView` sit directly in the stage without an outer `ScrollViewer`, using independent left/right `ScrollViewer`s so vertical hairline dividers run edge-to-edge at every window height.
- **Bounded control columns inside fluid containers**: On side-by-side layouts like `HomeView`'s composer, constrain the right options column (`MinWidth="310" MaxWidth="440"`) so segmented controls never overstretch on ultrawide monitors while the primary drop-well expands fluidly.
- **Fluid centered wizards**: Onboarding and modals use `HorizontalAlignment="Stretch"` with `MaxWidth` (e.g., `660px`), never hard-coded `Width`, so they never clip on compact or high-DPI displays.

## 6. Live State, Busy Feedback & Shell Chrome

- **Home Drop-to-Run Launch State**: Dropping or launching hides BOTH sides of the composer while keeping exact fixed card height (`330px`) and crisp rounded corners, rendering **only** a centered progressive checklist (green `✓` completed + rotating `Arc` spinner active + one plain-language line per step — zero step numbers, zero extra chrome). Automatically restores on launch completion or error.
- **Two Micro-Indicators Only**:
  - `StatusDot` (`7px`) + `StatusPulseRing` breathing halo for ongoing background or live states (`Editing`, `Building`, `Saving state`, active sidebar status).
  - Slim rotating `Arc` spinner (`13px`/`15px`) inline when an action is actively executing.
- **Destructive / Exiting Row States** (`Stopping`, `Cleaning`, `Deleting`): Dim the row (`Classes.Dimmed`, `Opacity="0.54"`), show an inline spinner + label, and disable conflicting action buttons.
- **Adaptive Top-Bar Status Icon & Dropdown Popover (Proposal C)**:
  - Positioned in the `48px` top bar immediately left of the theme toggle, keeping the left Mica sidebar strictly pure navigation.
  - **Silent icon-only when idle**: Renders a `30×30` outline `Activity` `IconBtn` with a `6px` corner status dot badge (`DotOnBrush` when quick launch is ready, `DotOffBrush` when disabled).
  - **Auto-expanding compact pill when busy, warning, or offline**: Unfolds a compact clickable pill (`Button.TopBarStatusPill`) with inline spinner (`Busy`), amber `AlertTriangle` (`Warn`), or red `Unplug` (`Danger`) plus concise status label.
  - **Dropdown Popover (`TopBarStatusPopoverOverlay`)**: Clicking opens a floating card (`StatusPopoverCard`, `Width="292"`) showing Quick launch and Service status rows, conditional active task progress bar / warning details with a direct jump link, and a bottom `View activity ›` button navigating straight to Activity. Closes on outside click, `Escape`, or navigation.
- **Rounded `CheckBox` & Rounded Tray Context Menu**:
  - Global `CheckBox` (and `CheckBox.FlatCheck`) uses a custom `16×16` rounded box (`CornerRadius="4.5"`, `1.25px` hairline border, Apple Pro Blue fill and rounded checkmark path on `:checked`, zero square `SimpleTheme` chrome).
  - System tray right-click menu (`TrayMenuWindow`) renders a borderless transparent window containing a floating rounded card (`CornerRadius="10"`, `ToastBgBrush`, `LineStrongBrush` `1px` border, `ToastShadow`) with `Button.TrayMenuItem` rows (`CornerRadius="6"`, `Danger` hover accent for Exit).
- **Activity Log & Detail Drawer Icons**: Left `28×28` borderless `controls:StatusIcon` (Scheme B orbit-ring: bare `17px` neutral outline category icon for info/success, orbiting blue `Arc` ring around a centered `13px` icon when active/in progress, and borderless circular `WarnSoftBrush`/`DangerSoftBrush` soft halo with `15px` icon for warning/error; tooltip = category name; shared across Activity rows, Activity detail drawer header, and Inspector detail drawer header), strictly left-aligned title (zero inline dot before title), optional quiet detail only when it adds new information, right-aligned monospace timestamp, and edge-to-edge right-side `360px` detail drawer on row click (`Escape` or `×` closes).
- **Onboarding**: Full-canvas shell with top solid circular numbered steps `1` — `2` — `3` (pure white digits on dark/accent circles in Light mode; pure black digits on bright circles in Dark mode), zero redundant step eyebrow text, progressive build checklist (only completed + active, no redundant overall percentage text), quiet bottom-right `Skip`.
- **Settings, Sandboxes & Built-In Defaults**: Real-time coalesced auto-save on both Settings and persistent Sandboxes (no Save or Apply buttons; 350ms slider/name debounce; all feedback via bottom-right Toast; non-blocking inline restart banner for running sandboxes), enlarged `15.5px SemiBold` section headers (`32px` top spacing), uniform `PropRow` progressive-disclosure density (see Section 2), single `Explorer context menu` switch, configurable 4-corner notification position (`bottom-right` default), `Launch at sign-in` toggle (`HKCU\...\Run`, no UAC), and `Animations` toggle (`Window.NoAnimations` disables all GPU-composited transitions cleanly). Minimize-to-tray on close remains a zero-toggle built-in behavior.

## 7. Avalonia Implementation Guardrails

- **Rounded corners inside bordered cards**: Avalonia `Border.ClipToBounds="True"` clips to the rectangular bounding box, not the `CornerRadius` curve. Always set matching inner `CornerRadius` (e.g., `11,0,0,11` and `0,11,11,0` inside a `12px` / `1px`-bordered parent) so child backgrounds never paint over rounded outer corners.
- **No dark `:pressed` flash**: Keep custom `ControlTemplate` button resets in `src/Sandvisor.UI/Themes/Controls/Buttons.axaml` overriding `SimpleTheme` defaults.
- **Zero dropdown flicker on 4s polling**: Reconcile `ObservableCollection`s in place instead of calling `Clear()` + re-adding items.
- **Visual proof before shipping**: Capture rendered frames via `SANDVISOR_CAPTURE_SCREENSHOTS` in both Light and Dark themes (and across default `1160×700` + maximized `1920×1080` viewports when changing layout), then visually inspect every PNG with the `Read` tool.
