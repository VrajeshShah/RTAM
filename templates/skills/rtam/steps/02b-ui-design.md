# Conditional UI Design & Principle Checklist (`has_ui == true` only)

Load this step **only** when `capabilities.has_ui == true` and UI files are in `target_files` (skip completely for CLI, API-only, worker, and library changes).

## Design System First
1. Read `design-system.md` (repo root or `~/.rtam/projects/<project_id>/config/design-system.md`) and `ui.design_tokens` / `ui.primitives_dir` from `rtam.yaml`.
2. Reuse existing layout shells, spacing scale (`4px`/`8px` grid), typography tokens, border radius, and shared primitives (`Button`, `Input`, `Select`, `Dialog`, `Table`, `Card`, `Badge`, `Toast`) instead of building bespoke styles.
3. Never introduce raw hex/rgb/hsl colors outside `design_tokens`, arbitrary pixel values (`p-[13px]`), inline `style=` attributes, or a second icon library.

## Required States & Interaction Quality
1. Every screen or async action handles: **Loading** (skeleton/spinner matching layout), **Empty** (clear message + next action), **Error** (actionable, no internal stack traces), and **Submitting / Disabled** (prevent double submit).
2. Destructive actions use one consistent confirmation pattern.
3. Terminology, button hierarchy (one primary action per view), and visual alignment match adjacent screens.

## Accessibility & Responsive Baseline
- Every `<img>` has descriptive `alt` (`alt=""` only if decorative).
- Icon-only buttons have `aria-label`.
- Form inputs have associated visible `<label>` elements.
- Interactive elements use native `<button>`/`<a>` — never clickable `<div>`/`<span>` without `role`, `tabindex`, and keyboard handler (`onKeyDown`).
- Baseline static a11y checks (`UI_INLINE_STYLE`, `UI_A11Y_IMG_ALT`, `UI_A11Y_CLICKABLE_DIV`) run even without `ui.design_tokens` (`UI_TOKEN_DRIFT` is skipped when unset).
- Verify layout at `375x812`, `768x1024`, and `1440x900` with zero horizontal overflow.

## Runtime Verification
- When `ui.runtime_enabled: true` (using `gate_images.ui` or `ui.runner_image`), inspect `<run_dir>/ui-evidence/` screenshots and fix any console errors, page errors, failed requests, overflow, `axe-core` violations, or Playwright journey failures (`ui.journeys_enabled` + `ui.journeys_dir`).
