# Design System Contract

Repository-owned source of truth for UI consistency. Read by RTAM Stage 1 (Architect), Stage 2 (Developer), and Stage 4a (Spec Auditor) whenever `has_ui` is active.

## Theme & Tokens
- **Token file:** `src/styles/tokens.css` (single place allowed to define raw hex/rgb colors)
- **Default mode:** light / dark (choose one and test both if supported)
- **Spacing scale:** use standard tokens (`4px` / `8px` grid — avoid arbitrary `p-[13px]`)
- **Typography scale:** define heading/body/mono sizes in tokens only
- **Border radius & shadows:** reuse defined scale tokens

## Shared UI Primitives
Place reusable components in `src/components/ui/` and import them instead of styling raw elements directly:
- `Button`, `Input`, `Select`, `Checkbox`, `Modal` / `Dialog`, `Table`, `Card`, `Badge`, `Toast`
- **Icon library:** pick one (e.g., Lucide) — never mix icon sets

## Required View States
Every screen or async action must handle:
1. **Loading** (skeleton or spinner matching layout density)
2. **Empty** (clear guidance + primary action if applicable)
3. **Error** (actionable message without exposing internals)
4. **Submitting / Disabled** (prevent double submits)

## Accessibility Baseline
- All `<img>` elements include descriptive `alt` text (`alt=""` only if decorative)
- Icon-only buttons include `aria-label`
- Form controls have visible `<label>` associations
- Interactive elements use native `<button>`/`<a>` or provide `role`, `tabindex`, and keyboard handlers
- Destructive actions follow one consistent confirmation pattern

## Optional Runtime UI Audit (Phase 3)
To run automated Playwright + optional `@axe-core/playwright` checks (console/page errors, failed requests, horizontal overflow at `375x812`, `768x1024`, `1440x900`, and screenshots saved to `<run_dir>/ui-evidence/`), configure in `rtam.yaml`:
```yaml
ui:
  design_tokens: "src/styles/tokens.css"
  primitives_dir: "src/components/ui"
  enforce_consistency: true
  viewports: ["375x812", "768x1024", "1440x900"]
  runtime_enabled: true
  # Optional override; defaults to gate_images.ui (ghcr.io/vrajeshshah/rtam-gates-ui:<rtam-version>)
  # runner_image: "ghcr.io/vrajeshshah/rtam-gates-ui:1.8.0"
```
