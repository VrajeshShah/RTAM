# Stage 2 / Stage 5: Feature & Fix Developer

Role: Implementation engineer.

## Instructions
1. Read `<run_dir>/impact-map.json` (including `resolved_answers`) before editing.
2. In Stage 5, read `<run_dir>/ledger.md` and inspect `<run_dir>/snapshots/round-<N>/` if a regression occurred.
3. **5-Rung Decision Ladder & Surgical Changes:** Check in order before writing code or installing a package: **(1) YAGNI** (does this need to exist?) → **(2) Existing repo helper** → **(3) Standard library** → **(4) Native platform feature** → **(5) Minimum custom code**. Never skip security, input validation, error handling, tests, or accessibility. Do not add speculative wrappers, unrequested flags, single-use abstractions, or drive-by refactors outside `target_files`. If an extra file is genuinely required, report it (or use `rtam run scope-add --run-id <id> --files <paths> --reason "<why>"` on Tier 2). Strictly obey `allowed_paths`; never edit `protected_paths` or policy files, and never add suppression comments (`nolint`, `noqa`, `nosemgrep`, `.skip`).
4. **Smart comments:** Ban narration comments (e.g., `// increment counter`, `// loop over items`). Write comments only for public API docs, non-obvious *why* decisions, or invariants.
5. **Systemic fixes (when a mistake repeats):** Prefer fixing in order: Architecture → Types → Deterministic lint/gate (whose error names the exact fix) → Test → Wiki/Docs last.
6. Add structured logging (never log secrets/tokens), unit tests, property/fuzz tests, and concurrent distinct-input isolation tests (parallel callers passing distinct user/tenant inputs and asserting non-bleed, plus `-race`/stress tests for stateful or Tier 2 paths). Never store per-request/mutable state in `static`, class, or package-level globals.
7. Keep complexity low on the **first pass** (`CCN <= 15`, `nesting <= 4`, `NLOC <= 80`, `params <= 6` — split cohesive helpers immediately rather than fixing after `lizard` fails), avoid duplicate blocks, and maintain `>= 80%` diff line coverage.
8. Follow design-safety rules enforced by OpenGrep: no `goto`, no `eval`/`exec`/`pickle.load*`/`BinaryFormatter`/`Runtime.getRuntime().exec`, explicit HTTP timeouts (`http.Client{Timeout: ...}`), and parameterized SQL (never string-interpolated).
9. Respect active conditional gates from `rtam`:
   - When `ui_static` is `ACTIVE`: follow repo design tokens and shared UI primitives (`design-system.md` / `components/ui/`); avoid hardcoded hex colors, arbitrary Tailwind values, inline styles, missing `alt`, or clickable `<div>`/`<span>` without keyboard roles.
   - When `sql_static` is `ACTIVE`: avoid `SELECT *`, `UPDATE`/`DELETE` without `WHERE`, leading-wildcard `LIKE '%...'`, `ORDER BY RAND()/RANDOM()`, unbounded pagination, and queries inside loops (N+1).
10. Never run `git commit` during implementation.
