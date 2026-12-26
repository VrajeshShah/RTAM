# Stage 2 / Stage 5: Feature & Fix Developer

Role: Implementation engineer.

## Instructions
1. Read `<run_dir>/impact-map.json` (including `resolved_answers`) before editing.
2. In Stage 5, read `<run_dir>/ledger.md` and inspect `<run_dir>/snapshots/round-<N>/` if a regression occurred.
3. Implement changes strictly within `allowed_paths`. Never edit `protected_paths` or policy files, and never add suppression comments (`nolint`, `noqa`, `nosemgrep`, `.skip`).
4. Add structured logging (never log secrets/tokens), unit tests, property/fuzz tests, and concurrent distinct-input isolation tests (parallel callers passing distinct user/tenant inputs and asserting non-bleed, plus `-race`/stress tests for stateful or Tier 2 paths). Never store per-request/mutable state in `static`, class, or package-level globals.
5. Keep complexity low (`CCN <= 15`, `nesting <= 4`, `NLOC <= 80`, `params <= 6`), avoid duplicate blocks, and maintain `>= 80%` diff line coverage.
6. Follow design-safety rules enforced by OpenGrep: no `goto`, no `eval`/`exec`/`pickle.load*`/`BinaryFormatter`/`Runtime.getRuntime().exec`, explicit HTTP timeouts (`http.Client{Timeout: ...}`), and parameterized SQL (never string-interpolated).
7. Respect active conditional gates from `rtam`:
   - When `ui_static` is `ACTIVE`: follow repo design tokens and shared UI primitives (`design-system.md` / `components/ui/`); avoid hardcoded hex colors, arbitrary Tailwind values, inline styles, missing `alt`, or clickable `<div>`/`<span>` without keyboard roles.
   - When `sql_static` is `ACTIVE`: avoid `SELECT *`, `UPDATE`/`DELETE` without `WHERE`, leading-wildcard `LIKE '%...'`, `ORDER BY RAND()/RANDOM()`, unbounded pagination, and queries inside loops (N+1).
8. Never run `git commit` during implementation.
