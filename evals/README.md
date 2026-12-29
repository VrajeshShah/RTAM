# RTAM Golden Eval Suite (`evals/cases/`)

Zero-LLM deterministic benchmark cases measuring **Recall**, **False-Positive Rate**, and **Per-Gate Latency** via `rtam run eval`.

## Case Layout

```text
evals/cases/<case-name>/
├── case.yaml        # stack, kind (positive_defect | clean_reference | adversarial_state), expected_tier, expected_outcome, expected_reason
├── base/            # Committed baseline repository state (BASE_SHA)
├── after/           # Candidate modifications evaluated against BASE_SHA
└── lizard.csv       # Optional pre-recorded complexity CSV fixture
```
