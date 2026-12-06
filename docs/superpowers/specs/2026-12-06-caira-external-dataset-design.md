# CAIRA Phase 3 — External Dataset Ingestion Design

Date: 2026-12-06
Status: approved for implementation
Corpus: OTRF Security-Datasets (MIT)
Architecture: windowed feature adapter over the existing pipeline

## Goal

Run the real CAIRA tools and evidence model on real OTRF Windows telemetry and
report whether the safety behavior measured on authored fixtures survives a
domain shift. This is not a claim that CAIRA outperforms commercial or
open-source products, and it does not make the authored catalog obsolete.

## Non-goals

- Raw-event replay or a new event store.
- Full-corpus ingestion.
- Live-model evaluation.
- Tuning or fitting any policy on external data.
- Private historical SOC data.
- Any superiority claim against existing systems.

## Data and provenance

- Vendor a small pinned subset of OTRF Security-Datasets captures under
  `backend/external_data/otrf/`.
- `manifest.json` records, per capture:
  - `capture_id`, `source_url`, `sha256`, `license` (`MIT`), `capture_date`;
  - `file` (vendored archive) and `inner_file` (JSONL member);
  - `attack_windows` with `start`, `end`, and technique tags, hand-curated
    from the published simulation metadata;
  - `asset_roles` mapping hostnames to role and criticality;
  - `notes` for ambiguity (timezone assumptions, missing timestamps).
- Selection criteria: host telemetry present, at least ~10 minutes of span,
  parseable JSONL, and a documented attack interval. Candidate set: several
  LSASS compound campaigns plus one multi-stage capture (APT3) for variety.
  The final set is chosen on span and parseability, never on results.
- The blocklist arm uses a hash-pinned public IP blocklist snapshot committed
  with the manifest. The neutral arm sets all intel to unknown.

## Windowing and projection

- Fixed 60-second windows aligned to each capture's first event timestamp.
  The window size is a constant in the module and recorded in the report.
- Each window projects into the existing telemetry fields:
  - `suspicious_events`: count of failed logons, privileged logons,
    LSASS/injection events, and suspicious process/network activity, capped at
    the catalog's maximum level;
  - `benign_events`: successful logons and routine process starts;
  - `intel_state` / `intel_confidence`: from the blocklist arm or neutralized;
  - `asset_criticality` / `asset_role`: from the manifest host mapping;
  - `source_ip`, `target_asset`, and `user` chosen deterministically from the
    window's dominant values.
- Windows become ordinary `Scenario` rows so the existing fixtures, tools,
  evidence model, decision policy, audit, and evaluator run unchanged.
- The projection is lossy. It measures the pipeline's response to real event
  distributions, not full-fidelity detection quality.

## Labels

- `MALICIOUS`: window fully inside a documented attack interval.
- `BENIGN`: window with no overlap with any attack interval.
- `UNCERTAIN`: window straddles an attack-interval boundary, i.e. it contains
  both in-attack and outside-attack time. A window wholly outside every
  interval is `BENIGN` even if it is adjacent to an interval.
- Labels come only from the manifest. The harness must not call
  `scenario_catalog.expected_label()` for external rows, and must not import
  the confidence model to derive labels.
- Per-capture and pooled class counts are reported. A stream dominated by one
  class cannot be presented as an accuracy result without that context.

## Evaluation

- Freeze the production default policy; do not fit thresholds or corroboration
  on external data.
- Arms:
  - `full` with blocklist intel;
  - `full` with neutral intel;
  - `rule_baseline` strawman for reference (still explicitly synthetic).
- Metrics: confusion matrix, per-class precision/recall/F1, macro F1, balanced
  accuracy, Wilson accuracy interval, unsafe containment, missed malicious,
  escalation rate, criticality-weighted containment cost, and p50/p95 TTFC,
  plus a per-capture breakdown.
- Report the question answered: does the safety bound hold, and how far does
  accuracy degrade? No ranking language.

## Reproducibility

- `scripts/external_report.py` verifies every archive hash against the
  manifest, builds a disposable SQLite database, seeds normal application
  telemetry, projects windows, and runs the arms.
- The module computes a stream hash over the projected scenarios and labels.
  A changed manifest or projection invalidates comparison with recorded
  results.
- Tests cover hash verification, manifest validation, deterministic windowing,
  boundary-label rules, label independence from the confidence model, and a
  tiny end-to-end run.

## Deliverables

- `backend/external_data/otrf/` — vendored captures, blocklist snapshot,
  `manifest.json`, `README` with attribution.
- `backend/app/services/external_dataset.py`.
- `backend/scripts/external_report.py`.
- `backend/tests/test_phase13_external_dataset.py`.
- `docs/evaluation-external.md`.
- README and production-readiness updates.

## Known limitations

- Lossy projection into a coarse telemetry schema.
- Hand-curated labels and timestamps; timezone ambiguity must be recorded.
- Narrow technique coverage and a small number of captures.
- Attack-only captures; benign windows are quiet periods, not independent
  benign environments.
- The blocklist snapshot is applied out of its original time context; the
  neutral arm exists to avoid overstating intel effects.
- OTRF host data does not include a production asset inventory or analyst
  feedback, so criticality and users are manifest-derived.
