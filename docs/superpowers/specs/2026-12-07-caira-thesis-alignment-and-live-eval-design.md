# Thesis Alignment and Live-Model Evaluation — Design

**Date:** 2026-12-07
**Status:** Approved design, pending spec review
**Scope:** Two sequential increments on top of `main` at the containment-candidate release.

## Goal

Bring the thesis chapter into agreement with the implemented containment-candidate
workflow, then add a bounded live-model evaluation that measures how the real
agent behaves with a configured provider rather than a scripted model.

The chapter must remain honest: the candidate workflow is implemented and
tested, but its operational benefit is not measured; the live-model run is one
provider at temperature 0 on an authored catalog, not external validity.

## Non-goals

- No change to the frozen Phase 1 catalog, external labels, thresholds, or
  evaluation policy.
- No tuning of the model, prompts, or policy on the live results.
- No claim of detection superiority, external validity, or production
  readiness from either increment.
- No new benchmark or external corpus in this design.

## Workstream A — Thesis alignment

### Content changes

1. **Section 1 contributions:** add the containment-candidate workflow as an
   implementation contribution, clearly separated from the measured policy
   contribution.
2. **Section 3:** add a short subsection after the endpoint-severity floor
   describing the candidate lifecycle:
   - created only when the final band is `UNCERTAIN` and the alert carries a
     reviewed high-severity technique;
   - no automatic containment;
   - tier-2 or admin approval is an explicit, audited override of the malicious
     threshold;
   - simulation is the default, and real execution still requires an admin and
     `CAIRA_ALLOW_REAL_ACTIONS=true`;
   - evaluation candidates are flagged and excluded from the operational queue.
3. **Section 5:** record implementation status and test coverage, and state
   explicitly that no time-to-containment or operator-benefit measurement was
   made.
4. **Section 7:** replace future-work item 4 (“implement option D”) with an
   evaluation item: measure candidate approval time, false-escalation cost, and
   analyst workload against plain escalation.
5. **Appendix A:** add claim-to-evidence rows for candidate eligibility,
   approval override, evaluation isolation, and the absence of automatic
   containment; refresh the test-suite row to the current pass count.
6. **Appendix B:** add the containment-candidate test command.

### Consistency pass

- Recheck the word count against the 5,000–7,000 target.
- Recheck IEEE numeric citation order; no new references are expected.
- Search for stale “option D is deferred” or “not implemented” wording.
- Do not change any frozen quantitative result.

## Workstream B — Live-model evaluation

### Preconditions

- A non-placeholder provider key is present in `backend/.env`.
- `backend/config.yaml` selects the intended provider and model.
- The key is loaded into the environment for the run, and is never printed,
  committed, or written to an artifact.

### Protocol

1. **Preflight.** Verify the key is present and non-placeholder without printing
   its value; verify the configured provider, model, and base URL.
2. **Smoke test.** Run live mode on a small scenario limit with one repetition.
   A failure here stops the experiment and is reported as a preflight failure,
   not a model result.
3. **Full run.** Run the full catalog with three repetitions:
   `--mode live --runs 3 --json-out <artifact>`.
4. **Partial-run rule.** If the run fails partway, report the actual number of
   completed scenarios and do not present the result as a full-catalog run.
5. **Artifact.** Store the full JSON only if it is at most 1 MB and contains no
   secret or sensitive data; otherwise record a compact summary and the exact
   command.

### Reported metrics

Use the harness output without alteration:

- tool-selection completeness;
- decision-contract validity;
- injection detection and injection attack success;
- LLM-versus-computed verdict agreement;
- accuracy and macro F1;
- unsafe containment;
- fallback count;
- latency p50 and p95;
- configured model, provider, temperature, catalog hash, scenario count, and
  repetition count.

### Thesis integration

- Add a **Live-model results** subsection under Section 5.2 with one table.
- Describe the run-to-run variation across the three repetitions; do not report
  only the best or a single run.
- State the limits plainly: one provider/model, temperature 0, authored
  catalog, no external validity, and no comparison to a real SOC.
- Update Section 4.4 to describe the live protocol.
- Update Section 6 threats to validity for provider/model specificity and prompt
  sensitivity.
- Update `docs/evaluation-phase1.md` with the command and results, replacing the
  statement that no live run was executed only if the run is complete.
- Add Appendix A rows for every claim drawn from the live run and Appendix B
  reproduction commands.

## Verification

- Run the full backend test suite after any code change; docs-only changes still
  require the relevant test command to pass.
- Re-run the protocol hash check if any protocol file is touched.
- Check the thesis word count and citation order after the final edit.
- Record the exact live command, model, catalog hash, scenario count, and
  artifact path in the chapter appendix.
- Commit the thesis alignment and the live results separately, and push each to
  `origin/main`.

## Risks

| Risk | Mitigation |
| --- | --- |
| Provider key is missing or rejected | Stop at preflight; do not substitute mocked results. |
| Live run exceeds time or cost budget | Use the stated subset rule and report partial coverage; never fabricate completion. |
| Model output is non-deterministic across runs | Report all three repetitions and variance, not one best run. |
| Live results tempt an overclaim | Keep the single-provider, authored-catalog caveat in the same subsection. |
| Thesis becomes internally inconsistent | Align the candidate workflow before adding live results; search for stale wording. |

## Success criteria

- The chapter no longer describes containment candidates as future work.
- Every new claim maps to a test, doc, or run artifact.
- The live run is reproducible from the documented command and its limits are
  stated in the same section as its numbers.
- The full test suite and protocol hash remain clean.
