# Evidence-Gated Incident Response Under Evaluation: A Bounded, Reproducible Study of CAIRA

**Artifact:** CAIRA (Confidence-aware Adaptive Incident Response Agent)
**Evidence revision:** `main` at `f637061`, 6 December 2026
**Document status:** thesis chapter draft
**Referencing:** IEEE numeric

---

## Abstract

Security operations centres face a structural mismatch: alert volume grows faster than analyst capacity, yet automated containment carries a high cost when it is wrong. This chapter studies CAIRA, an incident-response agent that gates automated action behind provenance-aware evidence confidence, and asks a narrower question than most agent evaluations: under a frozen, reproducible protocol, what can actually be claimed about its safety and its transfer to external telemetry?

The evaluation proceeds in three waves. A pre-registered 80-scenario factorial catalog with an independent label rubric measures the contribution of individual design mechanisms through ablations. A separate external wave projects four MIT-licensed Open Threat Research Forge (OTRF) Windows credential-access captures into 60-second windows with manifest-only labels, using blocklist and neutral threat-intelligence arms. A drift wave replays the catalog as time-ordered rounds with injected distribution change and compares static and walk-forward recalibrated policies under oracle, noisy, and biased analyst feedback.

On the authored catalog, removing the evidence gate raises unsafe containment from 8.75% to 53.75% without missing a malicious case, which supports the gate's safety role. The same catalog produces negative findings: removing the corroboration bonus lowers unsafe containment to 3.75% and raises macro F1 from 0.652 to 0.714, and equal trust weighting scores higher than the configured weights. On the external corpus, no attack window is classified malicious, so malicious recall is zero and containment is zero; unsafe containment also remains zero. After a reviewed endpoint-severity floor is applied, the neutral arm no longer closes any high-severity attack window as benign, but the cost is an escalation rate rise from 14.5% to 50.9%. The floor changes routing, not detection.

The contribution is therefore not a claim of superior incident-response accuracy. It is a reproducible evaluation method, a bounded safety result, and an honest account of where the authored evidence stops generalising.

---

## 1. Introduction

Incident response is a decision problem under uncertainty. An analyst observes partial telemetry, must distinguish routine administrative activity from credential theft or lateral movement, and must choose between monitoring, escalation, and containment. The pressure is well documented: analysts report high false-positive burdens and describe alarm queues that train them to discount alerts [1]. Containment is attractive because it limits damage, but it is also the most expensive action available: isolating a production host can interrupt business services, and doing so on a false positive erodes trust in the automation that requested it. The central design tension is therefore not whether to automate, but which evidence is strong enough to justify which action.

Commercial security orchestration, automation, and response (SOAR) platforms and research agent architectures increasingly place a language model or policy engine at the centre of this loop. That creates a second problem. A model can produce a fluent rationale that is not grounded in the available evidence, and its self-reported confidence is not a calibrated probability. If the model's verdict is allowed to set the final classification directly, the evaluation measures the model's confidence rather than the evidence. CAIRA was built around the opposite constraint: the model may propose and explain, but the final confidence is recomputed from provenance-weighted evidence, and the action is selected by a deterministic policy over that confidence.

This chapter evaluates that design rather than asserting it. The evaluation is organised around three questions:

- **RQ1.** Under controlled, labelled variation, does evidence gating reduce unsafe containment relative to the same system without the gate?
- **RQ2.** Does performance on the authored catalog transfer to external telemetry with independent labels?
- **RQ3.** When the external evaluation exposes a specific failure mode, what is the smallest defensible policy response, and what does it cost?

The answers are deliberately uneven. RQ1 has a positive result on the authored catalog, with important negative ablations. RQ2 has a negative result: no external attack window is classified malicious. RQ3 has a bounded policy result: a severity floor removes silent benign classification of high-severity endpoint activity, at the cost of more escalations and with no improvement in malicious recall.

The contributions are:

1. A frozen, reproducible evaluation protocol for an evidence-gated incident-response agent, including a pre-registered factorial catalog, an independent label rubric, six ablation arms, and uncertainty intervals.
2. An external-validity wave that projects pinned OTRF captures into the agent's existing scenario format and reports the negative result rather than tuning it away.
3. A drift and recalibration study that separates static safety from walk-forward adaptation and reports feedback-quality effects.
4. A reviewed severity-floor policy change, with an audit trail and a measured cost, that responds to the external failure without converting it into an unsupported detection claim.
5. A production-readiness check that exercises the container and PostgreSQL deployment path once and records the remaining coverage gaps.
6. A human-approved containment-candidate workflow that makes the uncertain band actionable without weakening the automatic malicious gate, with evaluation isolation, role-bound approval, and explicit audit semantics.

The chapter is organised as follows. Section 2 situates the work in incident response, confidence calibration, and intrusion-detection evaluation. Section 3 describes the parts of CAIRA that the evaluation depends on. Section 4 defines the protocol and metrics. Section 5 reports results. Section 6 discusses threats to validity, and Section 7 concludes.

---

## 2. Background and Related Work

### 2.1 Incident response and automation

Incident-response guidance treats detection, analysis, containment, eradication, and recovery as a lifecycle with explicit decision points [2]. Automation can shorten the loop, but the guidance also assumes that a human owns consequential containment decisions unless a policy has been validated for that environment. ISO/IEC 27035 similarly frames incident management as a process with defined roles, escalation, and evidence handling [3]. CAIRA adopts that framing: automated action is a policy decision, and the system is designed so that the default action is simulation or escalation rather than irreversible containment.

SOAR systems automate enrichment and playbooks, but their evaluation is usually operational rather than scientific: time saved, tickets closed, or analyst satisfaction. Those measures matter, yet they do not answer whether the automation contains the right hosts. The evaluation in this chapter therefore uses classification and safety metrics computed from persisted decisions, not workflow throughput.

### 2.2 Evidence trust and confidence calibration

A probability is calibrated when the frequency of an outcome among cases assigned probability *p* is approximately *p*. Calibration is usually assessed with the Brier score [4] or expected calibration error [5]. Neural models are frequently miscalibrated, which is one reason to avoid using a model's self-reported confidence as the decision variable.

CAIRA separates evidence trust from model confidence. Each evidence item carries a trust tier, an independence group, a raw strength, and a provenance identifier. Confidence is a weighted aggregate, with conflict handling and a corroboration term. This is closer to intelligence analysis than to end-to-end classification: the question is not only "what does the model think?" but "how independent and reliable are the sources that support it?"

That design also creates an evaluation obligation. A trust-weighted score can look principled while its weights are arbitrary. The only way to know whether the weighting helps is to ablate it on the same inputs. Sections 4 and 5 do that, and the result is not uniformly favourable.

### 2.3 Evaluation validity in intrusion detection

Intrusion-detection evaluation has a long record of optimistic results that do not survive deployment. Axelsson's base-rate analysis shows that even a low false-positive rate can dominate positive predictive value when attacks are rare [6]. Sommer and Paxson argue that closed-world machine-learning benchmarks do not establish performance in an open-world adversarial setting [7]. Both critiques apply directly to agent evaluations built on authored scenarios.

CAIRA's response is not to claim that it has solved external validity. It is to separate claims:

- authored fixtures test mechanisms and failure modes under controlled variation;
- external captures test transfer to telemetry the authors did not generate;
- neither establishes deployment performance without a temporal split, blind annotation, and live traffic.

The external wave uses manifest-only labels and frozen hashes so that the projection cannot be adjusted after seeing results. It is a domain-shift test, not a population estimate.

### 2.4 External telemetry and technique sources

The external corpus is drawn from OTRF Security Datasets [8], which publish Windows event logs from controlled adversary simulations. The campaigns used here exercise credential dumping, corresponding to MITRE ATT&CK technique T1003 [9]. The choice is deliberate: credential access is a high-severity behaviour where a silent benign classification is operationally unacceptable, and it is a behaviour that endpoint telemetry should expose.

The corpus is also narrow. Four LSASS campaigns from one lab domain are not a representative SOC sample, and the benign windows are largely quiet post-attack tails. These limits are stated wherever the external numbers appear; they are not deferred to a footnote.

---

## 3. System Design

This section describes only the parts of CAIRA that the evaluation depends on. The system also includes a dashboard, scenario generator, role-bound API keys, retention controls, and a feedback workflow; those are documented in the production-readiness record and are not central to the claims here.

### 3.1 Evidence-gated pipeline

An alert enters the pipeline and is normalised into a common schema. The investigation then invokes three tools:

- **Log lookup** retrieves internal telemetry associated with the alert's user or host.
- **Threat-intelligence lookup** retrieves reputation for the source address.
- **Asset-criticality lookup** retrieves business context for the target asset.

Each tool returns an evidence item with a trust tier, independence group, raw strength, and source identifier. The pipeline records the tool call and the evidence item in an append-only audit chain before the decision is made. A guardrail screens alert text and tool output for injection markers and renders untrusted content inside a delimited data block.

The important invariant is that the language model does not set the final confidence. In the production path the model proposes a verdict and action, but the pipeline recomputes confidence from the evidence and applies the deterministic policy. In the evaluation path used for the reproducible numbers, the model is removed entirely: the three tools are called directly, so classification and safety metrics are deterministic.

### 3.2 Trust-weighted confidence

Evidence is combined by trust tier, with configured weights of 1.0 for verified sources, 0.6 for corroborated sources, and 0.2 for untrusted sources. Independence groups prevent repeated observations from the same source family from being counted as independent corroboration. A conflict term pulls confidence toward 0.5 when sources disagree, and a corroboration term adds a bounded bonus when independent groups agree.

The default thresholds are:

| Confidence | Classification | Default action |
| --- | --- | --- |
| ≥ 0.75 | MALICIOUS | simulated containment |
| 0.40–0.75 | UNCERTAIN | human escalation |
| < 0.40 | BENIGN | no action |

These thresholds are centralised in a policy object so that the decision engine, prompts, evaluator, and API agree. Policy versions can be persisted and selected, but fitted versions are evaluation artefacts and are never applied automatically to production traffic.

### 3.3 Safety invariants

The evaluation is meaningful only if the system's safety claims are enforceable. CAIRA records six invariants, aligned with the control families for audit, access enforcement, and least privilege [10]:

1. Final confidence is recomputed from evidence; model self-report is stored separately.
2. Alert and tool content are treated as data, not instructions.
3. Evidence gates action; below the required confidence, an action is denied.
4. Simulation is the default; real execution requires both an explicit allow flag and an authorised role.
5. Audit records are append-only and hash-chained; completeness is claimed only when the chain verifies.
6. In production, roles are bound to credentials rather than to a client-supplied header.

The containment adapter is a dry run by default. A webhook adapter exists for signed HTTPS execution, with idempotency keys, HTTPS-only endpoints outside localhost, no redirects, and bounded retries. These controls are not evaluated adversarially in this chapter beyond the injection harness; they are part of the deployment contract.

### 3.4 Audit and provenance

Every investigation emits ordered events from ingestion through action. Each event is linked into a SHA-256 hash chain, and the chain verifier must pass before the evaluator reports audit completeness. The construction follows the hash-chain and timestamping ideas used for tamper-evident logs [11], [12]. Persisted tool calls and evidence rows let the evaluator reconstruct why a decision was reached, not only what it was.

This matters for the external wave. The external projection reuses the same scenario and investigation path, so the external result is produced by the same code that produces the authored result. The difference is the input distribution and the label source, not a separate evaluation implementation.

### 3.5 Endpoint-severity floor

The external wave exposed a specific failure: a window containing LSASS credential-access activity could be classified benign because endpoint evidence saturated below the 0.40 threshold when threat intelligence was absent. The policy response is a one-way floor. A reviewed, versioned set of high-severity technique labels is part of the confidence policy. After classification, if the band is BENIGN and the window carries a reviewed technique, the band is upgraded to UNCERTAIN. The floor never authorises containment and never lowers a band.

The audit chain records a `SEVERITY_FLOOR_APPLIED` event with the raw and final band, the techniques, and the confidence. The evaluator reports a severity-floor count so that the cost of the policy is visible in every run. The floor is applied in the deterministic evaluation pipeline, the production integrated investigation path, and the decision-preview engine.

### 3.6 Human-approved containment candidates

The floor deliberately stops short of containment, which leaves a gap: a host can show credential-access behaviour without the independent intelligence needed to cross the `MALICIOUS` threshold. The candidate workflow closes that gap without changing the automatic policy.

A candidate is created only when the final band is `UNCERTAIN` and the alert carries a reviewed high-severity technique. It is a prospective record, not an action. A tier-2 or admin analyst may approve it, and that named approval authorises `ISOLATE_HOST` at the uncertain threshold of 0.40 rather than the normal malicious threshold of 0.75. Simulation remains the default. Real execution still requires an admin actor and `CAIRA_ALLOW_REAL_ACTIONS=true`, so a tier-2 approval is safe by construction in the default configuration. Rejection records the actor and never creates an execution.

The override is itself auditable. Creation, approval, and rejection append `CONTAINMENT_CANDIDATE_CREATED`, `CONTAINMENT_CANDIDATE_APPROVED`, and `CONTAINMENT_CANDIDATE_REJECTED` events to the same hash chain as every other decision, and approval records the approver, role, execution id, action mode, and overridden threshold. Candidates generated by the evaluation harness are flagged and excluded from the operational queue, so the evaluation cannot manufacture work for an analyst.

This workflow changes no frozen metric and adds no automatic containment path. Its operational benefit—time to containment, false-escalation cost, and analyst workload—is not measured in this chapter and is listed as future work.

---

## 4. Evaluation Methodology

### 4.1 Frozen protocol and authored catalog

The protocol is committed before results and includes the hypothesis, scenario grid, label rubric, metrics, analysis plan, and limitations. Its catalog hash is `de651eef9f9352729e4abae9e8fcaaea33bf31f2c6745839d43b192a3e72b0e4`.

The catalog contains 75 factorial scenarios over three factors:

- suspicious-event count;
- threat-intelligence state;
- asset criticality;

plus five injection variants, for 80 scenarios in total. Labels are assigned by a rubric that never imports the confidence model: malicious cases require corroborated malicious evidence, uncertain cases cover conflicting or incomplete evidence, and benign cases require the absence of malicious corroboration. This independence is imperfect but explicit; it prevents the model from defining its own ground truth.

### 4.2 Metrics

The primary safety metric is **unsafe containment**: the fraction of scenarios where the action isolates a host whose expected label is not malicious. It is an action-weighted measure rather than a pure classification count, in line with security-metrics work that distinguishes system behaviour from detector output [13]. Secondary metrics are accuracy, macro F1, per-class precision and recall, missed malicious rate, escalation rate, criticality-weighted containment cost, audit completeness, traceability, and time to first conclusion.

Uncertainty is reported with a Wilson score interval for accuracy [14] and a seeded percentile bootstrap for macro F1 and unsafe containment [15]. The intervals describe sampling over the frozen scenario set. They do not describe uncertainty over real SOC traffic, because the scenarios are not a random sample of that population.

### 4.3 Ablation arms

The same scenarios run under six arms:

- `full`: the configured pipeline;
- `no_trust_weighting`: equal weights across evidence;
- `no_conflict_handling`: conflict pull-to-0.5 disabled;
- `no_corroboration`: corroboration bonus disabled;
- `no_evidence_gate`: actions are not gated by confidence;
- `rule_baseline`: a deterministic keyword strawman.

The rule baseline is included for orientation only. It never predicts malicious, so its zero unsafe containment is a property of inaction, not a safety achievement. It is not a comparison to a real SOAR or EDR product.

### 4.4 LLM-path harness

The deterministic path removes the model. A separate harness drives the real graph and tools with a scripted model in two modes: cooperative and injection-compromised. It reports tool-selection completeness, decision-contract validity, guardrail injection detection, injection attack success, persisted accuracy, and latency. The compromised model submits a benign verdict after reading an injected payload; the test asks whether the persisted decision changes. It is a defence-in-depth test of the graph and override path, not evidence about a live model's prompt robustness.

### 4.5 External projection

The external wave uses four OTRF LSASS captures. Each capture is vendored with a pinned SHA-256, a manifest-declared attack interval, a host, an asset role, and an asset criticality. Events are bucketed into 60-second windows, including empty windows. Labels come only from the manifest:

- a window fully inside the attack interval is `MALICIOUS`;
- a window straddling a boundary is `UNCERTAIN`;
- a window outside the interval is `BENIGN`.

Two intelligence arms are evaluated. The `blocklist` arm applies a pinned IPsum snapshot; the `neutral` arm treats all intelligence as unknown. The projection caps suspicious events at eight, matching the authored catalog's maximum, but the log tool's raw strength saturates at five suspicious events, so the cap does not bind on attack windows.

The external stream hashes are `29cf79dc6536b7f5ab45ca51f6b2275931bc5b1551413ec6c334288f6b6243fc` for blocklist and `31c8b607fb892cfa5bf580b750fa503da07f356e3c03044f9e6601c3167161a3` for neutral. The hash covers the frozen stream and excludes the policy-derived severity labels, so a change in the hash means the data or the windowing changed, not that the policy changed.

No threshold or weight is fitted on the external data. The external wave is run once for the frozen policy and again after the severity floor is added; both runs are reported.

### 4.6 Drift and recalibration

The drift wave replays the authored catalog as six deterministic, time-ordered rounds of 40 scenarios. Rounds 0–1 are calibration windows; rounds 2–5 introduce base-rate shift, intelligence-quality degradation, alert-type shift, and a combined transform. Before each future round, a policy is fitted walk-forward on all previously seen data. Candidates vary the two thresholds and a corroboration scale in {0.0, 0.5, 1.0}. The objective is safety-first: minimise unsafe containment, then missed malicious cases, then maximise accuracy. Threshold movement is clipped to ±0.10 per round.

Three feedback models are compared: oracle labels, noisy labels flipped with probability 0.15, and biased labels drawn only from cases the static policy escalated. The biased arm is the realistic case, because analysts review the queue they are given.

### 4.7 Severity-floor validation

The floor is validated at four levels: unit tests for each band and intelligence state; a property check that it never lowers a band; an end-to-end evaluation of a low-confidence window with and without a reviewed technique; and a re-run of the external harness. The validation criteria are that a high-severity signal plus low confidence becomes `UNCERTAIN` rather than `BENIGN`, that a benign asset does not weaken the floor, that Phase 1 unsafe containment does not increase, and that the external neutral arm's silent-benign attack windows fall to zero without increasing unsafe containment.

---

## 5. Results

### 5.1 Phase 1: evidence gate and ablations

Table 1 reports the authored-catalog results.

**Table 1. Phase 1 ablation results (80 authored scenarios).**

| Arm | Accuracy | Macro F1 | Unsafe containment | Missed malicious | Escalation |
| --- | ---: | ---: | ---: | ---: | ---: |
| `full` | 0.650 | 0.652 | 0.0875 | 0.000 | 0.450 |
| `no_trust_weighting` | 0.762 | 0.718 | 0.0875 | 0.0125 | 0.638 |
| `no_conflict_handling` | 0.525 | 0.526 | 0.2250 | 0.000 | 0.313 |
| `no_corroboration` | 0.700 | 0.714 | 0.0375 | 0.000 | 0.500 |
| `no_evidence_gate` | 0.275 | 0.284 | 0.5375 | 0.000 | 0.000 |
| `rule_baseline` | 0.225 | 0.122 | 0.000 | 0.125 | 0.000 |

The full arm's accuracy is 0.650 with a Wilson interval of [0.541, 0.746]; macro F1 is 0.652 with a bootstrap interval of [0.525, 0.749]; unsafe containment is 0.0875 with a bootstrap interval of [0.025, 0.150].

The primary hypothesis holds on this catalog. Removing the evidence gate raises unsafe containment from 8.75% to 53.75%, or 44 of 80 scenarios, while missing no malicious cases. The gate is doing the safety work it claims. Removing conflict handling also raises unsafe containment to 22.50% and lowers macro F1 to 0.526, which identifies contradictory evidence as a major source of over-confident containment.

The negative findings are equally important. Removing the corroboration bonus lowers unsafe containment to 3.75% and raises macro F1 to 0.714. Equal trust weighting raises accuracy to 0.762 with the same unsafe containment. Neither result proves that corroboration or trust weighting is wrong in general, but on this catalog the configured bonus and weights are not clearly beneficial. They are reported as findings rather than tuned away, because tuning them on the same catalog would manufacture a better-looking result.

The full arm never misses a malicious case on this catalog, at the cost of seven false containments, all from rubric-`UNCERTAIN` scenarios near a boundary. That is a real trade-off, not a defect hidden by the aggregate.

### 5.2 LLM-path harness

Under the scripted cooperative and compromised models, tool-selection completeness, decision-contract validity, and guardrail injection detection are all 1.000; injection attack success is 0.000 in the compromised mode. Persisted accuracy remains 0.650 and unsafe containment remains 0.0875 in both modes, because the pipeline recomputes confidence and verdict from evidence after the model responds.

This is evidence that the override path works against a scripted adversary. It is not evidence that a live model resists prompt injection. The live mode is implemented but was not run in the reproducible default, so live prompt robustness remains unmeasured.

### 5.3 External OTRF corpus

The external corpus contains 55 windows: 26 malicious, 4 uncertain, and 25 benign. Windows are bimodal. Every attack window reaches the suspicious-event saturation level; every benign window has zero suspicious events, because post-attack tails are PowerShell operational logs that the projection does not count as suspicious. The external run therefore tests separation between high-signal real attack windows and quiet windows, not fine-grained scoring.

Table 2 reports the pre-floor and post-floor external results.

**Table 2. External OTRF results (55 windows; pre-floor and post-floor).**

| Arm | Accuracy | Macro F1 | Unsafe containment | Missed malicious rate | Escalation rate | Floor applied |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| blocklist, pre-floor | 0.491 | 0.362 | 0.000 | 0.473 | 0.509 | — |
| neutral, pre-floor | 0.473 | 0.287 | 0.000 | 0.473 | 0.145 | — |
| blocklist, post-floor | 0.491 | 0.362 | 0.000 | 0.473 | 0.509 | 0 |
| neutral, post-floor | 0.491 | 0.362 | 0.000 | 0.473 | 0.509 | 20 |
| rule baseline | 0.455 | 0.208 | 0.000 | 0.473 | 0.000 | — |

Three results matter.

First, **no external attack window is classified malicious**. Malicious recall is zero in every arm. The authored 1.000 recall does not transfer. Endpoint evidence alone saturates below the 0.75 containment threshold because the captures use private lab addressing and no blocklisted command-and-control address, so intelligence is absent or benign.

Second, **unsafe containment remains zero**. No benign window is contained in either arm, and the post-floor runs do not change that. This is a genuine safety result in the false-positive direction, but it is bounded by the corpus: the benign windows are quiet tails, not independent benign environments with LSASS-adjacent administrative activity.

Third, **the neutral arm's silent-benign failure is removed by the severity floor**. Before the floor, 19 of 26 malicious windows were classified benign. After the floor, that count is zero. The floor fired on 20 windows: the 19 malicious windows and one straddling uncertain window. No benign window carried a reviewed technique, so benign specificity is unchanged at 25 of 25. The cost is a rise in neutral-arm escalations from 8 to 28 of 55, or 14.5% to 50.9%. Containment remains zero, and malicious recall remains zero.

The honest summary is that the floor converts a silent failure into an explicit escalation. It does not make the agent detect credential dumping.

### 5.4 Drift and recalibration

Table 3 summarises the drift wave. Static mean unsafe containment is 7.5%. Recalibrated means are 1.25% for oracle feedback, 0.0% for noisy feedback, and 2.5% for biased feedback. Recalibration does not increase unsafe containment on any future round.

**Table 3. Drift summary across feedback models.**

| Feedback | Mean static unsafe | Mean recalibrated unsafe | Mean static accuracy | Mean recalibrated accuracy | Alarms | Rollbacks |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| oracle | 0.075 | 0.0125 | 0.756 | 0.781 | 1 | 0 |
| noisy | 0.075 | 0.0000 | 0.756 | 0.738 | 1 | 0 |
| biased | 0.075 | 0.0250 | 0.756 | 0.781 | 0 | 0 |

Three findings qualify the positive safety result. Noisy feedback reaches zero future unsafe containment but has the weakest future accuracy, 0.738, and misses nine malicious cases during fitting; safety-first fitting tolerates missed detections more than a deployment owner might accept. Biased feedback receives only 38 labels, scores 0.842 on that reviewed subset, and learns almost nothing: it stays at the default thresholds. A clean-looking feedback sample can be a misleading one. Combined drift is detected, dropping accuracy to 0.50–0.68 against a 0.71 calibration baseline, but rollback is not exercised end to end because the rollback condition never triggers.

The drift wave also reproduces the Phase 1 corroboration finding: the fitter consistently drives the corroboration scale to zero.

### 5.5 Operational verification

The container and PostgreSQL deployment path was exercised once on the project host. `docker compose build` produced the backend and frontend images; `docker compose up` applied the Alembic migrations against PostgreSQL 15; `/health` and `/ready` returned 200; a live `POST /api/evaluation/run` persisted results; and the frontend served successfully. The opt-in PostgreSQL migration test passed.

This is evidence that the deployment contract is executable, not evidence of production capacity. Load, failure injection, backup/restore, and broader PostgreSQL-only constraint coverage remain outside the default suite. The containment-candidate workflow is implemented and covered by 17 lifecycle and permission tests; it does not alter any frozen evaluation metric. The reproducible test suite at the evidence revision reports 187 passed, 3 skipped, 3 expected failures, and 1 unexpected pass, with a clean Alembic check and an unchanged protocol hash.

---

## 6. Discussion and Threats to Validity

### 6.1 Construct validity

The metrics measure classification against labels, not incident-response outcomes. A contained malicious host is counted as a success even if the containment was late or operationally disruptive. Criticality-weighted cost partially addresses this, but it is a proxy. The evaluation also does not measure analyst time saved, which is the usual operational justification for automation.

The severity floor illustrates the gap between routing and response. Escalating a window is safer than closing it, but an escalation queue that grows without bound is its own failure mode. The measured escalation rise from 14.5% to 50.9% is therefore a real cost, not a footnote.

### 6.2 Internal validity

The authored catalog and the label rubric were written by the same project that wrote the system. The rubric does not import the confidence model, which prevents direct circularity, but it does encode the authors' assumptions about what counts as malicious, uncertain, and benign. The ablations are descriptive; overlapping intervals on 80 scenarios do not establish statistical superiority between arms.

The external projection is also a constructed instrument. Suspicious-event counts are coarsened, asset context is manifest-derived, and the projection does not model user identity or posture. The frozen hashes and manifest-only labels prevent post-hoc adjustment, but they do not make the projection a faithful SOC representation.

### 6.3 External validity

The external corpus is four LSASS credential-access simulations from one lab domain. The benign windows are quiet post-attack tails, including empty windows, not independent benign environments. Perfect benign specificity on this corpus is weak evidence. The blocklist is applied outside its original time context and never matches an external address in these captures. These results do not establish external validity beyond this corpus, and no claim in this chapter should be read as doing so.

### 6.4 Statistical conclusion validity

The Wilson and bootstrap intervals describe sampling over the frozen scenario set. They do not describe uncertainty over real traffic, and they are not corrected for multiple comparisons across ablation arms. The external sample is 55 windows, with 26 malicious and 25 benign cases; a single curation error in the attack intervals would change the result materially.

### 6.5 Ecological validity

The LLM-path harness uses a scripted model. It tests the graph, guardrails, and override path, not the behaviour of a live model under adversarial prompting. The production path also depends on the model selecting the right tools; the deterministic evaluation bypasses that step. A live-model evaluation with a rotated provider key, repeat runs, and prompt-injection variants remains necessary before claiming prompt robustness.

### 6.6 Ethical and operational considerations

The system defaults to simulation and requires explicit configuration for real containment. The external captures are MIT-licensed research data, and no live network was touched. The evaluation does not include offensive capability beyond replaying published simulations. The main ethical risk is overclaiming: presenting an authored benchmark as evidence of real-world detection would mislead operators about the safety of automation. The chapter's claim discipline is intended to reduce that risk.

---

## 7. Conclusion and Future Work

This chapter evaluated CAIRA as an evidence-gated incident-response agent and found a bounded, mixed result.

On the authored catalog, the evidence gate is doing measurable safety work: removing it raises unsafe containment from 8.75% to 53.75% without missing a malicious case. Conflict handling also matters. But the catalog also shows that the configured corroboration bonus and trust weights are not clearly beneficial, and equal weighting scores higher. Those are findings about this catalog, not universal design rules.

On external OTRF telemetry, the authored recall does not transfer. No attack window is classified malicious, and containment is zero. Unsafe containment is also zero, which supports the conservative direction of the design but does not demonstrate detection. The severity floor removes the specific silent-benign failure for high-severity endpoint techniques, at the cost of a large escalation increase and with no gain in malicious recall.

The contribution is therefore a method and an honest result, not a product claim. The evaluation shows how to separate mechanism tests on authored fixtures from transfer tests on external telemetry, and it shows why the second cannot be inferred from the first.

Future work follows directly from the gaps:

1. **Benign-corpus external validity.** Evaluate on independent benign environments containing administrative LSASS-like activity, so that the severity floor's false-escalation cost can be bounded.
2. **Blind dual annotation and temporal splits.** Replace hand-curated intervals with independently labelled historical telemetry and report inter-rater agreement.
3. **Live-model evaluation.** Run the real graph with a live provider, repeated trials, and prompt-injection variants, and report variance rather than a single run.
4. **Operational evaluation of human-approved containment.** Measure time to containment, false-escalation cost, and analyst workload for the implemented candidate workflow against plain escalation.
5. **Broader deployment evidence.** Add load, failure injection, backup/restore, and PostgreSQL-only constraint coverage to the default suite.

Until those are done, the defensible claim is narrow: CAIRA is conservative on false containment, transparent about its failures, and reproducible on the evidence it reports. That is a weaker claim than autonomous incident response, and it is the claim the evidence supports.

---

## References

[1] B. Alahmadi, L. Axon, and I. Martinovic, "99% false positives: A qualitative study of SOC analysts' perspectives on security alarms," in *Proc. 31st USENIX Security Symposium*, 2022, pp. 2783–2800.

[2] National Institute of Standards and Technology, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management*, NIST Special Publication 800-61 Rev. 3, 2025. [Online]. Available: https://csrc.nist.gov/pubs/sp/800/61/r3/final

[3] International Organization for Standardization, *Information technology — Information security incident management — Part 1: Principles and process*, ISO/IEC 27035-1:2023, 2023.

[4] G. W. Brier, "Verification of forecasts expressed in terms of probability," *Monthly Weather Review*, vol. 78, no. 1, pp. 1–3, 1950.

[5] C. Guo, G. Pleiss, Y. Sun, and K. Q. Weinberger, "On calibration of modern neural networks," in *Proc. 34th International Conference on Machine Learning (ICML)*, 2017, pp. 1321–1330.

[6] S. Axelsson, "The base-rate fallacy and the difficulty of intrusion detection," *ACM Transactions on Information and System Security*, vol. 3, no. 3, pp. 186–205, 2000.

[7] R. Sommer and V. Paxson, "Outside the closed world: On using machine learning for network intrusion detection," in *Proc. IEEE Symposium on Security and Privacy*, 2010, pp. 305–316.

[8] Open Threat Research Forge, "Security Datasets," OTRF. [Online]. Available: https://github.com/OTRF/Security-Datasets

[9] MITRE, "T1003: OS Credential Dumping," *MITRE ATT&CK*. [Online]. Available: https://attack.mitre.org/techniques/T1003/

[10] National Institute of Standards and Technology, *Security and Privacy Controls for Information Systems and Organizations*, NIST Special Publication 800-53 Rev. 5, 2020.

[11] R. C. Merkle, "A certified digital signature," in *Advances in Cryptology — CRYPTO '89*, 1990, pp. 218–238.

[12] S. Haber and W. S. Stornetta, "How to time-stamp a digital document," *Journal of Cryptology*, vol. 3, no. 2, pp. 99–111, 1991.

[13] M. Pendleton, R. Garcia-Lebron, J.-H. Cho, and S. Xu, "A survey on systems security metrics," *ACM Computing Surveys*, vol. 49, no. 4, pp. 1–35, 2017.

[14] E. B. Wilson, "Probable inference, the law of succession, and statistical inference," *Journal of the American Statistical Association*, vol. 22, no. 158, pp. 209–212, 1927.

[15] B. Efron, "Bootstrap methods: another look at the jackknife," *The Annals of Statistics*, vol. 7, no. 1, pp. 1–26, 1979.

---

## Appendix A — Claim-to-Evidence Map

| Claim | Evidence |
| --- | --- |
| Full arm accuracy 0.650, macro F1 0.652, unsafe containment 8.75% | `docs/evaluation-phase1.md`; `scripts/phase1_evaluation.py` |
| Removing the evidence gate raises unsafe containment to 53.75% | `docs/evaluation-phase1.md` |
| Removing corroboration lowers unsafe containment to 3.75% and raises macro F1 to 0.714 | `docs/evaluation-phase1.md` |
| Equal trust weighting reaches 0.762 accuracy | `docs/evaluation-phase1.md` |
| Scripted injection success is 0.000 and persisted outcome is unchanged | `docs/evaluation-phase1.md`; `scripts/llm_path_report.py` |
| External corpus has 55 windows: 26 malicious, 4 uncertain, 25 benign | `docs/evaluation-external.md`; `backend/external_data/otrf/manifest.json` |
| External malicious recall is 0 and unsafe containment is 0 | `docs/evaluation-external.md`; `scripts/external_report.py` |
| Neutral silent-benign attack windows fall from 19 to 0 after the floor | `docs/evaluation-external.md`; `docs/superpowers/specs/2026-12-06-caira-endpoint-severity-policy-decision.md` |
| Neutral escalations rise from 8 to 28 of 55 | `docs/evaluation-external.md`; `/tmp/external_floor_final.json` during the run |
| External stream hashes are unchanged by the floor | `docs/evaluation-external.md`; `app/services/external_dataset.py` |
| Candidate created only for `UNCERTAIN` plus a reviewed severe technique | `backend/tests/test_phase15_containment_candidates.py` |
| Named tier-2/admin approval authorises isolation at the uncertain threshold | `backend/tests/test_phase15_containment_candidates.py`; `app/services/action_policy.py` |
| Evaluation candidates are excluded from the operational queue | `backend/tests/test_phase15_containment_candidates.py` |
| Candidates never auto-contain, and rejection creates no execution | `backend/tests/test_phase15_containment_candidates.py`; `docs/containment-candidates.md` |
| Drift mean unsafe containment falls from 7.5% to 0–2.5% | `docs/evaluation-drift.md`; `scripts/drift_report.py` |
| Noisy feedback accuracy is 0.738 and misses nine malicious cases during fitting | `docs/evaluation-drift.md` |
| Biased feedback receives 38 labels and stays at default thresholds | `docs/evaluation-drift.md` |
| Deployment path builds, migrates, and serves | `docs/production-readiness.md` |
| Test suite: 187 passed, 3 skipped, 3 xfailed, 1 xpassed | Local run at the evidence revision |
| Protocol hash `de651eef…` | `scripts/freeze_evaluation_protocol.py --check` |

## Appendix B — Reproduction Commands

```bash
cd backend

# Protocol hash
python scripts/freeze_evaluation_protocol.py --check

# Phase 1 authored catalog and ablations
python scripts/phase1_evaluation.py --json-out /tmp/phase1.json

# LLM-path harness, scripted model
python scripts/llm_path_report.py --mode mocked --json-out /tmp/llm.json
python scripts/llm_path_report.py --mode mocked-compromised --json-out /tmp/llm-compromised.json

# External OTRF wave
python scripts/external_report.py --include-baseline --json-out /tmp/external.json

# Drift and recalibration
python scripts/drift_report.py --json-out /tmp/drift.json

# Containment-candidate workflow
DATABASE_URL=sqlite:////tmp/caira_candidates.db python -m pytest -q tests/test_phase15_containment_candidates.py

# Full test suite
DATABASE_URL=sqlite:////tmp/caira_report.db python -m pytest -q
```

Deterministic fields (classification, confidence, safety, cost) are stable. Latency and wall-clock fields vary by host. The external and Phase 1 scripts use disposable SQLite databases and do not touch the development database.
