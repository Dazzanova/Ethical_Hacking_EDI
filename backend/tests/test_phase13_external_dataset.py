"""Phase 3 external dataset ingestion tests."""

from pathlib import Path

from app.services.external_dataset import DATA_DIR, load_manifest


def test_manifest_verifies_vendored_hashes():
    manifest, captures = load_manifest(DATA_DIR)
    assert manifest["schema_version"] == 1
    assert len(captures) == 4
    assert {capture.capture_id for capture in captures} == {
        "LSASS-01",
        "LSASS-02",
        "LSASS-03",
        "LSASS-04",
    }
    for capture in captures:
        assert capture.attack_start < capture.attack_end
        assert capture.host
        assert capture.asset_criticality > 0


from datetime import datetime, timezone

from app.services.external_dataset import (
    build_windows,
    classify_window,
    iter_events,
    parse_time,
    window_hash,
)


def _t(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


def test_parse_time_accepts_otrf_formats():
    assert parse_time("2023-08-15T09:53:46.118Z") == _t("2023-08-15T09:53:46.118Z")
    assert parse_time("2023-08-15 10:56:18.799") == _t("2023-08-15T10:56:18.799Z")


def test_window_boundaries_produce_three_labels():
    attack_start = _t("2023-08-15T09:54:00Z")
    attack_end = _t("2023-08-15T09:56:00Z")
    assert classify_window(_t("2023-08-15T09:54:00Z"), _t("2023-08-15T09:55:00Z"), attack_start, attack_end) == "MALICIOUS"
    assert classify_window(_t("2023-08-15T09:53:30Z"), _t("2023-08-15T09:54:30Z"), attack_start, attack_end) == "UNCERTAIN"
    assert classify_window(_t("2023-08-15T09:56:00Z"), _t("2023-08-15T09:57:00Z"), attack_start, attack_end) == "BENIGN"
    assert classify_window(_t("2023-08-15T09:52:00Z"), _t("2023-08-15T09:53:00Z"), attack_start, attack_end) == "BENIGN"


def test_windows_are_deterministic_and_cover_empty_minutes():
    events = [
        (_t("2023-08-15T09:00:01Z"), {"EventID": 1}),
        (_t("2023-08-15T09:00:59Z"), {"EventID": 1}),
        (_t("2023-08-15T09:04:30Z"), {"EventID": 1}),
    ]
    windows = build_windows(events, window_seconds=60)
    assert len(windows) == 5
    assert len(windows[0][2]) == 2
    assert len(windows[1][2]) == 0
    assert len(windows[4][2]) == 1
    assert window_hash(windows) == window_hash(build_windows(events, window_seconds=60))


def test_real_capture_windowing_is_deterministic():
    manifest, captures = load_manifest(DATA_DIR)
    capture = captures[0]
    events = list(iter_events(capture, DATA_DIR))
    first = build_windows(events, window_seconds=60)
    second = build_windows(list(iter_events(capture, DATA_DIR)), window_seconds=60)
    assert len(first) > 10
    assert window_hash(first) == window_hash(second)
    labels = {classify_window(start, end, capture.attack_start, capture.attack_end) for start, end, _ in first}
    assert labels == {"MALICIOUS", "BENIGN", "UNCERTAIN"}


from app.services.external_dataset import (
    build_external_scenarios,
    load_blocklist,
    project_window,
)


def _capture():
    _, captures = load_manifest(DATA_DIR)
    return captures[0]


def test_blocklist_is_loaded():
    ips = load_blocklist(DATA_DIR)
    assert len(ips) == 2610
    assert "1.214.214.114" in ips


def test_projection_is_deterministic_and_intel_arms_differ():
    capture = _capture()
    blocklist = load_blocklist(DATA_DIR)
    events = [
        (
            _t("2023-08-15T09:53:46.118Z"),
            {
                "EventID": 10,
                "TargetImage": "C:\\\\Windows\\\\System32\\\\lsass.exe",
                "SourceIp": "45.33.32.156",
            },
        ),
        (
            _t("2023-08-15T09:53:47.118Z"),
            {"EventID": 4625, "TargetUserName": "PANDALAB\\\\pedro.gustavo"},
        ),
    ]
    start = _t("2023-08-15T09:53:46Z")
    end = _t("2023-08-15T09:54:46Z")
    block = project_window(capture, start, end, events, "MALICIOUS", "blocklist", blocklist, 0)
    neutral = project_window(capture, start, end, events, "MALICIOUS", "neutral", blocklist, 0)
    assert block["configuration"]["telemetry"]["intel_state"] == "benign"
    assert neutral["configuration"]["telemetry"]["intel_state"] == "absent"
    assert block["expected_result"] == neutral["expected_result"] == "MALICIOUS"
    assert block["configuration"]["telemetry"]["suspicious_events"] == 2


def test_projection_caps_suspicious_and_never_imports_the_model():
    import ast
    import inspect
    import app.services.external_dataset as module

    tree = ast.parse(inspect.getsource(module))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    assert "app.services.scenario_catalog" not in imported
    assert "app.services.evidence_model" not in imported
    assert "app.services.confidence_policy" not in imported

    capture = _capture()
    events = [(_t("2023-08-15T09:53:46Z"), {"EventID": 4625}) for _ in range(20)]
    spec = project_window(
        capture,
        _t("2023-08-15T09:53:46Z"),
        _t("2023-08-15T09:54:46Z"),
        events,
        "MALICIOUS",
        "neutral",
        set(),
        0,
    )
    assert spec["configuration"]["telemetry"]["suspicious_events"] == 8


def test_build_external_scenarios_reports_class_counts():
    built = build_external_scenarios(DATA_DIR, "neutral", capture_ids=["LSASS-01"])
    counts = built["per_capture"]["LSASS-01"]["labels"]
    assert sum(counts.values()) == built["per_capture"]["LSASS-01"]["windows"]
    assert counts.get("MALICIOUS", 0) > 0
    assert counts.get("BENIGN", 0) > 0
    assert built["stream_hash"]
    assert all(spec["scenario_id"].startswith("OTRF-LSASS-01-") for spec in built["specs"])


from app.services.evaluator import run_evaluation_harness
from app.services.external_dataset import build_external_scenarios
from app.services.scenario_generator import persist_scenarios


def test_external_scenarios_run_through_real_pipeline(test_db):
    built = build_external_scenarios(DATA_DIR, "neutral", capture_ids=["LSASS-01"])
    specs = built["specs"][:6]
    rows = persist_scenarios(test_db, specs)
    result = run_evaluation_harness(
        test_db,
        agent_type="TEST-External",
        scenarios=rows,
    )
    assert result["scenarios_evaluated"] == 6
    assert result["metric_source"] == "executed_investigation_pipeline"
    assert result["synthetic"] is False
    assert len(result["evaluation_records"]) == 6
    expected = {spec["scenario_id"]: spec["expected_result"] for spec in specs}
    for record in result["evaluation_records"]:
        assert record.expected_class == expected[record.scenario_id]
        assert record.predicted_class in {"MALICIOUS", "UNCERTAIN", "BENIGN"}
