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
