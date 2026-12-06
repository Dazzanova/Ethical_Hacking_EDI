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
