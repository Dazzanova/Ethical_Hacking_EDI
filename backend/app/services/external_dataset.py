"""External OTRF capture ingestion for CAIRA evaluation.

Captures are projected into the existing explicit-telemetry ``Scenario``
format so the real tools and evidence model run unchanged. Labels come only
from the frozen manifest; this module must not import ``scenario_catalog``,
``evidence_model``, or ``confidence_policy``.
"""

import hashlib
import json
import zipfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

DATA_DIR = Path(__file__).resolve().parents[2] / "external_data" / "otrf"

WINDOW_SECONDS = 60
MAX_SUSPICIOUS = 8
BLOCKLIST_CONFIDENCE = 0.9
BENIGN_INTEL_CONFIDENCE = 0.2


@dataclass(frozen=True)
class Capture:
    capture_id: str
    file: str
    inner_file: str
    sha256: str
    source_url: str
    license: str
    capture_date: str
    attack_start: datetime
    attack_end: datetime
    host: str
    asset_role: str
    asset_criticality: float
    notes: str = ""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_time(value: str) -> datetime:
    text = str(value).strip().replace("Z", "+00:00")
    if "T" not in text and " " in text:
        text = text.replace(" ", "T", 1)
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def load_manifest(
    data_dir: Path = DATA_DIR,
) -> Tuple[Dict[str, Any], List[Capture]]:
    manifest_path = data_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("schema_version") != 1:
        raise ValueError("Unsupported external manifest schema")

    captures: List[Capture] = []
    for item in manifest["captures"]:
        archive = data_dir / item["file"]
        if not archive.exists():
            raise FileNotFoundError(f"Missing external capture: {archive}")
        actual = _sha256(archive)
        if actual != item["sha256"]:
            raise ValueError(
                f"Hash mismatch for {item['capture_id']}: {actual} != {item['sha256']}"
            )
        captures.append(
            Capture(
                capture_id=item["capture_id"],
                file=item["file"],
                inner_file=item["inner_file"],
                sha256=item["sha256"],
                source_url=item["source_url"],
                license=item["license"],
                capture_date=item["capture_date"],
                attack_start=parse_time(item["attack_start"]),
                attack_end=parse_time(item["attack_end"]),
                host=item["host"],
                asset_role=item["asset_role"],
                asset_criticality=float(item["asset_criticality"]),
                notes=item.get("notes", ""),
            )
        )
    return manifest, captures
