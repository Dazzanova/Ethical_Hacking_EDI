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


def iter_events(capture: Capture, data_dir: Path = DATA_DIR):
    """Yield ``(timestamp, event)`` from a vendored JSONL capture."""
    archive = data_dir / capture.file
    with zipfile.ZipFile(archive) as bundle:
        with bundle.open(capture.inner_file) as handle:
            for raw in handle:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    event = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                stamp = event.get("TimeCreated") or event.get("@timestamp")
                if not stamp:
                    continue
                try:
                    yield parse_time(stamp), event
                except ValueError:
                    continue


def build_windows(
    events: Sequence[Tuple[datetime, Dict[str, Any]]],
    window_seconds: int = WINDOW_SECONDS,
) -> List[Tuple[datetime, datetime, List[Tuple[datetime, Dict[str, Any]]]]]:
    """Bucket events into fixed windows, keeping empty windows."""
    ordered = sorted(events, key=lambda item: item[0])
    if not ordered:
        return []
    start = ordered[0][0]
    buckets: Dict[int, List[Tuple[datetime, Dict[str, Any]]]] = {}
    for stamp, event in ordered:
        index = int((stamp - start).total_seconds() // window_seconds)
        buckets.setdefault(index, []).append((stamp, event))
    last = ordered[-1][0]
    total = int((last - start).total_seconds() // window_seconds) + 1
    windows = []
    for index in range(total):
        window_start = start + timedelta(seconds=index * window_seconds)
        window_end = window_start + timedelta(seconds=window_seconds)
        windows.append((window_start, window_end, buckets.get(index, [])))
    return windows


def classify_window(
    window_start: datetime,
    window_end: datetime,
    attack_start: datetime,
    attack_end: datetime,
) -> str:
    """Manifest-only label rule; never consults model telemetry."""
    if window_start >= attack_start and window_end <= attack_end:
        return "MALICIOUS"
    if window_start < attack_end and window_end > attack_start:
        return "UNCERTAIN"
    return "BENIGN"


def window_hash(
    windows: Sequence[Tuple[datetime, datetime, Sequence[Tuple[datetime, Dict[str, Any]]]]],
) -> str:
    payload = [
        {
            "start": start.isoformat(),
            "end": end.isoformat(),
            "events": len(events),
        }
        for start, end, events in windows
    ]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
