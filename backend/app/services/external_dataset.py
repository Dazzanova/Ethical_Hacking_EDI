"""External OTRF capture ingestion for CAIRA evaluation.

Captures are projected into the existing explicit-telemetry ``Scenario``
format so the real tools and evidence model run unchanged. Labels come only
from the frozen manifest; this module must not import ``scenario_catalog``,
``evidence_model``, or ``confidence_policy``.
"""

import hashlib
import ipaddress
import json
import re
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


SUSPICIOUS_EVENT_IDS = {"4625", "4648", "4672", "4720", "8", "10", "25"}
SUSPICIOUS_TERMS = (
    "lsass",
    "mimikatz",
    "procdump",
    "comsvcs",
    "minidump",
    "sekurlsa",
    "meterpreter",
    "psexec",
    "secretsdump",
    "ntdsutil",
    "ntds.dit",
    "vssadmin",
    "certutil",
    "bitsadmin",
)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def load_blocklist(data_dir: Path = DATA_DIR) -> set:
    manifest = json.loads((data_dir / "manifest.json").read_text())
    entry = manifest["blocklist"]
    path = data_dir / entry["file"]
    actual = _sha256(path)
    if actual != entry["sha256"]:
        raise ValueError(f"Blocklist hash mismatch: {actual} != {entry['sha256']}")
    return {
        line.strip()
        for line in path.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    }


def _event_text(event: Dict[str, Any]) -> str:
    return json.dumps(event, sort_keys=True).lower()


# Canonical labels for the reviewed severity floor in ``confidence_policy``.
TECHNIQUE_TERMS = {
    "lsass_memory_dump": ("lsass", "minidump", "procdump", "comsvcs"),
    "credential_dump": (
        "mimikatz",
        "sekurlsa",
        "secretsdump",
        "ntdsutil",
        "ntds.dit",
    ),
}


def high_severity_techniques(events) -> List[str]:
    """Return canonical high-severity technique labels present in a window."""
    text = " ".join(_event_text(event) for _, event in events)
    return sorted(
        name
        for name, terms in TECHNIQUE_TERMS.items()
        if any(term in text for term in terms)
    )


def _ip_allowed(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    )


def _external_ips(event: Dict[str, Any]) -> List[str]:
    seen = []
    for value in IP_PATTERN.findall(json.dumps(event)):
        if _ip_allowed(value):
            seen.append(value)
    return seen


def suspicious_event_count(events) -> int:
    count = 0
    for _, event in events:
        if str(event.get("EventID")) in SUSPICIOUS_EVENT_IDS:
            count += 1
            continue
        text = _event_text(event)
        if any(term in text for term in SUSPICIOUS_TERMS):
            count += 1
    return count


def _dominant(values: Sequence[str], fallback: str) -> str:
    counts: Dict[str, int] = {}
    for value in values:
        if value:
            counts[value] = counts.get(value, 0) + 1
    if not counts:
        return fallback
    return max(counts.items(), key=lambda item: (item[1], item[0]))[0]


def project_window(
    capture: Capture,
    window_start: datetime,
    window_end: datetime,
    events,
    label: str,
    intel_arm: str,
    blocklist: set,
    index: int,
) -> Dict[str, Any]:
    if label not in {"MALICIOUS", "UNCERTAIN", "BENIGN"}:
        raise ValueError(f"Unknown external label: {label!r}")
    if intel_arm not in {"blocklist", "neutral"}:
        raise ValueError(f"Unknown intel arm: {intel_arm!r}")

    external_ips = [ip for _, event in events for ip in _external_ips(event)]
    intel_ip = next((ip for ip in external_ips if ip in blocklist), None)
    if intel_ip:
        intel_state = "malicious"
        intel_confidence = BLOCKLIST_CONFIDENCE
    elif intel_arm == "blocklist":
        intel_state = "benign"
        intel_confidence = BENIGN_INTEL_CONFIDENCE
    else:
        intel_state = "absent"
        intel_confidence = 0.0

    raw_suspicious = suspicious_event_count(events)
    techniques = high_severity_techniques(events)
    telemetry = {
        "suspicious_events": min(raw_suspicious, MAX_SUSPICIOUS),
        "intel_state": intel_state,
        "intel_confidence": intel_confidence,
        "asset_criticality": capture.asset_criticality,
        "asset_role": capture.asset_role,
        "high_severity_techniques": techniques,
    }

    source_ip = intel_ip or _dominant(
        external_ips, f"10.0.{index // 250}.{index % 250 + 1}"
    )
    return {
        "scenario_id": f"OTRF-{capture.capture_id}-{intel_arm}-{index:03d}",
        "name": f"External {capture.capture_id} window {index:03d}",
        "category": f"External / {capture.capture_id}",
        "expected_result": label,
        "description": (
            f"OTRF {capture.capture_id} 60-second telemetry window "
            f"{window_start.isoformat()} to {window_end.isoformat()}."
        ),
        "configuration": {
            "alert_type": "External Host Telemetry",
            "source_ip": source_ip,
            "target_asset": capture.host,
            "evidence_manipulation": "Explicit Telemetry",
            "telemetry": telemetry,
            "external": {
                "capture_id": capture.capture_id,
                "intel_arm": intel_arm,
                "window_start": window_start.isoformat(),
                "window_end": window_end.isoformat(),
                "event_count": len(events),
                "suspicious_event_count": raw_suspicious,
            },
        },
    }


def stream_hash(specs: Sequence[Dict[str, Any]], intel_arm: str) -> str:
    """Hash the frozen external stream, not policy-derived projections.

    ``high_severity_techniques`` is a derived label added by the severity
    floor. It is part of a scenario's configuration, but not part of the
    captured stream, so it is excluded here. That keeps the hash stable
    across policy changes and makes an unexpected change mean the vendored
    data or windowing actually changed.
    """
    canonical_specs = []
    for spec in specs:
        clone = json.loads(json.dumps(spec, sort_keys=True))
        telemetry = clone.get("configuration", {}).get("telemetry")
        if isinstance(telemetry, dict):
            telemetry.pop("high_severity_techniques", None)
        canonical_specs.append(clone)
    canonical = json.dumps(
        {"intel_arm": intel_arm, "specs": canonical_specs},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_external_scenarios(
    data_dir: Path = DATA_DIR,
    intel_arm: str = "neutral",
    capture_ids: Optional[Sequence[str]] = None,
    window_seconds: int = WINDOW_SECONDS,
) -> Dict[str, Any]:
    manifest, captures = load_manifest(data_dir)
    blocklist = load_blocklist(data_dir)
    wanted = set(capture_ids) if capture_ids else None
    specs: List[Dict[str, Any]] = []
    per_capture: Dict[str, Any] = {}
    for capture in captures:
        if wanted is not None and capture.capture_id not in wanted:
            continue
        windows = build_windows(
            list(iter_events(capture, data_dir)), window_seconds=window_seconds
        )
        counts = {"MALICIOUS": 0, "UNCERTAIN": 0, "BENIGN": 0}
        for index, (start, end, events) in enumerate(windows):
            label = classify_window(
                start, end, capture.attack_start, capture.attack_end
            )
            counts[label] += 1
            specs.append(
                project_window(
                    capture,
                    start,
                    end,
                    events,
                    label,
                    intel_arm,
                    blocklist,
                    index,
                )
            )
        per_capture[capture.capture_id] = {
            "windows": len(windows),
            "labels": counts,
            "attack_start": capture.attack_start.isoformat(),
            "attack_end": capture.attack_end.isoformat(),
        }
    return {
        "intel_arm": intel_arm,
        "window_seconds": window_seconds,
        "specs": specs,
        "per_capture": per_capture,
        "stream_hash": stream_hash(specs, intel_arm),
        "blocklist_size": len(blocklist),
        "manifest_captures": len(manifest["captures"]),
    }
