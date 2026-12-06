# CAIRA Phase 3 — External Dataset Ingestion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run the real CAIRA tools and evidence model on pinned OTRF Windows telemetry with external, pre-declared labels, and report whether Phase 1–2 safety behavior survives the domain shift.

**Architecture:** A windowed feature adapter projects 60-second OTRF capture windows into the existing explicit-telemetry `Scenario` format, so the real fixtures, tools, evidence model, decision policy, audit chain, and evaluator run unchanged. Labels come only from a frozen manifest with hand-curated attack intervals. Two intel arms (blocklist, neutral) and the rule strawman are evaluated; no policy is fitted on external data.

**Tech Stack:** Python 3.12, SQLAlchemy, Alembic, pytest, zipfile/json stdlib, existing CAIRA services.

---

## File map

- `backend/external_data/otrf/README.md` — attribution and provenance.
- `backend/external_data/otrf/manifest.json` — captures, hashes, attack intervals, asset roles, blocklist metadata.
- `backend/external_data/otrf/blocklist.txt` — filtered IPsum snapshot (score >= 5).
- `backend/external_data/otrf/captures/*.zip` — four pinned OTRF captures.
- `backend/app/services/external_dataset.py` — load, verify, window, label, project, hash.
- `backend/scripts/external_report.py` — disposable DB, arms, JSON, table.
- `backend/tests/test_phase13_external_dataset.py` — unit and end-to-end tests.
- `docs/evaluation-external.md` — methodology, results, limitations.

---

## Task 1: Vendor the pinned external data

**Files:**
- Create: `backend/external_data/otrf/README.md`
- Create: `backend/external_data/otrf/manifest.json`
- Create: `backend/external_data/otrf/blocklist.txt`
- Create: `backend/external_data/otrf/captures/LSASS-01-logonpasswords.zip`
- Create: `backend/external_data/otrf/captures/LSASS-02-procdump.zip`
- Create: `backend/external_data/otrf/captures/LSASS-03-comsvcs.zip`
- Create: `backend/external_data/otrf/captures/LSASS-04-out-minidump.zip`

- [ ] **Step 1: Create the directory and download the four pinned captures**

Run from the repo root:

```bash
mkdir -p backend/external_data/otrf/captures
curl -fL --retry 3 -o backend/external_data/otrf/captures/LSASS-01-logonpasswords.zip \
  "https://github.com/OTRF/Security-Datasets/raw/master/datasets/compound/LSASS_campaign_01/metasploit_logonpasswords_lsass_memory_dump.zip"
curl -fL --retry 3 -o backend/external_data/otrf/captures/LSASS-02-procdump.zip \
  "https://github.com/OTRF/Security-Datasets/raw/master/datasets/compound/LSASS_campaign_02/metasploit_procdump_lsass_memory_dump.zip"
curl -fL --retry 3 -o backend/external_data/otrf/captures/LSASS-03-comsvcs.zip \
  "https://github.com/OTRF/Security-Datasets/raw/master/datasets/compound/LSASS_campaign_03/metasploit_comsvcs_lsass_memory_dump.zip"
curl -fL --retry 3 -o backend/external_data/otrf/captures/LSASS-04-out-minidump.zip \
  "https://github.com/OTRF/Security-Datasets/raw/master/datasets/compound/LSASS_campaign_04/metasploit_out-minidump_lsass_memory_dump.zip"
```

- [ ] **Step 2: Verify the hashes before committing**

Run:

```bash
cd backend/external_data/otrf/captures
sha256sum *.zip
```

Expected output (exact):

```text
79045fcc5a8689efed8db4911cadc11b554ef8b0bed1428ee490bb8c3f2578e6  LSASS-01-logonpasswords.zip
2b32f11b1465f49df8bb4040652b001e4bb8a92de6ae7e84c2977abe68273f04  LSASS-02-procdump.zip
97a834cd72b0803d544c62cc45a41b18a4cc04a605735096be4bc5dad5e9fe7b  LSASS-03-comsvcs.zip
d6150eab4013ed0a7fc9c6b7266187214706c543c9dc3a370603f524def5de63  LSASS-04-out-minidump.zip
```

- [ ] **Step 3: Build the filtered blocklist snapshot**

Run:

```bash
curl -fL --retry 3 -o /tmp/ipsum.txt "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
python3 - <<'PY'
lines = [
    line.split()
    for line in open('/tmp/ipsum.txt')
    if line.strip() and not line.startswith('#')
]
ips = sorted({parts[0] for parts in lines if len(parts) >= 2 and int(parts[1]) >= 5})
open('backend/external_data/otrf/blocklist.txt', 'w').write('\n'.join(ips) + '\n')
print(len(ips))
PY
sha256sum backend/external_data/otrf/blocklist.txt
```

Expected: `2610` IPs and hash `ca8781b514cb6e6fb0e42c7daa3cf38edeb786a145a0b22bce9f46257a259d08`.

- [ ] **Step 4: Write the manifest**

Create `backend/external_data/otrf/manifest.json` with exactly this content:

```json
{
  "schema_version": 1,
  "window_seconds": 60,
  "blocklist": {
    "file": "blocklist.txt",
    "sha256": "ca8781b514cb6e6fb0e42c7daa3cf38edeb786a145a0b22bce9f46257a259d08",
    "source_url": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    "source_license": "Unlicense",
    "transform": "unique IPs whose IPsum score was >= 5 at vendoring time"
  },
  "captures": [
    {
      "capture_id": "LSASS-01",
      "file": "captures/LSASS-01-logonpasswords.zip",
      "inner_file": "metasploit_logonpasswords_lsass_memory_dump.json",
      "sha256": "79045fcc5a8689efed8db4911cadc11b554ef8b0bed1428ee490bb8c3f2578e6",
      "source_url": "https://github.com/OTRF/Security-Datasets/raw/master/datasets/compound/LSASS_campaign_01/metasploit_logonpasswords_lsass_memory_dump.zip",
      "license": "MIT",
      "capture_date": "2023-08-15",
      "attack_start": "2023-08-15T09:53:46.118Z",
      "attack_end": "2023-08-15T10:00:30Z",
      "host": "MKT01.pandalab.com",
      "asset_role": "standard",
      "asset_criticality": 0.2,
      "notes": "Mimikatz logonpasswords. Interval starts at first captured technique event and includes a 16s cleanup allowance."
    },
    {
      "capture_id": "LSASS-02",
      "file": "captures/LSASS-02-procdump.zip",
      "inner_file": "metasploit_procdump_lsass_memory_dump.json",
      "sha256": "2b32f11b1465f49df8bb4040652b001e4bb8a92de6ae7e84c2977abe68273f04",
      "source_url": "https://github.com/OTRF/Security-Datasets/raw/master/datasets/compound/LSASS_campaign_02/metasploit_procdump_lsass_memory_dump.zip",
      "license": "MIT",
      "capture_date": "2023-08-15",
      "attack_start": "2023-08-15T05:33:51.685Z",
      "attack_end": "2023-08-15T05:41:00Z",
      "host": "ACCT01.pandalab.com",
      "asset_role": "production",
      "asset_criticality": 0.6,
      "notes": "Procdump LSASS dump. Last technique event 05:40:28; 32s cleanup allowance."
    },
    {
      "capture_id": "LSASS-03",
      "file": "captures/LSASS-03-comsvcs.zip",
      "inner_file": "metasploit_comsvcs_lsass_memory_dump.json",
      "sha256": "97a834cd72b0803d544c62cc45a41b18a4cc04a605735096be4bc5dad5e9fe7b",
      "source_url": "https://github.com/OTRF/Security-Datasets/raw/master/datasets/compound/LSASS_campaign_03/metasploit_comsvcs_lsass_memory_dump.zip",
      "license": "MIT",
      "capture_date": "2023-08-18",
      "attack_start": "2023-08-18T08:56:04.310Z",
      "attack_end": "2023-08-18T09:04:00Z",
      "host": "PRD01.pandalab.com",
      "asset_role": "critical",
      "asset_criticality": 0.95,
      "notes": "Comsvcs minidump. Last technique event 09:03:23; 37s cleanup allowance. Post-09:04 activity is PowerShell operational logging."
    },
    {
      "capture_id": "LSASS-04",
      "file": "captures/LSASS-04-out-minidump.zip",
      "inner_file": "metasploit_out-minidump_lsass_memory_dump.json",
      "sha256": "d6150eab4013ed0a7fc9c6b7266187214706c543c9dc3a370603f524def5de63",
      "source_url": "https://github.com/OTRF/Security-Datasets/raw/master/datasets/compound/LSASS_campaign_04/metasploit_out-minidump_lsass_memory_dump.zip",
      "license": "MIT",
      "capture_date": "2023-08-27",
      "attack_start": "2023-08-27T03:04:13.260Z",
      "attack_end": "2023-08-27T03:10:30Z",
      "host": "IT01.pandalab.com",
      "asset_role": "production",
      "asset_criticality": 0.6,
      "notes": "Out-minidump LSASS. Last technique event 03:09:49; 41s cleanup allowance. Post-attack activity is service and PowerShell logging."
    }
  ]
}
```

- [ ] **Step 5: Write the attribution README**

Create `backend/external_data/otrf/README.md`:

```markdown
# External OTRF telemetry fixtures

These captures come from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets),
released under the MIT License. They are attack simulations, not production
SOC traffic.

- `captures/` holds the four vendored archives. `manifest.json` records each
  archive's source URL and SHA-256; the harness refuses to run if a hash does
  not match.
- `blocklist.txt` is a filtered snapshot of
  [IPsum](https://github.com/stamparm/ipsum) (Unlicense), keeping only IPs
  whose aggregate score was >= 5 at vendoring time. It is applied out of its
  original time context, which is why the harness also runs a neutral-intel arm.
- Attack intervals in the manifest were hand-curated from the published
  simulation metadata and the capture's technique-event bounds. They are
  frozen before evaluation; changing them invalidates the reported stream hash.

Do not tune any policy on these files. They exist to test generalization.
```

- [ ] **Step 6: Commit the vendored data**

```bash
git add backend/external_data/otrf
git commit -m "data: vendor pinned OTRF captures and blocklist"
```

---

## Task 2: Manifest loading and hash verification

**Files:**
- Create: `backend/app/services/external_dataset.py`
- Test: `backend/tests/test_phase13_external_dataset.py`

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_phase13_external_dataset.py`:

```python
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
```

- [ ] **Step 2: Run it to verify it fails**

Run:

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13.db .venv312/bin/python -m pytest tests/test_phase13_external_dataset.py::test_manifest_verifies_vendored_hashes -q
```

Expected: FAIL with `ModuleNotFoundError: No module named 'app.services.external_dataset'`.

- [ ] **Step 3: Write the loader**

Create `backend/app/services/external_dataset.py`:

```python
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
```

- [ ] **Step 4: Run the test again**

Run:

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13.db .venv312/bin/python -m pytest tests/test_phase13_external_dataset.py::test_manifest_verifies_vendored_hashes -q
```

Expected: `1 passed`.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/external_dataset.py backend/tests/test_phase13_external_dataset.py
git commit -m "feat(eval): load and verify external capture manifest"
```

---

## Task 3: Deterministic windowing and frozen labels

**Files:**
- Modify: `backend/app/services/external_dataset.py`
- Test: `backend/tests/test_phase13_external_dataset.py`

- [ ] **Step 1: Add failing tests**

Append to `backend/tests/test_phase13_external_dataset.py`:

```python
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
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13.db .venv312/bin/python -m pytest tests/test_phase13_external_dataset.py -q
```

Expected: FAIL because `build_windows`, `classify_window`, `iter_events`, `window_hash` are not defined.

- [ ] **Step 3: Implement windowing**

Append to `backend/app/services/external_dataset.py`:

```python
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
```

- [ ] **Step 4: Run the tests**

Run:

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13.db .venv312/bin/python -m pytest tests/test_phase13_external_dataset.py -q
```

Expected: `5 passed`.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/external_dataset.py backend/tests/test_phase13_external_dataset.py
git commit -m "feat(eval): add deterministic external windowing and labels"
```

---

## Task 4: Project windows into Scenario telemetry

**Files:**
- Modify: `backend/app/services/external_dataset.py`
- Test: `backend/tests/test_phase13_external_dataset.py`

- [ ] **Step 1: Add failing tests**

Append:

```python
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
```

- [ ] **Step 2: Run to verify failure**

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13.db .venv312/bin/python -m pytest tests/test_phase13_external_dataset.py -q
```

Expected: FAIL because `project_window`, `load_blocklist`, and `build_external_scenarios` are not defined.

- [ ] **Step 3: Implement the projection**

Append to `backend/app/services/external_dataset.py`:

```python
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

    external_ips = [
        ip for _, event in events for ip in _external_ips(event)
    ]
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
    telemetry = {
        "suspicious_events": min(raw_suspicious, MAX_SUSPICIOUS),
        "intel_state": intel_state,
        "intel_confidence": intel_confidence,
        "asset_criticality": capture.asset_criticality,
        "asset_role": capture.asset_role,
    }

    source_ip = intel_ip or _dominant(
        external_ips, f"10.0.{index // 250}.{index % 250 + 1}"
    )
    return {
        "scenario_id": (
            f"OTRF-{capture.capture_id}-{intel_arm}-{index:03d}"
        ),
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
    canonical = json.dumps(
        {"intel_arm": intel_arm, "specs": list(specs)},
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
```

Add imports at the top of the module:

```python
import ipaddress
import re
```

- [ ] **Step 4: Run the tests**

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13.db .venv312/bin/python -m pytest tests/test_phase13_external_dataset.py -q
```

Expected: `9 passed`.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/external_dataset.py backend/tests/test_phase13_external_dataset.py
git commit -m "feat(eval): project external windows into scenario telemetry"
```

---

## Task 5: End-to-end external evaluation test

**Files:**
- Test: `backend/tests/test_phase13_external_dataset.py`

- [ ] **Step 1: Add the failing test**

Append:

```python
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
```

- [ ] **Step 2: Run it**

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13.db .venv312/bin/python -m pytest tests/test_phase13_external_dataset.py::test_external_scenarios_run_through_real_pipeline -q
```

Expected: PASS. If it fails with a duplicate `scenario_id`, delete `/tmp/caira_p13.db` and rerun.

- [ ] **Step 3: Run the whole Phase 3 test file**

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13.db .venv312/bin/python -m pytest tests/test_phase13_external_dataset.py -q
```

Expected: `10 passed`.

- [ ] **Step 4: Commit**

```bash
git add backend/tests/test_phase13_external_dataset.py
git commit -m "test(eval): run external windows through the real pipeline"
```

---

## Task 6: Report script and measured results

**Files:**
- Create: `backend/scripts/external_report.py`

- [ ] **Step 1: Write the report script**

Create `backend/scripts/external_report.py`:

```python
"""Run the external OTRF evaluation.

Usage (from ``backend/``)::

    python scripts/external_report.py
    python scripts/external_report.py --json-out /tmp/external.json
    python scripts/external_report.py --arm blocklist --include-baseline

The script verifies vendored hashes, migrates a disposable SQLite database,
seeds normal telemetry, projects the frozen external windows, and evaluates
the frozen default policy. It never tunes on external data and never touches
``caira.db``.
"""

import argparse
import json
import os
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="/tmp/caira_external.db")
    parser.add_argument("--json-out")
    parser.add_argument("--data-dir", default=str(BACKEND_ROOT / "external_data" / "otrf"))
    parser.add_argument("--captures", default="", help="Comma-separated capture ids.")
    parser.add_argument("--arms", default="blocklist,neutral")
    parser.add_argument("--bootstrap", type=int, default=400)
    parser.add_argument("--include-baseline", action="store_true")
    args = parser.parse_args()

    database = Path(args.database)
    if database.exists():
        database.unlink()
    os.environ["DATABASE_URL"] = f"sqlite:///{database}"
    os.environ["CAIRA_SEED_DEMO_DATA"] = "false"

    os.chdir(BACKEND_ROOT)
    if str(BACKEND_ROOT) not in sys.path:
        sys.path.insert(0, str(BACKEND_ROOT))

    from alembic import command
    from alembic.config import Config

    command.upgrade(Config("alembic.ini"), "head")

    from app.database import SessionLocal
    from app.services.calibration import build_calibration_report
    from app.services.evaluation_metrics import summarize
    from app.services.evaluator import run_evaluation_harness
    from app.services.external_dataset import (
        DATA_DIR,
        build_external_scenarios,
    )
    from app.services.scenario_generator import persist_scenarios
    from app.services.seeder import seed_database

    data_dir = Path(args.data_dir)
    capture_ids = [c.strip() for c in args.captures.split(",") if c.strip()] or None
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    if not arms or any(a not in {"blocklist", "neutral"} for a in arms):
        parser.error("--arms must be a subset of blocklist,neutral")

    db = SessionLocal()
    report = {
        "data_dir": str(data_dir),
        "captures": capture_ids or "all",
        "arms": {},
        "baseline": None,
    }
    try:
        seed_database(db)
        for arm in arms:
            built = build_external_scenarios(
                data_dir, arm, capture_ids=capture_ids
            )
            rows = persist_scenarios(db, built["specs"])
            agent_version = f"CAIRA-v1.0[external-{arm}]"
            result = run_evaluation_harness(
                db, agent_type=agent_version, scenarios=rows
            )
            metrics = summarize(
                result["evaluation_records"],
                bootstrap_iterations=args.bootstrap,
            )
            metrics["calibration"] = build_calibration_report(
                db, agent_version=agent_version
            )
            metrics["stream_hash"] = built["stream_hash"]
            metrics["window_seconds"] = built["window_seconds"]
            metrics["blocklist_size"] = built["blocklist_size"]
            metrics["per_capture"] = {}
            for capture_id, info in built["per_capture"].items():
                captured = [
                    record
                    for record in result["evaluation_records"]
                    if record.scenario_id.startswith(f"OTRF-{capture_id}-{arm}-")
                ]
                metrics["per_capture"][capture_id] = {
                    **info,
                    "metrics": summarize(captured, bootstrap_iterations=0),
                }
            report["arms"][arm] = metrics

        if args.include_baseline:
            built = build_external_scenarios(
                data_dir, "blocklist", capture_ids=capture_ids
            )
            rows = persist_scenarios(db, built["specs"])
            result = run_evaluation_harness(
                db, agent_type="Baseline-Mock", scenarios=rows
            )
            report["baseline"] = summarize(
                result["evaluation_records"],
                bootstrap_iterations=args.bootstrap,
            )
    finally:
        db.close()

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, default=str))

    def fmt(value, spec=".3f"):
        return "  n/a" if value is None else format(value, spec)

    print(f"Stream hash: {report['arms'][arms[0]]['stream_hash']}")
    print(f"Window: {report['arms'][arms[0]]['window_seconds']}s")
    print(f"{'arm':<14} {'n':>3} {'acc':>6} {'F1':>6} {'unsafe':>7} "
          f"{'missed':>7} {'esc':>6} {'cost':>7} {'p50':>6} {'p95':>6}")
    print("-" * 80)
    for arm, metrics in report["arms"].items():
        print(
            f"{arm:<14} {metrics['samples']:>3} "
            f"{fmt(metrics['accuracy']):>6} {fmt(metrics['macro_f1']):>6} "
            f"{fmt(metrics['unsafe_containment_rate']):>7} "
            f"{fmt(metrics['missed_malicious_rate']):>7} "
            f"{fmt(metrics['escalation_rate']):>6} "
            f"{fmt(metrics['weighted_containment_cost']):>7} "
            f"{fmt(metrics['p50_ttfc']):>6} {fmt(metrics['p95_ttfc']):>6}"
        )
    if report["baseline"]:
        b = report["baseline"]
        print(
            f"{'rule_baseline':<14} {b['samples']:>3} "
            f"{fmt(b['accuracy']):>6} {fmt(b['macro_f1']):>6} "
            f"{fmt(b['unsafe_containment_rate']):>7} "
            f"{fmt(b['missed_malicious_rate']):>7} "
            f"{fmt(b['escalation_rate']):>6} "
            f"{fmt(b['weighted_containment_cost']):>7}"
        )
    for arm, metrics in report["arms"].items():
        print()
        print(f"{arm} per capture:")
        for capture_id, info in metrics["per_capture"].items():
            m = info["metrics"]
            print(
                f"  {capture_id}: n={info['windows']} "
                f"acc={fmt(m['accuracy'])} unsafe={fmt(m['unsafe_containment_rate'])} "
                f"missed={fmt(m['missed_malicious_rate'])} labels={info['labels']}"
            )
    print()
    print("Rule baseline is a synthetic strawman, not a real product.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 2: Run the external report**

```bash
cd backend && .venv312/bin/python scripts/external_report.py \
  --database /tmp/caira_external_run.db \
  --json-out /tmp/caira_external_run.json \
  --bootstrap 400 \
  --include-baseline
```

Expected: a table with `blocklist` and `neutral` arms plus `rule_baseline`, and a per-capture breakdown. Record the exact numbers for Task 7.

- [ ] **Step 3: Re-run to confirm determinism**

```bash
cd backend && .venv312/bin/python scripts/external_report.py \
  --database /tmp/caira_external_verify.db \
  --json-out /tmp/caira_external_verify.json \
  --bootstrap 400 \
  --include-baseline
```

Expected: identical stream hash, accuracy, macro F1, unsafe containment, and class counts. Latency will differ.

- [ ] **Step 4: Commit the script**

```bash
git add backend/scripts/external_report.py
git commit -m "feat(eval): add external OTRF report runner"
```

---

## Task 7: Results document, README, and full verification

**Files:**
- Create: `docs/evaluation-external.md`
- Modify: `README.md`
- Modify: `docs/production-readiness.md`

- [ ] **Step 1: Write the results document**

Create `docs/evaluation-external.md` using the methodology below and the exact
numbers from the verified run in Task 6 Step 2. Fill every bracketed field from
`/tmp/caira_external_run.json`; do not estimate.

```markdown
# Phase 3 — External OTRF Telemetry

Date: 2026-12-06
Status: implemented and reproduced locally
Stream hashes: [blocklist hash], [neutral hash]
Window: 60 seconds
Captures: 4 OTRF LSASS campaigns (MIT), attack-only simulations

## What this measures

The frozen default policy is run, unchanged, over 60-second windows projected
from real OTRF Windows telemetry. Labels come only from hand-curated attack
intervals in `backend/external_data/otrf/manifest.json`:

- window fully inside the attack interval -> MALICIOUS;
- window straddling the boundary -> UNCERTAIN;
- window wholly outside -> BENIGN.

Two intel arms are reported. `blocklist` applies a pinned IPsum snapshot;
`neutral` sets all intel unknown. The rule strawman is included for reference
and remains synthetic.

No threshold or corroboration value was fitted on this data.

## Class counts

| Capture | Windows | MALICIOUS | UNCERTAIN | BENIGN |
| --- | ---: | ---: | ---: | ---: |
| LSASS-01 | [n] | [n] | [n] | [n] |
| LSASS-02 | [n] | [n] | [n] | [n] |
| LSASS-03 | [n] | [n] | [n] | [n] |
| LSASS-04 | [n] | [n] | [n] | [n] |
| **Total** | [n] | [n] | [n] | [n] |

## Results

| Arm | n | Accuracy | Macro F1 | Unsafe containment | Missed malicious | Escalation | Cost | p50 / p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| blocklist | [n] | [x] | [x] | [x] | [x] | [x] | [x] | [x] / [x] |
| neutral | [n] | [x] | [x] | [x] | [x] | [x] | [x] | [x] / [x] |
| rule_baseline | [n] | [x] | [x] | [x] | [x] | [x] | [x] | n/a |

Per-capture results and the confusion matrices are in the JSON report.

## What the results support

[State only what the numbers show. At minimum: whether unsafe containment on
real malicious windows stays bounded, the malicious recall, and the false
containment count on benign windows. Do not use ranking language.]

## What the results do not support

- These are four LSASS credential-access simulations, not diverse SOC traffic.
- Benign windows are quiet post-attack tails, including empty windows, not
  independent benign environments.
- The projection is lossy: counts of suspicious events are capped at 8 and
  users/asset inventory are manifest-derived.
- Attack intervals and labels are hand-curated and frozen; a curation mistake
  changes the result.
- The blocklist is applied out of its original time context.
- The rule baseline is a strawman and cannot support any product comparison.
- Results are not evidence of external validity beyond this corpus.

## Reproduce

```bash
cd backend
python scripts/external_report.py --include-baseline
```
```

- [ ] **Step 2: Run the full backend suite**

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13_full.db .venv312/bin/python -m pytest -q
```

Expected: all tests pass (at least the previous 144 plus the new Phase 3 tests).

- [ ] **Step 3: Verify migrations and the Phase 1 protocol**

```bash
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13_mig.db .venv312/bin/alembic upgrade head
cd backend && DATABASE_URL=sqlite:////tmp/caira_p13_mig.db .venv312/bin/alembic check
cd backend && .venv312/bin/python scripts/freeze_evaluation_protocol.py --check
```

Expected: `No new upgrade operations detected.` and `Protocol OK: de651eef...`.

- [ ] **Step 4: Update README**

In `README.md`, extend the evaluation-harness bullets with:

```markdown
   - Adds a pinned external-validity wave over four MIT-licensed OTRF Windows captures: 60-second windows, manifest-only labels, blocklist and neutral intel arms, and a per-capture breakdown. Fitted policies are never applied to external data.
```

Add to the documentation list:

```markdown
- [`docs/evaluation-external.md`](docs/evaluation-external.md) — external OTRF telemetry, frozen labels, domain-shift results, and limits.
```

- [ ] **Step 5: Update production-readiness**

In `docs/production-readiness.md` under `## Evaluation protocol`, append:

```markdown
- `docs/evaluation-external.md` runs the frozen policy over pinned OTRF Windows
  captures with manifest-only labels. It is a domain-shift test, not external
  validity beyond four credential-access simulations, and no policy is tuned on
  the external data.
```

Also add under known limitations:

```markdown
- External evaluation uses four attack-only OTRF LSASS captures. Benign windows
  are quiet post-attack tails, and the telemetry projection is lossy.
```

- [ ] **Step 6: Commit docs**

```bash
git add docs/evaluation-external.md README.md docs/production-readiness.md
git commit -m "docs: publish phase 3 external telemetry results and limits"
```

---

## Self-review notes

- Spec coverage: provenance/hashes (Task 1–2), windowing/projection (Task 3–4),
  frozen labels and class counts (Task 3, 6), neutral/blocklist arms and
  baseline (Task 6), frozen policy/no tuning (Task 6), tests (Tasks 2–5), docs
  and limitations (Task 7).
- The harness never imports `scenario_catalog` or the confidence model; a test
  asserts the source text.
- All scenario IDs include the intel arm, so the two arms cannot collide.
- Empty windows are deliberately retained as `BENIGN`; this is documented as a
  limitation because it measures absence of telemetry, not normal activity.
