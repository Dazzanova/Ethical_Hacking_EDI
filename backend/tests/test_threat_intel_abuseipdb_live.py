"""Optional live contract check for AbuseIPDB.

Runs only with explicit opt-in and real credentials:

    CAIRA_RUN_LIVE_THREAT_INTEL_TESTS=1 \
    CAIRA_ABUSEIPDB_API_KEY=... \
    python -m pytest tests/test_threat_intel_abuseipdb_live.py -q

The test performs one lookup against a stable public IP and asserts only that
the provider answered and the evidence mapping is well formed. It deliberately
does not assert that an IP is malicious, because live reputation changes.
"""

from __future__ import annotations

import os

import pytest

from app.services.integrations.abuseipdb import AbuseIPDBProvider
from app.services.integrations.config import from_env
from app.services.integrations.threat_intel_service import observation_to_result

pytestmark = pytest.mark.skipif(
    os.getenv("CAIRA_RUN_LIVE_THREAT_INTEL_TESTS") != "1"
    or not (os.getenv("CAIRA_ABUSEIPDB_API_KEY") or os.getenv("CAIRA_THREAT_INTEL_API_KEY")),
    reason="Live threat-intel tests require CAIRA_RUN_LIVE_THREAT_INTEL_TESTS=1 and an API key",
)


def test_live_abuseipdb_lookup_contract():
    config = from_env()
    assert config.provider == "abuseipdb"
    provider = AbuseIPDBProvider(config)
    observation = provider.lookup("1.1.1.1")
    assert observation.status.succeeded, observation.error
    result = observation_to_result(observation, config)
    assert result.evidence is not None
    assert result.evidence.content["provider"] == "abuseipdb"
    assert result.evidence.content["source_record_id"]
    assert result.evidence.content["retrieved_at"]
