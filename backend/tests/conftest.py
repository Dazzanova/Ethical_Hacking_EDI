"""
Pytest configuration for backend tests.
"""

import pytest
from app.database import get_db, engine, Base
from app.main import app
from fastapi.testclient import TestClient


@pytest.fixture(scope="function")
def test_db():
    """Create a fresh test database for each test."""
    Base.metadata.create_all(bind=engine)
    from app.database import SessionLocal
    db = SessionLocal()
    yield db
    db.close()
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def test_client_with_deterministic_investigation(test_db):
    """TestClient bound to the disposable database; tests drive workers explicitly."""
    def override_get_db():
        return test_db
    
    app.dependency_overrides[get_db] = override_get_db
    
    # The API only enqueues jobs. Tests drive the worker explicitly with the
    # deterministic pipeline so request latency and worker execution stay apart.
    client = TestClient(app)
    yield client
    app.dependency_overrides.clear()


@pytest.fixture
def test_client(test_db):
    """
    FastAPI TestClient with normal (production) investigation path.
    
    Tests using this fixture will call the real investigation pipeline,
    which requires LLM/agent infrastructure (unlikely to work in test env).
    
    Prefer test_client_with_deterministic_investigation for most tests.
    """
    def override_get_db():
        return test_db
    
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    yield client
    app.dependency_overrides.clear()


@pytest.fixture
def mock_investigation_with_test_seam(test_db, monkeypatch):
    """
    Fixture that patches run_investigation_pipeline_integrated to use test seam.
    
    This is useful when calling the service directly (not via TestClient).
    
    Usage:
        def test_something(test_db, mock_investigation_with_test_seam):
            from app.services.investigation_integrated import run_investigation_pipeline_integrated
            result = run_investigation_pipeline_integrated(test_db, "alert-123")
            # Will use deterministic test seam
    """
    from app.services.investigation_integrated import run_investigation_pipeline_integrated
    from app.services.investigation_test_seam import run_deterministic_investigation
    
    def mock_pipeline(db, alert_id, scoring_method="WEIGHTED_TRUST", use_test_seam=False):
        return run_deterministic_investigation(db, alert_id, scoring_method)
    
    monkeypatch.setattr(
        "app.services.investigation_integrated.run_investigation_pipeline_integrated",
        mock_pipeline
    )
    
    yield
