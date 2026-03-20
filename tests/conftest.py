import json
import pytest
from pathlib import Path
from fastapi.testclient import TestClient

SAMPLES_DIR = Path(__file__).parent.parent / "samples" / "snyk-outputs"
CONFIG_DIR = Path(__file__).parent.parent / "config"


@pytest.fixture
def oss_data():
    with open(SAMPLES_DIR / "snyk-oss.json") as f:
        return json.load(f)


@pytest.fixture
def code_data():
    with open(SAMPLES_DIR / "snyk-code.json") as f:
        return json.load(f)


@pytest.fixture
def policy_path():
    return str(CONFIG_DIR / "policy.yml")


@pytest.fixture
def client():
    import os
    os.environ.setdefault("SCANS_DIR", str(SAMPLES_DIR))
    os.environ.setdefault("CONFIG_DIR", str(CONFIG_DIR))
    os.environ.pop("SNYK_SIGNAL_API_KEY", None)

    from app.main import app
    return TestClient(app)
