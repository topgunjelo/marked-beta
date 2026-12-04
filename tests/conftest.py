from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Never touch the real %LOCALAPPDATA%\marked during tests.
_DATA = tempfile.mkdtemp(prefix="marked-tests-")
os.environ["MARKED_DATA_DIR"] = _DATA

from app.storage.db import open_database  # noqa: E402
from app.storage.repository import Repository  # noqa: E402


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "test.db"


@pytest.fixture
def repo(db_path: Path) -> Repository:
    conn = open_database(db_path)
    yield Repository(conn)
    conn.close()
