"""Pytest fixtures: a live local target app plus an isolated database."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterator

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FIXTURE_PORT = int(os.getenv("NEXUS_FIXTURE_PORT", "8899"))
FIXTURE_URL = f"http://127.0.0.1:{FIXTURE_PORT}"


def _port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.4)
        return sock.connect_ex((host, port)) == 0


def _wait_for(host: str, port: int, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _port_open(host, port):
            return True
        time.sleep(0.25)
    return False


@pytest.fixture(scope="session")
def fixture_server() -> Iterator[str]:
    """Run the local fixture web app for the whole test session."""
    if _port_open("127.0.0.1", FIXTURE_PORT):
        yield FIXTURE_URL
        return
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "tests.fixtures.testapp.app:app",
         "--host", "127.0.0.1", "--port", str(FIXTURE_PORT), "--log-level", "warning"],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_for("127.0.0.1", FIXTURE_PORT):
            proc.terminate()
            pytest.fail("fixture app did not start on port %s" % FIXTURE_PORT)
        yield FIXTURE_URL
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()


@pytest.fixture()
def temp_db(tmp_path, monkeypatch) -> Iterator[str]:
    """Isolated SQLite database for one test."""
    from backend.database import session as db_session

    url = f"sqlite:///{tmp_path / 'test.db'}"
    monkeypatch.setenv("NEXUS_DATABASE_URL", url)
    db_session.reset_engine()
    db_session.init_db(url)
    yield url
    db_session.reset_engine()


@pytest.fixture()
def db(temp_db) -> Iterator:
    from backend.database.session import get_session_factory

    factory = get_session_factory()
    session = factory()
    try:
        yield session
    finally:
        session.close()
