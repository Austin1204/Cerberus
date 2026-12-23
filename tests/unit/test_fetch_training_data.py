"""Unit tests for backend/app/ingestion/fetch_training_data.py (no live network calls)."""

from __future__ import annotations

import json
from pathlib import Path

from app.ingestion import fetch_training_data as ftd


class _DummyResponse:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def __enter__(self) -> "_DummyResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def raise_for_status(self) -> None:
        return None

    def iter_bytes(self, chunk_size: int = 65536):
        yield self._payload[:chunk_size]
        if len(self._payload) > chunk_size:
            yield self._payload[chunk_size:]


def test_fetch_sources_downloads_caches_and_writes_manifest(tmp_path: Path, monkeypatch) -> None:
    calls: list[str] = []

    def fake_stream(method: str, url: str, **kwargs):
        calls.append(url)
        return _DummyResponse(b'{"ok": true}')

    monkeypatch.setattr(ftd.httpx, "stream", fake_stream)
    monkeypatch.setattr(ftd.shutil, "which", lambda _cmd: None)

    out_dir = tmp_path / "data/raw"
    (out_dir / "unsw").mkdir(parents=True, exist_ok=True)
    (out_dir / "unsw/UNSW_NB15_training-set.csv").write_text("col1\n1\n", encoding="utf-8")

    entries = ftd.fetch_sources(["attack", "kev", "unsw"], out_dir, force=False)
    assert len(calls) == 2
    assert (out_dir / "enterprise-attack.json").exists()
    assert (out_dir / "cisa_kev.json").exists()
    assert not (out_dir / "enterprise-attack.json.part").exists()

    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest) == len(entries) == 5
    by_file = {Path(item["file"]).name: item for item in manifest}
    assert by_file["enterprise-attack.json"]["status"] == "downloaded"
    assert by_file["enterprise-attack.json"]["sha256"]
    assert by_file["UNSW_NB15_training-set.csv"]["status"] == "present"
    assert by_file["UNSW_NB15_testing-set.csv"]["status"] == "missing"

    # Second run without --force should skip cached HTTP downloads
    cached = ftd.fetch_sources(["attack"], out_dir, force=False)
    assert len(calls) == 2
    assert cached[0]["status"] == "cached"


def test_fetch_unsw_invokes_kaggle_when_available(tmp_path: Path, monkeypatch) -> None:
    invoked: list[list[str]] = []

    monkeypatch.setattr(ftd.shutil, "which", lambda cmd: "/usr/bin/kaggle" if cmd == "kaggle" else None)

    def fake_run(cmd: list[str], check: bool = False):
        invoked.append(cmd)
        return None

    monkeypatch.setattr(ftd.subprocess, "run", fake_run)
    entries = ftd.fetch_sources(["unsw"], tmp_path / "raw", force=True)
    assert len(invoked) == 1
    assert "mrwellsdavid/unsw-nb15" in invoked[0]
    assert "--force" in invoked[0]
    assert all(item["status"] == "missing" for item in entries)
