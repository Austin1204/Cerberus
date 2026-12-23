"""Download raw threat-intelligence and training datasets into data/raw (w1-5)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import httpx

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OUTPUT_DIR = REPO_ROOT / "data/raw"

SOURCES: dict[str, dict[str, object]] = {
    "attack": {
        "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
        "filename": "enterprise-attack.json",
        "reliability_score": 0.98,
    },
    "sigma": {
        "url": "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip",
        "filename": "sigma-master.zip",
        "reliability_score": 0.95,
    },
    "kev": {
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "filename": "cisa_kev.json",
        "reliability_score": 0.99,
    },
    "iocs": {
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "filename": "emergingthreats_compromised_ips.txt",
        "reliability_score": 0.90,
    },
    "epss": {
        "url": "https://epss.cyentia.com/epss_scores-current.csv.gz",
        "filename": "epss_scores-current.csv.gz",
        "reliability_score": 0.96,
    },
    "d3fend": {
        "url": "https://d3fend.mitre.org/ontologies/d3fend.json",
        "filename": "d3fend.json",
        "reliability_score": 0.98,
    },
    "otrf": {
        "url": "https://github.com/OTRF/Security-Datasets/archive/refs/heads/master.zip",
        "filename": "otrf-security-datasets.zip",
        "reliability_score": 0.92,
    },
}

UNSW_EXPECTED_FILES = (
    "UNSW_NB15_training-set.csv",
    "UNSW_NB15_testing-set.csv",
    "UNSW_NB15_features.csv",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _stream_download(
    url: str,
    dest: Path,
    *,
    force: bool = False,
    retries: int = 3,
    backoff_seconds: float = 1.0,
    timeout: float = 60.0,
) -> str:
    if dest.exists() and not force:
        return "cached"

    dest.parent.mkdir(parents=True, exist_ok=True)
    part_path = dest.with_name(f"{dest.name}.part")
    last_error: Exception | None = None

    for attempt in range(1, retries + 1):
        try:
            with httpx.stream("GET", url, follow_redirects=True, timeout=timeout) as response:
                response.raise_for_status()
                with part_path.open("wb") as handle:
                    for chunk in response.iter_bytes(chunk_size=65536):
                        if chunk:
                            handle.write(chunk)
            part_path.replace(dest)
            return "downloaded"
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            if part_path.exists():
                part_path.unlink()
            if attempt < retries:
                time.sleep(backoff_seconds * (2 ** (attempt - 1)))

    raise RuntimeError(f"Failed to download {url}: {last_error}")


def _manifest_entry(
    source: str,
    file_path: Path,
    status: str,
    reliability_score: float,
) -> dict[str, object]:
    exists = file_path.exists()
    return {
        "source": source,
        "file": file_path.as_posix(),
        "status": status,
        "bytes": file_path.stat().st_size if exists else 0,
        "sha256": _sha256_file(file_path) if exists else None,
        "reliability_score": reliability_score,
        "fetched_at": _utc_now_iso(),
    }


UNSW_DEFAULT_URLS: dict[str, tuple[str, str]] = {
    "UNSW_NB15_training-set.csv": (
        "UNSW_NB15_TRAIN_URL",
        "https://huggingface.co/datasets/Mouwiya/UNSW-NB15/resolve/main/UNSW_NB15_training-set.csv",
    ),
    "UNSW_NB15_testing-set.csv": (
        "UNSW_NB15_TEST_URL",
        "https://huggingface.co/datasets/Mouwiya/UNSW-NB15/resolve/main/UNSW_NB15_testing-set.csv",
    ),
    "UNSW_NB15_features.csv": (
        "UNSW_NB15_FEATURES_URL",
        "https://huggingface.co/datasets/Mouwiya/UNSW-NB15/resolve/main/UNSW_NB15_features.csv",
    ),
}


def _fetch_unsw(output_dir: Path, *, force: bool = False) -> list[dict[str, object]]:
    unsw_dir = output_dir / "unsw"
    unsw_dir.mkdir(parents=True, exist_ok=True)

    dataset_slug = os.getenv("UNSW_NB15_KAGGLE_DATASET", "mrwellsdavid/unsw-nb15").strip()

    missing_before = [name for name in UNSW_EXPECTED_FILES if not (unsw_dir / name).exists()]
    if (missing_before or force) and shutil.which("kaggle"):
        subprocess.run(
            [
                "kaggle",
                "datasets",
                "download",
                "-d",
                dataset_slug,
                "-p",
                unsw_dir.as_posix(),
                "--unzip",
                *(["--force"] if force else []),
            ],
            check=False,
        )
    else:
        for filename, (env_var, default_url) in UNSW_DEFAULT_URLS.items():
            target = unsw_dir / filename
            url = os.getenv(env_var, default_url).strip()
            if url and (force or not target.exists()):
                try:
                    _stream_download(url, target, force=force)
                except RuntimeError:
                    pass

    entries: list[dict[str, object]] = []
    for filename in UNSW_EXPECTED_FILES:
        file_path = unsw_dir / filename
        status = "present" if file_path.exists() else "missing"
        entries.append(_manifest_entry("unsw", file_path, status, 0.90))
    return entries


def fetch_sources(
    sources: Iterable[str],
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    *,
    force: bool = False,
) -> list[dict[str, object]]:
    """Fetch requested datasets and write manifest.json in output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, object]] = []

    for source in sources:
        key = source.strip().lower()
        if not key:
            continue
        if key == "unsw":
            entries.extend(_fetch_unsw(output_dir, force=force))
            continue
        if key not in SOURCES:
            raise ValueError(f"Unsupported source: {key}")

        spec = SOURCES[key]
        dest = output_dir / str(spec["filename"])
        status = _stream_download(str(spec["url"]), dest, force=force)
        entries.append(
            _manifest_entry(key, dest, status, float(spec["reliability_score"]))
        )

    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
    return entries


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Fetch Cerberus raw training & threat-intel data.")
    parser.add_argument(
        "--sources",
        default="attack,sigma,kev,unsw,iocs,epss,d3fend,otrf",
        help="Comma-separated list of sources (attack,sigma,kev,unsw,iocs,epss,d3fend,otrf).",
    )
    parser.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR.as_posix(),
        help="Destination directory (default: data/raw).",
    )
    parser.add_argument("--force", action="store_true", help="Re-download even if cached.")
    parser.add_argument("--run", action="store_true", help="Execute dataset fetch.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.run:
        print("Pass --run to execute download.")
        return 0
    selected = [item.strip() for item in args.sources.split(",") if item.strip()]
    entries = fetch_sources(selected, Path(args.output_dir), force=args.force)
    print(json.dumps(entries, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
