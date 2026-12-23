"""Deterministic rule, signature, and IOC matcher derived from raw threat feeds (FR 1.2.1)."""

from __future__ import annotations

import json
import re
import zipfile
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_IOC_FILE = REPO_ROOT / "data/raw/emergingthreats_compromised_ips.txt"
DEFAULT_SIGMA_ZIP = REPO_ROOT / "data/raw/sigma-master.zip"
DEFAULT_SIGMA_CACHE = REPO_ROOT / "data/processed/sigma_patterns.json"

_CMD_LINE_RE = re.compile(r"^\s*-\s*['\"]?([^'\"\n#]{4,80})['\"]?\s*$")
_INLINE_CMD_RE = re.compile(r"CommandLine\|contains[^:]*:\s*['\"]?([^'\"\n#]{4,80})['\"]?\s*$")


@lru_cache
def load_ioc_ips(ioc_file: Path | None = None) -> set[str]:
    """Load compromised IP IOCs directly from data/raw/emergingthreats_compromised_ips.txt."""
    target = ioc_file or DEFAULT_IOC_FILE
    if not target.exists():
        return set()

    ips: set[str] = set()
    for line in target.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            ips.add(stripped)
    return ips


@lru_cache
def load_sigma_patterns(
    sigma_zip: Path | None = None,
    cache_path: Path | None = None,
    max_rules: int = 250,
    max_patterns: int = 200,
) -> tuple[str, ...]:
    """Extract command-line detection patterns from data/raw/sigma-master.zip."""
    cache = cache_path or DEFAULT_SIGMA_CACHE
    if cache.exists():
        try:
            data = json.loads(cache.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                return tuple(str(item).lower() for item in data)
        except Exception:  # noqa: BLE001
            pass

    archive = sigma_zip or DEFAULT_SIGMA_ZIP
    if not archive.exists():
        return ()

    patterns: list[str] = []
    seen: set[str] = set()
    scanned_rules = 0

    with zipfile.ZipFile(archive, "r") as zf:
        for member in zf.namelist():
            if not (
                member.endswith(".yml")
                and "/rules/" in member
                and "/regression_data/" not in member
                and "/process_creation/" in member
            ):
                continue
            scanned_rules += 1
            text = zf.read(member).decode("utf-8", errors="ignore")
            in_cmd_section = False
            for line in text.splitlines():
                stripped = line.strip()
                if "CommandLine|contains" in stripped:
                    inline_match = _INLINE_CMD_RE.search(line)
                    if inline_match:
                        token = inline_match.group(1).strip().lower()
                        if len(token) >= 4 and token not in seen:
                            seen.add(token)
                            patterns.append(token)
                        in_cmd_section = False
                    else:
                        in_cmd_section = True
                    continue
                if in_cmd_section:
                    if stripped and not stripped.startswith("-"):
                        in_cmd_section = False
                        continue
                    match = _CMD_LINE_RE.match(line)
                    if match:
                        token = match.group(1).strip().lower()
                        if len(token) >= 4 and token not in seen:
                            seen.add(token)
                            patterns.append(token)
                            if len(patterns) >= max_patterns:
                                break
            if len(patterns) >= max_patterns or scanned_rules >= max_rules:
                break

    if patterns:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(patterns, indent=2), encoding="utf-8")

    return tuple(patterns)


def match_rules_and_iocs(
    event: dict[str, Any],
    ioc_ips: set[str] | None = None,
    sigma_patterns: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Evaluate normalized event against dataset-derived rules, Sigma patterns, and IOCs."""
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    known_bad_ips = ioc_ips if ioc_ips is not None else load_ioc_ips()
    cmd_patterns = sigma_patterns if sigma_patterns is not None else load_sigma_patterns()

    hits: list[str] = []
    score = 0.0

    for key in ("src_ip", "dst_ip", "ip", "remote_ip"):
        ip_val = payload.get(key)
        if isinstance(ip_val, str) and ip_val.strip() in known_bad_ips:
            hits.append(f"ioc_compromised_ip:{ip_val.strip()}")
            score = max(score, 0.85)

    failed_attempts = payload.get("failed_attempts", 0)
    event_type = str(event.get("event_type") or payload.get("event_type") or "").lower()
    if isinstance(failed_attempts, (int, float)) and (
        failed_attempts >= 5 or (event_type == "auth_failure" and failed_attempts >= 3)
    ):
        hits.append("rule_brute_force")
        score = max(score, 0.75)

    cmd_blob = " ".join(
        str(payload.get(field, ""))
        for field in ("command", "cmd", "process_cmd", "message")
    ).lower()
    if cmd_blob.strip():
        for pattern in cmd_patterns:
            if pattern in cmd_blob:
                hits.append(f"sigma_pattern:{pattern}")
                score = max(score, 0.82)
                break

    severity = str(event.get("severity") or payload.get("severity") or "info").lower()
    if severity in {"high", "critical"}:
        hits.append(f"rule_severity_{severity}")
        score = max(score, 0.60 if severity == "high" else 0.80)

    return {
        "matched": len(hits) > 0,
        "score": round(score, 4),
        "hits": hits,
    }
