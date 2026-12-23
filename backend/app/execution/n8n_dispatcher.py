"""Deterministic n8n webhook dispatcher (FR 1.6.1, Constraint 4.2.7)."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

import httpx

from app.core.config import get_settings

logger = logging.getLogger("cerberus.execution.n8n")

ACTION_WEBHOOK_PATHS = {
    "block_ip": "cerberus/block-ip",
    "isolate_host": "cerberus/isolate-host",
    "disable_user": "cerberus/disable-user",
}


def dispatch_n8n_workflow(
    action_type: str,
    target: str,
    parameters: dict[str, Any] | None = None,
    *,
    idempotency_key: str | None = None,
    transport: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Trigger predefined n8n workflow webhook for an approved ResponseAction."""
    if action_type == "monitor_only":
        return {
            "status": "executed",
            "mode": "passive_monitor",
            "action_type": action_type,
            "target": target,
        }

    webhook_path = ACTION_WEBHOOK_PATHS.get(action_type)
    if not webhook_path:
        raise ValueError(f"No predefined n8n workflow for action_type={action_type}")

    base_url = get_settings().n8n_webhook_base_url.rstrip("/")
    url = f"{base_url}/{webhook_path}"
    idem_key = idempotency_key or f"{action_type}:{target}"
    body = {
        "action_type": action_type,
        "target": target,
        "parameters": parameters or {},
        "idempotency_key": idem_key,
    }

    if transport is not None:
        return transport(url, body)

    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.post(
                url,
                json=body,
                headers={"Idempotency-Key": idem_key},
            )
            resp.raise_for_status()
            return {
                "status": "executed",
                "mode": "n8n_webhook",
                "url": url,
                "idempotency_key": idem_key,
                "response": resp.json() if resp.content else {},
            }
    except Exception as exc:  # noqa: BLE001
        logger.warning("n8n webhook unreachable (%s); action not executed.", exc)
        return {
            "status": "failed",
            "mode": "n8n_unreachable",
            "url": url,
            "target": target,
            "idempotency_key": idem_key,
            "error": str(exc),
        }
