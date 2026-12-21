"""Shared pytest fixtures for Cerberus."""

import pytest


@pytest.fixture
def sample_event() -> dict:
    return {
        "timestamp": "2026-10-28T10:15:00Z",
        "source": "linux-auth-gateway",
        "event_type": "auth_failure",
        "payload": {"src_ip": "185.220.101.45", "username": "admin"},
    }
