"""Mocked unit tests for outpace pin fetch, retry, auth, and cache checks."""

from __future__ import annotations

import io
import json
import urllib.error
from email.message import EmailMessage
from pathlib import Path

import pytest

from thread_loom.outpace.pin import (
    PinError,
    _verify_tag_commit,
    ensure_outpace,
    load_pin,
)


class _FakeResponse:
    def __init__(self, payload: bytes, url: str) -> None:
        self._payload = payload
        self._url = url

    def read(self) -> bytes:
        return self._payload

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _http_error(url: str, code: int, reason: str) -> urllib.error.HTTPError:
    headers = EmailMessage()
    headers["Retry-After"] = "0"
    return urllib.error.HTTPError(url, code, reason, headers, io.BytesIO(b""))


def test_rate_limit_then_success_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    pin = load_pin()
    calls = {"count": 0}

    def fake_urlopen(request: object, timeout: float = 0) -> _FakeResponse:
        calls["count"] += 1
        if calls["count"] == 1:
            raise _http_error(pin["tag_ref_url"], 403, "rate limit exceeded")
        payload = json.dumps({"object": {"sha": pin["commit"]}}).encode()
        return _FakeResponse(payload, pin["tag_ref_url"])

    monkeypatch.setattr("thread_loom.outpace.pin.urllib.request.urlopen", fake_urlopen)
    monkeypatch.setattr("thread_loom.outpace.pin.time.sleep", lambda _seconds: None)
    _verify_tag_commit(pin)
    assert calls["count"] == 2


def test_persistent_403_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    pin = load_pin()
    calls = {"count": 0}

    def fake_urlopen(request: object, timeout: float = 0) -> _FakeResponse:
        calls["count"] += 1
        raise _http_error(pin["tag_ref_url"], 403, "rate limit exceeded")

    monkeypatch.setattr("thread_loom.outpace.pin.urllib.request.urlopen", fake_urlopen)
    monkeypatch.setattr("thread_loom.outpace.pin.time.sleep", lambda _seconds: None)
    with pytest.raises(PinError, match="HTTP 403"):
        _verify_tag_commit(pin)
    assert calls["count"] == 3


def test_token_header_present_when_env_set(monkeypatch: pytest.MonkeyPatch) -> None:
    pin = load_pin()
    seen: dict[str, str] = {}

    def fake_urlopen(request: object, timeout: float = 0) -> _FakeResponse:
        headers = getattr(request, "headers", {})
        seen.update({str(key): str(value) for key, value in headers.items()})
        payload = json.dumps({"object": {"sha": pin["commit"]}}).encode()
        return _FakeResponse(payload, pin["tag_ref_url"])

    monkeypatch.setenv("GITHUB_TOKEN", "test-token-value")
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.setattr("thread_loom.outpace.pin.urllib.request.urlopen", fake_urlopen)
    _verify_tag_commit(pin)
    assert seen.get("Authorization") == "Bearer test-token-value"


def test_cache_hit_tampered_file_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pin = load_pin()
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "SHA256SUMS").write_text(
        f"{pin['skill_sha256']}  {pin['skill_asset']}\n", encoding="utf-8"
    )
    (cache / pin["skill_asset"]).write_bytes(b"tampered-skill-archive")
    (cache / "tag-commit.json").write_text(
        json.dumps({"tag": pin["tag"], "commit": pin["commit"]}) + "\n",
        encoding="utf-8",
    )

    def no_network(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("unit tests must not use the network")

    monkeypatch.setattr("thread_loom.outpace.pin.urllib.request.urlopen", no_network)
    with pytest.raises(PinError, match="cached"):
        ensure_outpace(cache)
