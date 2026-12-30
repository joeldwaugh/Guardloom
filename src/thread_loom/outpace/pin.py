"""Fetch and verify the pinned outpace v1.1.1 skill archive.

The archive is not committed. Setup and tests download it, check the
published SHA256SUMS, the skill digest, the tag commit, and the script
hashes, and fail closed on any mismatch. A cached copy is reused only
after the same local checks pass. GitHub API calls use GITHUB_TOKEN or
GH_TOKEN when one is set, and retry rate-limit and 5xx responses.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
PIN_PATH = ROOT / "security" / "outpace-pin.json"
ADMISSION_PATH = ROOT / "admission" / "outpace-v1.1.1.json"
CACHE_DIR = Path(os.environ.get("GUARDLOOM_OUTPACE_CACHE", ROOT / ".tools" / "outpace"))
TAG_RECORD_NAME = "tag-commit.json"
ALLOWED_HOSTS = {
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}
RETRY_STATUSES = {403, 429, 500, 502, 503, 504}
MAX_ATTEMPTS = 3
MAX_WAIT_SECONDS = 60.0


class PinError(RuntimeError):
    """Raised when the pinned outpace archive cannot be verified."""


def load_pin() -> dict[str, Any]:
    return json.loads(PIN_PATH.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def github_token() -> str:
    return (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()


def _allowed(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise PinError(f"refusing download URL: {url}")
    return parsed


def _headers(url: str) -> dict[str, str]:
    headers = {"User-Agent": "guardloom-outpace-pin"}
    host = urllib.parse.urlparse(url).hostname
    if host == "api.github.com":
        headers["Accept"] = "application/vnd.github+json"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
        token = github_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
    return headers


def _wait_seconds(headers: Any, attempt: int) -> float:
    if headers is not None:
        retry_after = headers.get("Retry-After")
        if retry_after:
            try:
                return min(float(retry_after), MAX_WAIT_SECONDS)
            except ValueError:
                pass
        reset = headers.get("X-RateLimit-Reset")
        if reset:
            try:
                return min(max(0.0, float(reset) - time.time()), MAX_WAIT_SECONDS)
            except ValueError:
                pass
    return min(float(2 ** (attempt - 1)), MAX_WAIT_SECONDS)


def urlopen_retry(request: urllib.request.Request, timeout: float) -> Any:
    last_error: Exception | None = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            return urllib.request.urlopen(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code not in RETRY_STATUSES or attempt == MAX_ATTEMPTS:
                raise
            time.sleep(_wait_seconds(exc.headers, attempt))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt == MAX_ATTEMPTS:
                raise
            time.sleep(_wait_seconds(None, attempt))
    raise PinError(f"request failed after {MAX_ATTEMPTS} attempts: {last_error}")


def download(url: str, dest: Path) -> None:
    _allowed(url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers=_headers(url))
    try:
        with urlopen_retry(request, timeout=60) as response:
            final = response.geturl()
            _allowed(final)
            dest.write_bytes(response.read())
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise PinError(f"download failed for {url}: {exc}") from exc


def _parse_sums(text: str) -> dict[str, str]:
    rows = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        digest, name = line.split(None, 1)
        rows[name.strip()] = digest.strip()
    return rows


def _tag_record_path(cache: Path) -> Path:
    return cache / TAG_RECORD_NAME


def _write_tag_record(cache: Path, pin: dict[str, Any]) -> None:
    payload = {"tag": pin["tag"], "commit": pin["commit"]}
    _tag_record_path(cache).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _verify_cached_tag_record(cache: Path, pin: dict[str, Any]) -> None:
    path = _tag_record_path(cache)
    if not path.is_file():
        raise PinError("cached tag-commit record is missing")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PinError("cached tag-commit record is not valid JSON") from exc
    if payload.get("tag") != pin["tag"] or payload.get("commit") != pin["commit"]:
        raise PinError("cached tag-commit record does not match the pin")


def _verify_tag_commit(pin: dict[str, Any]) -> None:
    request = urllib.request.Request(pin["tag_ref_url"], headers=_headers(pin["tag_ref_url"]))
    _allowed(pin["tag_ref_url"])
    try:
        with urlopen_retry(request, timeout=30) as response:
            _allowed(response.geturl())
            payload = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        raise PinError(
            f"tag commit lookup failed after retries: HTTP {exc.code} {exc.reason}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise PinError(f"tag commit lookup failed: {exc}") from exc
    sha = ((payload.get("object") or {}).get("sha") or "").lower()
    if sha != pin["commit"]:
        raise PinError(f"tag {pin['tag']} commit {sha} does not match pin {pin['commit']}")


def _extract_skill(archive: Path, dest: Path) -> Path:
    if dest.exists():
        for child in dest.rglob("*"):
            if child.is_file():
                child.unlink()
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as zipped:
        zipped.extractall(dest)
    scripts = dest / "dfir-investigation" / "scripts"
    if not scripts.is_dir():
        raise PinError("skill archive is missing dfir-investigation/scripts")
    return scripts


def _verify_scripts(scripts: Path, pin: dict[str, Any]) -> None:
    for name, expected in (pin.get("scripts") or {}).items():
        path = scripts / name
        if not path.is_file():
            raise PinError(f"missing pinned script {name}")
        actual = sha256_file(path)
        if actual != expected:
            raise PinError(f"{name} hash {actual} does not match pin {expected}")


def _cache_files_present(cache: Path, pin: dict[str, Any]) -> bool:
    return (cache / "SHA256SUMS").is_file() or (cache / pin["skill_asset"]).is_file()


def _verify_cached_archive(cache: Path, pin: dict[str, Any]) -> Path:
    sums_path = cache / "SHA256SUMS"
    skill_path = cache / pin["skill_asset"]
    scripts_dir = cache / "scripts-root"
    if not sums_path.is_file() or not skill_path.is_file():
        raise PinError("cached outpace archive is incomplete")
    if sha256_file(sums_path) != pin["sha256sums_sha256"]:
        raise PinError("cached SHA256SUMS hash does not match the pin")
    sums = _parse_sums(sums_path.read_text(encoding="utf-8"))
    if sums.get(pin["skill_asset"]) != pin["skill_sha256"]:
        raise PinError("cached SHA256SUMS skill digest does not match the pin")
    if sha256_file(skill_path) != pin["skill_sha256"]:
        raise PinError("cached skill archive hash does not match SHA256SUMS")
    scripts = scripts_dir / "dfir-investigation" / "scripts"
    _verify_scripts(scripts, pin)
    if github_token() or not _tag_record_path(cache).is_file():
        _verify_tag_commit(pin)
        _write_tag_record(cache, pin)
    else:
        _verify_cached_tag_record(cache, pin)
    return scripts


def ensure_outpace(cache_dir: Path | None = None) -> Path:
    """Return the verified scripts directory, fetching when the cache is empty."""
    pin = load_pin()
    cache = Path(cache_dir) if cache_dir else CACHE_DIR
    cache.mkdir(parents=True, exist_ok=True)
    sums_path = cache / "SHA256SUMS"
    skill_path = cache / pin["skill_asset"]
    scripts_dir = cache / "scripts-root"

    if _cache_files_present(cache, pin):
        return _verify_cached_archive(cache, pin)

    download(pin["sha256sums_url"], sums_path)
    download(pin["skill_url"], skill_path)
    _verify_tag_commit(pin)

    if sha256_file(sums_path) != pin["sha256sums_sha256"]:
        raise PinError("SHA256SUMS hash does not match the pin")
    sums = _parse_sums(sums_path.read_text(encoding="utf-8"))
    if sums.get(pin["skill_asset"]) != pin["skill_sha256"]:
        raise PinError("SHA256SUMS skill digest does not match the pin")
    if sha256_file(skill_path) != pin["skill_sha256"]:
        raise PinError("skill archive hash does not match SHA256SUMS")
    scripts = _extract_skill(skill_path, scripts_dir)
    _verify_scripts(scripts, pin)
    _write_tag_record(cache, pin)
    return scripts
