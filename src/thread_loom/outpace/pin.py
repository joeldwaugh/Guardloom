"""Fetch and verify the pinned outpace v1.1.1 skill archive.

The archive is not committed. Setup and tests download it, check the
published SHA256SUMS, the skill digest, the tag commit, and the script
hashes, and fail closed on any mismatch. A cached copy is reused only
after the same checks pass.
"""

from __future__ import annotations

import hashlib
import json
import os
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
ALLOWED_HOSTS = {
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}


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


def _allowed(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise PinError(f"refusing download URL: {url}")
    return parsed


def download(url: str, dest: Path) -> None:
    _allowed(url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "guardloom-outpace-pin"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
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


def _verify_tag_commit(pin: dict[str, Any]) -> None:
    request = urllib.request.Request(
        pin["tag_ref_url"],
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "guardloom-outpace-pin",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    _allowed(pin["tag_ref_url"])
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            _allowed(response.geturl())
            payload = json.loads(response.read())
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


def ensure_outpace(cache_dir: Path | None = None) -> Path:
    """Return the verified scripts directory, fetching when the cache is empty."""
    pin = load_pin()
    cache = Path(cache_dir) if cache_dir else CACHE_DIR
    cache.mkdir(parents=True, exist_ok=True)
    sums_path = cache / "SHA256SUMS"
    skill_path = cache / pin["skill_asset"]
    scripts_dir = cache / "scripts-root"

    def cache_ok() -> bool:
        if not sums_path.is_file() or not skill_path.is_file():
            return False
        if sha256_file(sums_path) != pin["sha256sums_sha256"]:
            return False
        sums = _parse_sums(sums_path.read_text(encoding="utf-8"))
        if sums.get(pin["skill_asset"]) != pin["skill_sha256"]:
            return False
        if sha256_file(skill_path) != pin["skill_sha256"]:
            return False
        scripts = scripts_dir / "dfir-investigation" / "scripts"
        try:
            _verify_scripts(scripts, pin)
        except PinError:
            return False
        return True

    if cache_ok():
        return scripts_dir / "dfir-investigation" / "scripts"

    try:
        download(pin["sha256sums_url"], sums_path)
        download(pin["skill_url"], skill_path)
        _verify_tag_commit(pin)
    except PinError:
        if cache_ok():
            return scripts_dir / "dfir-investigation" / "scripts"
        raise

    if sha256_file(sums_path) != pin["sha256sums_sha256"]:
        raise PinError("SHA256SUMS hash does not match the pin")
    sums = _parse_sums(sums_path.read_text(encoding="utf-8"))
    if sums.get(pin["skill_asset"]) != pin["skill_sha256"]:
        raise PinError("SHA256SUMS skill digest does not match the pin")
    if sha256_file(skill_path) != pin["skill_sha256"]:
        raise PinError("skill archive hash does not match SHA256SUMS")
    scripts = _extract_skill(skill_path, scripts_dir)
    _verify_scripts(scripts, pin)
    return scripts
