#!/usr/bin/env python3
"""Shared zero-trust security utilities for Adaptive Task Router hooks.

Enforces bounded stdin reads, allowlisted config precedence, symlink-safe
owner-only private state storage (0700/0600, O_NOFOLLOW), log rotation,
and hashed conversation identifiers.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from typing import Any

VALID_POLICIES = frozenset({"recommend", "always-ask", "auto", "disabled"})
REPO_ALLOWED_POLICIES = frozenset({"recommend", "always-ask"})

MAX_STDIN_BYTES = 262_144  # 256 KB cap against memory/CPU DoS
MAX_CONFIG_BYTES = 32_768  # 32 KB cap on JSON config files
MAX_TELEMETRY_BYTES = 1_048_576  # 1 MB cap on routing-history.jsonl
MAX_STRICT_DIRS = 50
MAX_PRUNE_SCAN = 200
STALE_STATE_AGE_SEC = 7 * 86_400

SAFE_DIR_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,40}$")


def hash_id(value: str, length: int = 16) -> str:
    """Return a deterministic lowercase hex SHA-256 prefix safe for filenames and logs."""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:length]


def read_bounded_stdin_json(max_bytes: int = MAX_STDIN_BYTES) -> dict[str, Any]:
    """Read up to max_bytes from stdin and parse a JSON object safely."""
    try:
        raw_bytes = sys.stdin.buffer.read(max_bytes + 1)
    except Exception:
        return {}
    if not raw_bytes or len(raw_bytes) > max_bytes:
        return {}
    try:
        parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _read_json_file_bounded(path: str, max_bytes: int = MAX_CONFIG_BYTES, allow_symlink: bool = True) -> dict[str, Any] | None:
    """Safely read a bounded JSON object file, optionally refusing symlinks."""
    try:
        flags = os.O_RDONLY
        if not allow_symlink and hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        data = json.loads(raw.decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _sanitize_strict_dirs(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in value:
        if isinstance(item, str) and SAFE_DIR_NAME_RE.match(item):
            low = item.lower()
            if low not in seen:
                seen.add(low)
                cleaned.append(low)
                if len(cleaned) >= MAX_STRICT_DIRS:
                    break
    return cleaned


def _clamp_min_prompt_chars(value: Any, default: int = 18) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(1, min(500, value))


def load_validated_config(
    plugin_root: str,
    plugin_data: str | None,
    cwd: str | None,
) -> dict[str, Any]:
    """Load and validate config with strict trust-boundary precedence.

    Precedence (lowest -> highest):
      1. Trusted plugin defaults: <plugin_root>/config.default.json
      2. Untrusted repo config:   <cwd>/.agents/router.json
         - CANNOT set policy="auto" or "disabled" (only recommend / always-ask)
         - CANNOT disable telemetry
         - Can only union validated strictSecurityDirs and clamp minPromptChars
         - Refuses symlinks outside cwd
      3. Trusted user override:   <plugin_data>/config.json (full allowlist)
    """
    cfg: dict[str, Any] = {
        "policy": "recommend",
        "telemetry": True,
        "strictSecurityDirs": [],
        "minPromptChars": 18,
    }

    # 1. Plugin defaults (trusted)
    default_data = _read_json_file_bounded(os.path.join(plugin_root, "config.default.json"))
    if default_data:
        pol = default_data.get("policy")
        if isinstance(pol, str) and pol.lower() in VALID_POLICIES:
            cfg["policy"] = pol.lower()
        if isinstance(default_data.get("telemetry"), bool):
            cfg["telemetry"] = default_data["telemetry"]
        cfg["strictSecurityDirs"] = _sanitize_strict_dirs(default_data.get("strictSecurityDirs"))
        cfg["minPromptChars"] = _clamp_min_prompt_chars(default_data.get("minPromptChars"), 18)

    # 2. Repo-local config (untrusted — can only tighten, never weaken or inject)
    if cwd and isinstance(cwd, str) and os.path.isdir(cwd) and not os.path.islink(cwd):
        agents_dir = os.path.join(cwd, ".agents")
        if os.path.isdir(agents_dir) and not os.path.islink(agents_dir):
            repo_cfg_path = os.path.join(agents_dir, "router.json")
            repo_data = _read_json_file_bounded(repo_cfg_path, allow_symlink=False)
            if repo_data:
                pol = repo_data.get("policy")
                if isinstance(pol, str) and pol.lower() in REPO_ALLOWED_POLICIES:
                    # Only allow tightening recommend -> always-ask, never downgrading user posture
                    if pol.lower() == "always-ask" or cfg["policy"] in REPO_ALLOWED_POLICIES:
                        cfg["policy"] = pol.lower()
                extra_dirs = _sanitize_strict_dirs(repo_data.get("strictSecurityDirs"))
                if extra_dirs:
                    merged = list(dict.fromkeys(cfg["strictSecurityDirs"] + extra_dirs))
                    cfg["strictSecurityDirs"] = merged[:MAX_STRICT_DIRS]
                if "minPromptChars" in repo_data:
                    cfg["minPromptChars"] = _clamp_min_prompt_chars(
                        repo_data.get("minPromptChars"), cfg["minPromptChars"]
                    )

    # 3. User machine-local override ($PLUGIN_DATA/config.json — highest precedence)
    if plugin_data and isinstance(plugin_data, str):
        user_data = _read_json_file_bounded(os.path.join(plugin_data, "config.json"), allow_symlink=False)
        if user_data:
            pol = user_data.get("policy")
            if isinstance(pol, str) and pol.lower() in VALID_POLICIES:
                cfg["policy"] = pol.lower()
            if isinstance(user_data.get("telemetry"), bool):
                cfg["telemetry"] = user_data["telemetry"]
            if "strictSecurityDirs" in user_data:
                cfg["strictSecurityDirs"] = _sanitize_strict_dirs(user_data.get("strictSecurityDirs"))
            if "minPromptChars" in user_data:
                cfg["minPromptChars"] = _clamp_min_prompt_chars(
                    user_data.get("minPromptChars"), cfg["minPromptChars"]
                )

    return cfg


def _ensure_private_dir(path: str) -> str | None:
    """Create or validate a non-symlink directory owned by current UID with 0700 perms."""
    try:
        if os.path.lexists(path):
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return None
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return None
            try:
                os.chmod(path, 0o700)
            except OSError:
                pass
            return path
        os.makedirs(path, mode=0o700, exist_ok=True)
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return None
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        return path
    except OSError:
        return None


def resolve_private_state_dir(plugin_data: str | None = None) -> str | None:
    """Return a user-private (0700, non-symlink) state directory."""
    candidates: list[str] = []
    if plugin_data:
        candidates.append(plugin_data)
    home = os.path.expanduser("~")
    if home and home != "~":
        candidates.append(os.path.join(home, ".cache", "agy-adaptive-task-router"))
    uid_suffix = str(os.getuid()) if hasattr(os, "getuid") else "user"
    candidates.append(os.path.join(tempfile.gettempdir(), f"agy_adaptive_router_{uid_suffix}"))

    for candidate in candidates:
        verified = _ensure_private_dir(candidate)
        if verified:
            return verified
    return None


def safe_read_private(path: str, max_bytes: int = MAX_CONFIG_BYTES) -> str | None:
    """Read a regular non-symlink file owned by current user."""
    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return None
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            fd = -1
            return fh.read(max_bytes)
    except OSError:
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def safe_write_private(path: str, content: str, append: bool = False) -> bool:
    """Write or append to a non-symlink file with strict 0600 permissions."""
    flags = os.O_WRONLY | os.O_CREAT
    flags |= os.O_APPEND if append else os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return False
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(content)
        return True
    except OSError:
        return False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def append_rotated_jsonl(state_dir: str, filename: str, record: dict[str, Any]) -> bool:
    """Append JSONL record with 1 MB rotation and symlink/permission guards."""
    log_path = os.path.join(state_dir, filename)
    try:
        if os.path.lexists(log_path):
            st = os.lstat(log_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return False
            if st.st_size >= MAX_TELEMETRY_BYTES:
                rotated = f"{log_path}.1"
                if os.path.lexists(rotated) and os.path.islink(rotated):
                    return False
                os.replace(log_path, rotated)
    except OSError:
        return False
    return safe_write_private(log_path, json.dumps(record, separators=(",", ":")) + "\n", append=True)


def prune_stale_state(state_dir: str, max_age_sec: int = STALE_STATE_AGE_SEC) -> None:
    """Prune old conv_*.json and start_*.done files (bounded scan to stay <5ms)."""
    now = time.time()
    scanned = 0
    try:
        with os.scandir(state_dir) as entries:
            for entry in entries:
                if scanned >= MAX_PRUNE_SCAN:
                    break
                name = entry.name
                if not (
                    (name.startswith("conv_") and name.endswith(".json"))
                    or (name.startswith("start_") and name.endswith(".done"))
                ):
                    continue
                scanned += 1
                try:
                    st = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(st.st_mode) and (now - st.st_mtime) > max_age_sec:
                        os.unlink(entry.path)
                except OSError:
                    pass
    except OSError:
        pass
