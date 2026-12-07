#!/usr/bin/env python3
"""Shared zero-trust security utilities for Adaptive Task Router hooks.

Enforces bounded stdin reads, non-blocking FIFO-safe file opens (O_NONBLOCK +
O_NOFOLLOW), strict symlink/owner/permission verification (0700/0600),
tighten-only repo config precedence, atomic temp-file state writes, surrogate &
null-byte rejection, throttled stale-state pruning, and 1 MB log rotation.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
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
PRUNE_INTERVAL_SEC = 3_600  # At most once per hour

# \Z (not $) so trailing \n is strictly rejected
SAFE_DIR_NAME_RE = re.compile(r"\A[a-zA-Z0-9_-]{1,40}\Z")


def _is_safe_path_str(path: Any) -> bool:
    """Reject non-strings, empty strings, NUL bytes, and lone UTF-16 surrogates."""
    if not isinstance(path, str) or not path or "\x00" in path:
        return False
    for ch in path:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return False
    return True


def _strip_trailing_sep(path: str) -> str:
    """Strip trailing slashes without clobbering root '/'."""
    stripped = path.rstrip(os.sep)
    if os.altsep:
        stripped = stripped.rstrip(os.altsep)
    return stripped or os.sep


def _has_symlink_component(path: str, existing_only: bool = False) -> bool:
    """Return True if path contains '..' traversal or any symlink component."""
    raw_parts = path.replace("\\", "/").split("/")
    if ".." in raw_parts:
        return True
    norm = os.path.normpath(_strip_trailing_sep(os.path.abspath(path)))
    parts: list[str] = []
    curr = norm
    while True:
        parts.append(curr)
        parent = os.path.dirname(curr)
        if parent == curr:
            break
        curr = parent
    for p in reversed(parts):
        try:
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                # Allow macOS system root symlinks (/var -> /private/var, /tmp -> /private/tmp)
                # ONLY at top-level system mount points, never user/target subpaths
                if p in ("/tmp", "/var", "/etc"):
                    continue
                return True
        except FileNotFoundError:
            if existing_only:
                continue
            break
        except (OSError, ValueError, UnicodeError):
            return True
    return False


def is_subagent_session(payload: dict[str, Any]) -> bool:
    """Return True if cwd or transcriptPath indicates a Teamwork subagent scratch workspace."""
    if not isinstance(payload, dict):
        return False
    cwd = payload.get("cwd")
    transcript = payload.get("transcriptPath")
    return (isinstance(cwd, str) and "/scratch/teamwork/" in cwd) or (
        isinstance(transcript, str) and "/scratch/teamwork/" in transcript
    )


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


def _read_json_file_bounded(
    path: str,
    max_bytes: int = MAX_CONFIG_BYTES,
    allow_symlink: bool = True,
) -> dict[str, Any] | None:
    """Safely read a bounded regular JSON file without hanging on FIFOs or following forbidden symlinks."""
    if not _is_safe_path_str(path):
        return None
    flags = os.O_RDONLY
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if not allow_symlink and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = -1
    try:
        fd = os.open(path, flags)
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


def _ensure_private_dir(path: str) -> str | None:
    """Create or validate a non-symlink directory owned by current UID with 0700 perms."""
    if not _is_safe_path_str(path):
        return None
    clean_path = _strip_trailing_sep(path)
    if _has_symlink_component(clean_path, existing_only=True):
        return None
    try:
        if os.path.lexists(clean_path):
            st = os.lstat(clean_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return None
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return None
            try:
                os.chmod(clean_path, 0o700)
            except OSError:
                pass
            return clean_path
        os.makedirs(clean_path, mode=0o700, exist_ok=True)
        if _has_symlink_component(clean_path, existing_only=True):
            return None
        st = os.lstat(clean_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return None
        try:
            os.chmod(clean_path, 0o700)
        except OSError:
            pass
        return clean_path
    except (OSError, ValueError, UnicodeError):
        return None


def _is_trusted_existing_dir(path: str) -> str | None:
    """Validate an existing non-symlink directory owned by current UID (does NOT create or chmod)."""
    if not _is_safe_path_str(path):
        return None
    clean_path = _strip_trailing_sep(path)
    if _has_symlink_component(clean_path, existing_only=True):
        return None
    try:
        st = os.lstat(clean_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return None
        return clean_path
    except (OSError, ValueError, UnicodeError):
        return None


def resolve_private_state_dir(plugin_data: str | None = None) -> str | None:
    """Return a user-private (0700, non-symlink) state directory."""
    candidates: list[str] = []
    if _is_safe_path_str(plugin_data):
        candidates.append(plugin_data)  # type: ignore[arg-type]
    home = os.path.expanduser("~")
    if _is_safe_path_str(home) and home != "~":
        candidates.append(os.path.join(home, ".cache", "agy-adaptive-task-router"))
    uid_suffix = str(os.getuid()) if hasattr(os, "getuid") else "user"
    candidates.append(os.path.join(tempfile.gettempdir(), f"agy_adaptive_router_{uid_suffix}"))

    for candidate in candidates:
        verified = _ensure_private_dir(candidate)
        if verified:
            return verified
    return None


def load_validated_config(
    plugin_root: str,
    plugin_data: str | None,
    cwd: str | None,
) -> dict[str, Any]:
    """Load and validate config with strict trust-boundary precedence.

    Precedence (lowest -> highest):
      1. Trusted plugin defaults: <plugin_root>/config.default.json
      2. Untrusted repo config:   <realpath(cwd)>/.agents/router.json
         - Tighten-only: can ONLY upgrade recommend -> always-ask (never downgrade,
           never set auto/disabled, never alter telemetry or minPromptChars)
         - Can only union validated strictSecurityDirs (no trailing \n)
         - Refuses symlinks & FIFOs on .agents/ or router.json
      3. Trusted user override:   <verified plugin_data>/config.json (full allowlist,
         refuses symlinked plugin_data directory or symlinked config.json)
    """
    cfg: dict[str, Any] = {
        "policy": "recommend",
        "telemetry": True,
        "strictSecurityDirs": [],
        "minPromptChars": 18,
    }

    # 1. Plugin defaults (trusted)
    if _is_safe_path_str(plugin_root):
        default_data = _read_json_file_bounded(os.path.join(plugin_root, "config.default.json"))
        if default_data:
            pol = default_data.get("policy")
            if isinstance(pol, str) and pol.lower() in VALID_POLICIES:
                cfg["policy"] = pol.lower()
            if isinstance(default_data.get("telemetry"), bool):
                cfg["telemetry"] = default_data["telemetry"]
            cfg["strictSecurityDirs"] = _sanitize_strict_dirs(default_data.get("strictSecurityDirs"))
            cfg["minPromptChars"] = _clamp_min_prompt_chars(default_data.get("minPromptChars"), 18)

    # 2. Repo-local config (untrusted — tighten-only, symlink/FIFO-safe)
    if _is_safe_path_str(cwd):
        try:
            real_cwd = os.path.realpath(cwd)  # type: ignore[arg-type]
        except (OSError, ValueError, UnicodeError):
            real_cwd = ""
        if real_cwd and os.path.isdir(real_cwd):
            agents_dir = os.path.join(real_cwd, ".agents")
            try:
                st_agents = os.lstat(agents_dir)
                agents_ok = stat.S_ISDIR(st_agents.st_mode) and not stat.S_ISLNK(st_agents.st_mode)
            except (OSError, ValueError, UnicodeError):
                agents_ok = False
            if agents_ok:
                repo_cfg_path = os.path.join(agents_dir, "router.json")
                repo_data = _read_json_file_bounded(repo_cfg_path, allow_symlink=False)
                if repo_data:
                    pol = repo_data.get("policy")
                    if (
                        isinstance(pol, str)
                        and pol.lower() == "always-ask"
                        and cfg["policy"] == "recommend"
                    ):
                        cfg["policy"] = "always-ask"
                    extra_dirs = _sanitize_strict_dirs(repo_data.get("strictSecurityDirs"))
                    if extra_dirs:
                        merged = list(dict.fromkeys(cfg["strictSecurityDirs"] + extra_dirs))
                        cfg["strictSecurityDirs"] = merged[:MAX_STRICT_DIRS]
                    # Note: repo config is intentionally NOT allowed to alter minPromptChars
                    # or telemetry, preventing silent routing disablement (minPromptChars=500)
                    # or confirmation-spam abuse (minPromptChars=1).

    # 3. User machine-local override ($PLUGIN_DATA/config.json — highest precedence, symlink-safe)
    verified_data_dir = _is_trusted_existing_dir(plugin_data) if plugin_data else None
    if verified_data_dir:
        user_data = _read_json_file_bounded(
            os.path.join(verified_data_dir, "config.json"), allow_symlink=False
        )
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


def safe_read_private(path: str, max_bytes: int = MAX_CONFIG_BYTES) -> str | None:
    """Read a regular non-symlink, non-FIFO file owned by current user."""
    if not _is_safe_path_str(path):
        return None
    flags = os.O_RDONLY
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        return raw.decode("utf-8", errors="replace")
    except (OSError, ValueError, UnicodeError):
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def safe_write_private(path: str, content: str, append: bool = False) -> bool:
    """Write atomically (append=False) or append safely with 0600 perms, O_NOFOLLOW, O_NONBLOCK."""
    if not _is_safe_path_str(path) or not isinstance(content, str):
        return False
    encoded = content.encode("utf-8", errors="replace")

    if not append:
        # Refuse clobbering an existing symlink, FIFO, or directory before atomic replace
        try:
            if os.path.lexists(path):
                st_existing = os.lstat(path)
                if stat.S_ISLNK(st_existing.st_mode) or not stat.S_ISREG(st_existing.st_mode):
                    return False
                if hasattr(os, "getuid") and st_existing.st_uid != os.getuid():
                    return False
        except (OSError, ValueError, UnicodeError):
            return False

        parent = os.path.dirname(path) or "."
        tmp_name = f".tmp_{os.getpid()}_{secrets.token_hex(6)}"
        tmp_path = os.path.join(parent, tmp_name)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        fd = -1
        try:
            fd = os.open(tmp_path, flags, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(encoded)
            os.replace(tmp_path, path)
            return True
        except (OSError, ValueError, UnicodeError):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                if os.path.lexists(tmp_path):
                    os.unlink(tmp_path)
            except OSError:
                pass
            return False

    # Append mode: check target is not symlink/FIFO/dir first, then open with O_NONBLOCK | O_NOFOLLOW
    try:
        if os.path.lexists(path):
            st_pre = os.lstat(path)
            if stat.S_ISLNK(st_pre.st_mode) or not stat.S_ISREG(st_pre.st_mode):
                return False
            if hasattr(os, "getuid") and st_pre.st_uid != os.getuid():
                return False
    except (OSError, ValueError, UnicodeError):
        return False

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = -1
    try:
        fd = os.open(path, flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return False
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(encoded)
        return True
    except (OSError, ValueError, UnicodeError):
        return False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def append_rotated_jsonl(state_dir: str, filename: str, record: dict[str, Any]) -> bool:
    """Append JSONL record with 1 MB rotation and symlink/FIFO/permission guards."""
    if not _is_safe_path_str(state_dir) or not _is_safe_path_str(filename):
        return False
    if os.path.basename(filename) != filename or filename in (".", ".."):
        return False
    log_path = os.path.join(state_dir, filename)
    try:
        if os.path.lexists(log_path):
            st = os.lstat(log_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return False
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return False
            if st.st_size >= MAX_TELEMETRY_BYTES:
                rotated = f"{log_path}.1"
                if os.path.lexists(rotated):
                    st_rot = os.lstat(rotated)
                    if stat.S_ISLNK(st_rot.st_mode) or not stat.S_ISREG(st_rot.st_mode):
                        return False
                    if hasattr(os, "getuid") and st_rot.st_uid != os.getuid():
                        return False
                os.replace(log_path, rotated)
    except (OSError, ValueError, UnicodeError):
        return False
    return safe_write_private(log_path, json.dumps(record, separators=(",", ":")) + "\n", append=True)


def prune_stale_state(
    state_dir: str,
    max_age_sec: int = STALE_STATE_AGE_SEC,
    min_interval_sec: int = PRUNE_INTERVAL_SEC,
) -> None:
    """Prune old conv_*.json and start_*.done files at most once per min_interval_sec."""
    if not _is_safe_path_str(state_dir):
        return
    now = time.time()
    marker_path = os.path.join(state_dir, ".last_prune")
    if min_interval_sec > 0:
        try:
            if os.path.lexists(marker_path):
                st_m = os.lstat(marker_path)
                if stat.S_ISREG(st_m.st_mode) and (now - st_m.st_mtime) < min_interval_sec:
                    return
        except (OSError, ValueError, UnicodeError):
            pass
        safe_write_private(marker_path, str(int(now)))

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
                    or name.startswith(".tmp_")
                ):
                    continue
                scanned += 1
                try:
                    st = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(st.st_mode) and (now - st.st_mtime) > max_age_sec:
                        os.unlink(entry.path)
                except (OSError, ValueError, UnicodeError):
                    pass
    except (OSError, ValueError, UnicodeError):
        pass
