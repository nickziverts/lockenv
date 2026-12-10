"""Zero-disk runtime secret injector, RAM-backed `/dev/shm` editor, and secure plaintext shredder."""

from __future__ import annotations

import os
from pathlib import Path
import secrets
import shlex
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

from .crypto import decrypt_vault, encrypt_variable_into_vault
from .parsers import audit_dotenv, canonicalize_dotenv


SAFE_BASE_ENV_KEYS = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "TMPDIR", "TZ")


def build_runtime_env(
    decrypted_vars: Dict[str, str],
    *,
    isolated: bool = False,
    override_existing: bool = True,
) -> Dict[str, str]:
    """Construct child process environment in memory while stripping `LOCKENV_PRIVATE_KEY`."""
    if isolated:
        env = {k: os.environ[k] for k in SAFE_BASE_ENV_KEYS if k in os.environ}
    else:
        env = dict(os.environ)

    # Strip lockenv's own private key material so child apps/dependencies cannot exfiltrate it
    env.pop("LOCKENV_PRIVATE_KEY", None)
    env.pop("LOCKENV_KEYSTORE_DIR", None)

    for k, v in decrypted_vars.items():
        if override_existing or k not in env:
            env[k] = v
    return env


def run_command_with_vault(
    vault: dict,
    command: List[str],
    *,
    isolated: bool = False,
    override_existing: bool = True,
    priv_raw: Optional[bytes] = None,
) -> int:
    """Decrypt `vault` strictly in memory and run `command` with secrets injected into child environment."""
    if not command:
        raise ValueError("No command specified after `lockenv run --`")

    decrypted = decrypt_vault(vault, priv_raw=priv_raw)
    child_env = build_runtime_env(
        decrypted,
        isolated=isolated,
        override_existing=override_existing,
    )
    proc = subprocess.run(command, env=child_env, check=False)
    return proc.returncode


def secure_shred_file(target: Path) -> None:
    """Overwrite plaintext `.env` bytes in place before unlinking."""
    if not target.exists() or not target.is_file():
        return
    size = target.stat().st_size
    if size > 0:
        with open(target, "r+b", buffering=0) as f:
            f.write(secrets.token_bytes(size))
            f.flush()
            os.fsync(f.fileno())
            f.seek(0)
            f.write(b"\x00" * size)
            f.flush()
            os.fsync(f.fileno())
    target.unlink()


def _ram_temp_dir() -> Optional[str]:
    shm = Path("/dev/shm")
    if shm.is_dir() and os.access(str(shm), os.W_OK | os.X_OK):
        return str(shm)
    return None


def edit_vault_in_ram(
    vault: dict,
    *,
    editor: Optional[str] = None,
    priv_raw: Optional[bytes] = None,
) -> Tuple[List[str], List[str], List[str]]:
    """Decrypt vault into an ephemeral `0600` `/dev/shm` RAM buffer, invoke `$EDITOR`, re-seal diffs, and zero-wipe."""
    current_vars = decrypt_vault(vault, priv_raw=priv_raw)
    rendered, _ = canonicalize_dotenv(current_vars, dialect="universal")
    header = (
        "# lockenv ephemeral RAM buffer (/dev/shm) — zero-wiped immediately on editor close.\n"
        "# Edit, add, or delete KEY=VALUE lines below.\n\n"
    )

    ram_dir = _ram_temp_dir()
    fd, tmp_str = tempfile.mkstemp(prefix="lockenv-ram-", suffix=".env", dir=ram_dir)
    tmp_path = Path(tmp_str)
    os.chmod(tmp_path, 0o600)

    added: List[str] = []
    updated: List[str] = []
    removed: List[str] = []

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(header + rendered)
            f.flush()

        chosen_editor = editor or os.environ.get("VISUAL") or os.environ.get("EDITOR") or "nano"
        cmd = [*shlex.split(chosen_editor), str(tmp_path)]
        res = subprocess.run(cmd, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"Editor exited with status {res.returncode}; aborting vault update.")

        raw_edited = tmp_path.read_bytes()
        report = audit_dotenv(raw_edited)
        new_vars = {k.key.lstrip("\ufeff"): k.recommended_value for k in report.keys}

        # Apply surgical diffs so unchanged variables keep their existing revision & ciphertext
        for k, v in new_vars.items():
            if k not in current_vars:
                encrypt_variable_into_vault(vault, k, v)
                added.append(k)
            elif current_vars[k] != v:
                encrypt_variable_into_vault(vault, k, v)
                updated.append(k)

        for old_k in list(current_vars.keys()):
            if old_k not in new_vars:
                vault.get("variables", {}).pop(old_k, None)
                removed.append(old_k)

        return added, updated, removed
    finally:
        secure_shred_file(tmp_path)
