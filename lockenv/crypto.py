"""Cryptographic engine for lockenv.

Design guarantees:
- Private keys NEVER live in the repository (`~/.config/lockenv/keys/<project_id>.key` chmod 0600,
  or `LOCKENV_PRIVATE_KEY` env var in CI/CD).
- `.env.lock` uses per-variable `AES-256-GCM` with 32-byte block padding (hiding exact secret lengths)
  and binds `project_id + environment + key_name + revision` into AEAD Additional Authenticated Data (AAD)
  to prevent key-swap, cross-env replay, or revision-tampering attacks.
- Each variable's 256-bit Entry DEK is wrapped per recipient via ephemeral `X25519` ECDH + `HKDF-SHA256`
  + `AES-256-GCM`, enabling multi-recipient team access AND public-key-only `lockenv set` writes.
- Local untracked `.git/lockenv/canaries.json` (`0600`) stores keyed HMAC-SHA256 fingerprints of sealed
  secrets so `pre-commit` catches accidental copies of project secrets anywhere in source code without
  exposing any hash oracle in committed git files.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import struct
from typing import Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


VAULT_SCHEMA_VERSION = 1
PAD_BLOCK_SIZE = 32
NON_SECRET_TRIVIAL_VALUES = frozenset(
    {"true", "false", "0", "1", "development", "production", "staging", "test", "localhost"}
)


class LockenvCryptoError(Exception):
    """Raised on decryption failure, missing key, or AEAD tamper detection."""


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def default_keystore_dir() -> Path:
    override = os.environ.get("LOCKENV_KEYSTORE_DIR")
    if override:
        return Path(override).expanduser().resolve()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".config")
    return (base / "lockenv" / "keys").resolve()


def generate_keypair() -> Tuple[bytes, bytes, str]:
    """Return `(private_bytes_32, public_bytes_32, key_id)`."""
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kid = "k_" + hashlib.sha256(pub_raw).hexdigest()[:12]
    return priv_raw, pub_raw, kid


def public_from_private(priv_raw: bytes) -> Tuple[bytes, str]:
    priv = x25519.X25519PrivateKey.from_private_bytes(priv_raw)
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kid = "k_" + hashlib.sha256(pub_raw).hexdigest()[:12]
    return pub_raw, kid


def save_private_key(project_id: str, priv_raw: bytes, label: str = "default") -> Path:
    ks_dir = default_keystore_dir()
    ks_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(ks_dir, 0o700)
    except OSError:
        pass
    pub_raw, kid = public_from_private(priv_raw)
    key_path = ks_dir / f"{project_id}.key"
    payload = {
        "project_id": project_id,
        "key_id": kid,
        "label": label,
        "private_key": _b64u_encode(priv_raw),
        "public_key": _b64u_encode(pub_raw),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    os.chmod(key_path, 0o600)
    return key_path


def load_private_key(project_id: str) -> Tuple[bytes, str]:
    """Resolve private key from `LOCKENV_PRIVATE_KEY` env var first, then out-of-repo keystore."""
    env_key = os.environ.get("LOCKENV_PRIVATE_KEY", "").strip()
    if env_key:
        try:
            raw = _b64u_decode(env_key)
            if len(raw) != 32:
                raise ValueError("Expected 32-byte X25519 seed")
            _, kid = public_from_private(raw)
            return raw, kid
        except Exception as exc:
            raise LockenvCryptoError(f"Invalid LOCKENV_PRIVATE_KEY: {exc}") from exc

    key_path = default_keystore_dir() / f"{project_id}.key"
    if not key_path.exists():
        raise LockenvCryptoError(
            f"No private key found for project {project_id!r} in {key_path} "
            "or LOCKENV_PRIVATE_KEY environment variable."
        )
    data = json.loads(key_path.read_text(encoding="utf-8"))
    raw = _b64u_decode(data["private_key"])
    _, kid = public_from_private(raw)
    return raw, kid


def _pad_plaintext(plaintext: bytes) -> bytes:
    """Prefix with 4-byte length and pad to a 32-byte boundary to hide exact secret lengths."""
    header = struct.pack(">I", len(plaintext))
    total = len(header) + len(plaintext)
    rem = total % PAD_BLOCK_SIZE
    pad_len = (PAD_BLOCK_SIZE - rem) if rem else 0
    return header + plaintext + (b"\x00" * pad_len)


def _unpad_plaintext(padded: bytes) -> bytes:
    if len(padded) < 4:
        raise LockenvCryptoError("Corrupted padded payload")
    (length,) = struct.unpack(">I", padded[:4])
    if 4 + length > len(padded):
        raise LockenvCryptoError("Corrupted padded payload length")
    return padded[4 : 4 + length]


def _entry_aad(project_id: str, environment: str, key_name: str, revision: int) -> bytes:
    return f"lockenv:v{VAULT_SCHEMA_VERSION}:{project_id}:{environment}:{key_name}:rev={revision}".encode(
        "utf-8"
    )


def _wrap_dek_for_recipient(dek: bytes, recipient_id: str, recipient_pub_b64: str) -> dict:
    rec_pub_raw = _b64u_decode(recipient_pub_b64)
    rec_pub = x25519.X25519PublicKey.from_public_bytes(rec_pub_raw)
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared = eph_priv.exchange(rec_pub)
    wrapping_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw,
        info=f"lockenv-wrap-v1:{recipient_id}".encode("utf-8"),
    ).derive(shared)
    nonce = secrets.token_bytes(12)
    wrapped = AESGCM(wrapping_key).encrypt(nonce, dek, f"wrap:{recipient_id}".encode("utf-8"))
    return {
        "kid": recipient_id,
        "ephemeral_pub": _b64u_encode(eph_pub_raw),
        "nonce": _b64u_encode(nonce),
        "wrapped_dek": _b64u_encode(wrapped),
    }


def _unwrap_dek(slot: dict, priv_raw: bytes, kid: str) -> bytes:
    eph_pub_raw = _b64u_decode(slot["ephemeral_pub"])
    eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_raw)
    priv = x25519.X25519PrivateKey.from_private_bytes(priv_raw)
    shared = priv.exchange(eph_pub)
    wrapping_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw,
        info=f"lockenv-wrap-v1:{kid}".encode("utf-8"),
    ).derive(shared)
    nonce = _b64u_decode(slot["nonce"])
    wrapped = _b64u_decode(slot["wrapped_dek"])
    try:
        return AESGCM(wrapping_key).decrypt(nonce, wrapped, f"wrap:{kid}".encode("utf-8"))
    except InvalidTag as exc:
        raise LockenvCryptoError(f"Failed to unwrap DEK for recipient {kid}") from exc


def create_empty_vault(
    project_id: str,
    recipient_pub_raw: bytes,
    recipient_kid: str,
    label: str = "owner",
    environment: str = "default",
) -> dict:
    return {
        "schema": "lockenv.vault",
        "version": VAULT_SCHEMA_VERSION,
        "project_id": project_id,
        "environment": environment,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "recipients": [
            {
                "kid": recipient_kid,
                "label": label,
                "public_key": _b64u_encode(recipient_pub_raw),
                "added_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
        "variables": {},
    }


def encrypt_variable_into_vault(
    vault: dict,
    key_name: str,
    value: str,
    *,
    example_hint: Optional[str] = None,
) -> None:
    """Encrypt a single variable into `vault` using ONLY recipient public keys (no private key needed)."""
    recipients = vault.get("recipients", [])
    if not recipients:
        raise LockenvCryptoError("Vault has no configured recipients.")

    existing = vault.get("variables", {}).get(key_name)
    revision = (int(existing.get("revision", 0)) + 1) if existing else 1

    dek = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    padded = _pad_plaintext(value.encode("utf-8"))
    aad = _entry_aad(vault["project_id"], vault["environment"], key_name, revision)
    ciphertext = AESGCM(dek).encrypt(nonce, padded, aad)

    slots = [_wrap_dek_for_recipient(dek, r["kid"], r["public_key"]) for r in recipients]

    if example_hint is None:
        if value.lower() in NON_SECRET_TRIVIAL_VALUES or value.isdigit() and len(value) <= 5:
            example_hint = value
        elif value.startswith(("http://", "https://")) and "@" not in value and "key=" not in value.lower():
            example_hint = "https://example.invalid"
        else:
            example_hint = f"<SET_{key_name}>"

    now = datetime.now(timezone.utc).isoformat()
    change_tag = hashlib.sha256(nonce + ciphertext[:16]).hexdigest()[:10]
    vault.setdefault("variables", {})[key_name] = {
        "revision": revision,
        "change_id": change_tag,
        "updated_at": now,
        "example": example_hint,
        "nonce": _b64u_encode(nonce),
        "ciphertext": _b64u_encode(ciphertext),
        "keys": slots,
    }
    vault["updated_at"] = now


def decrypt_vault(vault: dict, priv_raw: Optional[bytes] = None) -> Dict[str, str]:
    """Decrypt all variables in `vault` strictly in memory and verify per-key AEAD AAD bindings."""
    project_id = vault["project_id"]
    environment = vault["environment"]
    if priv_raw is None:
        priv_raw, kid = load_private_key(project_id)
    else:
        _, kid = public_from_private(priv_raw)

    out: Dict[str, str] = {}
    for key_name, entry in vault.get("variables", {}).items():
        slot = next((s for s in entry.get("keys", []) if s.get("kid") == kid), None)
        if slot is None:
            raise LockenvCryptoError(
                f"Recipient key {kid} is not authorized on variable {key_name!r} in project {project_id!r}."
            )
        dek = _unwrap_dek(slot, priv_raw, kid)
        nonce = _b64u_decode(entry["nonce"])
        ciphertext = _b64u_decode(entry["ciphertext"])
        revision = int(entry["revision"])
        aad = _entry_aad(project_id, environment, key_name, revision)
        try:
            padded = AESGCM(dek).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise LockenvCryptoError(
                f"AEAD integrity failure on variable {key_name!r} (ciphertext tampered or swapped across keys/envs)!"
            ) from exc
        out[key_name] = _unpad_plaintext(padded).decode("utf-8")
    return out


def add_recipient_to_vault(
    vault: dict,
    new_pub_b64: str,
    label: str,
    authorizer_priv_raw: Optional[bytes] = None,
) -> str:
    """Authorize an additional recipient public key on all existing variables without re-encrypting ciphertexts."""
    try:
        new_pub_raw = _b64u_decode(new_pub_b64)
        if len(new_pub_raw) != 32:
            raise ValueError("X25519 public key must be 32 bytes")
        x25519.X25519PublicKey.from_public_bytes(new_pub_raw)
    except Exception as exc:
        raise LockenvCryptoError(f"Invalid recipient public key: {exc}") from exc

    new_kid = "k_" + hashlib.sha256(new_pub_raw).hexdigest()[:12]
    if any(r["kid"] == new_kid for r in vault.get("recipients", [])):
        return new_kid

    project_id = vault["project_id"]
    if authorizer_priv_raw is None:
        authorizer_priv_raw, auth_kid = load_private_key(project_id)
    else:
        _, auth_kid = public_from_private(authorizer_priv_raw)

    for key_name, entry in vault.get("variables", {}).items():
        slot = next((s for s in entry.get("keys", []) if s.get("kid") == auth_kid), None)
        if slot is None:
            raise LockenvCryptoError(
                f"Current key {auth_kid} cannot unwrap {key_name!r} to add a new recipient."
            )
        dek = _unwrap_dek(slot, authorizer_priv_raw, auth_kid)
        entry["keys"].append(_wrap_dek_for_recipient(dek, new_kid, _b64u_encode(new_pub_raw)))

    vault.setdefault("recipients", []).append(
        {
            "kid": new_kid,
            "label": label,
            "public_key": _b64u_encode(new_pub_raw),
            "added_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    vault["updated_at"] = datetime.now(timezone.utc).isoformat()
    return new_kid


def sync_local_git_canaries(repo_root: Path, secrets_map: Dict[str, str]) -> Optional[Path]:
    """Update untracked `.git/lockenv/canaries.json` (`0600`) with keyed HMAC-SHA256 fingerprints.

    Because the HMAC key and digests stay strictly inside `.git/` (never committed or pushed),
    attackers reading `.env.lock` get zero password-guessing oracle, while local `git commit`
    instantly catches exact project secrets pasted anywhere in staged source code.
    """
    git_dir = repo_root / ".git"
    if not git_dir.is_dir():
        return None
    lock_dir = git_dir / "lockenv"
    lock_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(lock_dir, 0o700)
    except OSError:
        pass
    canary_path = lock_dir / "canaries.json"
    hmac_key: bytes
    existing_hashes: Dict[str, str] = {}
    if canary_path.exists():
        try:
            loaded = json.loads(canary_path.read_text(encoding="utf-8"))
            hmac_key = _b64u_decode(loaded["hmac_key"])
            existing_hashes = dict(loaded.get("hashes", {}))
        except Exception:
            hmac_key = secrets.token_bytes(32)
    else:
        hmac_key = secrets.token_bytes(32)

    for key_name, val in secrets_map.items():
        clean = val.strip()
        if len(clean) < 6 or clean.lower() in NON_SECRET_TRIVIAL_VALUES or clean.isdigit():
            continue
        digest = hmac.new(hmac_key, clean.encode("utf-8"), hashlib.sha256).hexdigest()
        existing_hashes[digest] = key_name

    fd = os.open(str(canary_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(
            {
                "hmac_key": _b64u_encode(hmac_key),
                "hashes": existing_hashes,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
            f,
            indent=2,
        )
        f.write("\n")
    os.chmod(canary_path, 0o600)
    return canary_path


def render_vault_textconv(vault: dict) -> str:
    """Human-readable, zero-secret summary for `git diff` (`diff.lockenv.textconv`)."""
    lines = [
        f"# lockenv vault (schema v{vault.get('version')})",
        f"# project_id: {vault.get('project_id')}",
        f"# environment: {vault.get('environment')}",
        "# recipients: "
        + ", ".join(f"{r['label']}({r['kid']})" for r in vault.get("recipients", [])),
        "#",
        "# KEY | REVISION | CHANGE_ID | EXAMPLE_PLACEHOLDER",
    ]
    for key_name in sorted(vault.get("variables", {})):
        meta = vault["variables"][key_name]
        lines.append(
            f"{key_name} = <encrypted rev={meta.get('revision')} id={meta.get('change_id')} example={meta.get('example')!r}>"
        )
    return "\n".join(lines) + "\n"


def render_env_example(vault: dict) -> str:
    """Generate a safe `.env.example` containing only variable names and sanitized placeholders."""
    lines = [
        "# Auto-generated by `lockenv` from `.env.lock` — safe to commit (contains NO real secrets).",
        "# Run `lockenv run -- <command>` to execute with decrypted secrets injected directly in memory.",
        "",
    ]
    for key_name, meta in vault.get("variables", {}).items():
        hint = meta.get("example", f"<SET_{key_name}>")
        lines.append(f"{key_name}={hint}")
    return "\n".join(lines) + "\n"
