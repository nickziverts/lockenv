"""Command-line interface for lockenv."""

from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path
import re
import sys
from typing import Dict, List, Optional

from .crypto import (
    LockenvCryptoError,
    _b64u_encode,
    add_recipient_to_vault,
    create_empty_vault,
    decrypt_vault,
    encrypt_variable_into_vault,
    generate_keypair,
    render_env_example,
    render_vault_textconv,
    save_private_key,
    sync_local_git_canaries,
)
from .guard import install_git_guard, scan_staged_git_index
from .parsers import DIALECTS, audit_dotenv, canonicalize_dotenv, verify_live_runtimes
from .runner import edit_vault_in_ram, run_command_with_vault, secure_shred_file


def _slugify_project(path: Path) -> str:
    raw = path.resolve().name.lower()
    slug = re.sub(r"[^a-z0-9_-]+", "-", raw).strip("-") or "project"
    # Append short path hash so two folders with the same basename don't collide in ~/.config/lockenv/keys
    import hashlib

    short = hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()[:6]
    return f"{slug}-{short}"


def _load_vault_file(vault_path: Path) -> dict:
    if not vault_path.exists():
        raise FileNotFoundError(f"Vault file {vault_path} not found. Run `lockenv init` or `lockenv seal` first.")
    return json.loads(vault_path.read_text(encoding="utf-8"))


def _save_vault_and_example(vault_path: Path, vault: dict, write_example: bool = True) -> None:
    vault_path.write_text(json.dumps(vault, indent=2) + "\n", encoding="utf-8")
    if write_example:
        example_path = vault_path.parent / ".env.example"
        example_path.write_text(render_env_example(vault), encoding="utf-8")


def _ensure_initialized(
    vault_path: Path,
    *,
    project_id: Optional[str] = None,
    environment: str = "default",
    label: str = "owner",
) -> dict:
    if vault_path.exists():
        return _load_vault_file(vault_path)
    repo_root = vault_path.resolve().parent
    pid = project_id or _slugify_project(repo_root)
    priv_raw, pub_raw, kid = generate_keypair()
    key_file = save_private_key(pid, priv_raw, label=label)
    vault = create_empty_vault(pid, pub_raw, kid, label=label, environment=environment)
    _save_vault_and_example(vault_path, vault)
    guard_status = install_git_guard(repo_root)
    print(f"[lockenv] Initialized encrypted vault: {vault_path}", file=sys.stderr)
    print(f"[lockenv] Out-of-repo private key saved (0600): {key_file}", file=sys.stderr)
    print(f"[lockenv] Recipient ID: {kid} ({label})", file=sys.stderr)
    if "pre_commit_hook" in guard_status:
        print(f"[lockenv] Installed Git pre-commit firewall & encrypted diff driver.", file=sys.stderr)
    return vault


def cmd_init(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    if vault_path.exists() and not args.force:
        repo_root = vault_path.resolve().parent
        install_git_guard(repo_root)
        print(f"[lockenv] Vault {vault_path} already exists; refreshed Git guard & diff config.")
        return 0
    if vault_path.exists() and args.force:
        vault_path.unlink()
    _ensure_initialized(
        vault_path,
        project_id=args.project,
        environment=args.env,
        label=args.label,
    )
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    target = Path(args.file)
    if not target.exists():
        print(f"Error: file {target} does not exist.", file=sys.stderr)
        return 1
    raw = target.read_bytes()
    report = audit_dotenv(raw)
    live = verify_live_runtimes(raw) if args.verify_live else {}

    if args.json:
        payload = report.to_dict()
        if live:
            payload["live_verification"] = live
        print(json.dumps(payload, indent=2))
        return 2 if report.has_disagreements else 0

    print(f"=== lockenv 8-Runtime .env Audit: {target} ===")
    print(f"Parsers tested: {', '.join(DIALECTS)}")
    print(
        f"Variables: {len(report.keys)} | Divergent variables: {report.divergent_count} | "
        f"BOM: {report.has_bom} | CRLF: {report.has_crlf}"
    )

    if report.file_hazards:
        print("\n[!] File-Level Hazards:")
        for h in report.file_hazards:
            print(f"  - {h}")

    for kc in report.keys:
        status = "DIVERGENT" if kc.divergent else "AGREE"
        print(f"\n[{status}] {kc.key}")
        if not kc.divergent:
            print(f"  All 8 parsers read: {json.dumps(kc.recommended_value)}")
        else:
            for val_repr, dialects in kc.distinct_outcomes.items():
                print(f"  {val_repr:<28} <- {', '.join(dialects)}")
            print(f"  Recommended literal: {json.dumps(kc.recommended_value)}")
        for h in kc.hazards:
            print(f"  ! Hazard: {h}")
        for n in kc.notes:
            print(f"  * Note:   {n}")

    if live:
        print("\n=== Live Host Runtime Verification ===")
        for runtime_name, values in live.items():
            print(f"  {runtime_name}: {json.dumps(values)}")

    return 2 if report.has_disagreements else 0


def cmd_canonicalize(args: argparse.Namespace) -> int:
    target = Path(args.file)
    if not target.exists():
        print(f"Error: file {target} does not exist.", file=sys.stderr)
        return 1
    report = audit_dotenv(target.read_bytes())
    clean_map = {
        kc.key.lstrip("\ufeff"): kc.recommended_value
        for kc in report.keys
        if not (kc.key.startswith("\ufeff") and kc.key.lstrip("\ufeff") in {k.key for k in report.keys})
    }
    rendered, warnings = canonicalize_dotenv(clean_map, dialect=args.dialect)
    for w in warnings:
        print(f"[warning] {w}", file=sys.stderr)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"[lockenv] Wrote canonical ({args.dialect}) env file to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)
    return 0


def cmd_seal(args: argparse.Namespace) -> int:
    dotenv_path = Path(args.file)
    if not dotenv_path.exists():
        print(f"Error: plaintext env file {dotenv_path} not found.", file=sys.stderr)
        return 1

    vault_path = Path(args.vault)
    raw = dotenv_path.read_bytes()
    report = audit_dotenv(raw)

    if report.has_disagreements:
        print(
            f"[lockenv] Notice: {dotenv_path} has {report.divergent_count} cross-parser disagreement(s) / hazard(s):",
            file=sys.stderr,
        )
        for h in report.file_hazards:
            print(f"  ! {h}", file=sys.stderr)
        for kc in report.keys:
            if kc.divergent:
                print(
                    f"  ! {kc.key}: sealing inferred literal {json.dumps(kc.recommended_value)} "
                    f"({len(kc.distinct_outcomes)} distinct parser outcomes)",
                    file=sys.stderr,
                )

    vault = _ensure_initialized(vault_path, environment=args.env)

    if args.dialect == "auto":
        to_seal: Dict[str, str] = {}
        for kc in report.keys:
            norm_key = kc.key.lstrip("\ufeff")
            if norm_key not in to_seal or not kc.key.startswith("\ufeff"):
                to_seal[norm_key] = kc.recommended_value
    else:
        chosen = report.dialect_results[args.dialect]
        to_seal = {k.lstrip("\ufeff"): v for k, v in chosen.values.items()}

    for k, v in to_seal.items():
        encrypt_variable_into_vault(vault, k, v)

    _save_vault_and_example(vault_path, vault)
    repo_root = vault_path.resolve().parent
    sync_local_git_canaries(repo_root, to_seal)

    print(
        f"[lockenv] Sealed {len(to_seal)} variable(s) into {vault_path} and synced safe placeholders to .env.example.",
        file=sys.stderr,
    )

    if args.shred:
        secure_shred_file(dotenv_path)
        print(f"[lockenv] Zero-wiped and deleted plaintext {dotenv_path}.", file=sys.stderr)
    else:
        print(
            f"[lockenv] Tip: run `lockenv seal {dotenv_path} --shred` (or remove {dotenv_path}) so no plaintext keys remain on disk.",
            file=sys.stderr,
        )
    return 0


def cmd_set(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    vault = _ensure_initialized(vault_path)
    key_name = args.key.strip()
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key_name):
        print(f"Error: invalid environment variable name {key_name!r}.", file=sys.stderr)
        return 1

    if args.value is not None:
        value = args.value
    elif not sys.stdin.isatty():
        value = sys.stdin.read().rstrip("\r\n")
    else:
        value = getpass.getpass(f"Enter secret value for {key_name} (hidden): ")

    encrypt_variable_into_vault(vault, key_name, value, example_hint=args.example)
    _save_vault_and_example(vault_path, vault)
    sync_local_git_canaries(vault_path.resolve().parent, {key_name: value})
    rev = vault["variables"][key_name]["revision"]
    print(f"[lockenv] Encrypted {key_name} (rev={rev}) into {vault_path} using public key envelope.")
    return 0


def cmd_unset(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    vault = _load_vault_file(vault_path)
    if args.key not in vault.get("variables", {}):
        print(f"Key {args.key!r} not present in {vault_path}.", file=sys.stderr)
        return 1
    del vault["variables"][args.key]
    _save_vault_and_example(vault_path, vault)
    print(f"[lockenv] Removed {args.key} from {vault_path} and .env.example.")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    vault = _load_vault_file(vault_path)
    sys.stdout.write(render_vault_textconv(vault))
    return 0


def cmd_edit(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    vault = _load_vault_file(vault_path)
    added, updated, removed = edit_vault_in_ram(vault, editor=args.editor)
    _save_vault_and_example(vault_path, vault)
    decrypted = decrypt_vault(vault)
    sync_local_git_canaries(vault_path.resolve().parent, decrypted)
    print(
        f"[lockenv] RAM edit complete — added: {len(added)}, updated: {len(updated)}, removed: {len(removed)}."
    )
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    vault = _load_vault_file(vault_path)
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Error: specify a command to run, e.g. `lockenv run -- npm start`.", file=sys.stderr)
        return 1
    return run_command_with_vault(
        vault,
        cmd,
        isolated=args.isolated,
        override_existing=not args.no_override,
    )


def cmd_export(args: argparse.Namespace) -> int:
    if sys.stdout.isatty() and not args.force_tty:
        print(
            "Refusing to print decrypted plaintext secrets directly to an interactive terminal.\n"
            "Pipe output (e.g. `docker run --env-file <(lockenv export --dialect docker-env-file) ...`) "
            "or pass `--force-tty` if intentional.",
            file=sys.stderr,
        )
        return 1
    vault_path = Path(args.vault)
    vault = _load_vault_file(vault_path)
    decrypted = decrypt_vault(vault)
    if args.dialect == "json":
        sys.stdout.write(json.dumps(decrypted, indent=2) + "\n")
        return 0
    rendered, warnings = canonicalize_dotenv(decrypted, dialect=args.dialect)
    for w in warnings:
        print(f"[warning] {w}", file=sys.stderr)
    sys.stdout.write(rendered)
    return 0


def cmd_recipient(args: argparse.Namespace) -> int:
    if args.rec_action == "keygen":
        priv_raw, pub_raw, kid = generate_keypair()
        payload = {
            "kid": kid,
            "label": args.label,
            "public_key": _b64u_encode(pub_raw),
            "LOCKENV_PRIVATE_KEY": _b64u_encode(priv_raw),
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"# Key ID: {kid} ({args.label})")
            print(f"# 1) Authorize public key in repo:")
            print(f"lockenv recipient add {payload['public_key']} --label {args.label}")
            print(f"# 2) Set private key in CI secret store (NEVER commit this line):")
            print(f"LOCKENV_PRIVATE_KEY={payload['LOCKENV_PRIVATE_KEY']}")
        return 0

    vault_path = Path(args.vault)
    vault = _load_vault_file(vault_path)
    if args.rec_action == "list":
        for r in vault.get("recipients", []):
            print(f"{r['kid']}  label={r['label']:<14} pub={r['public_key']}  added={r['added_at']}")
        return 0

    if args.rec_action == "add":
        kid = add_recipient_to_vault(vault, args.public_key, label=args.label)
        _save_vault_and_example(vault_path, vault, write_example=False)
        print(f"[lockenv] Authorized recipient {kid} ({args.label}) on {len(vault.get('variables', {}))} variable(s).")
        return 0

    return 1


def cmd_guard(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    if args.guard_action == "install":
        status = install_git_guard(repo_root)
        vault_path = repo_root / ".env.lock"
        if vault_path.exists():
            try:
                vault = _load_vault_file(vault_path)
                sync_local_git_canaries(repo_root, decrypt_vault(vault))
                status["canaries"] = "synced"
            except LockenvCryptoError:
                status["canaries"] = "skipped (no local private key)"
        print(json.dumps(status, indent=2))
        return 0

    if args.guard_action == "check":
        violations = scan_staged_git_index(repo_root)
        if not violations:
            return 0
        print("\n[lockenv guard] COMMIT BLOCKED — Plaintext secret or forbidden .env file staged!", file=sys.stderr)
        for v in violations:
            print(
                f"  ✗ {v.path}:{v.line} [{v.rule}] {v.detail} -> {v.redacted_preview}",
                file=sys.stderr,
            )
        print(
            "\nRemediation:\n"
            "  1. Unstage leaked files: `git rm --cached <file>` (or `git restore --staged <file>`)\n"
            "  2. Seal secrets safely:  `lockenv seal .env --shred` or `lockenv set <KEY>`\n"
            "  3. Commit `.env.lock` and `.env.example` instead.",
            file=sys.stderr,
        )
        return 1

    return 1


def cmd_diff_view(args: argparse.Namespace) -> int:
    target = Path(args.file)
    vault = json.loads(target.read_text(encoding="utf-8"))
    sys.stdout.write(render_vault_textconv(vault))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockenv",
        description="Zero-plaintext encrypted env vault, 8-runtime .env divergence analyzer, and Git commit firewall.",
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_init = sub.add_parser("init", help="Initialize out-of-repo X25519 key, .env.lock vault, and Git commit firewall")
    p_init.add_argument("--vault", default=".env.lock", help="Path to encrypted vault file (default: .env.lock)")
    p_init.add_argument("--project", default=None, help="Explicit project identifier")
    p_init.add_argument("--env", default="default", help="Environment scope bound into AEAD AAD (default: default)")
    p_init.add_argument("--label", default="owner", help="Label for initial recipient key")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing .env.lock")
    p_init.set_defaults(func=cmd_init)

    p_audit = sub.add_parser("audit", help="Audit a .env file across 8 runtime parsers for silent disagreements & RCE")
    p_audit.add_argument("file", help="Path to .env file to audit")
    p_audit.add_argument("--json", action="store_true", help="Output structured JSON report")
    p_audit.add_argument("--verify-live", action="store_true", help="Cross-verify against live installed Node & Bash")
    p_audit.set_defaults(func=cmd_audit)

    p_canon = sub.add_parser("canonicalize", help="Rewrite an ambiguous .env into maximally portable syntax")
    p_canon.add_argument("file", help="Path to input .env file")
    p_canon.add_argument(
        "--dialect",
        choices=("universal", "docker-env-file", "shell-export"),
        default="universal",
        help="Target output dialect",
    )
    p_canon.add_argument("-o", "--output", default=None, help="Output file path (default: stdout)")
    p_canon.set_defaults(func=cmd_canonicalize)

    p_seal = sub.add_parser("seal", help="Audit & encrypt a plaintext .env into .env.lock (+ optionally shred .env)")
    p_seal.add_argument("file", nargs="?", default=".env", help="Plaintext .env to seal (default: .env)")
    p_seal.add_argument("--vault", default=".env.lock", help="Vault file path (default: .env.lock)")
    p_seal.add_argument("--env", default="default", help="Environment name bound in AEAD AAD")
    p_seal.add_argument(
        "--dialect",
        choices=("auto", *DIALECTS),
        default="auto",
        help="Parser dialect to interpret values before sealing (default: auto)",
    )
    p_seal.add_argument("--shred", action="store_true", help="Zero-wipe and unlink the plaintext .env after sealing")
    p_seal.set_defaults(func=cmd_seal)

    p_set = sub.add_parser("set", help="Encrypt/rotate a single variable using ONLY public keys (hidden prompt by default)")
    p_set.add_argument("key", help="Environment variable name")
    p_set.add_argument("value", nargs="?", default=None, help="Optional value (omit for hidden TTY prompt or stdin)")
    p_set.add_argument("--example", default=None, help="Custom safe placeholder for .env.example")
    p_set.add_argument("--vault", default=".env.lock", help="Vault file path")
    p_set.set_defaults(func=cmd_set)

    p_unset = sub.add_parser("unset", help="Remove a variable from .env.lock and .env.example")
    p_unset.add_argument("key", help="Environment variable name")
    p_unset.add_argument("--vault", default=".env.lock", help="Vault file path")
    p_unset.set_defaults(func=cmd_unset)

    p_list = sub.add_parser("list", help="Inspect variable names, revisions, and recipients without decrypting secrets")
    p_list.add_argument("--vault", default=".env.lock", help="Vault file path")
    p_list.set_defaults(func=cmd_list)

    p_edit = sub.add_parser("edit", help="Edit secrets in a zero-wiped /dev/shm RAM buffer (never touches disk)")
    p_edit.add_argument("--vault", default=".env.lock", help="Vault file path")
    p_edit.add_argument("--editor", default=None, help="Editor command override")
    p_edit.set_defaults(func=cmd_edit)

    p_run = sub.add_parser("run", help="Decrypt .env.lock in memory and execute a child command (zero plaintext on disk)")
    p_run.add_argument("--vault", default=".env.lock", help="Vault file path")
    p_run.add_argument("--isolated", action="store_true", help="Start from minimal clean environment instead of inheriting shell env")
    p_run.add_argument("--no-override", action="store_true", help="Let existing shell environment variables win over vault values")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Command after `--`, e.g. `lockenv run -- npm test`")
    p_run.set_defaults(func=cmd_run)

    p_export = sub.add_parser("export", help="Stream dialect-specific output over pipe/FIFO (blocks interactive TTY dumps)")
    p_export.add_argument("--vault", default=".env.lock", help="Vault file path")
    p_export.add_argument(
        "--dialect",
        choices=("universal", "docker-env-file", "shell-export", "json"),
        default="universal",
    )
    p_export.add_argument("--force-tty", action="store_true", help="Allow printing decrypted output to an interactive TTY")
    p_export.set_defaults(func=cmd_export)

    p_rec = sub.add_parser("recipient", help="Manage multi-recipient X25519 keys for teammates and CI/CD")
    rec_sub = p_rec.add_subparsers(dest="rec_action", required=True)
    p_rec_list = rec_sub.add_parser("list", help="List authorized recipients on .env.lock")
    p_rec_list.add_argument("--vault", default=".env.lock")
    p_rec_keygen = rec_sub.add_parser("keygen", help="Generate a new X25519 keypair for CI/CD or a teammate")
    p_rec_keygen.add_argument("--label", default="ci", help="Recipient label")
    p_rec_keygen.add_argument("--json", action="store_true")
    p_rec_add = rec_sub.add_parser("add", help="Authorize a recipient public key on .env.lock")
    p_rec_add.add_argument("public_key", help="Base64url X25519 public key")
    p_rec_add.add_argument("--label", default="teammate", help="Recipient label")
    p_rec_add.add_argument("--vault", default=".env.lock")
    p_rec.set_defaults(func=cmd_recipient)

    p_guard = sub.add_parser("guard", help="Install or run the staged-blob Git secret & .env commit firewall")
    p_guard.add_argument("guard_action", choices=("install", "check"))
    p_guard.add_argument("--repo-root", default=".", help="Git repository root")
    p_guard.set_defaults(func=cmd_guard)

    p_diff = sub.add_parser("diff-view", help="Git textconv helper for human-readable zero-secret diffs on .env.lock")
    p_diff.add_argument("file")
    p_diff.set_defaults(func=cmd_diff_view)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (LockenvCryptoError, FileNotFoundError, ValueError) as exc:
        print(f"[lockenv error] {exc}", file=sys.stderr)
        return 1


def cli_entrypoint() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    cli_entrypoint()
