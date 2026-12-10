"""Automated Git accidental-commit firewall, .gitignore/.gitattributes manager, and blinded canary scanner."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .crypto import _b64u_decode


ALLOWED_ENV_FILENAMES = frozenset(
    {
        ".env.lock",
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.schema",
    }
)

PLACEHOLDER_PATTERNS = re.compile(
    r"^(?:<[^>]+>|\$\{[A-Za-z0-9_:-]+\}|your[_-].*|changeme.*|replace[_-]?me.*|example.*|todo.*|xxx+|none|null|empty|dummy.*)$",
    re.IGNORECASE,
)

KNOWN_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("PEM Private Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|gh[ousr]_[A-Za-z0-9]{30,})\b")),
    ("Stripe / LLM Secret Key", re.compile(r"\b(?:sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,})\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "Inline URI Credential",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^/\s:@]+:([^@\s/<>{}$\"']{4,})@"),
    ),
)

SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    \b([A-Za-z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN)[A-Za-z0-9_]*)
    \s*[:=]\s*
    ['"]?([^\s'"#,;]{16,})['"]?
    """
)

CANDIDATE_LITERAL_RE = re.compile(
    r"""'([^'\r\n]{6,256})'|"([^"\r\n]{6,256})"|`([^`\r\n]{6,256})`|(?:=|:)\s*([^\s'"#,;]{6,256})|://[^/\s:@]+:([^@\s'"]{6,128})@"""
)

GITIGNORE_START = "# >>> lockenv managed >>>"
GITIGNORE_END = "# <<< lockenv managed <<<"

PRE_COMMIT_MARKER = "# lockenv-managed-pre-commit"


@dataclass
class GuardViolation:
    path: str
    line: int
    rule: str
    detail: str
    redacted_preview: str


def _redact(secret: str) -> str:
    if len(secret) <= 5:
        return "***"
    return f"{secret[:2]}***{secret[-2:]} (len={len(secret)})"


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_forbidden_env_path(rel_path: str) -> Optional[str]:
    name = Path(rel_path).name
    if name in ALLOWED_ENV_FILENAMES or (name.startswith(".env.") and name.endswith(".lock")):
        return None
    if name == ".env" or name.startswith(".env."):
        return f"Plaintext environment file {name!r} must never be committed (seal into `.env.lock` instead)."
    if name == ".env.keys" or name.endswith(".lockenv.key"):
        return f"Private decryption key file {name!r} must never live inside git."
    return None


def _extract_candidates(line: str) -> Set[str]:
    found: Set[str] = set()
    for match in CANDIDATE_LITERAL_RE.finditer(line):
        for grp in match.groups():
            if grp:
                found.add(grp.strip())
    for tok in re.split(r"[\s,;()\[\]{}<>]+", line):
        clean = tok.strip("'\"`")
        if 6 <= len(clean) <= 256:
            found.add(clean)
    return found


def _load_canaries(repo_root: Path) -> Optional[Tuple[bytes, Dict[str, str]]]:
    canary_path = repo_root / ".git" / "lockenv" / "canaries.json"
    if not canary_path.exists():
        return None
    try:
        data = json.loads(canary_path.read_text(encoding="utf-8"))
        return _b64u_decode(data["hmac_key"]), dict(data.get("hashes", {}))
    except Exception:
        return None


def scan_blob_content(
    rel_path: str,
    content: str,
    canaries: Optional[Tuple[bytes, Dict[str, str]]] = None,
) -> List[GuardViolation]:
    """Scan a single file's content for forbidden filenames, known secret patterns, high-entropy assignments, and blinded project canaries."""
    violations: List[GuardViolation] = []

    path_reason = is_forbidden_env_path(rel_path)
    if path_reason:
        violations.append(
            GuardViolation(
                path=rel_path,
                line=1,
                rule="forbidden-env-file",
                detail=path_reason,
                redacted_preview=Path(rel_path).name,
            )
        )
        return violations

    # Do not false-positive on `.env.lock` JSON ciphertexts themselves
    name = Path(rel_path).name
    if name == ".env.lock" or (name.startswith(".env.") and name.endswith(".lock")):
        return violations

    for idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue

        # 1. Exact blinded canary match against sealed secrets in `.env.lock`
        if canaries is not None:
            hmac_key, hashes_map = canaries
            matched_canary = False
            for cand in _extract_candidates(line):
                digest = hmac.new(hmac_key, cand.encode("utf-8"), hashlib.sha256).hexdigest()
                if digest in hashes_map:
                    var_name = hashes_map[digest]
                    violations.append(
                        GuardViolation(
                            path=rel_path,
                            line=idx,
                            rule="sealed-secret-canary",
                            detail=f"Exact match with sealed vault secret {var_name!r}!",
                            redacted_preview=_redact(cand),
                        )
                    )
                    matched_canary = True
                    break
            if matched_canary:
                continue

        # 2. Known high-confidence secret signatures
        matched_sig = False
        for label, pattern in KNOWN_SECRET_PATTERNS:
            m = pattern.search(line)
            if m:
                token = m.group(1) if m.lastindex else m.group(0)
                if PLACEHOLDER_PATTERNS.match(token):
                    continue
                violations.append(
                    GuardViolation(
                        path=rel_path,
                        line=idx,
                        rule="known-secret-pattern",
                        detail=f"Detected {label}",
                        redacted_preview=_redact(token),
                    )
                )
                matched_sig = True
                break
        if matched_sig:
            continue

        # 3. High-entropy assignment to sensitive key names (including inside `.env.example`!)
        am = SENSITIVE_ASSIGNMENT_RE.search(line)
        if am:
            k_name, k_val = am.group(1), am.group(2)
            if not PLACEHOLDER_PATTERNS.match(k_val) and _shannon_entropy(k_val) >= 3.55:
                violations.append(
                    GuardViolation(
                        path=rel_path,
                        line=idx,
                        rule="high-entropy-secret",
                        detail=f"High-entropy literal assigned to sensitive key {k_name!r}",
                        redacted_preview=_redact(k_val),
                    )
                )

    return violations


def scan_staged_git_index(repo_root: Path) -> List[GuardViolation]:
    """Inspect staged blobs directly from the Git index (`git show :<path>`) so working-tree tricks cannot bypass the check."""
    proc = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []

    staged_files = [p.strip() for p in proc.stdout.splitlines() if p.strip()]
    canaries = _load_canaries(repo_root)
    violations: List[GuardViolation] = []

    for rel_path in staged_files:
        path_reason = is_forbidden_env_path(rel_path)
        if path_reason:
            violations.append(
                GuardViolation(
                    path=rel_path,
                    line=1,
                    rule="forbidden-env-file",
                    detail=path_reason,
                    redacted_preview=Path(rel_path).name,
                )
            )
            continue

        blob_proc = subprocess.run(
            ["git", "show", f":{rel_path}"],
            cwd=str(repo_root),
            capture_output=True,
            check=False,
        )
        if blob_proc.returncode != 0:
            continue
        # Skip binary blobs
        if b"\x00" in blob_proc.stdout[:4096]:
            continue
        text = blob_proc.stdout.decode("utf-8", errors="replace")
        violations.extend(scan_blob_content(rel_path, text, canaries))

    return violations


def _upsert_managed_block(file_path: Path, block_lines: Iterable[str]) -> None:
    managed = "\n".join([GITIGNORE_START, *block_lines, GITIGNORE_END]) + "\n"
    if file_path.exists():
        existing = file_path.read_text(encoding="utf-8")
        if GITIGNORE_START in existing and GITIGNORE_END in existing:
            pattern = re.compile(
                re.escape(GITIGNORE_START) + r".*?" + re.escape(GITIGNORE_END) + r"\n?",
                re.DOTALL,
            )
            updated = pattern.sub(managed, existing)
        else:
            sep = "" if (not existing or existing.endswith("\n")) else "\n"
            updated = existing + sep + "\n" + managed if existing else managed
        file_path.write_text(updated, encoding="utf-8")
    else:
        file_path.write_text(managed, encoding="utf-8")


def install_git_guard(repo_root: Path) -> Dict[str, str]:
    """Configure `.gitignore`, `.gitattributes`, git `textconv` diff driver, and `.git/hooks/pre-commit`."""
    status: Dict[str, str] = {}

    # 1. Harden .gitignore
    gitignore_path = repo_root / ".gitignore"
    _upsert_managed_block(
        gitignore_path,
        [
            "# Never track plaintext .env or key files; commit .env.lock & .env.example instead",
            ".env",
            ".env.*",
            "!.env.lock",
            "!.env.*.lock",
            "!.env.example",
            "!.env.sample",
            "!.env.template",
            "!.env.schema",
            ".env.keys",
            "*.lockenv.key",
        ],
    )
    status["gitignore"] = str(gitignore_path)

    git_dir = repo_root / ".git"
    if not git_dir.is_dir():
        status["git"] = "not-a-git-repo (skipped hooks & textconv)"
        return status

    # 2. Configure .gitattributes + local git textconv diff driver for readable encrypted diffs
    gitattributes_path = repo_root / ".gitattributes"
    _upsert_managed_block(
        gitattributes_path,
        [
            ".env.lock diff=lockenv",
            "*.env.lock diff=lockenv",
        ],
    )
    status["gitattributes"] = str(gitattributes_path)

    python_exe = sys.executable
    argv0 = Path(sys.argv[0]).resolve() if sys.argv and sys.argv[0] else None
    if argv0 and argv0.suffix == ".pyz" and argv0.exists():
        cli_runner = f'"{python_exe}" "{argv0}"'
    else:
        cli_runner = f'"{python_exe}" -m lockenv.cli'

    textconv_cmd = f"{cli_runner} diff-view"
    subprocess.run(
        ["git", "config", "diff.lockenv.textconv", textconv_cmd],
        cwd=str(repo_root),
        check=False,
    )
    subprocess.run(
        ["git", "config", "diff.lockenv.cachetextconv", "false"],
        cwd=str(repo_root),
        check=False,
    )
    status["textconv"] = textconv_cmd

    # 3. Install staged-blob pre-commit hook
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    hook_snippet = (
        f"{PRE_COMMIT_MARKER}\n"
        f'{cli_runner} guard check --repo-root "$(git rev-parse --show-toplevel)" || exit 1\n'
    )

    if hook_path.exists():
        current = hook_path.read_text(encoding="utf-8")
        if PRE_COMMIT_MARKER not in current:
            sep = "" if current.endswith("\n") else "\n"
            hook_path.write_text(current + sep + "\n" + hook_snippet, encoding="utf-8")
    else:
        hook_path.write_text("#!/usr/bin/env bash\nset -e\n" + hook_snippet, encoding="utf-8")
    os.chmod(hook_path, 0o755)
    status["pre_commit_hook"] = str(hook_path)

    return status
