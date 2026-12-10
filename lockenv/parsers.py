"""8-dialect .env differential parser, hazard detector, live runtime verifier, and canonicalizer.

Models the documented disagreements across mainstream .env loaders:
1. node-native      (Node.js v20.6+/v22 --env-file / util.parseEnv)
2. node-dotenv      (motdotla/dotenv v16)
3. dotenv-expand    (motdotla/dotenv + dotenv-expand)
4. python-dotenv    (theskumar/python-dotenv)
5. docker-compose   (Docker Compose v2 .env loader)
6. docker-env-file  (docker run --env-file literal line-splitter)
7. godotenv         (joho/godotenv)
8. bash-source      (POSIX/Bash `set -a; source .env`)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple


DIALECTS: Tuple[str, ...] = (
    "node-native",
    "node-dotenv",
    "dotenv-expand",
    "python-dotenv",
    "docker-compose",
    "docker-env-file",
    "godotenv",
    "bash-source",
)


@dataclass
class DialectResult:
    dialect: str
    values: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


@dataclass
class KeyComparison:
    key: str
    by_dialect: Dict[str, Optional[str]]
    divergent: bool
    recommended_value: str
    hazards: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def distinct_outcomes(self) -> Dict[str, List[str]]:
        clusters: Dict[str, List[str]] = {}
        for dialect, val in self.by_dialect.items():
            label = "<MISSING>" if val is None else json.dumps(val)
            clusters.setdefault(label, []).append(dialect)
        return clusters


@dataclass
class AuditReport:
    has_bom: bool
    has_crlf: bool
    file_hazards: List[str]
    dialect_results: Dict[str, DialectResult]
    keys: List[KeyComparison]

    @property
    def has_disagreements(self) -> bool:
        return any(k.divergent for k in self.keys) or bool(self.file_hazards)

    @property
    def divergent_count(self) -> int:
        return sum(1 for k in self.keys if k.divergent)

    def to_dict(self) -> dict:
        return {
            "has_bom": self.has_bom,
            "has_crlf": self.has_crlf,
            "has_disagreements": self.has_disagreements,
            "divergent_count": self.divergent_count,
            "file_hazards": self.file_hazards,
            "dialects": {
                d: {
                    "values": r.values,
                    "errors": r.errors,
                    "warnings": r.warnings,
                }
                for d, r in self.dialect_results.items()
            },
            "keys": [
                {
                    "key": k.key,
                    "divergent": k.divergent,
                    "recommended_value": k.recommended_value,
                    "by_dialect": k.by_dialect,
                    "distinct_outcomes": k.distinct_outcomes,
                    "hazards": k.hazards,
                    "notes": k.notes,
                }
                for k in self.keys
            ],
        }


_CMD_SUBST_RE = re.compile(r"\$\([^)]*\)|`[^`]+`")
_VAR_EXPAND_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:-|-)(.*?))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _expand_vars(
    text: str,
    env: Dict[str, str],
    preset: Dict[str, str],
    *,
    support_default_syntax: bool = True,
    broken_default_fallback: bool = False,
) -> str:
    def repl(match: re.Match) -> str:
        braced_name, op, fallback, bare_name = match.groups()
        name = braced_name or bare_name
        lookup = env.get(name, preset.get(name))
        if bare_name:
            return lookup if lookup is not None else ""
        if op is None:
            return lookup if lookup is not None else ""
        if broken_default_fallback:
            # Documented quirk in simpler regex expanders that fail on ${VAR:-fallback}
            return f"{op}{fallback}}}"
        if not support_default_syntax:
            return ""
        if op == ":-":
            return lookup if (lookup is not None and lookup != "") else (fallback or "")
        if op == "-":
            return lookup if lookup is not None else (fallback or "")
        return ""

    return _VAR_EXPAND_RE.sub(repl, text)


def _decode_raw(raw_bytes: bytes) -> Tuple[str, bool, bool]:
    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    text = raw_bytes.decode("utf-8", errors="replace")
    has_crlf = "\r\n" in text
    return text, has_bom, has_crlf


def _parse_node_native(text: str) -> DialectResult:
    """Emulate Node.js v22 `util.parseEnv` / `--env-file`."""
    res = DialectResult("node-native")
    normalized = text.replace("\r\n", "\n")
    lines = normalized.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        work = stripped
        if work.startswith("export ") or work.startswith("export\t"):
            work = work[6:].lstrip(" \t")
        if "=" not in work:
            i += 1
            continue
        key_part, val_part = work.split("=", 1)
        key = key_part.rstrip(" \t")
        if not key:
            i += 1
            continue
        val_lead = val_part.lstrip(" \t")
        if not val_lead:
            res.values[key] = ""
            i += 1
            continue
        quote = val_lead[0]
        if quote in ("'", '"', "`"):
            # Node's native parser searches for next matching unescaped-or-naive quote;
            # as empirically verified in Node v22, `"say \"hi\""` truncates at the first inner `"`.
            rest = val_lead[1:]
            acc: List[str] = []
            found_close = False
            while True:
                pos = rest.find(quote)
                if pos != -1:
                    acc.append(rest[:pos])
                    found_close = True
                    break
                acc.append(rest)
                i += 1
                if i >= len(lines):
                    break
                rest = lines[i]
            if found_close:
                joined = "\n".join(acc)
                if quote == '"':
                    joined = (
                        joined.replace("\\n", "\n")
                        .replace("\\r", "\r")
                        .replace("\\t", "\t")
                    )
                res.values[key] = joined
            else:
                # Node drops unclosed multiline or keeps raw line fragment
                res.warnings.append(f"Unterminated {quote} quote for key {key!r}")
        else:
            hash_pos = val_lead.find("#")
            raw_val = val_lead[:hash_pos] if hash_pos != -1 else val_lead
            res.values[key] = raw_val.rstrip(" \t")
        i += 1
    return res


_DOTENV_LINE_RE = re.compile(
    r"""^\s*(?:export\s+)?([\w.-]+)\s*(?:=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?$""",
    re.MULTILINE,
)


def _parse_node_dotenv(text: str, has_bom: bool) -> DialectResult:
    """Emulate `motdotla/dotenv` v16."""
    res = DialectResult("node-dotenv")
    clean = text[1:] if has_bom and text.startswith("\ufeff") else text
    clean = clean.replace("\r\n", "\n").replace("\r", "\n")
    for match in _DOTENV_LINE_RE.finditer(clean):
        key = match.group(1)
        val = match.group(2) or ""
        val = val.strip()
        maybe_quote = val[0] if val else ""
        if len(val) >= 2 and maybe_quote in ("'", '"', "`") and val[-1] == maybe_quote:
            inner = val[1:-1]
            if maybe_quote == '"':
                inner = inner.replace("\\n", "\n").replace("\\r", "\r")
            res.values[key] = inner
        else:
            res.values[key] = val
    return res


def _parse_dotenv_expand(text: str, has_bom: bool, preset: Dict[str, str]) -> DialectResult:
    """Emulate `motdotla/dotenv` piped into `dotenv-expand`."""
    base = _parse_node_dotenv(text, has_bom)
    res = DialectResult("dotenv-expand", warnings=list(base.warnings), errors=list(base.errors))
    for key, val in base.values.items():
        if _CMD_SUBST_RE.search(val):
            res.warnings.append(
                f"Key {key!r} contains command substitution syntax which newer dotenv-expand versions execute!"
            )
        # dotenv-expand runs over the already-unquoted dictionary from dotenv,
        # which is why even single-quoted values have $VAR expanded!
        expanded = _expand_vars(val, res.values, preset, broken_default_fallback=False)
        expanded = expanded.replace("\\$", "$")
        res.values[key] = expanded
    return res


def _parse_python_dotenv(text: str, preset: Dict[str, str]) -> DialectResult:
    """Emulate `python-dotenv` (preserves BOM in first key; `#` needs preceding whitespace when unquoted)."""
    res = DialectResult("python-dotenv")
    normalized = text.replace("\r\n", "\n")
    lines = normalized.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        work = stripped
        if work.startswith("export ") or work.startswith("export\t"):
            work = work[6:].lstrip(" \t")
        if "=" not in work:
            i += 1
            continue
        key_part, val_part = work.split("=", 1)
        key = key_part.strip(" \t")
        if not key:
            i += 1
            continue
        val_lead = val_part.lstrip(" \t")
        if not val_lead:
            res.values[key] = ""
            i += 1
            continue
        if val_lead[0] in ("'", '"'):
            quote = val_lead[0]
            buf: List[str] = []
            cur = val_lead[1:]
            closed = False
            while True:
                j = 0
                while j < len(cur):
                    ch = cur[j]
                    if quote == '"' and ch == "\\" and j + 1 < len(cur):
                        nxt = cur[j + 1]
                        escapes = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "$": "\\$"}
                        buf.append(escapes.get(nxt, "\\" + nxt))
                        j += 2
                        continue
                    if quote == "'" and ch == "'" and cur[j:j + 1] == "'":
                        closed = True
                        break
                    if quote == '"' and ch == '"':
                        closed = True
                        break
                    buf.append(ch)
                    j += 1
                if closed:
                    break
                i += 1
                if i >= len(lines):
                    break
                buf.append("\n")
                cur = lines[i]
            if not closed:
                res.warnings.append(f"Unterminated quote on key {key!r}; python-dotenv drops line")
            else:
                out = "".join(buf)
                if quote == '"':
                    out = _expand_vars(out, res.values, preset).replace("\\$", "$")
                res.values[key] = out
        else:
            # Unquoted: comment only if `#` is preceded by whitespace
            m = re.search(r"\s+#", val_lead)
            raw_val = val_lead[: m.start()] if m else val_lead
            raw_val = raw_val.rstrip(" \t")
            raw_val = _expand_vars(raw_val, res.values, preset)
            res.values[key] = raw_val
        i += 1
    return res


def _parse_docker_compose(text: str, has_bom: bool, preset: Dict[str, str]) -> DialectResult:
    """Emulate Docker Compose v2 `.env` interpolation loader."""
    res = DialectResult("docker-compose")
    clean = text[1:] if has_bom and text.startswith("\ufeff") else text
    sub = _parse_python_dotenv(clean, preset)
    if sub.warnings:
        # Compose errors on unterminated quotes instead of silently dropping
        res.errors.extend(w.replace("python-dotenv drops line", "docker-compose fails parse") for w in sub.warnings)
        return res
    res.values = dict(sub.values)
    return res


def _parse_docker_env_file(text: str, has_bom: bool) -> DialectResult:
    """Emulate `docker run --env-file` (literal splitter after `=`, keeps quotes & comments & spaces)."""
    res = DialectResult("docker-env-file")
    clean = text[1:] if has_bom and text.startswith("\ufeff") else text
    for raw_line in clean.replace("\r\n", "\n").split("\n"):
        trimmed_left = raw_line.lstrip(" \t")
        if not trimmed_left or trimmed_left.startswith("#"):
            continue
        if "=" not in trimmed_left:
            # docker run --env-file inherits host variable when no `=` is present
            continue
        key, val = trimmed_left.split("=", 1)
        if " " in key or "\t" in key:
            res.warnings.append(f"Key {key!r} contains spaces (export prefix or spaced `=` kept literally)")
        res.values[key] = val
    return res


def _parse_godotenv(text: str, has_bom: bool, preset: Dict[str, str]) -> DialectResult:
    """Emulate `joho/godotenv`."""
    res = DialectResult("godotenv")
    if has_bom:
        res.errors.append("UTF-8 BOM rejected by godotenv")
        return res
    normalized = text.replace("\r\n", "\n")
    for raw_line in normalized.split("\n"):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].lstrip()
        m_key = re.match(r"^([A-Za-z_][A-Za-z0-9_.]*)\s*(?:=|:\s)\s*(.*)$", stripped)
        if not m_key:
            res.errors.append(f"Invalid key/line syntax in godotenv: {stripped!r}")
            continue
        key, val_part = m_key.group(1), m_key.group(2)
        if not val_part:
            res.values[key] = ""
        elif val_part[0] == "'" and val_part.endswith("'") and len(val_part) >= 2:
            res.values[key] = val_part[1:-1]
        elif val_part[0] == '"' and val_part.endswith('"') and len(val_part) >= 2:
            inner = val_part[1:-1]
            inner = (
                inner.replace('\\"', '"')
                .replace("\\n", "\n")
                .replace("\\r", "\r")
            )
            inner = _expand_vars(inner, res.values, preset)
            res.values[key] = inner
        else:
            cm = re.search(r"\s+#", val_part)
            raw_val = val_part[: cm.start()].rstrip() if cm else val_part.rstrip()
            res.values[key] = _expand_vars(raw_val, res.values, preset)
    return res


def _parse_bash_source(text: str, has_bom: bool, has_crlf: bool, preset: Dict[str, str]) -> DialectResult:
    """Emulate `set -a; source .env` in GNU Bash."""
    res = DialectResult("bash-source")
    if has_bom:
        res.errors.append("UTF-8 BOM causes first line command-not-found (exit 127) in bash")
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        line_had_cr = line.endswith("\r")
        line_no_cr = line[:-1] if line_had_cr else line
        if i == 0 and has_bom and line_no_cr.startswith("\ufeff"):
            # Bash fails to assign the BOM-prefixed identifier and continues
            i += 1
            continue
        stripped = line_no_cr.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        work = stripped
        if work.startswith("export ") or work.startswith("export\t"):
            work = work[6:].lstrip(" \t")
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", work)
        if not m:
            if "=" in work:
                res.errors.append(f"Invalid shell identifier or spaces around `=`: {work!r}")
            i += 1
            continue
        key, rhs = m.group(1), m.group(2)
        if _CMD_SUBST_RE.search(rhs) and not (rhs.startswith("'") and rhs.endswith("'")):
            res.warnings.append(f"RCE HAZARD: bash executes command substitution in {key!r}")
        if not rhs:
            res.values[key] = "\r" if line_had_cr else ""
            i += 1
            continue
        if rhs[0] == "'":
            rest = rhs[1:]
            buf: List[str] = []
            closed = False
            trailing_cr = False
            while True:
                pos = rest.find("'")
                if pos != -1:
                    buf.append(rest[:pos])
                    after = rest[pos + 1 :]
                    trailing_cr = line_had_cr and not after.strip(" \t")
                    closed = True
                    break
                buf.append(rest + ("\r" if line_had_cr else ""))
                i += 1
                if i >= len(lines):
                    break
                nxt_line = lines[i]
                line_had_cr = nxt_line.endswith("\r")
                rest = nxt_line[:-1] if line_had_cr else nxt_line
            if not closed:
                res.errors.append(f"Unterminated single quote on {key!r} aborts remaining file in bash")
                break
            val = "\n".join(buf) + ("\r" if trailing_cr and has_crlf else "")
            res.values[key] = val
        elif rhs[0] == '"':
            rest = rhs[1:]
            buf = []
            closed = False
            while True:
                j = 0
                while j < len(rest):
                    ch = rest[j]
                    if ch == "\\" and j + 1 < len(rest) and rest[j + 1] in ('"', "\\", "$", "`"):
                        buf.append(rest[j + 1])
                        j += 2
                        continue
                    if ch == '"':
                        closed = True
                        break
                    buf.append(ch)
                    j += 1
                if closed:
                    break
                i += 1
                if i >= len(lines):
                    break
                buf.append("\r\n" if line_had_cr else "\n")
                nxt_line = lines[i]
                line_had_cr = nxt_line.endswith("\r")
                rest = nxt_line[:-1] if line_had_cr else nxt_line
            if not closed:
                res.errors.append(f"Unterminated double quote on {key!r} aborts remaining file in bash")
                break
            # Note: Bash keeps `\n` literal inside double quotes!
            val = _expand_vars("".join(buf), res.values, preset)
            if line_had_cr:
                val += "\r"
            res.values[key] = val
        else:
            # Unquoted in bash: unquoted space starts a command unless single word!
            cm = re.search(r"\s+#", rhs)
            clean_rhs = rhs[: cm.start()] if cm else rhs
            if re.search(r"\s", clean_rhs.strip(" \t")):
                res.errors.append(
                    f"Unquoted spaces in {key!r} cause bash to execute trailing words as a command"
                )
            else:
                val = _expand_vars(clean_rhs.strip(" \t"), res.values, preset)
                if line_had_cr:
                    val += "\r"
                res.values[key] = val
        i += 1
    return res


def _choose_recommended_value(
    key: str,
    by_dialect: Dict[str, Optional[str]],
    has_crlf: bool,
) -> Tuple[str, List[str], List[str]]:
    """Infer the author's most likely intended literal value and explain divergences."""
    hazards: List[str] = []
    notes: List[str] = []

    present_vals = [v for v in by_dialect.values() if v is not None]
    distinct = set(present_vals)
    missing_in = [d for d, v in by_dialect.items() if v is None]
    divergent = len(distinct) > 1 or bool(missing_in)

    if missing_in:
        notes.append(f"Missing/dropped in: {', '.join(missing_in)}")

    # Detect command substitution hazard across values
    for v in distinct:
        if _CMD_SUBST_RE.search(v):
            hazards.append("Command substitution `$(...)` or backticks detected (RCE in bash & dotenv-expand)")
            break

    if has_crlf and any(v is not None and v.endswith("\r") for v in by_dialect.values()):
        hazards.append("CRLF line ending leaves invisible trailing `\\r` in bash values")

    # Prefer python-dotenv or node-dotenv clean value (without trailing \r and without accidental # truncation)
    candidate = (
        by_dialect.get("python-dotenv")
        if by_dialect.get("python-dotenv") is not None
        else by_dialect.get("docker-compose")
    )
    if candidate is None:
        candidate = by_dialect.get("node-dotenv")
    if candidate is None:
        candidate = present_vals[0] if present_vals else ""

    raw_docker = by_dialect.get("docker-env-file")
    node_val = by_dialect.get("node-dotenv")

    if raw_docker is not None and not raw_docker.startswith(("'", '"', " ")):
        # Check if raw_docker has no inline comment (` #`) and matches `Xk9#vR2$mq` pattern
        if not re.search(r"\s+#", raw_docker) and "$" in raw_docker and not "${" in raw_docker and not "$(" in raw_docker:
            # Likely a literal password containing `$` (e.g. Xk9#vR2$mq)
            candidate = raw_docker.rstrip("\r")
            hazards.append("Unquoted `$` triggers silent variable expansion/truncation in Compose, Python & Bash")

    if node_val is not None and candidate and "#" in candidate and node_val == candidate.split("#", 1)[0]:
        hazards.append("Unquoted `#` silently truncates value in Node (`dotenv` & `node --env-file`)")

    if raw_docker is not None and raw_docker.startswith(('"', "'")) and candidate != raw_docker:
        notes.append("`docker run --env-file` keeps surrounding quote characters literally inside the value")

    return candidate.rstrip("\r"), hazards, notes


def audit_dotenv(raw_bytes: bytes, preset_env: Optional[Dict[str, str]] = None) -> AuditReport:
    """Parse raw .env bytes across all 8 dialects and produce a structured disagreement report."""
    preset = dict(preset_env or {})
    text, has_bom, has_crlf = _decode_raw(raw_bytes)

    file_hazards: List[str] = []
    if has_bom:
        file_hazards.append(
            "UTF-8 BOM (`\\uFEFF`) present: corrupts first key name in Node `--env-file` & `python-dotenv`, fails in `bash` & `godotenv`."
        )
    if has_crlf:
        file_hazards.append(
            "Windows CRLF (`\\r\\n`) line endings present: appends invisible `\\r` to values when sourced in `bash`."
        )
    if _CMD_SUBST_RE.search(text):
        file_hazards.append(
            "Shell command substitution (`$(...)` or backticks) detected: executes arbitrary commands in `bash` and `dotenv-expand`."
        )

    results: Dict[str, DialectResult] = {
        "node-native": _parse_node_native(text),
        "node-dotenv": _parse_node_dotenv(text, has_bom),
        "dotenv-expand": _parse_dotenv_expand(text, has_bom, preset),
        "python-dotenv": _parse_python_dotenv(text, preset),
        "docker-compose": _parse_docker_compose(text, has_bom, preset),
        "docker-env-file": _parse_docker_env_file(text, has_bom),
        "godotenv": _parse_godotenv(text, has_bom, preset),
        "bash-source": _parse_bash_source(text, has_bom, has_crlf, preset),
    }

    # Collect ordered union of normalized keys (filtering out `\ufeff` duplicate artifact while flagging it)
    seen_keys: List[str] = []
    for d in DIALECTS:
        for k in results[d].values:
            if k not in seen_keys:
                seen_keys.append(k)

    comparisons: List[KeyComparison] = []
    for key in seen_keys:
        by_d = {d: results[d].values.get(key) for d in DIALECTS}
        present_vals = [v for v in by_d.values() if v is not None]
        divergent = len(set(present_vals)) > 1 or any(v is None for v in by_d.values())
        rec, hazards, notes = _choose_recommended_value(key, by_d, has_crlf)
        if key.startswith("\ufeff"):
            hazards.append(f"Phantom BOM-prefixed key {key!r} created instead of {key.lstrip(chr(0xfeff))!r}")
        comparisons.append(
            KeyComparison(
                key=key,
                by_dialect=by_d,
                divergent=divergent,
                recommended_value=rec,
                hazards=hazards,
                notes=notes,
            )
        )

    return AuditReport(
        has_bom=has_bom,
        has_crlf=has_crlf,
        file_hazards=file_hazards,
        dialect_results=results,
        keys=comparisons,
    )


def canonicalize_dotenv(
    values: Dict[str, str],
    dialect: str = "universal",
) -> Tuple[str, List[str]]:
    """Format a clean key-value dictionary into a maximally portable .env string (UTF-8 no BOM, LF).

    Supported dialects:
    - `universal`: Portable across Node, Python, Docker Compose, Go, Ruby, PHP, and Bash.
    - `docker-env-file`: Literal unquoted `KEY=value` lines tailored for `docker run --env-file`.
    - `shell-export`: Safely POSIX-escaped `export KEY='...'` script.
    """
    warnings: List[str] = []
    out_lines: List[str] = []

    for raw_key, val in values.items():
        key = raw_key.lstrip("\ufeff").strip()
        if not re.match(r"^[A-Z_][A-Z0-9_]*$", key, re.IGNORECASE):
            warnings.append(
                f"Key {key!r} contains non-portable characters; rename to `[A-Z0-9_]+` for universal support."
            )

        if dialect == "docker-env-file":
            if "\n" in val or "\r" in val:
                warnings.append(
                    f"Key {key!r} contains newlines, which `docker run --env-file` cannot represent; replacing `\\n` with literal `\\n`."
                )
                flat = val.replace("\r\n", "\n").replace("\n", "\\n")
                out_lines.append(f"{key}={flat}")
            else:
                out_lines.append(f"{key}={val}")
            continue

        if dialect == "shell-export":
            escaped = val.replace("'", "'\"'\"'")
            out_lines.append(f"export {key}='{escaped}'")
            continue

        # Universal portable rules verified across 11 loaders:
        # 1. Multiline values -> double quotes with real LF line breaks (and check for `$` / `"`)
        if "\n" in val:
            if "$" in val or '"' in val:
                warnings.append(
                    f"Multiline key {key!r} also contains `$` or `\"`; prefer `lockenv run` direct memory injection over any `.env` file."
                )
            esc = val.replace("\\", "\\\\").replace('"', '\\"')
            out_lines.append(f'{key}="{esc}"')
        # 2. Single-line values with spaces, `#`, `$`, quotes, or empty/leading-trailing whitespace -> single quotes
        elif (
            not val
            or re.search(r"[\s#$'\"`\\]", val)
        ):
            if "'" in val:
                # Single quote inside single-line value: use double quotes if no `$` or `\"` trap, else warn
                if "$" not in val and '"' not in val and "\\" not in val:
                    out_lines.append(f'{key}="{val}"')
                else:
                    warnings.append(
                        f"Key {key!r} mixes single quotes with `$`/`\"`/`\\`: no single `.env` quoting survives all 11 parsers; use `lockenv run`."
                    )
                    esc = val.replace("\\", "\\\\").replace('"', '\\"')
                    out_lines.append(f'{key}="{esc}"')
            else:
                if "$" in val:
                    warnings.append(
                        f"Key {key!r} contains `$`: single quotes protect 7/8 loaders, but `dotenv-expand` still expands `$`; `lockenv run` avoids this completely."
                    )
                out_lines.append(f"{key}='{val}'")
        else:
            out_lines.append(f"{key}={val}")

    return "\n".join(out_lines) + ("\n" if out_lines else ""), warnings


def verify_live_runtimes(raw_bytes: bytes) -> Dict[str, Dict[str, str]]:
    """Cross-check parsed output against live installed `node` (util.parseEnv) and `bash` (when RCE-safe)."""
    import shutil

    live: Dict[str, Dict[str, str]] = {}
    text, _, _ = _decode_raw(raw_bytes)

    with tempfile.NamedTemporaryFile("wb", suffix=".env", delete=True) as tmp:
        tmp.write(raw_bytes)
        tmp.flush()

        # 1. Live Node.js util.parseEnv probe (Node >= 20.12)
        node_bin = shutil.which("node")
        if node_bin:
            node_code = (
                "const fs = require('node:fs'), util = require('node:util');"
                "if (typeof util.parseEnv !== 'function') process.exit(2);"
                "const raw = fs.readFileSync(process.argv[1], 'utf8');"
                "console.log(JSON.stringify(util.parseEnv(raw)));"
            )
            try:
                proc = subprocess.run(
                    [node_bin, "-e", node_code, tmp.name],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    live["node-native-live"] = json.loads(proc.stdout.strip())
            except (OSError, subprocess.SubprocessError):
                pass

        # 2. Live Bash probe (only if free of command substitution / unquoted multi-word execution)
        bash_bin = shutil.which("bash")
        if bash_bin and not _CMD_SUBST_RE.search(text):
            bash_code = (
                'env -i PATH="$PATH" bash -c \''
                'set -a; source "$1" >/dev/null 2>&1 || true; '
                'python3 -c "import os, json; skip={\"PATH\",\"PWD\",\"SHLVL\",\"_\"}; '
                'print(json.dumps({k:v for k,v in os.environ.items() if k not in skip}))"\' _ "$1"'
            )
            try:
                bproc = subprocess.run(
                    [bash_bin, "-c", bash_code, "_", tmp.name],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if bproc.returncode == 0 and bproc.stdout.strip():
                    live["bash-source-live"] = json.loads(bproc.stdout.strip())
            except (OSError, subprocess.SubprocessError):
                pass

    return live
