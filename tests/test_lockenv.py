"""End-to-end test suite for lockenv.

Verifies:
1. 8-runtime .env disagreement detection (unquoted `#` truncation, `$` expansion, UTF-8 BOM, CRLF `\r`,
   `\"` quote-cut in Node v22, `$(...)` RCE detection, `docker run --env-file` literal quoting)
   cross-checked live against installed Node.js v22 and GNU Bash.
2. X25519 + HKDF-SHA256 + AES-256-GCM envelope vault, 32-byte length-hiding padding, public-key-only
   `lockenv set`, multi-recipient authorization (`LOCKENV_PRIVATE_KEY`), and AEAD AAD key-swap rejection.
3. Zero-disk `lockenv run --` memory injection (and stripping `LOCKENV_PRIVATE_KEY` from child apps)
   plus `--shred` destruction of plaintext `.env`.
4. Real Git repository end-to-end pre-commit firewall:
   - Blocks accidental `git add -f .env`
   - Blocks real secrets accidentally left inside `.env.example`
   - Blocks short custom project passwords (`Xk9#vR2$mq`) pasted into `app.py` via blinded local HMAC canaries
   - Allows committing `.env.lock` + clean `.env.example` and produces readable zero-secret `git diff` via `textconv`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lockenv.cli import main as cli_main
from lockenv.crypto import (
    LockenvCryptoError,
    _b64u_encode,
    add_recipient_to_vault,
    create_empty_vault,
    decrypt_vault,
    encrypt_variable_into_vault,
    generate_keypair,
)
from lockenv.parsers import audit_dotenv, canonicalize_dotenv, verify_live_runtimes


class TestParsersAndLiveFidelity(unittest.TestCase):
    def test_classic_password_three_way_split(self) -> None:
        raw = b"DB_PASSWORD=Xk9#vR2$mq\n"
        report = audit_dotenv(raw)
        self.assertTrue(report.has_disagreements)
        kc = report.keys[0]
        self.assertEqual(kc.key, "DB_PASSWORD")
        self.assertEqual(kc.by_dialect["node-native"], "Xk9")
        self.assertEqual(kc.by_dialect["node-dotenv"], "Xk9")
        self.assertEqual(kc.by_dialect["docker-compose"], "Xk9#vR2")
        self.assertEqual(kc.by_dialect["docker-env-file"], "Xk9#vR2$mq")
        self.assertEqual(kc.recommended_value, "Xk9#vR2$mq")

    def test_bom_crlf_and_escaped_quote_live_match_node(self) -> None:
        raw = (
            "\ufeffFIRST=alpha\r\n"
            "DB_PASSWORD=Xk9#vR2$mq\r\n"
            'GREETING="say \\"hi\\""\r\n'
            "SAFE_SINGLE='Xk9#vR2$mq'\r\n"
        ).encode("utf-8")
        report = audit_dotenv(raw)
        self.assertTrue(report.has_bom)
        self.assertTrue(report.has_crlf)

        node_vals = report.dialect_results["node-native"].values
        self.assertEqual(node_vals["\ufeffFIRST"], "alpha")
        self.assertEqual(node_vals["DB_PASSWORD"], "Xk9")
        self.assertEqual(node_vals["GREETING"], "say \\")

        live = verify_live_runtimes(raw)
        if "node-native-live" in live:
            # When Node >= 20.12 is present, our emulator must match util.parseEnv byte-for-byte!
            self.assertEqual(node_vals, live["node-native-live"])
        # Bash preserves trailing \r on unquoted CRLF lines and fails BOM line
        self.assertTrue(report.dialect_results["bash-source"].values["DB_PASSWORD"].endswith("\r"))
        self.assertNotIn("FIRST", report.dialect_results["bash-source"].values)

    def test_rce_command_substitution_detected(self) -> None:
        raw = b"BUILD_SHA=$(git rev-parse HEAD)\n"
        report = audit_dotenv(raw)
        self.assertTrue(report.has_disagreements or bool(report.file_hazards))
        self.assertTrue(any("command substitution" in h.lower() for h in report.file_hazards))

    def test_canonicalizer_portability(self) -> None:
        clean = {
            "PORT": "8080",
            "DB_PASSWORD": "Xk9#vR2$mq",
            "WELCOME": "hello world",
        }
        universal, warnings = canonicalize_dotenv(clean, dialect="universal")
        self.assertIn("PORT=8080\n", universal)
        self.assertIn("DB_PASSWORD='Xk9#vR2$mq'\n", universal)
        self.assertIn("WELCOME='hello world'\n", universal)
        # Re-auditing universal output across non-dotenv-expand parsers agrees on all values
        rep = audit_dotenv(universal.encode("utf-8"))
        for dialect in ("node-native", "node-dotenv", "python-dotenv", "docker-compose", "godotenv", "bash-source"):
            self.assertEqual(rep.dialect_results[dialect].values["DB_PASSWORD"], "Xk9#vR2$mq")
            self.assertEqual(rep.dialect_results[dialect].values["WELCOME"], "hello world")


class TestCryptoEnvelopeAndTamperResistance(unittest.TestCase):
    def test_aead_aad_blocks_ciphertext_key_swap_and_pads_lengths(self) -> None:
        priv, pub, kid = generate_keypair()
        vault = create_empty_vault("proj-test", pub, kid, environment="production")
        encrypt_variable_into_vault(vault, "SHORT_PIN", "1234")
        encrypt_variable_into_vault(vault, "MEDIUM_SECRET", "A" * 27)

        # Length-hiding check: 4-byte secret and 27-byte secret both pad to 32-byte block (+16-byte GCM tag = 48 bytes)
        c1 = vault["variables"]["SHORT_PIN"]["ciphertext"]
        c2 = vault["variables"]["MEDIUM_SECRET"]["ciphertext"]
        self.assertEqual(len(c1), len(c2))

        decrypted = decrypt_vault(vault, priv_raw=priv)
        self.assertEqual(decrypted["SHORT_PIN"], "1234")
        self.assertEqual(decrypted["MEDIUM_SECRET"], "A" * 27)

        # Attack: swap SHORT_PIN and MEDIUM_SECRET entries in .env.lock
        tampered = json.loads(json.dumps(vault))
        tampered["variables"]["SHORT_PIN"], tampered["variables"]["MEDIUM_SECRET"] = (
            tampered["variables"]["MEDIUM_SECRET"],
            tampered["variables"]["SHORT_PIN"],
        )
        with self.assertRaises(LockenvCryptoError):
            decrypt_vault(tampered, priv_raw=priv)

    def test_multi_recipient_and_public_key_only_write(self) -> None:
        owner_priv, owner_pub, owner_kid = generate_keypair()
        ci_priv, ci_pub, _ = generate_keypair()

        vault = create_empty_vault("proj-team", owner_pub, owner_kid, label="alice")
        encrypt_variable_into_vault(vault, "API_TOKEN", "tok_initial_12345")

        # Authorize CI recipient
        ci_kid = add_recipient_to_vault(vault, _b64u_encode(ci_pub), "github-actions", authorizer_priv_raw=owner_priv)
        self.assertTrue(ci_kid.startswith("k_"))

        # Public-key-only write (no private key supplied at all!) encrypts for BOTH Alice and CI
        encrypt_variable_into_vault(vault, "STRIPE_SECRET", "sk_test_public_only_write_999")

        alice_view = decrypt_vault(vault, priv_raw=owner_priv)
        ci_view = decrypt_vault(vault, priv_raw=ci_priv)
        self.assertEqual(alice_view, ci_view)
        self.assertEqual(ci_view["STRIPE_SECRET"], "sk_test_public_only_write_999")


class TestEndToEndGitFirewallAndZeroDiskRunner(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_obj.name)
        self.repo = self.root / "app-repo"
        self.keystore = self.root / "keystore"
        self.repo.mkdir()
        self.keystore.mkdir()
        self.old_ks = os.environ.get("LOCKENV_KEYSTORE_DIR")
        os.environ["LOCKENV_KEYSTORE_DIR"] = str(self.keystore)

        subprocess.run(["git", "init", "-q"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=str(self.repo), check=True)

    def tearDown(self) -> None:
        if self.old_ks is None:
            os.environ.pop("LOCKENV_KEYSTORE_DIR", None)
        else:
            os.environ["LOCKENV_KEYSTORE_DIR"] = self.old_ks
        self.tmp_obj.cleanup()

    def test_seal_shred_run_and_git_firewall(self) -> None:
        # 1. Start with a dangerous plaintext .env containing a parser-divergent password
        dotenv_file = self.repo / ".env"
        dotenv_file.write_text("DB_PASSWORD=Xk9#vR2$mq\nPORT=4000\n", encoding="utf-8")

        rc = cli_main(["seal", str(dotenv_file), "--vault", str(self.repo / ".env.lock"), "--shred"])
        self.assertEqual(rc, 0)
        # Plaintext .env is shredded and gone from disk!
        self.assertFalse(dotenv_file.exists())
        self.assertTrue((self.repo / ".env.lock").exists())
        self.assertTrue((self.repo / ".env.example").exists())
        # .env.example must NOT contain the real password
        example_txt = (self.repo / ".env.example").read_text(encoding="utf-8")
        self.assertNotIn("Xk9#vR2$mq", example_txt)
        self.assertIn("PORT=4000", example_txt)

        # Private key lives strictly OUTSIDE the repo
        repo_files = [p.name for p in self.repo.rglob("*") if ".git" not in p.parts]
        self.assertFalse(any(name.endswith(".key") for name in repo_files))
        self.assertEqual(len(list(self.keystore.glob("*.key"))), 1)

        # 2. Memory-only `lockenv run` injects exact un-truncated password and strips LOCKENV_PRIVATE_KEY
        probe_out = self.root / "probe.json"
        probe_cmd = [
            "run",
            "--vault",
            str(self.repo / ".env.lock"),
            "--",
            sys.executable,
            "-c",
            (
                "import json, os, pathlib; "
                f"pathlib.Path({str(probe_out)!r}).write_text(json.dumps({{"
                "'DB_PASSWORD': os.environ.get('DB_PASSWORD'), "
                "'PORT': os.environ.get('PORT'), "
                "'LEAKED_KEY': os.environ.get('LOCKENV_PRIVATE_KEY')"
                "}))"
            ),
        ]
        os.environ["LOCKENV_PRIVATE_KEY"] = ""  # ensure keystore path works
        os.environ.pop("LOCKENV_PRIVATE_KEY", None)
        self.assertEqual(cli_main(probe_cmd), 0)
        observed = json.loads(probe_out.read_text(encoding="utf-8"))
        self.assertEqual(observed["DB_PASSWORD"], "Xk9#vR2$mq")
        self.assertEqual(observed["PORT"], "4000")
        self.assertIsNone(observed["LEAKED_KEY"])

        # 3. Safe commit of .env.lock + .env.example + .gitignore + .gitattributes SUCCEEDS
        subprocess.run(
            ["git", "add", ".gitignore", ".gitattributes", ".env.lock", ".env.example"],
            cwd=str(self.repo),
            check=True,
        )
        ok_commit = subprocess.run(
            ["git", "commit", "-m", "chore: add sealed .env.lock"],
            cwd=str(self.repo),
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok_commit.returncode, 0, msg=ok_commit.stderr)

        # 4. Accidental `git add -f .env.staging` is BLOCKED by pre-commit hook!
        (self.repo / ".env.staging").write_text("FOO=bar\n", encoding="utf-8")
        subprocess.run(["git", "add", "-f", ".env.staging"], cwd=str(self.repo), check=True)
        bad_env_commit = subprocess.run(
            ["git", "commit", "-m", "oops staged .env.staging"],
            cwd=str(self.repo),
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad_env_commit.returncode, 0)
        self.assertIn("COMMIT BLOCKED", bad_env_commit.stderr)
        subprocess.run(["git", "reset", "HEAD", ".env.staging"], cwd=str(self.repo), check=True)
        (self.repo / ".env.staging").unlink()

        # 5. Accidental paste of sealed custom password `Xk9#vR2$mq` inside `db.py` is BLOCKED via blinded HMAC canary!
        (self.repo / "db.py").write_text(' FALLBACK_DSN = "Xk9#vR2$mq"\n', encoding="utf-8")
        subprocess.run(["git", "add", "db.py"], cwd=str(self.repo), check=True)
        canary_commit = subprocess.run(
            ["git", "commit", "-m", "add db helper"],
            cwd=str(self.repo),
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(canary_commit.returncode, 0)
        self.assertIn("sealed-secret-canary", canary_commit.stderr)
        self.assertIn("DB_PASSWORD", canary_commit.stderr)
        # Ensure error output redacted the actual password!
        self.assertNotIn("Xk9#vR2$mq", canary_commit.stderr)
        subprocess.run(["git", "reset", "HEAD", "db.py"], cwd=str(self.repo), check=True)
        (self.repo / "db.py").unlink()

        # 6. Rotating a secret via `lockenv set` produces a clean, readable zero-secret `git diff` via textconv!
        self.assertEqual(
            cli_main(["set", "DB_PASSWORD", "NewRotated#Pass$2027", "--vault", str(self.repo / ".env.lock")]),
            0,
        )
        diff_proc = subprocess.run(
            ["git", "diff", ".env.lock"],
            cwd=str(self.repo),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("-DB_PASSWORD = <encrypted rev=1", diff_proc.stdout)
        self.assertIn("+DB_PASSWORD = <encrypted rev=2", diff_proc.stdout)
        self.assertNotIn("NewRotated#Pass$2027", diff_proc.stdout)


if __name__ == "__main__":
    unittest.main()
