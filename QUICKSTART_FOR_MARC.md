# Quick Start for Marc

## Happy Birthday, Marc!

Happy Birthday! Instead of something off the shelf, this package was built from scratch specifically for you, tailored for a security-focused mind that knows plaintext keys have no business sitting on disk, yet appreciates tools that get out of the way and make daily engineering genuinely easier.

Alongside zero-disk encrypted secrets and a Git commit firewall, it includes a multi-runtime `.env` parser that spots silent quoting discrepancies and formats clean `.env` configurations for different runtimes (`Node`, `Python`, `Go`, `Bash`, `Docker Compose`, and `docker run --env-file`). With any luck, `lockenv` will earn a permanent spot in your Docker stack, and maybe even inside **Petra**.

Have an awesome birthday and year ahead!

*From Nick & agy*

---

## What’s Inside Your Package

- **`lockenv/`**: Zero-plaintext encrypted environment CLI (`X25519` + `HKDF-SHA256` + `AES-256-GCM` with 32-byte length padding and key-bound AEAD `AAD`), 8-runtime `.env` parser and dialect formatter, and 4-layer Git `pre-commit` canary firewall.
- **`workbench/lockenv_workbench.html`**: Standalone, 100% offline visual workbench (double-click to open in any browser; no server or internet required).
- **`install.sh`**: Turnkey macOS and Linux installer (`uv`, `pipx`, or isolated virtualenv with no system-Python PEP 668 conflicts).
- **`tests/test_lockenv.py`**: End-to-end cryptographic, parser, and real Git `pre-commit` test suite.

---

## 1. Explore Visually First (Zero Install)

Double-click **`workbench/lockenv_workbench.html`** to open it in your browser:
1. **8-Runtime `.env` Disagreement Matrix & Formatter:** Paste any `.env` file to see where `Node`, `Python`, `Docker Compose`, `docker run --env-file`, `Go`, and `Bash` silently disagree (for example, `DB_PASSWORD=Xk9#vR2$mq` splitting three ways) or trigger `$(...)` shell execution, and generate clean `.env` output tailored for each runtime.
2. **Zero-Plaintext Vault & AEAD Tamper Lab:** Watch per-key `AES-256-GCM` `AAD` binding block ciphertext key-swap attacks live, and preview readable zero-secret `git diff` output.
3. **Git Pre-Commit Canary Firewall:** Simulate staging a custom password inside application source code and watch local untracked `HMAC-SHA256` canaries block the commit without leaking any hash oracle to Git.

---

## 2. Install the `lockenv` CLI (60 Seconds)

Requires Python 3.10+ on macOS or Linux:

```bash
./install.sh
```

Run the full test suite to verify everything on your machine:

```bash
python3 -m unittest discover -s tests -v
```

---

## 3. Daily Workflow ( & Docker / Petra Stack Integration )

### Audit & Format `.env` Files for Different Runtimes
Check an existing `.env` across all 8 runtime parsers and emit clean, properly quoted `.env` syntax for your target runtime:

```bash
lockenv audit .env --verify-live
lockenv canonicalize .env --dialect universal        # Portable across Node, Python, Compose, Go & Bash
lockenv canonicalize .env --dialect docker-env-file  # Literal unquoted format for docker run --env-file
lockenv canonicalize .env --dialect shell-export     # POSIX-escaped shell exports
```

### Seal & Shred an Existing `.env` in One Command
Audits cross-parser disagreements, generates your out-of-repo `X25519` keypair in `~/.config/lockenv/keys/` (`0600`), writes encrypted `.env.lock` + sanitized `.env.example`, installs the Git `pre-commit` firewall and readable `git diff` driver, and zero-wipes `.env` off disk:

```bash
lockenv seal .env --shred
```

### Add or Rotate Secrets (Public-Key Envelope, Hidden Prompt)
Prompts without echoing so credentials never touch disk or `.bash_history`:

```bash
lockenv set POSTGRES_PASSWORD
```

### Edit Secrets Purely in RAM (`/dev/shm`)
Opens an ephemeral `0600` buffer in RAM, re-encrypts only modified keys on close, and zero-wipes the buffer:

```bash
lockenv edit
```

### Run Local Apps or Docker Compose (Zero `.env` on Host Disk)
`lockenv run` decrypts strictly in memory and strips `LOCKENV_PRIVATE_KEY` before spawning the child process. In `compose.yaml`, list variable names with no values so Docker Compose inherits them directly from `lockenv`'s memory:

```yaml
# compose.yaml
services:
  app:
    image: petra-service:latest
    environment:
      - POSTGRES_PASSWORD
      - API_SIGNING_KEY
```

```bash
lockenv run -- docker compose up -d
```

### Stream to `docker run --env-file` Over an Ephemeral Kernel Pipe
Formats output specifically for Docker's literal `--env-file` line-splitter (avoiding Docker's surrounding-quote trap) over `/dev/fd/*`, vanishing the instant the container starts:

```bash
docker run --rm --env-file <(lockenv export --dialect docker-env-file) petra-service:latest
```
