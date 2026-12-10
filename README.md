# `lockenv`

> **Built for Marc**
>
> *Designed specifically for Marc, for a security-focused mind that knows plaintext keys have no business resting on disk, yet values tools that remove friction and make daily engineering genuinely easier. Built to turn encrypted environments, Git commit hygiene, and clean container secret injection into effortless second nature. It also includes an 8-runtime `.env` parser and formatter so you can audit quoting quirks and generate clean `.env` configurations tailored for different runtimes without silent surprises. Hopefully it earns its keep across his Docker stack, and maybe even finds a home in **Petra**.*
>
> *From Nick & agy*
>
> *(Start with **[QUICKSTART_FOR_MARC.md](QUICKSTART_FOR_MARC.md)** for your birthday note and 60-second setup!)*

---

## Why `lockenv` Exists

Standard `.env` workflows fail security-minded engineers in three ways:
1. **Plaintext Secrets on Disk:** Traditional `.env` files, as well as tools like `git-crypt` (which leaves working-tree files decrypted on disk 24/7) or `dotenvx` (which defaults to storing `.env.keys` alongside `.env` in the repo), leave live credentials exposed to `postinstall` scripts, backups, and workspace scanners.
2. **Accidental Git Commits:** A single `git add .`, `.env.staging`, or forgotten real token inside `.env.example` permanently pollutes Git history.
3. **Silent Cross-Parser Divergence:** Because `.env` has no formal specification, `DB_PASSWORD=Xk9#vR2$mq` silently parses into **three different passwords** across Python (`Xk9#vR2$mq`), Docker Compose (`Xk9#vR2`), and Node (`Xk9`), while `docker run --env-file` keeps literal quote characters and 4 loaders execute `$(...)` as live shell commands.

---

## Core Security & Workflow Guarantees

- **Zero Plaintext on Disk (`X25519` + `HKDF-SHA256` + `AES-256-GCM`):**
  - Private keys live strictly **outside the repository** in `~/.config/lockenv/keys/<project>.key` (`chmod 0600`), or via `LOCKENV_PRIVATE_KEY` in headless CI and container hosts.
  - `.env.lock` is safe to commit directly to Git. Every variable is encrypted under its own 256-bit DEK with **32-byte block padding** (hiding secret lengths) and binds `project_id + environment + key_name + revision` into AEAD Additional Authenticated Data (`AAD`) to prevent ciphertext key-swapping or cross-environment replay.
  - Because `.env.lock` stores recipient public keys, `lockenv set KEY` encrypts via a hidden TTY prompt **without needing a private decryption key** and without ever touching `.bash_history`.
  - `lockenv edit` opens an ephemeral `0600` buffer in `/dev/shm` RAM and zero-wipes it immediately on editor exit.
- **Automated 4-Layer Git Commit Firewall (`lockenv guard`):**
  - Inspects staged Git index blobs (`git show :<path>`), blocking any `.env*` or `.key` file and scanning `.env.example` for accidentally left-behind credentials.
  - Maintains **untracked local keyed `HMAC-SHA256` canaries** inside `.git/lockenv/canaries.json` (`0600`, never pushed to remotes) so `git commit` blocks even a short custom password pasted into application source code, without exposing any password-guessing oracle in committed files.
  - Configures `.gitattributes` + `diff.lockenv.textconv` so `git diff .env.lock` shows clean `rev=1 -> rev=2` key rotations without revealing secret values.
- **8-Runtime `.env` Parser & Multi-Runtime Formatter (`lockenv audit` & `lockenv canonicalize`):**
  - Simultaneously emulates `node-native` (`--env-file`), `node-dotenv`, `dotenv-expand`, `python-dotenv`, `docker-compose`, `docker-env-file`, `godotenv`, and `bash-source` (`--verify-live` cross-checks installed host runtimes), and formats clean `.env` files or streams tailored to your target runtime (`universal`, `docker-env-file`, or `shell-export`).

---

## Installation (macOS & Linux)

Requires Python 3.10+. Run the PEP-668-safe installer (automatically uses `uv tool`, `pipx`, or an isolated `~/.local/share/lockenv/venv` symlinked to `~/.local/bin/lockenv`):

```bash
./install.sh
```

Verify the full cryptographic, parser, and Git-firewall test suite:

```bash
python3 -m unittest discover -s tests -v
```

You can also open **`workbench/lockenv_workbench.html`** directly in any browser (100% offline, zero external dependencies) to explore the 8-parser disagreement matrix, format `.env` output per runtime, test AEAD tamper detection, and simulate the Git canary firewall visually.

---

## Daily CLI & Docker Stack Patterns

### 1. Audit & Format `.env` Files Across Different Runtimes
Inspect how 8 major loaders interpret an existing `.env` file, and generate clean `.env` syntax formatted for a specific runtime:

```bash
lockenv audit .env --verify-live
lockenv canonicalize .env --dialect universal        # Portable across Node, Python, Compose, Go & Bash
lockenv canonicalize .env --dialect docker-env-file  # Literal unquoted format for docker run --env-file
lockenv canonicalize .env --dialect shell-export     # POSIX-escaped export statements
```

### 2. Migrate & Shred an Existing `.env` in One Command
Audits parser divergences, initializes your out-of-repo `X25519` keypair, seals `.env.lock`, generates a sanitized `.env.example`, installs the Git `pre-commit` firewall + readable `git diff` driver, and zero-wipes `.env` off disk:

```bash
lockenv seal .env --shred
```

### 3. Add or Rotate Secrets Without Touching Disk or Shell History
```bash
lockenv set POSTGRES_PASSWORD
```

### 4. Run Local Services (`lockenv run`)
Decrypts `.env.lock` strictly in memory, strips `LOCKENV_PRIVATE_KEY` from the child process environment, and launches your service:

```bash
lockenv run -- python3 -m app
```

### 5. Docker & Docker Compose Integration (Zero `.env` on Host Disk)

- **Docker Compose (passthrough memory injection):** List variable names without values under `environment:` in `compose.yaml` and launch Compose through `lockenv run` so no `.env` file ever sits on the host:
  ```yaml
  # compose.yaml
  services:
    api:
      image: my-service:latest
      environment:
        - POSTGRES_PASSWORD
        - STRIPE_SECRET_KEY
  ```
  ```bash
  lockenv run -- docker compose up -d
  ```

- **`docker run --env-file` via Ephemeral Kernel Pipe:** Streams secrets formatted specifically for Docker's literal line-splitter rules (no surrounding-quote corruption) over `/dev/fd/*`, vanishing the instant the container starts:
  ```bash
  docker run --rm --env-file <(lockenv export --dialect docker-env-file) my-service:latest
  ```

- **Multi-Host / CI Recipient Onboarding:** Authorize a deployment host or CI pipeline with its own `X25519` keypair:
  ```bash
  lockenv recipient keygen --label docker-prod-host
  lockenv recipient add <PUBLIC_KEY> --label docker-prod-host
  ```
