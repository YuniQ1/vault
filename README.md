# Linkee Vault

**Zero-knowledge secret vault built for AI coding agents — agents can *use* credentials via MCP/CLI without ever *reading* the plaintext.**

[简体中文](README.zh-CN.md) · [Security Policy](SECURITY.md) · [Releases](https://github.com/YuniQ1/vault/releases) · [Live Hosted Portal](https://linkee.top/vault/) · [Security Center](https://linkee.top/vault/security)

---

## Why Linkee Vault?

When using AI coding agents (Claude Code, Cursor, Windsurf, Codex, pi, etc.), developers constantly face a dilemma:
- Paste API keys into `.env` or chat → **secrets leak into LLM context, telemetry, or git history**.
- Run commands manually every time → **AI workflows break constantly**.

**Linkee Vault (`lkv`)** separates *credential possession* from *credential execution*:

```text
[ Your Device ]  Master Password -> Argon2id -> AES-256-GCM local vault (works 100% offline)
       │
       ├──▶ [ AI Agent (MCP / CLI) ]  Names-only metadata + `vault_exec` child-process env injection
       │                              (No reveal/copy/export tools; stdout/stderr redacted; audited)
       │
       └──▶ [ Optional Cloud Sync ]   Zero-knowledge ciphertext sync + remote device revoke + audit logs
```

### Key Features

- **60-Second Guided Onboarding (`lkv init`)**: Interactive wizard walks through offline setup, OS keychain unlock, and auto-detects installed AI coding tools (Claude Code, Cursor, Windsurf, Codex, pi) in one go.
- **One-Command `.env` Migration (`lkv import-env`)**: Import an entire `.env` file into a multi-secret credential group without ever printing a secret, and optionally generate a clean `.env.example`.
- **Native MCP Server (`lkv mcp`)**: Built-in stdio JSON-RPC 2.0 MCP server with strictly scoped tools (`vault_list`, `vault_status`, `vault_exec`, `vault_generate`, `vault_request`)—**zero plaintext read/copy/export endpoints**, with automatic stdout/stderr redaction.
- **Per-Item AI Policy**: Control every credential group with `allowed`, `needs_approval`, or `prohibited`.
- **Optional E2EE Cloud Sync**: Argon2id (`m=64MiB, t=3, p=4`) + HKDF-SHA256 + AES-256-GCM + 256B bucket padding, field-level 3-way merge, remote device revocation, and audit logs.
- **Fully Open Source (`MIT OR Apache-2.0`)**: Cryptographic core, CLI/MCP, browser WASM module, Go sync backend, and single-viewport Web console in one reproducible monorepo.

---

## Quick Start (Under 60 Seconds)

### 1. Install `lkv`

**Homebrew (macOS / Linux):**
```bash
brew install yuniq1/tap/lkv
```

**Shell installer (macOS / Linux, verifies SHA-256):**
```bash
curl -fsSL https://linkee.top/vault/install.sh | sh
```

**Or download binaries directly from [GitHub Releases](https://github.com/YuniQ1/vault/releases)** (macOS Universal, Linux x86_64/aarch64, Windows x86_64) **or build from source (Rust >= 1.85):**
```bash
git clone https://github.com/YuniQ1/vault.git
cd vault
cargo build --release -p linkee-vault-cli
```

### 2. Initialize & Connect Your AI Tool in One Step

```bash
# Guided 1-step wizard: offline mode -> master password -> OS keychain -> auto-detect AI tools
lkv init

# Or detect / configure AI clients anytime
lkv setup --detect
lkv setup --agent cursor --write
lkv setup --agent windsurf --write
lkv setup --agent claude --print-config
lkv setup --agent codex --print-config
```

### 3. Migrate `.env` & Run Commands Without Exposing Secrets

```bash
# Import your project's .env securely and generate a clean .env.example
lkv import-env .env --as my-app --create-example

# Preview keys without touching the vault (never prints values)
lkv import-env .env --as my-app --dry-run

# Inject all secrets into child process only
lkv exec my-app -- your-command
```

**MCP Tools Exposed to AI Agents:**

| Tool | Purpose | Can Read Secret? |
|---|---|---|
| `vault_status` | Vault lock state, mode (offline/online), item count | No |
| `vault_list` | Item names, tags, field names, env mappings, AI policy | No |
| `vault_exec` | Inject item fields into child process env, redact outputs, log audit | No |
| `vault_generate` | Generate cryptographically random secret locally and save directly | No |
| `vault_request` | Open local secure input prompt for human entry; return status only | No |

---

## Monorepo Architecture

```text
vault/
├── core/       # Rust cryptographic core (Argon2id, HKDF, AES-256-GCM, CBOR payload, 3-way merge, audit hash chain)
├── cli/        # Rust desktop CLI, daemon, OS keychain integration, `.env` importer, and `lkv mcp` stdio server
├── wasm/       # Rust -> WebAssembly client-side decryption module for the Web workspace
├── service/    # Go zero-knowledge sync backend (PostgreSQL, OIDC/device signature auth, oplog, audit, index)
├── web/        # Go-embedded single-viewport Web console & public Security Center (`/vault/security`)
├── packaging/  # Homebrew formula template
└── docs/       # Security audit report and references
```

### Build & Test Everything Locally

```bash
# Rust workspace (core + cli + wasm)
cargo test --workspace

# Go sync service
(cd service && go test ./...)

# Go Web console
(cd web && go test ./...)
```

---

## Security & Honest Boundaries

- Read our threat model and explicit non-guarantees in [`SECURITY.md`](SECURITY.md).
- Review the 2026-12-11 AI-assisted security audit in [`docs/SECURITY-AUDIT-20261211.md`](docs/SECURITY-AUDIT-20261211.md) (note: this is **not** an independent third-party human audit).

## License

Dual-licensed under either of [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.
