# Linkee Vault

**Zero-knowledge secret vault built for AI coding agents — agents can *use* credentials via MCP/CLI without ever *reading* the plaintext.**

[简体中文](README.zh-CN.md) · [Security Policy](SECURITY.md) · [Live Hosted Portal](https://linkee.top/vault/) · [Security Center](https://linkee.top/vault/security)

---

## Why Linkee Vault?

When using AI coding agents (Claude Code, Cursor, pi, Codex, etc.), teams and developers constantly hit an ugly dilemma:
- Paste API keys into `.env` or chat → **secrets leak into LLM context, telemetry, or git history**.
- Keep secrets strictly manual → **AI workflows break every time a command needs credentials**.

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

- **Offline-first & Zero-account ready**: Run `lkv init --offline` to start in 60 seconds with only a master password—no cloud account required.
- **Native MCP Server (`lkv mcp`)**: Built-in stdio JSON-RPC 2.0 MCP server with strictly scoped tools (`vault_list`, `vault_status`, `vault_exec`, `vault_generate`, `vault_request`)—**zero plaintext read/copy/export endpoints**.
- **Multi-Secret Credential Groups**: Group related secrets under one key (e.g., `aliyun-aksk` with `ak` + `sk`), bind each field to target environment variables, and inject all at once.
- **Per-Item AI Policy**: Control every item with three scopes: `allowed`, `needs_approval`, or `prohibited`.
- **End-to-End Encrypted Cloud Sync (Optional)**: Argon2id (`m=64MiB, t=3, p=4`) + HKDF-SHA256 + AES-256-GCM + 256B bucket padding. Supports multi-device sync, field-level 3-way merge, remote device revocation, and audit logs.
- **Fully Open Source (`MIT OR Apache-2.0`)**: Cryptographic core, CLI/MCP, browser WASM module, Go sync backend, and single-viewport Web console in one reproducible monorepo.

---

## Quick Start (1-Minute Offline Setup)

### 1. Install `lkv`

**macOS (universal binary):**
```bash
curl -fsSL https://linkee.top/vault/install.sh | bash
```

**Or build from source (macOS / Linux / Windows, requires Rust >= 1.85):**
```bash
git clone https://github.com/YuniQ1/vault.git
cd vault
cargo build --release -p linkee-vault-cli
# Binary at ./target/release/lkv
```

### 2. Initialize Offline & Store a Multi-Secret Group

```bash
# Create local encrypted vault (no account needed)
lkv init --offline

# Save unlock key to OS keychain once (macOS Keychain / Secret Service / Windows Credential Manager)
lkv keychain-set

# Add secrets without exposing them in shell args or chat
lkv set cloud-api ak --env CLOUD_ACCESS_KEY --value-stdin
lkv set cloud-api sk --env CLOUD_SECRET_KEY --value-stdin

# Or prompt human securely via native dialog / TTY
lkv request cloud-api token --env CLOUD_TOKEN

# Run any command with secrets injected only into the child process
lkv exec cloud-api -- your-command
```

### 3. Connect Your AI Coding Agent (MCP)

```bash
# Generate or write MCP config for Claude Code / Cursor / pi
lkv setup --agent claude --print-config
lkv setup --agent cursor --print-config
lkv setup --agent pi --write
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
├── core/      # Rust cryptographic core (Argon2id, HKDF, AES-256-GCM, CBOR payload, 3-way merge, audit hash chain)
├── cli/       # Rust desktop CLI, daemon, OS keychain integration, and `lkv mcp` stdio server
├── wasm/      # Rust -> WebAssembly client-side decryption module for the Web workspace
├── service/   # Go zero-knowledge sync backend (PostgreSQL, OIDC/device signature auth, oplog, audit, index)
├── web/       # Go-embedded single-viewport Web console & public Security Center (`/vault/security`)
└── docs/      # Security audit report and references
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

We believe trust in security tools comes from verifiability and honesty rather than marketing absolutes:
- Read our threat model and explicit non-guarantees in [`SECURITY.md`](SECURITY.md).
- Review the 2026-12-11 AI-assisted security audit in [`docs/SECURITY-AUDIT-20261211.md`](docs/SECURITY-AUDIT-20261211.md) (note: this is **not** an independent third-party human audit).

## License

Dual-licensed under either of:
- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
