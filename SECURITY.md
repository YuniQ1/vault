# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately via:
- Email: `security@linkee.top`
- Or GitHub Private Vulnerability Reporting (Security Advisories) in this repository.

Please include reproduction steps, affected component (`core`, `cli`, `wasm`, `service`, `web`), and impact assessment.

## Trust Model & Explicit Boundaries

Linkee Vault follows a **server zero-knowledge + zero-plaintext AI execution** architecture, with clear boundaries we state honestly:

### What the architecture protects
1. **Server cannot decrypt secrets**: Master password, Argon2id-derived keys, Account Root Key (ARK), and per-item keys stay on client devices. The server stores only AEAD ciphertexts (`meta_ct`, `secret_ct`), encrypted key wraps, and opt-in searchable title/field-name index (`vault_item_index`, without any secret values).
2. **AI agents never read raw secrets through MCP**: `lkv mcp` only exposes `vault_list`, `vault_status`, `vault_exec`, `vault_generate`, and `vault_request`. There are no `reveal`, `copy`, or `export` tools. `vault_exec` injects secrets into child-process environment variables and redacts injected values (raw, URL-encoded, Base64) from returned `stdout`/`stderr`.

### What no password vault can guarantee alone
1. **Compromised local OS user**: Another malicious process running under the same OS user can access local IPC/keychain boundaries.
2. **Arbitrary command exfiltration via `exec`**: If an AI agent is permitted to run arbitrary shell commands with injected secrets (e.g., sending `$LKV_PASSWORD` to an external server or writing it to a file), child-process env injection cannot prevent exfiltration. Use per-item `agent_scope` (`allowed` / `needs_approval` / `prohibited`) and never grant `exec` to untrusted code.
3. **Malicious server serving modified Web JS/WASM**: While a passive database/disk compromise cannot decrypt secrets, a malicious server operator could serve modified Web frontend code. Users requiring maximum assurance should use the open-source local CLI (`lkv`) built from source or verified release checksums.
4. **Independent third-party audit**: An AI-assisted security review was completed on 2026-12-11 (see [`docs/SECURITY-AUDIT-20261211.md`](docs/SECURITY-AUDIT-20261211.md)); no independent external human security audit has been conducted yet.
