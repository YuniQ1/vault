# linkee-vault-core

Linkee Vault 的**客户端加密核心**（Rust crate）：Argon2id 密钥派生、AES-256-GCM 加解密、
密钥层级与包装、恢复码编解码、256B 桶填充负载、审计事件哈希链、同步操作结构校验。

本仓**只包含**这一层可复用的加密/密钥逻辑，供桌面 CLI/daemon 与移动端（UniFFI）共用同一份实现。
Web 端自 2026-10-22 起不再提供解密、也不加载 WASM——目的是让第三方能够**审查加密实现本身**，而不是各平台重写一份。

## 开源范围

| 项 | 说明 |
|---|---|
| 本仓（`linkee-vault-core`） | **开源**（MIT OR Apache-2.0） |
| 服务端 | **已开源**（063）：`linkee-vault-service` |
| CLI / daemon | **已开源**（063）：`linkee-vault-cli` |
| Web 前端 | **已开源**（063）：`linkee-vault-web` |
| 移动端（iOS / Android） | 暂不开源 |

开源决定：2026-10-22 使用者确定先公开加密核心；2026-12-11 选择「可验证信任」第 3 级，CLI/服务端/Web 进入开源准备（见各仓 `OPEN-SOURCE-READY.md`）。
加密核心仍是第一个可独立审查的信任锚点。

## 安全审计

- AI 安全审计（2026-12-11）：[`SECURITY-AUDIT-20261211.md`](SECURITY-AUDIT-20261211.md)（PASS；非独立第三方审计）。

## 版本与状态

- 版本：`0.1.0`（**尚未发布到 crates.io**，仅随仓库分发）
- 当前里程碑：M1（加密核心已落地，`cargo test` 全绿）
- 分支：`feature/028-linkee-vault`；随本仓历史提交可查（`git log --oneline`）
- 契约版本：`v=1`（`CONTRACT_VERSION`），见 `src/lib.rs` 与 `src/crypto.rs`
- 工具链：Rust `stable`（edition 2024，需 rustc ≥ 1.85；本仓 `rust-toolchain.toml` 已固定 stable）

## 模块地图

| 模块 | 内容 |
|---|---|
| `src/crypto.rs` | Argon2id 参数校验与 MK 派生、HKDF-SHA256、AES-256-GCM（`nonce‖ct‖tag`）、AAD 构造、OS CSPRNG |
| `src/keys.rs` | KEK / item_key / recovery_key 派生、子密钥包装解包、恢复码（Base32 变体 + CRC-16/CCITT-FALSE）编解码 |
| `src/payload.rs` | `meta_payload` / `secret_payload` 结构（CBOR）、256B 桶填充与去填充、加解密 |
| `src/sync.rs` | 同步操作 `SyncOp` / `SyncOpView`、结构校验、客户端游标 |
| `src/audit.rs` | 审计事件结构、canonical CBOR 字节、`event_hash = SHA-256(prev_hash ‖ canonical_event)` 哈希链 |
| `src/error.rs` | 错误类型（与契约 §8 错误码对齐） |

本 crate **没有网络、业务文件或数据库 IO，也没有服务端逻辑**。随机数由操作系统 CSPRNG 提供；
其余模块执行本地的加密、编码与结构校验。

## 与加密契约的对应关系

设计契约位于项目规格仓（`specs/028-linkee-vault/contracts/crypto.md`、`contracts/sync.md`），
**该规格仓不随本仓公开**；下面给出模块与契约章节的对应关系，便于对照审查：

| 契约章节 | 对应实现 |
|---|---|
| §1 编码约定（CBOR 确定性编码、base64url、CSPRNG） | `src/payload.rs`、`src/audit.rs`（`ciborium`） |
| §2 KDF（Argon2id 默认 `m=65536,t=3,p=4`，salt ≥ 16B） | `src/crypto.rs`（`KdfParams`、`derive_master_key`） |
| §3 密钥层级与包装（MK/KEK/ARK/meta_key/item_key/RK） | `src/keys.rs` |
| §4 条目加密（item_key 按 rev 换钥、AAD 绑定 `account|purpose|item|rev|key_version`） | `src/crypto.rs`（`make_aad`）、`src/keys.rs`（`derive_item_key`） |
| §6 救援密钥 / 恢复码 | `src/keys.rs`（`encode_recovery_code` / `decode_recovery_code`） |
| §7 审计签名与哈希链 | `src/audit.rs` |
| §8 错误码 | `src/error.rs` |
| §9 KAT | **尚未落地**（见下节「测试现状」） |
| §10 版本与算法敏捷（`v=1`、仅 `AES-256-GCM` + `argon2id`） | `src/crypto.rs`（`CONTRACT_VERSION`）、`Cargo.toml` 依赖固定主版本 |

## 构建与测试

```bash
cargo test            # 单元测试（当前 15 个，全部内联在 src/*.rs 的 #[cfg(test)] 中）
cargo fmt --check     # 格式
cargo clippy --all-targets -- -D warnings
```

依赖（固定主版本）：`argon2 0.5`、`aes-gcm 0.10`、`hkdf 0.12`、`sha2 0.10`、
`ciborium 0.2`、`rand 0.8`、`serde 1`、`thiserror 2`。全部为 crates.io 上的公开通用库。

## 测试现状（诚实说明，勿高估）

- 已有：**15 个单元测试**，覆盖 HKDF 上下文分离、AES-GCM 往返与篡改拒绝、AAD 不匹配拒绝、
  KDF 默认参数可用 + 低于下限的参数被拒绝（**未覆盖上界**）、item_key 按 rev 换钥、
  密钥包装往返、恢复码往返 + CRC 拒绝 + 分组/大小写容错、
  256B 桶填充边界、meta/secret 往返、密文不含明文断言、审计链确定性/顺序敏感、
  同步结构校验、游标单调。
- **缺失**：加密契约 §9 要求的 **KAT（Known-Answer Tests）尚未落地**——
  契约要求提供 `cargo run --bin kat -- --emit` 生成 `tests/fixtures/kat-v1.json` 固定向量，
  供 Go 服务端、WASM、Swift/Kotlin 三方互操作核对；本仓目前既没有 `src/bin/kat.rs`，
  也没有 `tests/fixtures/`。
- **缺失**：契约 §11 要求的 fuzz（≥24h 无 crash）、熵源统计、nonce 唯一性统计、
  内存清零 best-effort 证据、恢复/撤销演练证据，均尚未提供。
- **缺失**：契约 §5 设备密钥/批准（ECDH + 签名验签）尚未在本 crate 实现。

⇒ 现状是「核心原语与结构已实现且自测通过」，**不等于**已完成契约 §9/§11 的出口条件。

## 本仓不包含什么

- 服务端代码、服务端部署配置、数据库 schema / 迁移
- 任何真实密钥、主密码、恢复码、账户数据、设备凭据（仓内只有固定假数据夹具）
- 网络协议实现、HTTP 客户端、认证 / 会话
- CLI、Web UI、移动端 UI
- 内部地址、账号、部署配置或运营信息

## 安全边界（必读）

本仓开源的目的是**让第三方审查加密实现**。请注意区分三件不同的事：

1. **服务端零知识**（服务端只存密文、不解密）≠ **客户端发版方可验证**（客户端二进制与
   WASM 产物是否确实由这份源码构建，需要另行验证：可复现构建、发布产物哈希公示等，本仓不提供）；
2. **本仓开源** ≠ **安全审计结论**：公开源码便于审查，但不代表已通过任何第三方安全审计；
3. **本仓通过测试** ≠ **产品整体安全**：密钥如何生成、如何存储、如何备份与撤销，
   以及设备批准流程等，涉及本仓之外的组件。

如需报告漏洞，请阅读 [`SECURITY.md`](SECURITY.md)。**请勿在公开 issue 中提交漏洞细节或任何真实密钥。**

## 安全纪律（对本仓贡献者）

- 测试夹具只能用**固定假数据**（如 `correct horse battery staple` 这类公开示例串）；
  **禁止**真实主密码、恢复码、生产密钥、真实账户数据进入仓库、日志或提交历史。
- 修改加密逻辑必须同时更新契约对应章节（规格仓）与 KAT 向量，并在提交信息中说明；
  不改加密逻辑的文档/注释改动不受此限。
- 加密相关实现请遵循「不降级、不重试其他密钥、错误不泄露明文」的既有约定（契约 §8）。

## 许可

双许可，任选其一：

- [MIT](LICENSE-MIT)
- [Apache License 2.0](LICENSE-APACHE)

即 `MIT OR Apache-2.0`（与 `Cargo.toml` 的 `license` 字段一致），与 Rust 生态惯例相同。
Apache-2.0 额外提供专利授权与商标条款，商业使用建议选择 Apache-2.0。
