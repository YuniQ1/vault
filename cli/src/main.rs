//! Linkee Vault 桌面 CLI（M1 本地闭环）。
//!
//! 命令：init / add / ls / show / rm / copy / reveal / exec / generate / doctor / lock。
//! 默认不打印值：`exec` 只注入子进程环境；`show` 只显示非密元数据；
//! `copy` 只写系统剪贴板；`reveal` 仅人工终端二次确认后显示。

mod auth;
mod clipboard;
mod devicekey;
mod envfile;
mod keychain;
mod mcp;
mod remote;
mod serve;
mod store;
mod update;

use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use linkee_vault_core::crypto;
use linkee_vault_core::keys;
use linkee_vault_core::payload::{AgentScope, Field, MetaPayload, SecretPayload};

use store::{StoredItem, VaultFile, new_item_id};

pub(crate) const ACCOUNT: &str = "local";

#[derive(Parser)]
#[command(name = "lkv", version, about = "Linkee Vault CLI（specs/028）")]
struct Cli {
    /// 从 stdin 读取主密码（一次一行；测试/脚本用；交互模式优先）
    #[arg(long, global = true)]
    password_stdin: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// 初始化本地库（交互终端支持 1 步向导；离线默认不强制恢复码）
    Init {
        #[arg(long, conflicts_with = "online")]
        offline: bool,
        #[arg(long)]
        online: bool,
        /// 离线模式也生成恢复码（可选自救）
        #[arg(long)]
        with_recovery: bool,
        /// 跳过交互式钥匙串与 AI 探测向导（脚本/自动化用）
        #[arg(long)]
        no_wizard: bool,
    },
    /// 忘记主密码/换机：用恢复码重设主密码（轮换恢复码）
    Recover {
        /// 从 stdin 读取恢复码（一次一行；避免 argv 泄漏）
        #[arg(long)]
        recovery_stdin: bool,
    },
    /// 新增条目（值从隐藏输入或 stdin 读取）
    Add {
        /// 条目名（同时作为标题）
        name: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        url: Vec<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// 值从 stdin 读取（一次一行；测试/管道用）
        #[arg(long)]
        value_stdin: bool,
        #[arg(long, default_value = "login")]
        item_type: String,
        /// AI agent 取用权限：allowed | needs_approval | prohibited（默认 allowed）
        #[arg(long, default_value = "allowed")]
        agent_scope: String,
    },
    /// AI 只写：新增/覆盖一个 Secret 字段，不回显值
    Set {
        name: String,
        field: String,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, conflicts_with = "generate")]
        value_stdin: bool,
        #[arg(long, conflicts_with = "value_stdin")]
        generate: bool,
        #[arg(long, default_value_t = 32)]
        length: usize,
    },
    /// 列出条目（只显示元数据）
    Ls {
        /// 机器可读 JSON（不含 Secret 值）
        #[arg(long)]
        json: bool,
    },
    /// 查看条目非密元数据（不含用户名/密码）
    Show {
        name: String,
        /// 机器可读 JSON（不含 Secret 值）
        #[arg(long)]
        json: bool,
    },
    /// 复制密码/指定 Secret 到系统剪贴板（仅人工终端；不显示明文）
    Copy { name: String, field: Option<String> },
    /// 显示密码/指定 Secret 明文（仅人工终端 + 二次确认）
    Reveal { name: String, field: Option<String> },
    /// 删除条目
    Rm { name: String },
    /// 取用：注入子进程环境后执行命令
    Exec {
        name: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// 设置某条目的 AI agent 取用权限（allowed | needs_approval | prohibited）
    AgentScope { name: String, scope: String },
    /// 列出字段级冲突（不显示候选 Secret 值）
    Conflicts,
    /// 解决一个字段冲突
    Resolve {
        name: String,
        selector: String,
        #[arg(long)]
        keep: String,
    },
    /// 生成随机密码
    Generate {
        #[arg(long, default_value_t = 24)]
        length: usize,
        #[arg(
            long,
            default_value = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*"
        )]
        charset: String,
    },
    /// 首次上传密钥包装到服务端（M2 dev auth；生产由登录流程替代）
    CloudInit {
        #[arg(long)]
        server: String,
        #[arg(long)]
        account: String,
    },
    /// 与云端同步（pull + push）
    Sync,
    /// 查看已授权设备
    Devices,
    /// 远程撤销某台设备
    DeviceRevoke { id: String },
    /// 旧设备批准新设备加入（用恢复密钥包装账户材料）
    DeviceApprove { id: String },
    /// 新设备加入：登记 + 等待旧设备批准 + 恢复账户材料
    Join {
        #[arg(long)]
        server: String,
        /// 账户 ID（生产可省略：已 `lkv login` 或自动走 OIDC 登录）
        #[arg(long)]
        account: Option<String>,
        /// auth-service issuer（自动登录时用）
        #[arg(long, default_value = "https://linkee.top/auth")]
        issuer: String,
        /// 从 stdin 读取恢复码
        #[arg(long)]
        recovery_stdin: bool,
    },
    /// 远程锁定所有设备
    LockAll,
    /// 将已有离线库连接到微信账户并合并（先保留加密备份）
    Connect {
        #[arg(long, default_value = "https://linkee.top/auth")]
        issuer: String,
        #[arg(long, default_value = "https://linkee.top")]
        server: String,
        /// 开发/测试：跳过浏览器登录并指定账户
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        recovery_stdin: bool,
    },
    /// 停止在线同步但保留本地数据
    Disconnect {
        #[arg(long)]
        keep_local: bool,
    },
    /// 微信扫码登录（OIDC 授权码 + PKCE + 本机回调）
    Login {
        /// auth-service issuer（默认 https://linkee.top/auth）
        #[arg(long, default_value = "https://linkee.top/auth")]
        issuer: String,
        /// Linkee Vault API 地址（默认 https://linkee.top）
        #[arg(long, default_value = "https://linkee.top")]
        server: String,
    },
    /// 退出登录：撤销本机设备并清除本地登录态（本地加密库保留）
    Logout,
    /// 保存主密码到系统钥匙串（macOS；daemon 自动解锁用）
    KeychainSet,
    /// 删除系统钥匙串中的主密码
    KeychainDelete,
    /// 安装为开机自启的 launchd 服务（macOS）
    Install,
    /// 卸载开机自启服务
    Uninstall,
    /// 常驻后台同步（M3 最小实现；Ctrl-C 退出）
    Daemon {
        #[arg(long, default_value_t = 30)]
        interval: u64,
        /// 后台检查更新的间隔秒数（默认 6 小时；0 关闭；最小 300）
        #[arg(long, default_value_t = 21600)]
        update_check_interval: u64,
    },
    /// 本机浏览器桥：让 linkee.top 网页一键取用明文（明文本机解密，不经过浏览器/服务器）
    Serve {
        /// 监听端口（只绑 127.0.0.1）
        #[arg(long, default_value_t = serve::DEFAULT_PORT)]
        port: u16,
        /// 允许的网页来源（必须精确匹配）
        #[arg(long, default_value = serve::DEFAULT_ORIGIN)]
        origin: String,
        /// 会话有效期（秒）
        #[arg(long, default_value_t = serve::DEFAULT_TTL_SECS)]
        ttl: u64,
        /// 仅测试/无人值守用：跳过终端确认（不推荐）
        #[arg(long)]
        auto_approve: bool,
    },
    /// 加密导出本地库（独立导出密码）
    Export { out: String },
    /// 从加密导出文件导入（合并条目）
    Import { file: String },
    /// 从 CSV 导入（通用/1Password/Bitwarden 列名）
    ImportCsv {
        file: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// 从 `.env` 文件一键导入为多 Secret 凭据组（全程不回显明文）
    ImportEnv {
        /// `.env` 文件路径
        file: String,
        /// 目标凭据组名称（例如 my-app）
        #[arg(long = "as")]
        as_name: String,
        /// 目标条目已存在时，按字段更新/追加（不删除原有其他字段）
        #[arg(long, conflicts_with = "overwrite")]
        merge: bool,
        /// 目标条目已存在时，整组替换为本次导入的字段
        #[arg(long, conflicts_with = "merge")]
        overwrite: bool,
        /// 只预览将导入的变量名与跳过项，不写入保险库（绝不打印值）
        #[arg(long)]
        dry_run: bool,
        /// 新建条目的 AI agent 权限：allowed | needs_approval | prohibited（默认 allowed）
        #[arg(long, default_value = "allowed")]
        agent_scope: String,
        /// 额外生成去值的 `.env.example` 模板（可省略路径，默认 <源文件>.example）
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        create_example: Option<String>,
        /// 允许覆盖已存在的示例模板文件
        #[arg(long)]
        force_example: bool,
    },
    /// 删除云端账户（不可恢复；需 --yes）
    AccountDelete {
        #[arg(long)]
        yes: bool,
    },
    /// 检查/安装新版本（默认安装；--check 只读）
    Update {
        /// 只检查，不下载/替换
        #[arg(long)]
        check: bool,
        /// 机器可读 JSON
        #[arg(long)]
        json: bool,
        /// 覆盖版本清单 URL（测试/镜像）
        #[arg(long)]
        manifest: Option<String>,
        /// 非交互确认升级（脚本用；签名+SHA 校验后替换）
        #[arg(long)]
        yes: bool,
    },
    /// 自检
    Doctor {
        /// 机器可读 JSON
        #[arg(long)]
        json: bool,
    },
    /// 启动 MCP stdio 服务（AI agent 第一入口；不提供 reveal/copy/export）
    Mcp,
    /// 配置 AI agent 的 MCP 接入（pi / claude / cursor / windsurf / codex）
    Setup {
        /// 目标 agent：pi | claude | cursor | windsurf | codex
        #[arg(long, default_value = "pi")]
        agent: String,
        /// 自动探测本机已安装的 AI 工具与配置状态
        #[arg(long)]
        detect: bool,
        /// 只打印配置，不写文件（默认行为）
        #[arg(long)]
        print_config: bool,
        /// 写入对应 agent 的 MCP 配置文件
        #[arg(long)]
        write: bool,
        /// 覆盖已存在的同名配置
        #[arg(long)]
        force: bool,
    },
    /// 人工安全输入 Secret 并直接写入（AI 不接触值）
    Request {
        name: String,
        field: String,
        #[arg(long)]
        env: Option<String>,
        /// 对话框标题
        #[arg(long, default_value = "Linkee Vault")]
        title: String,
    },
    /// 锁定（M1 one-shot CLI 无守护进程；M3 实现）
    Lock,
}

fn main() {
    // Windows 控制台：cmd.exe 默认是 OEM 代码页（简体中文 936），而 Rust 输出的是
    // UTF-8 字节，不切换就会整屏乱码。这里切到 UTF-8 并在退出时还原（退出后不影响
    // 用户原来的 cmd 窗口）。
    let console = ConsoleUtf8::new();
    let code = match run() {
        Ok(()) => 0,
        Err(e) => {
            let message = format!("{e}");
            eprintln!("lkv: {message}");
            error_exit_code(&message)
        }
    };
    drop(console);
    if code != 0 {
        std::process::exit(code);
    }
}

/// 进程内临时把控制台输出代码页切到 UTF-8（65001），Drop 时还原。
#[cfg(target_os = "windows")]
struct ConsoleUtf8 {
    previous: u32,
}

#[cfg(target_os = "windows")]
impl ConsoleUtf8 {
    fn new() -> Self {
        use windows_sys::Win32::System::Console::{GetConsoleOutputCP, SetConsoleOutputCP};
        let previous = unsafe { GetConsoleOutputCP() };
        if previous != 0 && previous != 65001 {
            unsafe { SetConsoleOutputCP(65001) };
        }
        Self { previous }
    }
}

#[cfg(target_os = "windows")]
impl Drop for ConsoleUtf8 {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::SetConsoleOutputCP;
        if self.previous != 0 && self.previous != 65001 {
            unsafe { SetConsoleOutputCP(self.previous) };
        }
    }
}

#[cfg(not(target_os = "windows"))]
struct ConsoleUtf8;

#[cfg(not(target_os = "windows"))]
impl ConsoleUtf8 {
    fn new() -> Self {
        Self
    }
}

fn error_exit_code(message: &str) -> i32 {
    if message.contains("字段冲突") || message.contains("待解决冲突") {
        return 5;
    }
    if message.contains("禁止 AI") || message.contains("需人工确认") {
        return 4;
    }
    if message.contains("不支持") || message.contains("升级客户端") {
        return 6;
    }
    if message.contains("解锁") || message.contains("主密码") || message.contains("本地存储")
    {
        return 3;
    }
    if message.contains("不存在")
        || message.contains("参数")
        || message.contains("非法")
        || message.contains("env")
        || message.contains("不能为空")
    {
        return 2;
    }
    1
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let path = store::vault_path();
    match cli.cmd {
        None => {
            println!("lkv {}（Linkee Vault CLI）", env!("CARGO_PKG_VERSION"));
            println!(
                "用法：lkv <init|import-env|add|set|ls|show|exec|mcp|setup|request|update|generate|doctor>"
            );
            Ok(())
        }
        Some(Cmd::Init {
            offline,
            online,
            with_recovery,
            no_wizard,
        }) => cmd_init(&path, cli.password_stdin, offline, online, with_recovery, no_wizard),
        Some(Cmd::Recover { recovery_stdin }) => {
            cmd_recover(&path, cli.password_stdin, recovery_stdin)
        }
        Some(Cmd::Add {
            name,
            username,
            url,
            tags,
            value_stdin,
            item_type,
            agent_scope,
        }) => cmd_add(
            &path,
            cli.password_stdin,
            &name,
            username,
            url,
            tags,
            value_stdin,
            &item_type,
            &agent_scope,
        ),
        Some(Cmd::Set {
            name,
            field,
            env,
            value_stdin,
            generate,
            length,
        }) => cmd_set(
            &path,
            cli.password_stdin,
            &name,
            &field,
            env,
            value_stdin,
            generate,
            length,
        ),
        Some(Cmd::Ls { json }) => cmd_ls(&path, cli.password_stdin, json),
        Some(Cmd::Show { name, json }) => cmd_show(&path, cli.password_stdin, &name, json),
        Some(Cmd::Copy { name, field }) => {
            cmd_copy(&path, cli.password_stdin, &name, field.as_deref())
        }
        Some(Cmd::Reveal { name, field }) => {
            cmd_reveal(&path, cli.password_stdin, &name, field.as_deref())
        }
        Some(Cmd::Rm { name }) => cmd_rm(&path, cli.password_stdin, &name),
        Some(Cmd::Exec { name, command }) => cmd_exec(&path, cli.password_stdin, &name, &command),
        Some(Cmd::AgentScope { name, scope }) => {
            cmd_agent_scope(&path, cli.password_stdin, &name, &scope)
        }
        Some(Cmd::Conflicts) => cmd_conflicts(&path, cli.password_stdin),
        Some(Cmd::Resolve {
            name,
            selector,
            keep,
        }) => cmd_resolve(&path, cli.password_stdin, &name, &selector, &keep),
        Some(Cmd::Generate { length, charset }) => cmd_generate(length, &charset),
        Some(Cmd::CloudInit { server, account }) => {
            cmd_cloud_init(&path, cli.password_stdin, &server, &account)
        }
        Some(Cmd::Sync) => cmd_sync(&path, cli.password_stdin),
        Some(Cmd::Devices) => cmd_devices(),
        Some(Cmd::DeviceRevoke { id }) => cmd_device_revoke(&id),
        Some(Cmd::DeviceApprove { id }) => cmd_device_approve(&path, cli.password_stdin, &id),
        Some(Cmd::Join {
            server,
            account,
            issuer,
            recovery_stdin,
        }) => cmd_join(
            &path,
            cli.password_stdin,
            &server,
            account.as_deref(),
            &issuer,
            recovery_stdin,
        ),
        Some(Cmd::LockAll) => cmd_lock_all(),
        Some(Cmd::Connect {
            issuer,
            server,
            account,
            recovery_stdin,
        }) => cmd_connect(
            &path,
            cli.password_stdin,
            &issuer,
            &server,
            account,
            recovery_stdin,
        ),
        Some(Cmd::Disconnect { keep_local }) => {
            cmd_disconnect(&path, cli.password_stdin, keep_local)
        }
        Some(Cmd::Login { issuer, server }) => {
            cmd_login(&path, cli.password_stdin, &issuer, &server)
        }
        Some(Cmd::Logout) => cmd_logout(),
        Some(Cmd::KeychainSet) => cmd_keychain_set(),
        Some(Cmd::KeychainDelete) => {
            keychain::delete_master_password()?;
            println!("已删除系统钥匙串中的主密码");
            Ok(())
        }
        Some(Cmd::Install) => cmd_install(&path),
        Some(Cmd::Uninstall) => cmd_uninstall(),
        Some(Cmd::Daemon {
            interval,
            update_check_interval,
        }) => cmd_daemon(&path, cli.password_stdin, interval, update_check_interval),
        Some(Cmd::Serve {
            port,
            origin,
            ttl,
            auto_approve,
        }) => cmd_serve(&path, cli.password_stdin, port, &origin, ttl, auto_approve),
        Some(Cmd::Export { out }) => cmd_export(&path, cli.password_stdin, &out),
        Some(Cmd::Import { file }) => cmd_import(&path, cli.password_stdin, &file),
        Some(Cmd::ImportCsv { file, dry_run }) => {
            cmd_import_csv(&path, cli.password_stdin, &file, dry_run)
        }
        Some(Cmd::ImportEnv {
            file,
            as_name,
            merge,
            overwrite,
            dry_run,
            agent_scope,
            create_example,
            force_example,
        }) => cmd_import_env(
            &path,
            cli.password_stdin,
            &file,
            &as_name,
            merge,
            overwrite,
            dry_run,
            &agent_scope,
            create_example,
            force_example,
        ),
        Some(Cmd::AccountDelete { yes }) => cmd_account_delete(yes),
        Some(Cmd::Update {
            check,
            json,
            manifest,
            yes,
        }) => update::run(check, manifest.as_deref(), json, yes),
        Some(Cmd::Doctor { json }) => cmd_doctor(&path, json),
        Some(Cmd::Mcp) => mcp::serve(path),
        Some(Cmd::Setup {
            agent,
            detect,
            print_config,
            write,
            force,
        }) => {
            if detect {
                mcp::print_detected_agents();
                Ok(())
            } else {
                mcp::setup(&agent, print_config, write, force)
            }
        }
        Some(Cmd::Request {
            name,
            field,
            env,
            title,
        }) => cmd_request(&path, cli.password_stdin, &name, &field, env, &title),
        Some(Cmd::Lock) => {
            println!("lkv lock：M1 one-shot CLI 无守护进程；M3 实现常驻锁");
            Ok(())
        }
    }
}

fn cmd_init(
    path: &PathBuf,
    stdin: bool,
    offline: bool,
    online: bool,
    with_recovery: bool,
    no_wizard: bool,
) -> Result<()> {
    if path.exists() {
        bail!(
            "本地库已存在：{}（M1 不做覆盖；如需重置请手动移走）",
            path.display()
        );
    }
    let interactive = !stdin && !no_wizard && std::io::stdin().is_terminal();
    let mode = if online {
        store::VaultMode::Online
    } else if offline || !interactive {
        store::VaultMode::Offline
    } else {
        eprintln!("请选择使用方式：1=仅本机离线（推荐，10 秒开用） 2=微信登录并云同步");
        eprint!("输入 1 或 2（默认 1）：");
        std::io::stderr().flush().ok();
        let mut choice = String::new();
        std::io::stdin().read_line(&mut choice)?;
        init_mode_from_choice(&choice)
    };
    let pw = read_master_password(stdin, true)?;
    let code =
        store::init_with_options(&pw, path, mode, online || with_recovery).context("初始化失败")?;
    let file = store::open_with_key(&pw, path)
        .context("初始化后校验失败")?
        .0;
    println!("已初始化本地库：{}（mode={mode}）", path.display());
    if let Some(code) = code {
        println!("恢复码（只显示一次，请离线抄录，勿发给任何人）：");
        println!("{code}");
    } else {
        println!("仅保存在本机；未强制生成恢复码，可使用 `lkv export` 做加密备份。");
    }
    if mode == store::VaultMode::Online {
        println!("下一步：执行 `lkv login` 完成微信登录与云端绑定。");
    }
    println!("ark_fingerprint={}", fingerprint(&file.ark));

    if interactive {
        run_init_wizard(&pw);
    }
    Ok(())
}

fn run_init_wizard(pw: &[u8]) {
    println!();
    eprint!("是否将主密码保存到系统钥匙串，让 AI 直接调用无需反复输密码？[Y/n]：");
    std::io::stderr().flush().ok();
    let mut ans = String::new();
    if std::io::stdin().read_line(&mut ans).is_ok() {
        let a = ans.trim().to_ascii_lowercase();
        if a.is_empty() || a == "y" || a == "yes" {
            match keychain::set_master_password(pw) {
                Ok(()) => println!("已保存主密码到系统钥匙串（值不回显）。"),
                Err(e) => eprintln!("提示：保存到系统钥匙串失败（可稍后运行 `lkv keychain-set`）：{e}"),
            }
        }
    }

    let detected = mcp::detect_agents();
    if !detected.is_empty() {
        println!();
        println!("探测到以下本机 AI 编程工具：");
        for (idx, a) in detected.iter().enumerate() {
            let status = if a.configured { "已配置" } else { "未配置" };
            let mode_note = if a.can_write { "自动写入" } else { "打印接入命令" };
            println!("  {}. {} [{}]（{}）", idx + 1, a.label, status, mode_note);
        }
        eprint!("输入编号立即接入（多个用逗号分隔，直接回车跳过）：");
        std::io::stderr().flush().ok();
        let mut pick = String::new();
        if std::io::stdin().read_line(&mut pick).is_ok() {
            let picks = parse_wizard_picks(&pick, detected.len());
            for idx in picks {
                let agent = &detected[idx];
                println!();
                if agent.can_write {
                    if let Err(e) = mcp::setup(agent.id, false, true, false) {
                        eprintln!("配置 {} 跳过：{e}", agent.label);
                    }
                } else if let Err(e) = mcp::setup(agent.id, true, false, false) {
                    eprintln!("输出 {} 配置失败：{e}", agent.label);
                }
            }
        }
    }

    println!();
    println!("准备就绪！试试下一步：");
    println!("  lkv import-env .env --as my-app        # 一键把项目 .env 导入加密库");
    println!("  lkv exec my-app -- your-command        # 仅注入子进程执行命令（不回显密码）");
}

fn parse_wizard_picks(input: &str, max_len: usize) -> Vec<usize> {
    let mut out = Vec::new();
    for part in input.split(|c: char| c == ',' || c.is_whitespace()) {
        if let Ok(n) = part.trim().parse::<usize>() {
            if n >= 1 && n <= max_len {
                let idx = n - 1;
                if !out.contains(&idx) {
                    out.push(idx);
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn cmd_import_env(
    path: &PathBuf,
    password_stdin: bool,
    file_path: &str,
    as_name: &str,
    merge: bool,
    overwrite: bool,
    dry_run: bool,
    agent_scope: &str,
    create_example: Option<String>,
    force_example: bool,
) -> Result<()> {
    let name = store::normalize_name(as_name)?;
    let scope = AgentScope::parse(Some(agent_scope));
    let raw = std::fs::read_to_string(file_path)
        .with_context(|| format!("读取 .env 文件失败：{file_path}"))?;
    let parsed = envfile::parse_dotenv(&raw);

    if !parsed.skipped.is_empty() {
        eprintln!("跳过 {} 项（仅列键名与原因，不含值）：", parsed.skipped.len());
        for s in &parsed.skipped {
            eprintln!("  - 第 {} 行 [{}]：{}", s.line, s.key, s.reason);
        }
    }
    if parsed.entries.is_empty() {
        bail!("未在 {file_path} 中找到可导入的环境变量");
    }

    if dry_run {
        println!(
            "dry-run：将从 {file_path} 导入 {} 个变量到凭据组「{name}」（AI 权限={scope}，未修改保险库）：",
            parsed.entries.len()
        );
        for e in &parsed.entries {
            println!("  - {}  →  env:{}", e.key, e.env);
        }
        return Ok(());
    }

    let password = read_master_password(password_stdin, false)?;
    let (mut vault, mk, salt) = store::open_with_key(&password, path)
        .map_err(|e| anyhow::anyhow!("解锁失败（主密码错误或本地库不存在）: {e}"))?;

    let existing = find_item(&vault, &name).ok().cloned();
    let (existing_id, draft) = if let Some(item) = existing {
        if !merge && !overwrite {
            bail!(
                "凭据组「{name}」已存在；如需按字段更新/追加请加 --merge，如需整组替换请加 --overwrite"
            );
        }
        let mut draft = store::item_draft_in(&vault, &item.id)?;
        if overwrite {
            draft.fields = parsed
                .entries
                .iter()
                .map(|e| Field {
                    field_id: None,
                    key: e.key.clone(),
                    value: e.value.clone(),
                    env: Some(e.env.clone()),
                    hidden: true,
                    extra: BTreeMap::new(),
                })
                .collect();
            draft.agent_scope = Some(scope.as_str().to_string());
        } else {
            for e in &parsed.entries {
                if let Some(f) = draft
                    .fields
                    .iter_mut()
                    .find(|f| f.key.eq_ignore_ascii_case(&e.key))
                {
                    f.value = e.value.clone();
                    f.env = Some(e.env.clone());
                    f.hidden = true;
                } else {
                    draft.fields.push(Field {
                        field_id: None,
                        key: e.key.clone(),
                        value: e.value.clone(),
                        env: Some(e.env.clone()),
                        hidden: true,
                        extra: BTreeMap::new(),
                    });
                }
            }
        }
        (Some(item.id), draft)
    } else {
        let fields = parsed
            .entries
            .iter()
            .map(|e| Field {
                field_id: None,
                key: e.key.clone(),
                value: e.value.clone(),
                env: Some(e.env.clone()),
                hidden: true,
                extra: BTreeMap::new(),
            })
            .collect();
        (
            None,
            store::ItemDraft {
                item_type: "api_key".into(),
                title: name.clone(),
                tags: vec!["env".into()],
                urls: Vec::new(),
                username: None,
                password: None,
                fields,
                notes: None,
                agent_scope: Some(scope.as_str().to_string()),
            },
        )
    };

    let (id, rev) =
        store::save_draft_in(&mut vault, &mk, &salt, path, existing_id.as_deref(), &draft)
            .context("写入本地库失败")?;
    store::audit("import_env", &id, "ok", "lkv-import-env");

    println!(
        "已导入 {} 个 Secret 到凭据组「{name}」（id={id}，rev={rev}，AI 权限={}），值未回显。",
        parsed.entries.len(),
        AgentScope::parse(draft.agent_scope.as_deref())
    );

    if let Some(ex_path) = create_example {
        let dest = if ex_path.trim().is_empty() {
            PathBuf::from(format!("{file_path}.example"))
        } else {
            PathBuf::from(ex_path)
        };
        envfile::write_example(&dest, &raw, force_example)?;
        println!("已生成不含真值的示例模板：{}", dest.display());
    }
    println!("安全提示：确认 `lkv exec {name} -- <命令>` 可用后，请确保 `{file_path}` 在 .gitignore 中或及时清理明文文件。");
    Ok(())
}

fn init_mode_from_choice(choice: &str) -> store::VaultMode {
    if choice.trim() == "2" {
        store::VaultMode::Online
    } else {
        store::VaultMode::Offline
    }
}

fn cmd_recover(path: &PathBuf, stdin: bool, recovery_stdin: bool) -> Result<()> {
    if !path.exists() {
        bail!("本地库不存在：{}", path.display());
    }
    let code = if recovery_stdin {
        read_line_stdin().context("读取恢复码失败")?
    } else {
        rpassword::prompt_password("恢复码（隐藏输入）: ").context("读取恢复码失败")?
    };
    let pw = read_master_password(stdin, true)?;
    let new_code = store::recover(&code, &pw, path).context("恢复失败（恢复码错误或文件损坏）")?;
    println!("主密码已重置；新的恢复码（只显示一次）：");
    println!("{new_code}");
    Ok(())
}

fn cmd_add(
    path: &PathBuf,
    stdin: bool,
    name: &str,
    username: Option<String>,
    urls: Vec<String>,
    tags: Vec<String>,
    value_stdin: bool,
    item_type: &str,
    agent_scope: &str,
) -> Result<()> {
    let name = store::normalize_name(name)?;
    let scope = AgentScope::parse(Some(agent_scope));
    let value = if value_stdin {
        read_line_stdin().context("读取 stdin 值失败")?
    } else {
        rpassword::prompt_password("条目密码/密钥（隐藏输入）: ").context("读取值失败")?
    };
    if value.is_empty() {
        bail!("值不能为空");
    }
    let pw = read_master_password(stdin, false)?;
    let draft = store::ItemDraft {
        item_type: item_type.to_string(),
        title: name.clone(),
        tags,
        urls,
        username,
        password: Some(value),
        fields: Vec::new(),
        notes: None,
        agent_scope: Some(scope.as_str().to_string()),
    };
    let (id, _title) = store::add_item(path, &pw, &draft).context("写回本地库失败")?;
    println!("已保存条目「{name}」（id={id}，AI 权限={scope}），密码未回显。");
    Ok(())
}

fn cmd_set(
    path: &PathBuf,
    password_stdin: bool,
    name: &str,
    field: &str,
    env: Option<String>,
    value_stdin: bool,
    generate: bool,
    length: usize,
) -> Result<()> {
    if password_stdin && value_stdin {
        bail!("--password-stdin 与 --value-stdin 不能同时使用；请先配置系统钥匙串");
    }
    if length == 0 || length > 256 {
        bail!("生成长度必须为 1..256");
    }
    let value = if generate {
        generate_value(length)
    } else if value_stdin {
        read_line_stdin().context("读取 stdin Secret 失败")?
    } else {
        if !std::io::stdin().is_terminal() {
            bail!("非交互设置必须显式使用 --value-stdin 或 --generate");
        }
        rpassword::prompt_password("Secret（隐藏输入）: ").context("读取 Secret 失败")?
    };
    if value.is_empty() {
        bail!("Secret 不能为空");
    }
    let password = read_master_password(password_stdin, false)?;
    let out = store_secret_value(path, &password, name, field, env, value, "lkv-set")?;
    println!(
        "已写入「{}/{}」（id={}，rev={}），值未回显；AI 权限=allowed。",
        out.title, field, out.id, out.rev
    );
    let _ = (out.mode, out.meta_key);
    Ok(())
}

/// 写入/覆盖一个 Secret 字段（cmd_set、MCP `vault_generate`/`vault_request` 共用）。
/// 返回值只含定位信息与非密元数据，不含 Secret 值。
pub(crate) struct StoreSecretOutcome {
    pub id: String,
    pub rev: u64,
    pub created: bool,
    pub mode: store::VaultMode,
    pub meta_key: [u8; 32],
    pub title: String,
}

pub(crate) fn store_secret_value(
    path: &PathBuf,
    password: &[u8],
    name: &str,
    field: &str,
    env: Option<String>,
    value: String,
    program: &str,
) -> Result<StoreSecretOutcome> {
    if value.is_empty() {
        bail!("Secret 不能为空");
    }
    let name = store::normalize_name(name)?;
    let field = store::normalize_name(field)?;
    let (file, _mk, _salt) = store::open_with_key(password, path)
        .map_err(|e| anyhow::anyhow!("解锁失败（主密码错误或本地库不存在）: {e}"))?;
    let existing = find_item(&file, &name).ok().cloned();
    let (id, rev, created, title) = if let Some(item) = existing {
        let mut draft = store::item_draft_in(&file, &item.id)?;
        let scope = AgentScope::parse(draft.agent_scope.as_deref());
        if scope != AgentScope::Allowed {
            store::audit("set", &item.id, "denied", program);
            match scope {
                AgentScope::NeedsApproval => bail!("该条目需人工确认，非交互 AI 设置已拒绝"),
                AgentScope::Prohibited => bail!("该条目禁止 AI 设置和取用"),
                AgentScope::Allowed => unreachable!(),
            }
        }
        if let Some(existing) = draft
            .fields
            .iter_mut()
            .find(|f| f.key.eq_ignore_ascii_case(&field))
        {
            existing.value = value;
            existing.hidden = true;
            if let Some(env) = env {
                existing.env = Some(env);
            }
        } else {
            draft.fields.push(Field {
                field_id: None,
                key: field.clone(),
                value,
                env: Some(
                    env.unwrap_or_else(|| linkee_vault_core::payload::default_env_name(&field)),
                ),
                hidden: true,
                extra: BTreeMap::new(),
            });
        }
        let rev = store::update_item(path, password, &item.id, &draft)?;
        store::audit("set", &item.id, "ok", program);
        let title = draft.title.clone();
        (item.id, rev, false, title)
    } else {
        let draft = store::ItemDraft {
            item_type: "api_key".into(),
            title: name.clone(),
            tags: Vec::new(),
            urls: Vec::new(),
            username: None,
            password: None,
            fields: vec![Field {
                field_id: None,
                key: field.clone(),
                value,
                env: Some(
                    env.unwrap_or_else(|| linkee_vault_core::payload::default_env_name(&field)),
                ),
                hidden: true,
                extra: BTreeMap::new(),
            }],
            notes: None,
            agent_scope: Some(AgentScope::ALLOWED.into()),
        };
        let (id, title) = store::add_item(path, password, &draft)?;
        store::audit("set", &id, "ok", program);
        (id, 1, true, title)
    };
    if file.mode == store::VaultMode::Online {
        let action = if created { "create" } else { "update" };
        if let Err(e) =
            remote::report_audit_field(action, &id, &file.meta_key, &title, program, "ok", &field)
        {
            eprintln!("lkv: 审计上报失败（不影响本地写入）：{e}");
        }
    }
    Ok(StoreSecretOutcome {
        id,
        rev,
        created,
        mode: file.mode,
        meta_key: file.meta_key,
        title,
    })
}

pub(crate) fn generate_value(length: usize) -> String {
    const CHARSET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let bytes = crypto::random_bytes::<256>();
    (0..length)
        .map(|i| CHARSET[bytes[i] as usize % CHARSET.len()] as char)
        .collect()
}

fn cmd_agent_scope(path: &PathBuf, stdin: bool, name: &str, scope: &str) -> Result<()> {
    let normalized = scope.trim().to_ascii_lowercase();
    if !matches!(
        normalized.as_str(),
        "allowed" | "needs_approval" | "prohibited"
    ) {
        bail!("权限只能是 allowed / needs_approval / prohibited");
    }
    let (file, mk, salt) = open_vault(path, stdin)?;
    let item = find_item(&file, name)?.clone();
    let _ = (mk, salt);
    let pw = read_master_password(stdin, false)?;
    let rev = store::set_agent_scope(path, &pw, &item.id, &normalized).context("写入权限失败")?;
    println!("已设置条目「{name}」AI 权限={normalized}（rev={rev}，需同步下发到其他设备）");
    Ok(())
}

fn cmd_conflicts(path: &PathBuf, stdin: bool) -> Result<()> {
    let (file, _mk, _salt) = open_vault(path, stdin)?;
    if file.conflicts.is_empty() {
        println!("没有待解决冲突");
        return Ok(());
    }
    for set in &file.conflicts {
        let title = file
            .items
            .iter()
            .find(|item| item.id == set.item_id)
            .and_then(|item| decrypt_title(&file.meta_key, item).ok())
            .unwrap_or_else(|| set.item_id.clone());
        for conflict in &set.conflicts {
            println!(
                "{}\t{}\t{:?}\tremote_rev={}",
                title, conflict.selector, conflict.kind, set.remote_rev
            );
        }
    }
    Ok(())
}

fn cmd_resolve(path: &PathBuf, stdin: bool, name: &str, selector: &str, keep: &str) -> Result<()> {
    if !matches!(keep, "local" | "remote" | "delete") {
        bail!("--keep 只能是 local / remote / delete");
    }
    let (mut file, mk, salt) = open_vault(path, stdin)?;
    let item = find_item(&file, name)?.clone();
    let set = file
        .conflicts
        .iter()
        .find(|set| set.item_id == item.id)
        .cloned()
        .context("该条目没有待解决冲突")?;
    let conflict = set
        .conflicts
        .iter()
        .find(|candidate| {
            candidate.selector == selector
                || candidate
                    .local_field
                    .as_ref()
                    .is_some_and(|f| f.key.eq_ignore_ascii_case(selector))
                || candidate
                    .remote_field
                    .as_ref()
                    .is_some_and(|f| f.key.eq_ignore_ascii_case(selector))
        })
        .cloned()
        .context("指定字段没有待解决冲突")?;

    if conflict.selector == "@item" {
        match keep {
            "delete" => {
                store::delete_item(path, &read_master_password(stdin, false)?, &item.id)?;
                file = store::open_with_mk(&mk, path)?;
            }
            "remote" => {
                let remote = remote::load()?.context("尚未绑定云端")?;
                let base = remote.bases.get(&item.id).context("缺少远端冲突版本")?;
                file.items.retain(|candidate| candidate.id != item.id);
                file.items.push(store::StoredItem {
                    id: item.id.clone(),
                    rev: base.rev,
                    meta_ct: base.meta_ct.clone(),
                    secret_ct: base.secret_ct.clone(),
                });
            }
            _ => {}
        }
    } else if conflict.local_field.is_some() || conflict.remote_field.is_some() {
        if keep != "local" {
            let mut draft = store::item_draft_in(&file, &item.id)?;
            let candidate = if keep == "remote" {
                conflict.remote_field.clone()
            } else {
                None
            };
            if let Some(index) = draft.fields.iter().position(|field| {
                field.field_id.as_deref() == Some(conflict.selector.as_str())
                    || field.key.eq_ignore_ascii_case(selector)
            }) {
                if let Some(value) = candidate {
                    draft.fields[index] = value;
                } else {
                    draft.fields.remove(index);
                }
            } else if let Some(value) = candidate {
                draft.fields.push(value);
            }
            store::update_item(path, &read_master_password(stdin, false)?, &item.id, &draft)?;
            file = store::open_with_mk(&mk, path)?;
        }
    } else if keep != "local" {
        let mut draft = store::item_draft_in(&file, &item.id)?;
        let value = if keep == "remote" {
            conflict.remote_text.clone()
        } else {
            None
        };
        match conflict.selector.as_str() {
            "@username" => draft.username = value,
            "@password" => draft.password = value,
            "@notes" => draft.notes = value,
            "meta:title" => draft.title = value.context("标题不能删除")?,
            "meta:type" => draft.item_type = value.context("类型不能删除")?,
            "meta:agent_scope" => draft.agent_scope = value,
            other => bail!("该冲突类型需要人工编辑：{other}"),
        }
        store::update_item(path, &read_master_password(stdin, false)?, &item.id, &draft)?;
        file = store::open_with_mk(&mk, path)?;
    }

    let mut empty = false;
    if let Some(current) = file.conflicts.iter_mut().find(|set| set.item_id == item.id) {
        current
            .conflicts
            .retain(|candidate| candidate.selector != conflict.selector);
        empty = current.conflicts.is_empty();
    }
    if empty {
        file.conflicts.retain(|set| set.item_id != item.id);
    }
    store::save(&file, &mk, &salt, path)?;
    println!("已解决「{name}/{selector}」（keep={keep}），候选值未回显；下次 sync 推送合并结果。");
    Ok(())
}

fn cmd_import_csv(path: &PathBuf, stdin: bool, file: &str, dry_run: bool) -> Result<()> {
    let (mut vault, mk, salt) = open_vault(path, stdin)?;
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_path(file)
        .context("打开 CSV 失败")?;
    let headers = rdr.headers().context("读取 CSV 表头失败")?.clone();
    let idx = |names: &[&str]| -> Option<usize> {
        headers.iter().position(|h| {
            let h = h.trim().to_lowercase().replace([' ', '_', '-'], "");
            names.iter().any(|n| h == n.replace([' ', '_', '-'], ""))
        })
    };
    let (t, u, p, url, notes) = (
        idx(&["title", "name", "account"]),
        idx(&["username", "user", "login", "login_username"]),
        idx(&["password", "pass", "login_password"]),
        idx(&["url", "website", "site", "login_uri"]),
        idx(&["notes", "note", "备注"]),
    );
    let title_i = t.context("CSV 缺少 title/name 列")?;
    let mut added = 0usize;
    let mut skipped = 0usize;
    for rec in rdr.records() {
        let rec = rec.context("CSV 行解析失败")?;
        let get = |i: Option<usize>| i.and_then(|i| rec.get(i)).unwrap_or("").trim().to_string();
        let raw_title = get(Some(title_i));
        if raw_title.is_empty() {
            skipped += 1;
            continue;
        }
        let title = store::normalize_name(&raw_title)?;
        let username = {
            let v = get(u);
            if v.is_empty() { None } else { Some(v) }
        };
        let password = get(p);
        let url_v = get(url);
        let note = get(notes);
        if vault.items.iter().any(|it| {
            let aad = crypto::make_aad(ACCOUNT, "meta_payload", &it.id, it.rev, 1);
            linkee_vault_core::payload::decrypt_meta(&vault.meta_key, &it.meta_ct, &aad)
                .map(|m| m.title == title)
                .unwrap_or(false)
        }) {
            skipped += 1;
            continue;
        }
        if dry_run {
            println!(
                "将导入：{title}（用户名：{}）",
                username.as_deref().unwrap_or("")
            );
            added += 1;
            continue;
        }
        let id = new_item_id();
        let rev = 1u64;
        let meta = MetaPayload {
            item_type: "login".into(),
            title: title.clone(),
            tags: Vec::new(),
            urls: if url_v.is_empty() {
                Vec::new()
            } else {
                vec![url_v]
            },
            note_hint: None,
            conflict_of: None,
            agent_scope: None,
        };
        let secret = SecretPayload {
            schema_version: 2,
            username,
            password: if password.is_empty() {
                None
            } else {
                Some(password)
            },
            fields: Vec::<Field>::new(),
            notes: if note.is_empty() { None } else { Some(note) },
            extra: BTreeMap::new(),
        };
        let meta_aad = crypto::make_aad(ACCOUNT, "meta_payload", &id, rev, 1);
        let secret_aad = crypto::make_aad(ACCOUNT, "secret_payload", &id, rev, 1);
        let item_key = keys::derive_item_key(&vault.ark, id.as_bytes(), rev);
        let meta_ct = linkee_vault_core::payload::encrypt_meta(&vault.meta_key, &meta, &meta_aad)
            .map_err(|e| anyhow::anyhow!("meta 加密失败: {e}"))?;
        let secret_ct = linkee_vault_core::payload::encrypt_secret(&item_key, &secret, &secret_aad)
            .map_err(|e| anyhow::anyhow!("secret 加密失败: {e}"))?;
        vault.items.push(store::StoredItem {
            id,
            rev,
            meta_ct,
            secret_ct,
        });
        added += 1;
    }
    if dry_run {
        println!("dry-run：可导入 {added} 条，跳过 {skipped} 条（同名或空标题）；未写入。");
        return Ok(());
    }
    store::save(&vault, &mk, &salt, path)?;
    println!("CSV 导入完成：新增 {added} 条，跳过 {skipped} 条（同名/空标题）。");
    Ok(())
}

fn cmd_ls(path: &PathBuf, stdin: bool, json: bool) -> Result<()> {
    let (file, _mk, _salt) = open_vault(path, stdin)?;
    let mut rows = Vec::new();
    for item in &file.items {
        let aad = crypto::make_aad(ACCOUNT, "meta_payload", &item.id, item.rev, 1);
        let meta = linkee_vault_core::payload::decrypt_meta(&file.meta_key, &item.meta_ct, &aad)
            .map_err(|_| anyhow::anyhow!("条目 {} 元数据解密失败", item.id))?;
        if json {
            rows.push(serde_json::json!({
                "id": item.id,
                "title": meta.title,
                "type": meta.item_type,
                "tags": meta.tags,
                "agent_scope": AgentScope::parse(meta.agent_scope.as_deref()).to_string(),
            }));
        } else {
            println!(
                "{}\t{}\t{}\t{}",
                meta.title,
                meta.item_type,
                meta.tags.join(","),
                AgentScope::parse(meta.agent_scope.as_deref())
            );
        }
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
    }
    Ok(())
}

fn cmd_show(path: &PathBuf, stdin: bool, name: &str, json: bool) -> Result<()> {
    let (_file, _item, meta, secret) = load_item_secret(path, stdin, name)?;
    let fields: Vec<serde_json::Value> = secret
        .fields
        .iter()
        .map(|field| {
            serde_json::json!({
                "key": field.key,
                "env": field.env,
                "hidden": field.hidden,
            })
        })
        .collect();
    if json {
        let out = serde_json::json!({
            "title": meta.title,
            "type": meta.item_type,
            "urls": meta.urls,
            "tags": meta.tags,
            "agent_scope": AgentScope::parse(meta.agent_scope.as_deref()).to_string(),
            "fields": fields,
            "secret_values": "not returned by design",
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    println!("title: {}", meta.title);
    println!("type: {}", meta.item_type);
    if !meta.urls.is_empty() {
        println!("urls: {}", meta.urls.join(", "));
    }
    if !meta.tags.is_empty() {
        println!("tags: {}", meta.tags.join(", "));
    }
    println!(
        "agent_scope: {}",
        AgentScope::parse(meta.agent_scope.as_deref())
    );
    for field in &secret.fields {
        println!(
            "field: {} env={} hidden={}",
            field.key,
            field.env.as_deref().unwrap_or("<默认>"),
            field.hidden
        );
    }
    println!("（Secret 值不在此命令展示）");
    Ok(())
}

fn cmd_copy(path: &PathBuf, stdin: bool, name: &str, field: Option<&str>) -> Result<()> {
    require_tty("copy", stdin)?;
    let (file, item, meta, secret) = load_item_secret(path, stdin, name)?;
    let password = select_secret_value(&secret, field)?;
    let tool = match clipboard::copy(password) {
        Ok(tool) => tool,
        Err(e) => {
            store::audit("copy", &item.id, "error", "clipboard");
            return Err(e);
        }
    };
    let field_label = field.unwrap_or("password");
    store::audit("copy", &item.id, "ok", tool);
    if file.mode == store::VaultMode::Online {
        if let Err(e) = remote::report_audit_field(
            "copy",
            &item.id,
            &file.meta_key,
            &meta.title,
            tool,
            "ok",
            field_label,
        ) {
            eprintln!("lkv: 审计上报失败（不影响复制）：{e}");
        }
    }
    println!(
        "已复制「{}」到系统剪贴板（{}），不会显示明文；粘贴后可用 `pbcopy </dev/null` 清空。",
        meta.title, tool
    );
    Ok(())
}

fn cmd_reveal(path: &PathBuf, stdin: bool, name: &str, field: Option<&str>) -> Result<()> {
    require_tty("reveal", stdin)?;
    let (file, item, meta, secret) = load_item_secret(path, stdin, name)?;
    let password = select_secret_value(&secret, field)?;
    eprintln!("警告：明文将显示在终端，可能进入滚动缓冲/录屏；仅在你确认周围无人时继续。");
    print!("输入 yes 确认显示明文: ");
    std::io::stdout().flush().ok();
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() != "yes" {
        bail!("已取消（未显示明文）");
    }
    store::audit("read", &item.id, "ok", "terminal-reveal");
    if file.mode == store::VaultMode::Online {
        if let Err(e) = remote::report_audit_field(
            "read",
            &item.id,
            &file.meta_key,
            &meta.title,
            "terminal-reveal",
            "ok",
            field.unwrap_or("password"),
        ) {
            eprintln!("lkv: 审计上报失败（不影响显示）：{e}");
        }
    }
    println!("{password}");
    Ok(())
}

fn select_secret_value<'a>(secret: &'a SecretPayload, field: Option<&str>) -> Result<&'a str> {
    match field {
        None => secret.password.as_deref().context("该条目没有旧版密码字段"),
        Some(name) => secret
            .fields
            .iter()
            .find(|f| f.key.eq_ignore_ascii_case(name))
            .map(|f| f.value.as_str())
            .context("指定 Secret 字段不存在"),
    }
}

fn require_tty(command: &str, password_stdin: bool) -> Result<()> {
    if password_stdin {
        bail!("{command} 不支持 --password-stdin：它需要人工终端交互");
    }
    if !std::io::stdin().is_terminal() {
        bail!("{command} 仅限人工终端使用；脚本/AI agent 请用 `lkv exec`");
    }
    Ok(())
}

fn cmd_rm(path: &PathBuf, stdin: bool, name: &str) -> Result<()> {
    let (mut file, mk, salt) = open_vault(path, stdin)?;
    let before = file.items.len();
    let removed_ids: Vec<String> = file
        .items
        .iter()
        .filter(|it| {
            decrypt_title(&file.meta_key, it)
                .map(|t| t == name)
                .unwrap_or(false)
        })
        .map(|it| it.id.clone())
        .collect();
    file.items.retain(|it| !removed_ids.contains(&it.id));
    if file.items.len() == before {
        bail!("条目不存在：{name}");
    }
    store::save(&file, &mk, &salt, path)?;
    if let Some(mut r) = remote::load()? {
        for id in removed_ids {
            if r.pushed.contains_key(&id) {
                r.pending_deletes.push(id);
            }
        }
        remote::save(&r)?;
    }
    println!("已删除条目「{name}」（若已同步，下次 `lkv sync` 会推送删除）");
    Ok(())
}

fn load_item_secret(
    path: &PathBuf,
    stdin: bool,
    name: &str,
) -> Result<(VaultFile, StoredItem, MetaPayload, SecretPayload)> {
    let (file, _mk, _salt) = open_vault(path, stdin)?;
    let item = find_item(&file, name)?.clone();
    let meta_aad = crypto::make_aad(ACCOUNT, "meta_payload", &item.id, item.rev, 1);
    let meta = linkee_vault_core::payload::decrypt_meta(&file.meta_key, &item.meta_ct, &meta_aad)
        .map_err(|_| anyhow::anyhow!("元数据解密失败"))?;
    let secret_aad = crypto::make_aad(ACCOUNT, "secret_payload", &item.id, item.rev, 1);
    let item_key = keys::derive_item_key(&file.ark, item.id.as_bytes(), item.rev);
    let secret =
        linkee_vault_core::payload::decrypt_secret(&item_key, &item.secret_ct, &secret_aad)
            .map_err(|_| anyhow::anyhow!("条目解密失败"))?;
    Ok((file, item, meta, secret))
}

fn cmd_exec(path: &PathBuf, stdin: bool, name: &str, command: &[String]) -> Result<()> {
    let (file, item, meta, secret) = load_item_secret(path, stdin, name)?;

    // AI agent 取用权限（specs/044 FR-006）：读 meta 里的 agent_scope 再决定是否放行。
    let program = command
        .first()
        .map(|s| s.rsplit('/').next().unwrap_or(s).to_string())
        .unwrap_or_else(|| "unknown".to_string());
    match AgentScope::parse(meta.agent_scope.as_deref()) {
        AgentScope::Allowed => {}
        AgentScope::Prohibited => {
            store::audit("exec", &item.id, "denied", &program);
            bail!(
                "该条目已被标记为禁止 AI agent 取用（prohibited）。\n                 请用 `lkv agent-scope \"{}\" allowed` 或手机 App 条目详情里放开后再试。",
                meta.title
            );
        }
        AgentScope::NeedsApproval => {
            let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin());
            if !interactive {
                store::audit("exec", &item.id, "denied", &program);
                bail!(
                    "该条目设置为「需人工确认」，当前没有交互终端，已拒绝（needs_approval）。\n                     请在终端里手动执行，或在 App 里把该条目改为 allowed。"
                );
            }
            eprintln!(
                "该条目需人工确认：AI/程序「{program}」将获得「{}」的凭据。",
                meta.title
            );
            eprint!("输入 yes 确认放行: ");
            std::io::stdout().flush().ok();
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if answer.trim() != "yes" {
                store::audit("exec", &item.id, "denied", &program);
                bail!("已取消（未放行）");
            }
        }
    }

    let secret = linkee_vault_core::payload::migrate_secret_payload(&secret)
        .context("条目包含不支持或无效的 Secret 字段，请升级客户端")?;
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    if let Some(u) = secret.username.as_deref() {
        cmd.env("LKV_USERNAME", u);
    }
    if let Some(p) = secret.password.as_deref() {
        cmd.env("LKV_PASSWORD", p);
    }
    for field in &secret.fields {
        if !field.value.is_empty() {
            let env = field
                .env
                .as_deref()
                .context("Secret 字段缺少环境变量绑定")?;
            cmd.env(env, &field.value);
        }
    }
    cmd.env("LKV_ITEM", meta.title.clone());
    let status = cmd.status().context("执行子进程失败")?;
    let result = if status.success() { "ok" } else { "error" };
    store::audit("exec", &item.id, result, &program);
    // 云端审计（失败不影响取用）
    if file.mode == store::VaultMode::Online {
        if let Err(e) =
            remote::report_exec_audit(&item.id, &file.meta_key, &meta.title, &program, result)
        {
            eprintln!("lkv: 审计上报失败（不影响取用）：{e}");
        }
    }
    std::process::exit(status.code().unwrap_or(1));
}

fn cmd_serve(
    path: &PathBuf,
    stdin: bool,
    port: u16,
    origin: &str,
    ttl: u64,
    auto_approve: bool,
) -> Result<()> {
    if !path.exists() {
        bail!("本地库不存在，请先执行 `lkv init`");
    }
    // 主密码只在本进程里派生主密钥，浏览器永远拿不到；之后按请求用 MK 快速读库。
    let pw = read_master_password(stdin, false)?;
    let (_file, mk, _salt) = store::open_with_key(&pw, path)
        .map_err(|e| anyhow::anyhow!("解锁失败（主密码错误）: {e}"))?;
    let cfg = serve::Config {
        port,
        origin: origin.trim_end_matches('/').to_string(),
        ttl: std::time::Duration::from_secs(ttl.max(60)),
        auto_approve,
    };
    serve::serve(path.clone(), mk, cfg)
}

fn cmd_keychain_set() -> Result<()> {
    let p1 = rpassword::prompt_password("主密码（隐藏输入）: ")?;
    let p2 = rpassword::prompt_password("确认主密码: ")?;
    if p1 != p2 || p1.is_empty() {
        bail!("两次输入不一致或为空");
    }
    keychain::set_master_password(p1.as_bytes())?;
    println!("已保存主密码到系统钥匙串（值不回显）");
    // Windows 上没有 launchd 那种「保存后立即生效」的机制，
    // 已装自启的话顺手把后台拉起来，省得使用者再打开一个窗口。
    #[cfg(target_os = "windows")]
    if daemon_installed() {
        if let Ok(exe) = std::env::current_exe() {
            start_daemon_now(&exe);
            println!("已在后台启动同步（不需要另开窗口）");
        }
    }
    Ok(())
}

fn plist_path() -> Result<std::path::PathBuf> {
    let home = std::env::var("HOME").map_err(|_| anyhow::anyhow!("HOME 未设置"))?;
    Ok(std::path::PathBuf::from(home).join("Library/LaunchAgents/top.linkee.vault.plist"))
}

#[cfg(target_os = "linux")]
fn systemd_unit_path() -> Result<std::path::PathBuf> {
    let home = std::env::var("HOME").map_err(|_| anyhow::anyhow!("HOME 未设置"))?;
    Ok(std::path::PathBuf::from(home).join(".config/systemd/user/linkee-vault.service"))
}

#[cfg(target_os = "linux")]
fn install_linux() -> Result<()> {
    let exe = std::env::current_exe()?;
    let unit = systemd_unit_path()?;
    if let Some(parent) = unit.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let home = store::home_dir();
    std::fs::create_dir_all(&home)?;
    let body = format!(
        "[Unit]\nDescription=Linkee Vault daemon\nAfter=network.target\n\n[Service]\nExecStart={} daemon --interval 30\nEnvironment=LKV_HOME={}\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n",
        exe.display(),
        home.display()
    );
    std::fs::write(&unit, body)?;
    if std::env::var("LKV_INSTALL_DRY_RUN").as_deref() == Ok("1") {
        println!("dry-run：已写入 {}（未启用 systemd）", unit.display());
        return Ok(());
    }
    let _ = std::process::Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    let status = std::process::Command::new("systemctl")
        .args(["--user", "enable", "--now", "linkee-vault.service"])
        .status()?;
    if !status.success() {
        bail!("systemctl --user enable 失败");
    }
    println!("已安装并启动 systemd user service：{}", unit.display());
    Ok(())
}

#[cfg(target_os = "linux")]
fn uninstall_linux() -> Result<()> {
    let unit = systemd_unit_path()?;
    if unit.exists() {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "disable", "--now", "linkee-vault.service"])
            .status();
        std::fs::remove_file(&unit)?;
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
    }
    println!("已卸载 systemd user service");
    Ok(())
}

fn cmd_install(_path: &PathBuf) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        return install_linux();
    }
    #[cfg(target_os = "windows")]
    {
        return install_windows();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        bail!("当前平台暂不支持开机自启安装（已支持 macOS/Linux/Windows）");
    }
    #[cfg(target_os = "macos")]
    {
        let exe = std::env::current_exe()?;
        let plist = plist_path()?;
        if let Some(parent) = plist.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let home = store::home_dir();
        let log_dir = home.clone();
        std::fs::create_dir_all(&log_dir)?;
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n  <key>Label</key><string>top.linkee.vault</string>\n  <key>ProgramArguments</key><array><string>{}</string><string>daemon</string><string>--interval</string><string>30</string><string>--update-check-interval</string><string>21600</string></array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n  <key>EnvironmentVariables</key><dict><key>LKV_HOME</key><string>{}</string></dict>\n  <key>StandardOutPath</key><string>{}/daemon.log</string>\n  <key>StandardErrorPath</key><string>{}/daemon.log</string>\n</dict></plist>\n",
            exe.display(),
            home.display(),
            home.display(),
            home.display()
        );
        std::fs::write(&plist, body)?;
        let _ = std::process::Command::new("launchctl")
            .args(["unload", plist.to_str().unwrap_or("")])
            .output();
        let status = std::process::Command::new("launchctl")
            .args(["load", "-w", plist.to_str().unwrap_or("")])
            .status()?;
        if !status.success() {
            bail!("launchctl load 失败");
        }
        println!(
            "已安装并启动：{}（日志 {}/daemon.log）",
            plist.display(),
            home.display()
        );
        Ok(())
    }
}

fn cmd_uninstall() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        return uninstall_linux();
    }
    #[cfg(target_os = "windows")]
    {
        return uninstall_windows();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        bail!("当前平台暂无自启服务");
    }
    #[cfg(target_os = "macos")]
    {
        let plist = plist_path()?;
        if plist.exists() {
            let _ = std::process::Command::new("launchctl")
                .args(["unload", plist.to_str().unwrap_or("")])
                .output();
            std::fs::remove_file(&plist)?;
        }
        println!("已卸载开机自启服务");
        Ok(())
    }
}

fn cmd_connect(
    path: &PathBuf,
    stdin: bool,
    issuer: &str,
    server: &str,
    account: Option<String>,
    recovery_stdin: bool,
) -> Result<()> {
    if !path.exists() {
        bail!("本地库不存在，请先 `lkv init --offline`");
    }
    let pw = read_master_password(stdin, false)?;
    let account = match (account, auth::load()?) {
        (Some(account), _) => account,
        (None, Some(auth)) => auth.account_id,
        (None, None) => auth::login(issuer)?.account_id,
    };
    let recovery = if recovery_stdin {
        Some(read_line_stdin().context("读取恢复码失败")?)
    } else {
        None
    };
    let outcome = remote::connect::connect_with_auth(server, &account, &pw, recovery.as_deref())?;
    if let Some(code) = outcome.recovery_code {
        println!("恢复码（只显示一次，请离线抄录）：\n{code}");
    }
    println!(
        "已连接云端（existing_merge={}，device={}）：{}",
        outcome.merged_existing, outcome.remote.device_id, outcome.message
    );
    Ok(())
}

fn cmd_disconnect(path: &PathBuf, stdin: bool, keep_local: bool) -> Result<()> {
    if !keep_local {
        bail!("为避免误删数据，必须显式使用 --keep-local；云端密文不会被删除");
    }
    let (mut file, mk, salt) = open_vault(path, stdin)?;
    file.mode = store::VaultMode::Offline;
    store::save(&file, &mk, &salt, path)?;
    let _ = std::fs::remove_file(remote::remote_path());
    let _ = std::fs::remove_file(auth::auth_path());
    println!("已停止在线同步并保留本地数据；云端密文未删除。");
    Ok(())
}

fn cmd_login(path: &PathBuf, stdin: bool, issuer: &str, server: &str) -> Result<()> {
    let pw = read_master_password(stdin, !path.exists())?;
    if !path.exists() {
        store::init_with_options(&pw, path, store::VaultMode::Online, false)?;
        println!("已自动创建在线保险库（无需单独 init）");
    }
    let a = auth::login(issuer)?;
    println!("微信登录成功，正在自动完成云同步…");
    let outcome = remote::connect::connect_with_auth(server, &a.account_id, &pw, None)?;
    println!(
        "云端已连接（existing_merge={}，device={}）：{}",
        outcome.merged_existing, outcome.remote.device_id, outcome.message
    );
    // 自启注册失败不该让已经成功的「登录 + 同步」整体失败；
    // 用户随后单独跑 `lkv install` 重试即可。
    match cmd_install(path) {
        Ok(()) => println!("已自动启动后台同步与更新，无需再执行 connect/sync/install。"),
        Err(e) => eprintln!(
            "提示：后台自启没装上（{e}）；登录和同步已完成，可稍后单独执行 `lkv install` 重试"
        ),
    }
    Ok(())
}

fn cmd_logout() -> Result<()> {
    remote::logout()?;
    println!("已退出登录：本机设备已在服务端撤销，登录态已清除。");
    println!("本地加密库保留；重新使用请执行 `lkv login`。");
    Ok(())
}

fn cmd_daemon(
    path: &PathBuf,
    stdin: bool,
    interval: u64,
    update_check_interval: u64,
) -> Result<()> {
    if !path.exists() {
        bail!("本地库不存在，请先 `lkv init`");
    }
    if interval < 5 {
        bail!("interval 至少 5 秒");
    }
    if update_check_interval != 0 && update_check_interval < 300 {
        bail!("update-check-interval 至少 300 秒（或 0 关闭）");
    }
    let (file, _mk, _salt) = open_vault(path, stdin)?;
    if file.mode != store::VaultMode::Online {
        println!("离线模式：不启动云同步循环（mode={}）。", file.mode);
        return Ok(());
    }
    if update_check_interval > 0 {
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(60));
            loop {
                update::check_silent();
                std::thread::sleep(std::time::Duration::from_secs(update_check_interval));
            }
        });
    }
    // daemon 无 TTY：只允许环境变量或系统钥匙串，缺失时直接失败（不要卡在交互提示）。
    let pw = if let Ok(p) = std::env::var("LKV_MASTER_PASSWORD") {
        p.into_bytes()
    } else if let Some(p) = keychain::get_master_password() {
        p
    } else {
        bail!("daemon 未找到主密码：请先 `lkv keychain-set`，或设置 LKV_MASTER_PASSWORD");
    };
    remote::daemon(interval, &pw)
}

fn cmd_device_approve(path: &PathBuf, stdin: bool, id: &str) -> Result<()> {
    let (file, _mk, _salt) = open_vault(path, stdin)?;
    remote::approve_device(&file, id)?;
    println!("已批准设备 {id}（grant 已写入服务端；对方可完成加入）");
    Ok(())
}

fn cmd_join(
    path: &PathBuf,
    stdin: bool,
    server: &str,
    account: Option<&str>,
    issuer: &str,
    recovery_stdin: bool,
) -> Result<()> {
    if path.exists() {
        bail!(
            "本地库已存在：{}；加入新设备请使用新的 LKV_HOME 或先移走旧库",
            path.display()
        );
    }
    // 生产：优先用已有 OIDC 登录；否则自动走一次扫码登录。dev：允许 --account。
    let existing_auth = auth::load()?;
    let account = match (account, existing_auth) {
        (Some(a), Some(auth)) if auth.account_id != a => {
            bail!("--account（{a}）与已登录账户（{}）不一致", auth.account_id)
        }
        (Some(a), _) => a.to_string(),
        (None, Some(auth)) => auth.account_id.clone(),
        (None, None) => {
            println!("未登录：先完成微信扫码登录…");
            let a = auth::login(issuer)?;
            a.account_id
        }
    };
    if !recovery_stdin {
        let result = remote::self_join::self_join(
            server,
            &account,
            read_master_password(stdin, false)?.as_slice(),
        )?;
        let mut remote = result.remote;
        let mat = result.material;
        let pw = read_master_password(stdin, true)?;
        store::init_with_options(&pw, path, store::VaultMode::Online, false)?;
        let (mut file, mk, salt) = store::open_with_key(&pw, path)?;
        file.ark = mat.ark;
        file.meta_key = mat.meta_key;
        store::save(&file, &mk, &salt, path)?;
        if !result.already_active {
            remote::complete_device(&remote)?;
        }
        let msg = remote::sync_with(&mut remote, &pw, path)?;
        remote::save(&remote)?;
        println!("已加入账户并完成同步（无需恢复码）：{msg}");
        return Ok(());
    }
    let code = read_line_stdin().context("读取恢复码失败")?;
    let rk = keys::decode_recovery_code(&code).map_err(|e| anyhow::anyhow!("恢复码无效：{e}"))?;
    let remote = remote::enroll(server, &account)?;
    println!("设备已登记：{}（等待旧设备批准…）", remote.device_id);
    let grant = loop {
        match remote::fetch_grant(&remote)? {
            Some(g) => break g,
            None => std::thread::sleep(std::time::Duration::from_secs(3)),
        }
    };
    let mat = remote::decrypt_grant(&grant, &rk)?;
    let pw = read_master_password(stdin, true)?;
    let _ = store::init(&pw, path)?;
    let (mut file, mk, salt) = store::open_with_key(&pw, path)?;
    file.ark = mat.ark;
    file.meta_key = mat.meta_key;
    file.recovery_key = Some(rk);
    store::save(&file, &mk, &salt, path)?;
    remote::complete_device(&remote)?;
    println!("设备加入完成：{}；开始首次同步…", remote.device_id);
    println!("{}", remote::sync(&pw)?);
    Ok(())
}

fn cmd_devices() -> Result<()> {
    let v = remote::devices()?;
    for d in v["devices"].as_array().cloned().unwrap_or_default() {
        println!(
            "{}\t{}\t{}\t{}",
            d["id"].as_str().unwrap_or(""),
            d["platform"].as_str().unwrap_or(""),
            d["status"].as_str().unwrap_or(""),
            d["created_at"].as_str().unwrap_or("")
        );
    }
    Ok(())
}

fn cmd_device_revoke(id: &str) -> Result<()> {
    remote::revoke_device(id)?;
    println!("已撤销设备 {id}");
    Ok(())
}

fn cmd_lock_all() -> Result<()> {
    let v = remote::lock_all()?;
    println!("已锁定所有设备：lock_epoch={}", v["lock_epoch"]);
    Ok(())
}

fn cmd_cloud_init(path: &PathBuf, stdin: bool, server: &str, account: &str) -> Result<()> {
    if !path.exists() {
        bail!("本地库不存在，请先 `lkv init`");
    }
    let pw = read_master_password(stdin, false)?;
    let r = remote::cloud_init(server, account, &pw)?;
    println!(
        "已上传密钥包装：server={} account={} device={}",
        r.server, r.account_id, r.device_id
    );
    Ok(())
}

fn cmd_sync(path: &PathBuf, stdin: bool) -> Result<()> {
    if !path.exists() {
        bail!("本地库不存在，请先 `lkv init`");
    }
    let (file, _mk, _salt) = open_vault(path, stdin)?;
    if file.mode != store::VaultMode::Online {
        println!("仅保存在本机，未执行云同步（mode={}）。", file.mode);
        return Ok(());
    }
    let pw = read_master_password(stdin, false)?;
    println!("{}", remote::sync(&pw)?);
    let (current, _mk, _salt) = store::open_with_key(&pw, path)?;
    if !current.conflicts.is_empty() {
        bail!(
            "仍有 {} 个条目存在字段冲突，请用 `lkv conflicts` / `lkv resolve` 处理",
            current.conflicts.len()
        );
    }
    Ok(())
}

fn cmd_export(path: &PathBuf, stdin: bool, out: &str) -> Result<()> {
    if !path.exists() {
        bail!("本地库不存在");
    }
    let master = read_master_password(stdin, false)?;
    let (file, _mk, _salt) = store::open_with_key(&master, path).context("本地库解锁失败")?;
    let pw = export_password(true)?;
    store::write_export(&file, &PathBuf::from(out), &pw)?;
    println!("已导出到 {out}（独立导出密码加密）");
    Ok(())
}

fn cmd_import(path: &PathBuf, stdin: bool, file: &str) -> Result<()> {
    if !path.exists() {
        bail!("本地库不存在，请先 `lkv init` 再导入");
    }
    let master = read_master_password(stdin, false)?;
    let (mut local, mk, salt) = store::open_with_key(&master, path).context("本地库解锁失败")?;
    let pw = export_password(false)?;
    let incoming = store::read_export(&PathBuf::from(file), &pw)
        .context("导出文件解密失败（密码错误或格式不符）")?;

    if local.items.is_empty() {
        // 空库：直接采用导出方的账户密钥与条目（相当于换机/恢复）
        local.ark = incoming.ark;
        local.meta_key = incoming.meta_key;
        local.items = incoming.items;
        store::save(&local, &mk, &salt, path)?;
        let code = store::reset_recovery(&local)?;
        println!(
            "已导入 {} 条并接管账户密钥；新的恢复码（只显示一次）：",
            local.items.len()
        );
        println!("{code}");
        return Ok(());
    }

    let mut added = 0usize;
    for src in incoming.items {
        if local.items.iter().any(|x| x.id == src.id) {
            continue;
        }
        let item = if incoming.ark == local.ark && incoming.meta_key == local.meta_key {
            src
        } else {
            // 不同账户密钥：用源密钥解密后再用本地密钥重加密
            let src_aad_m = crypto::make_aad(ACCOUNT, "meta_payload", &src.id, src.rev, 1);
            let src_aad_s = crypto::make_aad(ACCOUNT, "secret_payload", &src.id, src.rev, 1);
            let meta = linkee_vault_core::payload::decrypt_meta(
                &incoming.meta_key,
                &src.meta_ct,
                &src_aad_m,
            )
            .map_err(|e| anyhow::anyhow!("导入条目元数据解密失败: {e}"))?;
            let src_key = keys::derive_item_key(&incoming.ark, src.id.as_bytes(), src.rev);
            let secret =
                linkee_vault_core::payload::decrypt_secret(&src_key, &src.secret_ct, &src_aad_s)
                    .map_err(|e| anyhow::anyhow!("导入条目内容解密失败: {e}"))?;
            let dst_key = keys::derive_item_key(&local.ark, src.id.as_bytes(), src.rev);
            let dst_aad_m = crypto::make_aad(ACCOUNT, "meta_payload", &src.id, src.rev, 1);
            let dst_aad_s = crypto::make_aad(ACCOUNT, "secret_payload", &src.id, src.rev, 1);
            store::StoredItem {
                id: src.id,
                rev: src.rev,
                meta_ct: linkee_vault_core::payload::encrypt_meta(
                    &local.meta_key,
                    &meta,
                    &dst_aad_m,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?,
                secret_ct: linkee_vault_core::payload::encrypt_secret(
                    &dst_key, &secret, &dst_aad_s,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?,
            }
        };
        local.items.push(item);
        added += 1;
    }
    store::save(&local, &mk, &salt, path)?;
    println!("已导入 {added} 条（本地库共 {} 条）", local.items.len());
    Ok(())
}

fn export_password(confirm: bool) -> Result<Vec<u8>> {
    if let Ok(p) = std::env::var("LKV_EXPORT_PASSWORD") {
        return Ok(p.into_bytes());
    }
    let p = rpassword::prompt_password("导出密码: ")?;
    if confirm {
        let p2 = rpassword::prompt_password("确认导出密码: ")?;
        if p != p2 || p.is_empty() {
            bail!("导出密码不一致或为空");
        }
    }
    Ok(p.into_bytes())
}

fn cmd_generate(length: usize, charset: &str) -> Result<()> {
    if length == 0 || length > 256 || charset.is_empty() {
        bail!("参数不合法");
    }
    let bytes = crypto::random_bytes::<256>();
    let chars: Vec<char> = charset.chars().collect();
    let out: String = (0..length)
        .map(|i| chars[bytes[i] as usize % chars.len()])
        .collect();
    println!("{out}");
    Ok(())
}

fn cmd_account_delete(yes: bool) -> Result<()> {
    if !yes {
        bail!("危险操作：会删除云端账户全部数据且不可恢复；确认请加 --yes");
    }
    let v = remote::delete_account()?;
    println!("账户已删除：{v}");
    Ok(())
}

fn cmd_doctor(path: &PathBuf, json: bool) -> Result<()> {
    let exists = path.exists();
    let mode = match remote::load() {
        Ok(Some(_)) => store::VaultMode::Online,
        _ => store::VaultMode::Offline,
    };
    let keychain_set = keychain::get_master_password().is_some();
    let remote_info = remote::load().ok().flatten();
    let daemon = daemon_installed();
    let update_status = update::cache_status();
    if json {
        let out = serde_json::json!({
            "home": store::home_dir().display().to_string(),
            "vault": {
                "path": path.display().to_string(),
                "exists": exists,
                "mode": mode.to_string(),
            },
            "audit": store::audit_path().display().to_string(),
            "keychain": keychain_set,
            "cloud": remote_info.as_ref().map(|r| serde_json::json!({
                "server": r.server,
                "account_prefix": &r.account_id[..r.account_id.len().min(8)],
                "failed_items": r.failed.len(),
            })),
            "daemon": daemon,
            "update": update_status,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    println!("lkv doctor");
    println!("  home: {}", store::home_dir().display());
    println!(
        "  vault: {} ({})",
        path.display(),
        if exists { "存在" } else { "不存在" }
    );
    if exists {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(md) = std::fs::metadata(path) {
                println!("  vault_mode: {:o}", md.permissions().mode() & 0o777);
            }
        }
        println!("  audit: {}", store::audit_path().display());
        println!("  mode: {mode}");
    }
    println!(
        "  keychain: {}",
        if keychain_set {
            "已配置"
        } else {
            "未配置（lkv keychain-set）"
        }
    );
    match &remote_info {
        Some(r) => {
            println!(
                "  cloud: {} account={}…",
                r.server,
                &r.account_id[..r.account_id.len().min(8)]
            );
            // 一条坏数据不再拖垮整次同步，代价是它需要被看见（2026-12-04）。
            if !r.failed.is_empty() {
                println!(
                    "  sync_failed: {} 个条目被服务端拒绝，已跳过（修改/删除后会自动重试）",
                    r.failed.len()
                );
                for (id, reason) in r.failed.iter().take(5) {
                    println!("    · {id} {reason}");
                }
            }
        }
        None => println!("  cloud: 未绑定（lkv login）"),
    }
    println!(
        "  daemon: {}",
        if daemon {
            "已安装"
        } else {
            "未安装（lkv install）"
        }
    );
    if let Some(s) = update_status {
        println!("  update: {s}");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn daemon_installed() -> bool {
    plist_path().map(|p| p.exists()).unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn daemon_installed() -> bool {
    systemd_unit_path().map(|p| p.exists()).unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn daemon_installed() -> bool {
    let task = std::process::Command::new("schtasks")
        .args(["/Query", "/TN", DAEMON_TASK])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    task || run_key_exists()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn daemon_installed() -> bool {
    false
}

fn open_vault(path: &PathBuf, stdin: bool) -> Result<(VaultFile, [u8; 32], Vec<u8>)> {
    let pw = read_master_password(stdin, false)?;
    open_vault_with_password(path, &pw)
}

/// 用已读到的主密码打开本地库；MCP / request 等长驻场景复用。
pub(crate) fn open_vault_with_password(
    path: &PathBuf,
    password: &[u8],
) -> Result<(VaultFile, [u8; 32], Vec<u8>)> {
    if !path.exists() {
        bail!("本地库不存在，请先执行 `lkv init`");
    }
    match store::open_with_key(password, path) {
        Ok((file, mk, salt)) => {
            store::clear_unlock_failures();
            let _ = remote::report_audit(
                "unlock",
                "",
                &file.meta_key,
                "解锁成功",
                &format!("platform:{}", std::env::consts::OS),
                "success",
            );
            Ok((file, mk, salt))
        }
        Err(e) => {
            let count = store::record_unlock_failure();
            let _ = remote::report_unlock_failure("failed");
            if count >= 3 {
                eprintln!("\n⚠️  主密码已连续失败 {} 次。\n", count);
                eprintln!("如果您忘记了主密码，可以使用以下方式恢复：");
                eprintln!("  1. 使用恢复密钥重置主密码：lkv recover");
                eprintln!("  2. 如果有其他已登录设备，可以在新设备上重新加入");
                eprintln!("\n重要提示：");
                eprintln!("  • 我们永远不会要求您输入主密码或恢复密钥");
                eprintln!("  • 恢复密钥在初始化时只显示一次，请确认您已离线保存");
                eprintln!("  • 如需帮助，请访问 https://linkee.top/vault/help\n");
            }
            Err(anyhow::anyhow!("解锁失败（主密码错误或文件损坏）: {e}"))
        }
    }
}

/// 人工安全输入并直接写入（CLI `lkv request`）；AI/脚本只看到成功状态。
fn cmd_request(
    path: &PathBuf,
    password_stdin: bool,
    name: &str,
    field: &str,
    env: Option<String>,
    title: &str,
) -> Result<()> {
    let prompt = format!("为「{name}」输入 {field} 的值（不会显示，也不会进入 AI 上下文）");
    let value = mcp::secure_prompt(&prompt, title)?;
    if value.is_empty() {
        bail!("Secret 不能为空");
    }
    let password = read_master_password(password_stdin, false)?;
    let out = store_secret_value(path, &password, name, field, env, value, "lkv-request")?;
    println!(
        "已安全写入「{}/{}」（id={}，rev={}），值未回显。",
        out.title, field, out.id, out.rev
    );
    Ok(())
}

fn read_master_password(stdin: bool, confirm: bool) -> Result<Vec<u8>> {
    // 显式 --password-stdin 必须优先于缓存凭据，否则演练和脚本传入的密码会被静默忽略。
    if stdin {
        let mut s = String::new();
        std::io::stdin().lock().read_line(&mut s)?;
        let s = s.trim_end_matches(['\r', '\n']).to_string();
        if s.is_empty() {
            bail!("主密码为空");
        }
        return Ok(s.into_bytes());
    }
    if let Ok(p) = std::env::var("LKV_MASTER_PASSWORD") {
        return Ok(p.into_bytes());
    }
    if let Some(p) = keychain::get_master_password() {
        return Ok(p);
    }
    let p = rpassword::prompt_password("主密码: ")?;
    if confirm {
        let p2 = rpassword::prompt_password("确认主密码: ")?;
        if p != p2 {
            bail!("两次输入不一致");
        }
    }
    Ok(p.into_bytes())
}

fn read_line_stdin() -> Result<String> {
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

pub(crate) fn find_item<'a>(file: &'a VaultFile, name: &str) -> Result<&'a store::StoredItem> {
    if let Some(it) = file.items.iter().find(|it| it.id == name) {
        return Ok(it);
    }
    for it in &file.items {
        if decrypt_title(&file.meta_key, it)
            .map(|t| t == name)
            .unwrap_or(false)
        {
            return Ok(it);
        }
    }
    bail!("条目不存在：{name}")
}

fn decrypt_title(meta_key: &[u8; 32], item: &store::StoredItem) -> Result<String> {
    let aad = crypto::make_aad(ACCOUNT, "meta_payload", &item.id, item.rev, 1);
    let meta = linkee_vault_core::payload::decrypt_meta(meta_key, &item.meta_ct, &aad)
        .map_err(|_| anyhow::anyhow!("元数据解密失败"))?;
    Ok(meta.title)
}

fn fingerprint(key: &[u8; 32]) -> String {
    let h = crypto::hkdf32(key, b"fingerprint", b"linkee-vault/fingerprint/v1");
    h[..8].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(target_os = "windows")]
const DAEMON_TASK: &str = "LinkeeVaultDaemon";

#[cfg(target_os = "windows")]
const RUN_KEY: &str = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run";

/// 登录自启的命令行（计划任务与用户启动项共用）。
#[cfg(target_os = "windows")]
fn autostart_command(exe: &std::path::Path) -> String {
    format!("\"{}\" daemon --interval 30", exe.display())
}

#[cfg(target_os = "windows")]
fn create_logon_task(task_cmd: &str) -> bool {
    std::process::Command::new("schtasks")
        .args([
            "/Create",
            "/F",
            "/SC",
            "ONLOGON",
            "/TN",
            DAEMON_TASK,
            "/TR",
            task_cmd,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// 回退方案：写 `HKCU\...\Run`。用 `.reg` 导入而不是 `reg add /d`，
/// 避免命令行里的引号被 reg.exe 解析坏（值里必须有带引号的 exe 路径）。
#[cfg(target_os = "windows")]
fn run_key_set(command: &str) -> Result<()> {
    let path = std::env::temp_dir().join(format!("lkv-autostart-{}.reg", std::process::id()));
    let escaped = command.replace('\\', "\\\\").replace('"', "\\\"");
    let body = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{RUN_KEY}]\r\n\"{DAEMON_TASK}\"=\"{escaped}\"\r\n"
    );
    // reg import 认 UTF-16LE（带 BOM）；用户目录可能含中文，不能按 ASCII 写
    let mut bytes = vec![0xFFu8, 0xFEu8];
    for unit in body.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&path, &bytes)?;
    let out = std::process::Command::new("reg")
        .arg("import")
        .arg(&path)
        .output()?;
    let _ = std::fs::remove_file(&path);
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        bail!("写入用户启动项失败（HKCU Run）：{}", detail.trim());
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn run_key_exists() -> bool {
    std::process::Command::new("reg")
        .args(["query", RUN_KEY, "/v", DAEMON_TASK])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// 立刻后台起一次 daemon（无窗口），让同步立即生效；失败不阻塞安装。
#[cfg(target_os = "windows")]
fn start_daemon_now(exe: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new(exe)
        .args(["daemon", "--interval", "30"])
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// 当前进程的 PATH 里是否已有这个目录（用于避免装出两份各自变旧的二进制）。
#[cfg(target_os = "windows")]
fn path_contains_dir(dir: &std::path::Path) -> bool {
    let want = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    std::env::var("PATH")
        .unwrap_or_default()
        .split(';')
        .filter(|p| !p.trim().is_empty())
        .any(|p| {
            let p = p.trim();
            std::fs::canonicalize(p).unwrap_or_else(|_| std::path::PathBuf::from(p)) == want
        })
}

#[cfg(target_os = "windows")]
fn install_windows() -> Result<()> {
    let exe = std::env::current_exe()?;
    let exe_dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| exe.clone());
    // 已经在 PATH 上（例如 ~/.local/bin）就直接用它，不再复制第二份，
    // 免得两份二进制各自更新、越走越旧。
    let dest = if path_contains_dir(&exe_dir) {
        exe.clone()
    } else {
        let local =
            std::env::var("LOCALAPPDATA").map_err(|_| anyhow::anyhow!("LOCALAPPDATA 未设置"))?;
        let dir = std::path::PathBuf::from(local)
            .join("LinkeeVault")
            .join("bin");
        std::fs::create_dir_all(&dir)?;
        let dest = dir.join("lkv.exe");
        if std::fs::canonicalize(&exe).ok() != std::fs::canonicalize(&dest).ok() {
            std::fs::copy(&exe, &dest)?;
        }
        // 用户 PATH（只写用户变量，不碰系统 PATH）
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &format!(
                "$p=[Environment]::GetEnvironmentVariable('Path','User'); if($p -notlike '*{}*'){{[Environment]::SetEnvironmentVariable('Path', $p + ';{}', 'User')}}",
                dir.display(), dir.display())])
            .status();
        dest
    };

    let cmd = autostart_command(&dest);
    // 非管理员创建 ONLOGON 计划任务会被系统拒绝（Access is denied），
    // 此时回退到用户启动项，保证「不需要提权也能开机自启」。
    let how = if create_logon_task(&cmd) {
        "计划任务 LinkeeVaultDaemon"
    } else {
        run_key_set(&cmd)?;
        "用户启动项 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    };
    start_daemon_now(&dest);
    println!("已安装：{}；已注册登录自启（{}）", dest.display(), how);
    if keychain::get_master_password().is_none() {
        println!(
            "提示：先运行 `lkv keychain-set` 保存主密码，后台才解得出库；保存后会自动在后台跑起来"
        );
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn uninstall_windows() -> Result<()> {
    let _ = std::process::Command::new("schtasks")
        .args(["/Delete", "/F", "/TN", DAEMON_TASK])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let _ = std::process::Command::new("reg")
        .args(["delete", RUN_KEY, "/v", DAEMON_TASK, "/f"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    println!("已移除登录自启（计划任务与用户启动项都已清理）");
    Ok(())
}

#[cfg(test)]
mod init_mode_tests {
    #[test]
    fn choice_defaults_offline_and_accepts_online() {
        assert_eq!(
            super::init_mode_from_choice(""),
            super::store::VaultMode::Offline
        );
        assert_eq!(
            super::init_mode_from_choice("1"),
            super::store::VaultMode::Offline
        );
        assert_eq!(
            super::init_mode_from_choice("2\n"),
            super::store::VaultMode::Online
        );
    }

    #[test]
    fn wizard_picks_deduplicates_and_filters_bounds() {
        assert_eq!(super::parse_wizard_picks("", 3), Vec::<usize>::new());
        assert_eq!(super::parse_wizard_picks("1, 3 1 99 0", 3), vec![0, 2]);
    }
}
