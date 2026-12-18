//! 微信/OIDC 账户 + 主密码自助加入：服务端只见密文包装。

use anyhow::{Context, Result, bail};
use base64::Engine;
use linkee_vault_core::{crypto, keys};

use super::{B64, RecoveryMaterial, Remote, devicekey, hex16, unb64, with_auth};

pub struct SelfJoinResult {
    pub remote: Remote,
    pub material: RecoveryMaterial,
    pub already_active: bool,
}

pub fn self_join(server: &str, account: &str, password: &[u8]) -> Result<SelfJoinResult> {
    let sk = devicekey::load_or_create().context("生成本机设备密钥失败")?;
    let pubkey = devicekey::public_sec1(&sk);
    let body = serde_json::json!({
        "pubkey": B64.encode(pubkey),
        "name_ct": B64.encode(crypto::random_bytes::<32>()),
        "platform": std::env::consts::OS,
        "hostname": super::local_hostname(),
    });
    let url = format!("{server}/vault/api/v1/devices/self-join");
    // 生产中间件即使对 self-join 豁免设备签名，也要求合法的设备 ID 头。
    let req = with_auth(
        ureq::post(&url)
            .set("X-LKV-Account", account)
            .set("X-LKV-Device", &hex16()),
    );
    let resp = req.send_json(body);
    let value: serde_json::Value = match resp {
        Ok(response) => response.into_json()?,
        Err(ureq::Error::Status(code, response)) => {
            let msg = response.into_string().unwrap_or_default();
            bail!("主密码自助加入失败（HTTP {code}）：{msg}");
        }
        Err(e) => bail!("主密码自助加入请求失败：{e}"),
    };
    let salt = unb64(value["salt"].as_str().unwrap_or_default())?;
    let master_wrap = unb64(value["master_wrap"].as_str().unwrap_or_default())?;
    let meta_wrap = unb64(value["meta_wrap"].as_str().unwrap_or_default())?;
    let device_id = value["device_id"]
        .as_str()
        .context("自助加入缺少 device_id")?
        .to_string();

    // 主密码只在本机派生 KEK；AEAD tag 校验通过即证明密码正确。
    let mk = crypto::derive_master_key(password, &salt, crypto::KdfParams::default())
        .context("主密码派生失败")?;
    let kek = keys::derive_kek(&mk, account);
    let master_aad = crypto::make_aad(account, "master_wrap", "", 0, 1);
    let meta_aad = crypto::make_aad(account, "meta_wrap", "", 0, 1);
    let ark = keys::unwrap_key(&kek, &master_wrap, &master_aad)
        .map_err(|_| anyhow::anyhow!("主密码错误，无法解开云端保险库"))?;
    let meta_key = keys::unwrap_key(&kek, &meta_wrap, &meta_aad)
        .map_err(|_| anyhow::anyhow!("主密码错误，无法解开云端元数据"))?;
    let remote = Remote {
        server: server.to_string(),
        account_id: account.to_string(),
        device_id,
        hostname_reported: true, // self-join 注册时已带 hostname
        ..Remote::default()
    };
    let already_active = value["status"].as_str().unwrap_or("pending") == "active";
    Ok(SelfJoinResult {
        remote,
        material: RecoveryMaterial { ark, meta_key },
        already_active,
    })
}
