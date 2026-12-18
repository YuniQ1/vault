// 生成 WASM 测试夹具：临时库 → meta_wrap + 期望 meta_key（host 运行，不参与 wasm 构建）。
use linkee_vault_cli::store;
use linkee_vault_core::{crypto, keys};

fn main() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let password = b"fixture-pass";
    store::init(password, &path).unwrap();
    let (file, mk, salt) = store::open_with_key(password, &path).unwrap();
    let account = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let kek = keys::derive_kek(&mk, account);
    let aad = crypto::make_aad(account, "meta_wrap", "", 0, 1);
    let wrap = keys::wrap_key(&kek, &file.meta_key, &aad).unwrap();
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    println!("{}", serde_json::json!({
        "password": "fixture-pass",
        "account": account,
        "salt": b64(&salt),
        "m": 65536, "t": 3, "p": 4,
        "meta_wrap": b64(&wrap),
        "expected_meta_key": b64(&file.meta_key),
    }));
}
