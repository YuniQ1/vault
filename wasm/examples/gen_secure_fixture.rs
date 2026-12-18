use std::collections::BTreeMap;

use base64::Engine;
use linkee_vault_core::{crypto, keys, payload};

fn b64(v: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(v)
}

fn main() {
    let password = b"test-password";
    let salt = [1u8; 16];
    let params = crypto::KdfParams { m_cost: 65536, t_cost: 3, p_cost: 4 };
    let account = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let mk = crypto::derive_master_key(password, &salt, params).unwrap();
    let kek = keys::derive_kek(&mk, account);
    let ark = [7u8; 32];
    let meta_key = [8u8; 32];
    let master = keys::wrap_key(&kek, &ark, &crypto::make_aad(account, "master_wrap", "", 0, 1)).unwrap();
    let meta = keys::wrap_key(&kek, &meta_key, &crypto::make_aad(account, "meta_wrap", "", 0, 1)).unwrap();
    let id = "aabbccddeeff00112233445566778899";
    let rev = 3;
    let secret = payload::SecretPayload {
        schema_version: 2,
        username: None,
        password: None,
        fields: vec![
            payload::Field { field_id: Some("a".repeat(32)), key: "ak".into(), value: "test-ak".into(), env: Some("AK".into()), hidden: true, extra: BTreeMap::new() },
            payload::Field { field_id: Some("b".repeat(32)), key: "sk".into(), value: "test-sk".into(), env: Some("SK".into()), hidden: true, extra: BTreeMap::new() },
        ],
        notes: None,
        extra: BTreeMap::new(),
    };
    let item_key = keys::derive_item_key(&ark, id.as_bytes(), rev);
    let aad = crypto::make_aad("local", "secret_payload", id, rev, 1);
    let ct = payload::encrypt_secret(&item_key, &secret, &aad).unwrap();
    let value = serde_json::json!({
        "kdf": {"m": params.m_cost, "t": params.t_cost, "p": params.p_cost},
        "salt": b64(&salt),
        "master_wrap": b64(&master),
        "meta_wrap": b64(&meta),
        "key_version": 1,
        "items": [{
            "item_id": id, "rev": rev, "title": "aliyun-aksk",
            "meta_ct": "", "secret_ct": b64(&ct), "deleted": false,
        }],
    });
    println!("{value}");
}
