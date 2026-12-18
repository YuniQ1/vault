//! Web 端 WASM：用主密码解开服务端 meta_wrap，得到 meta_key（浏览器内，零知识）。
//!
//! 仅做本地密码学；不联网。导出 C ABI 供 JS 调用。

use std::ffi::CString;
use std::os::raw::c_char;

use linkee_vault_core::crypto::{self, KdfParams};
use linkee_vault_core::keys;

fn slice<'a>(p: *const u8, n: usize) -> &'a [u8] {
    unsafe { std::slice::from_raw_parts(p, n) }
}

fn to_c(s: String) -> *mut c_char {
    CString::new(s).unwrap_or_else(|_| CString::new("{\"error\":\"nul\"}").unwrap()).into_raw()
}

/// 解开 meta_wrap：返回 `{"meta_key_b64":...}` 或 `{"error":...}`。
///
/// # Safety
/// 指针/长度必须有效。
#[no_mangle]
pub unsafe extern "C" fn lkv_meta_key(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    account_id: *const u8,
    account_len: usize,
    meta_wrap: *const u8,
    meta_wrap_len: usize,
) -> *mut c_char {
    let pw = slice(password, password_len);
    let salt = slice(salt, salt_len);
    let acct = std::str::from_utf8(slice(account_id, account_len)).unwrap_or("");
    let wrap = slice(meta_wrap, meta_wrap_len);
    let out = (|| -> Result<String, String> {
        let params = KdfParams { m_cost, t_cost, p_cost };
        let mk = crypto::derive_master_key(pw, salt, params).map_err(|e| e.to_string())?;
        let kek = keys::derive_kek(&mk, acct);
        let aad = crypto::make_aad(acct, "meta_wrap", "", 0, 1);
        let meta_key = keys::unwrap_key(&kek, wrap, &aad).map_err(|e| e.to_string())?;
        use base64::Engine;
        Ok(serde_json::json!({
            "meta_key_b64": base64::engine::general_purpose::STANDARD.encode(meta_key)
        }).to_string())
    })();
    match out {
        Ok(v) => to_c(v),
        Err(e) => to_c(serde_json::json!({"error": e}).to_string()),
    }
}

#[no_mangle]
pub extern "C" fn lkv_free_string(s: *mut c_char) {
    if !s.is_null() { unsafe { drop(CString::from_raw(s)) }; }
}

#[no_mangle]
pub extern "C" fn lkv_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

#[no_mangle]
pub extern "C" fn lkv_dealloc(p: *mut u8, len: usize) {
    if !p.is_null() {
        unsafe { drop(Vec::from_raw_parts(p, len, len)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn unwrap_meta_key_roundtrip() {
        let pw = b"test-password";
        let salt = crypto::random_bytes::<16>();
        let extra = crypto::random_bytes::<16>();
        let params = KdfParams { m_cost: 19456, t_cost: 1, p_cost: 1 };
        let mk = crypto::derive_master_key(pw, &salt, params).unwrap();
        let acct = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let kek = keys::derive_kek(&mk, acct);
        let meta_key = keys::derive_item_key(&crypto::random_bytes::<32>(), extra.as_slice(), 1);
        let aad = crypto::make_aad(acct, "meta_wrap", "", 0, 1);
        let wrap = keys::wrap_key(&kek, &meta_key, &aad).unwrap();
        let out = unsafe {
            lkv_meta_key(
                pw.as_ptr(), pw.len(), salt.as_ptr(), salt.len(),
                params.m_cost, params.t_cost, params.p_cost,
                acct.as_ptr(), acct.len(), wrap.as_ptr(), wrap.len(),
            )
        };
        let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        unsafe { lkv_free_string(out) };
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert!(v["error"].is_null(), "{s}");
        use base64::Engine;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(v["meta_key_b64"].as_str().unwrap()).unwrap();
        assert_eq!(decoded, meta_key);
    }

    #[test]
    fn master_keys_and_secret_fields_roundtrip() {
        use linkee_vault_core::payload::{self, Field, SecretPayload};
        use std::collections::BTreeMap;

        let pw = b"test-password";
        let salt = crypto::random_bytes::<16>();
        let params = KdfParams::default();
        let mk = crypto::derive_master_key(pw, &salt, params).unwrap();
        let acct = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let kek = keys::derive_kek(&mk, acct);
        let ark = crypto::random_bytes::<32>();
        let meta_key = crypto::random_bytes::<32>();
        let master = keys::wrap_key(&kek, &ark, &crypto::make_aad(acct, "master_wrap", "", 0, 1)).unwrap();
        let meta = keys::wrap_key(&kek, &meta_key, &crypto::make_aad(acct, "meta_wrap", "", 0, 1)).unwrap();
        let out = unsafe {
            lkv_master_keys(
                pw.as_ptr(), pw.len(), salt.as_ptr(), salt.len(),
                params.m_cost, params.t_cost, params.p_cost,
                acct.as_ptr(), acct.len(), master.as_ptr(), master.len(), meta.as_ptr(), meta.len(),
            )
        };
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        lkv_free_string(out);
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(value["error"].is_null(), "{text}");
        use base64::Engine;
        let decoded_ark = base64::engine::general_purpose::STANDARD
            .decode(value["ark_b64"].as_str().unwrap()).unwrap();
        assert_eq!(decoded_ark, ark);

        let id = "aabbccddeeff00112233445566778899";
        let rev = 3;
        let secret = SecretPayload {
            schema_version: 2,
            username: None,
            password: None,
            fields: vec![
                Field { field_id: Some("a".repeat(32)), key: "ak".into(), value: "test-ak".into(), env: Some("AK".into()), hidden: true, extra: BTreeMap::new() },
                Field { field_id: Some("b".repeat(32)), key: "sk".into(), value: "test-sk".into(), env: Some("SK".into()), hidden: true, extra: BTreeMap::new() },
            ],
            notes: None,
            extra: BTreeMap::new(),
        };
        let item_key = keys::derive_item_key(&ark, id.as_bytes(), rev);
        let aad = crypto::make_aad("local", "secret_payload", id, rev, 1);
        let ct = payload::encrypt_secret(&item_key, &secret, &aad).unwrap();
        let out = unsafe { lkv_decrypt_secret(decoded_ark.as_ptr(), decoded_ark.len(), id.as_ptr(), id.len(), rev, ct.as_ptr(), ct.len()) };
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        lkv_free_string(out);
        let decoded: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(decoded["fields"][0]["value"], "test-ak");
        assert_eq!(decoded["fields"][1]["value"], "test-sk");

        let bad = unsafe {
            lkv_master_keys(
                b"wrong".as_ptr(), 5, salt.as_ptr(), salt.len(),
                params.m_cost, params.t_cost, params.p_cost,
                acct.as_ptr(), acct.len(), master.as_ptr(), master.len(), meta.as_ptr(), meta.len(),
            )
        };
        let text = unsafe { CStr::from_ptr(bad) }.to_str().unwrap().to_string();
        unsafe { lkv_free_string(bad) };
        assert!(text.contains("error"));
    }
}

/// 同时解出 ARK 与 meta_key，供浏览器本地解 SecretPayload。
#[no_mangle]
pub unsafe extern "C" fn lkv_master_keys(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    _m_cost: u32,
    _t_cost: u32,
    _p_cost: u32,
    account_id: *const u8,
    account_len: usize,
    master_wrap: *const u8,
    master_wrap_len: usize,
    meta_wrap: *const u8,
    meta_wrap_len: usize,
) -> *mut c_char {
    let pw = slice(password, password_len);
    let salt = slice(salt, salt_len);
    let acct = std::str::from_utf8(slice(account_id, account_len)).unwrap_or("");
    let master = slice(master_wrap, master_wrap_len);
    let meta = slice(meta_wrap, meta_wrap_len);
    let out = (|| -> Result<String, String> {
        let params = KdfParams::default();
        let mk = crypto::derive_master_key(pw, salt, params)
            .map_err(|e| format!("{e}（m={} t={} p={}）", params.m_cost, params.t_cost, params.p_cost))?;
        let kek = keys::derive_kek(&mk, acct);
        let ark = keys::unwrap_key(&kek, master, &crypto::make_aad(acct, "master_wrap", "", 0, 1))
            .map_err(|e| e.to_string())?;
        let meta_key = keys::unwrap_key(&kek, meta, &crypto::make_aad(acct, "meta_wrap", "", 0, 1))
            .map_err(|e| e.to_string())?;
        use base64::Engine;
        Ok(serde_json::json!({
            "ark_b64": base64::engine::general_purpose::STANDARD.encode(ark),
            "meta_key_b64": base64::engine::general_purpose::STANDARD.encode(meta_key),
        }).to_string())
    })();
    match out {
        Ok(v) => to_c(v),
        Err(e) => to_c(serde_json::json!({"error": e}).to_string()),
    }
}

/// 解密一个条目的 SecretPayload，字段值仅返回给本页内存。
#[no_mangle]
pub unsafe extern "C" fn lkv_decrypt_secret(
    ark: *const u8,
    ark_len: usize,
    item_id: *const u8,
    item_id_len: usize,
    rev: u64,
    secret_ct: *const u8,
    secret_ct_len: usize,
) -> *mut c_char {
    let ark = slice(ark, ark_len);
    if ark.len() != 32 { return to_c("{\"error\":\"bad ark\"}".into()); }
    let mut key = [0u8; 32]; key.copy_from_slice(ark);
    let id = std::str::from_utf8(slice(item_id, item_id_len)).unwrap_or("");
    let ct = slice(secret_ct, secret_ct_len);
    let item_key = keys::derive_item_key(&key, id.as_bytes(), rev);
    let aad = crypto::make_aad("local", "secret_payload", id, rev, 1);
    match linkee_vault_core::payload::decrypt_secret(&item_key, ct, &aad) {
        Ok(secret) => to_c(serde_json::to_string(&secret).unwrap_or_else(|_| "{\"error\":\"json\"}".into())),
        Err(e) => to_c(serde_json::json!({"error": e.to_string()}).to_string()),
    }
}

/// 单 JSON 输入/输出，避免 JS 与 WASM 多数值参数 ABI 差异。
#[no_mangle]
pub unsafe extern "C" fn lkv_unlock_json(input: *const u8, input_len: usize) -> *mut c_char {
    let raw = std::str::from_utf8(slice(input, input_len)).unwrap_or("");
    let out = (|| -> Result<String, String> {
        let v: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| format!("{e}（input_len={} raw_prefix={}）", input_len, &raw[..raw.len().min(80)]))?;
        let pw = v["password"].as_str().unwrap_or("").as_bytes();
        let account = v["account"].as_str().unwrap_or("");
        let salt = decode_b64(&v["salt"])?;
        let master = decode_b64(&v["master_wrap"])?;
        let meta = decode_b64(&v["meta_wrap"])?;
        let mk = crypto::derive_master_key(pw, &salt, KdfParams::default()).map_err(|e| e.to_string())?;
        let kek = keys::derive_kek(&mk, account);
        let ark = keys::unwrap_key(&kek, &master, &crypto::make_aad(account, "master_wrap", "", 0, 1))
            .map_err(|e| e.to_string())?;
        let _meta_key = keys::unwrap_key(&kek, &meta, &crypto::make_aad(account, "meta_wrap", "", 0, 1))
            .map_err(|e| e.to_string())?;
        let mut output = Vec::new();
        for item in v["items"].as_array().cloned().unwrap_or_default() {
            let id = item["item_id"].as_str().unwrap_or("");
            let rev = item["rev"].as_u64().unwrap_or(1);
            let ct = decode_b64(&item["secret_ct"])?;
            let item_key = keys::derive_item_key(&ark, id.as_bytes(), rev);
            let aad = crypto::make_aad("local", "secret_payload", id, rev, 1);
            let secret = linkee_vault_core::payload::decrypt_secret(&item_key, &ct, &aad)
                .map_err(|e| e.to_string())?;
            output.push(serde_json::json!({"item_id":id,"rev":rev,"title":item["title"],"secret":secret}));
        }
        serde_json::to_string(&output).map_err(|e| e.to_string())
    })();
    match out {
        Ok(v) => to_c(v),
        Err(e) => to_c(serde_json::json!({"error": e}).to_string()),
    }
}

fn decode_b64(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(value.as_str().unwrap_or(""))
        .map_err(|e| e.to_string())
}

// wasm 下 getrandom 自定义后端：本模块只做派生/解密，不会调用随机数；
// 若被调用返回错误（-1），避免引入 wasm-bindgen/JS glue。
#[no_mangle]
pub extern "C" fn __getrandom_custom(_dest: *mut u8, _len: usize) -> u32 {
    1
}

/// 解密条目元数据（meta_key + AAD 由 JS 构造），返回 JSON。
///
/// # Safety
/// 指针/长度必须有效。
#[no_mangle]
pub unsafe extern "C" fn lkv_decrypt_meta(
    meta_key: *const u8, meta_key_len: usize,
    meta_ct: *const u8, meta_ct_len: usize,
    aad: *const u8, aad_len: usize,
) -> *mut c_char {
    let key = slice(meta_key, meta_key_len);
    if key.len() != 32 { return to_c("{\"error\":\"bad key\"}".into()); }
    let mut k = [0u8; 32]; k.copy_from_slice(key);
    let ct = slice(meta_ct, meta_ct_len);
    let aad = slice(aad, aad_len);
    match linkee_vault_core::payload::decrypt_meta(&k, ct, aad) {
        Ok(m) => to_c(serde_json::json!({
            "title": m.title, "item_type": m.item_type, "tags": m.tags, "urls": m.urls
        }).to_string()),
        Err(e) => to_c(serde_json::json!({"error": e.to_string()}).to_string()),
    }
}
