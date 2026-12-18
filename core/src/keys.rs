//! 密钥派生、包装与恢复码（contracts/crypto.md §2/§3/§4/§6）。

use crate::crypto::{self, KEY_LEN};
use crate::error::{Error, Result};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// 由 MK 派生 KEK（不与任何服务端交互）。
pub fn derive_kek(mk: &[u8; KEY_LEN], account_id: &str) -> [u8; KEY_LEN] {
    crypto::hkdf32(mk, account_id.as_bytes(), b"linkee-vault/kek/v1")
}

/// 由 ARK 按 `(item_id, rev)` 派生条目密钥（每次写入换钥；crypto §4）。
pub fn derive_item_key(ark: &[u8; KEY_LEN], item_id: &[u8], rev: u64) -> [u8; KEY_LEN] {
    let info = format!("linkee-vault/item/v1|rev={rev}");
    crypto::hkdf32(ark, item_id, info.as_bytes())
}

/// 由救援密钥派生包装密钥。
pub fn derive_recovery_key(rk: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    crypto::hkdf32(rk, b"linkee-vault", b"linkee-vault/recovery/v1")
}

/// 用包装密钥加密一个 32B 子密钥（AES-256-GCM）。
pub fn wrap_key(wrapping: &[u8; KEY_LEN], key: &[u8; KEY_LEN], aad: &[u8]) -> Result<Vec<u8>> {
    crypto::encrypt(wrapping, key, aad)
}

/// 解开被包装的 32B 子密钥。
pub fn unwrap_key(wrapping: &[u8; KEY_LEN], blob: &[u8], aad: &[u8]) -> Result<[u8; KEY_LEN]> {
    let pt = crypto::decrypt(wrapping, blob, aad)?;
    if pt.len() != KEY_LEN {
        return Err(Error::InvalidEncoding);
    }
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&pt);
    Ok(out)
}

/// CRC-16/CCITT-FALSE（恢复码校验）。
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn encode_bits(data: &[u8], nchars: usize) -> String {
    let mut out = String::with_capacity(nchars);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    while out.len() < nchars {
        out.push('0');
    }
    out.truncate(nchars);
    out
}

fn decode_bits(s: &str, nbytes: usize) -> Result<Vec<u8>> {
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(nbytes);
    for ch in s.chars() {
        let v = decode_char(ch)?;
        acc = (acc << 5) | v as u64;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    if bits > 0 && (acc & ((1u64 << bits) - 1)) != 0 {
        return Err(Error::InvalidRecoveryCode);
    }
    if out.len() < nbytes {
        return Err(Error::InvalidRecoveryCode);
    }
    out.truncate(nbytes);
    Ok(out)
}

fn decode_char(ch: char) -> Result<u8> {
    let c = ch.to_ascii_uppercase();
    let c = match c {
        'I' | 'L' => '1',
        'O' => '0',
        'U' => return Err(Error::InvalidRecoveryCode),
        other => other,
    };
    ALPHABET
        .iter()
        .position(|&x| x as char == c)
        .map(|p| p as u8)
        .ok_or(Error::InvalidRecoveryCode)
}

/// 编码恢复码：32B RK → 52 字符 + 4 字符 CRC（共 56 字符）。
pub fn encode_recovery_code(rk: &[u8; KEY_LEN]) -> String {
    let mut s = encode_bits(rk, 52);
    s.push_str(&encode_bits(&crc16(rk).to_be_bytes(), 4));
    s
}

/// 解码恢复码并校验 CRC（清除空格/短横线，大小写不敏感）。
pub fn decode_recovery_code(code: &str) -> Result<[u8; KEY_LEN]> {
    let clean: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if clean.len() != 56 {
        return Err(Error::InvalidRecoveryCode);
    }
    let (data_part, crc_part) = clean.split_at(52);
    let data = decode_bits(data_part, KEY_LEN)?;
    let crc_bytes = decode_bits(crc_part, 2)?;
    let expected = u16::from_be_bytes([crc_bytes[0], crc_bytes[1]]);
    let mut rk = [0u8; KEY_LEN];
    rk.copy_from_slice(&data);
    if crc16(&rk) != expected {
        return Err(Error::InvalidRecoveryCode);
    }
    Ok(rk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_key_changes_with_rev() {
        let ark = [7u8; KEY_LEN];
        let a = derive_item_key(&ark, b"item-id", 1);
        let b = derive_item_key(&ark, b"item-id", 2);
        assert_ne!(a, b);
        assert_eq!(a, derive_item_key(&ark, b"item-id", 1));
    }

    #[test]
    fn recovery_code_roundtrip_and_crc_reject() {
        let rk = crypto::random_bytes::<KEY_LEN>();
        let code = encode_recovery_code(&rk);
        assert_eq!(code.len(), 56);
        assert_eq!(decode_recovery_code(&code).unwrap(), rk);

        // 分组/大小写容错
        let grouped: String = code
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap().to_lowercase())
            .collect::<Vec<_>>()
            .join("-");
        assert_eq!(decode_recovery_code(&grouped).unwrap(), rk);

        // 改一个字符必须失败
        let mut chars: Vec<char> = code.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        let bad: String = chars.into_iter().collect();
        assert_eq!(decode_recovery_code(&bad), Err(Error::InvalidRecoveryCode));
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let wrapping = crypto::random_bytes::<KEY_LEN>();
        let key = crypto::random_bytes::<KEY_LEN>();
        let aad = crypto::make_aad("acct", "master_wrap", "", 0, 1);
        let blob = wrap_key(&wrapping, &key, &aad).unwrap();
        assert_eq!(unwrap_key(&wrapping, &blob, &aad).unwrap(), key);
        let wrong = crypto::make_aad("acct", "master_wrap", "", 0, 2);
        assert_eq!(unwrap_key(&wrapping, &blob, &wrong), Err(Error::AuthFailed));
    }
}
