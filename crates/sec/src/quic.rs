//! QUIC 载荷保护（RFC 9001 §5.3）的原地接口。
//!
//! `nonce = iv XOR pn_be12`；`AAD` 是明文 QUIC 头；密文与明文等长、tag 16 字节。
//! 与 `rustls::quic::PacketKey` 的约定一致：
//! - `seal_in_place` 把 `payload`（明文）原地改成密文并返回 tag；
//! - `open_in_place` 接受 `密文 ‖ tag`，把明文写回 `payload` 开头并返回明文切片。

use std::io;

use crate::aead::AeadCipher;
use crate::uapi;

/// 按 RFC 9001 计算一个包的 nonce：`iv XOR pn_be12`。
pub fn nonce_for(iv: &[u8; uapi::NONCE_LEN], pn: u64) -> [u8; uapi::NONCE_LEN] {
    let mut n = *iv;
    let be = pn.to_be_bytes(); // 8 字节
    for i in 0..8 {
        n[uapi::NONCE_LEN - 8 + i] ^= be[i];
    }
    n
}

/// 一组 QUIC 载荷密钥（key + 静态 iv）。硬件可用时底层是 SEC，否则是 aws-lc-rs。
pub struct PacketCipher {
    cipher: AeadCipher,
    iv: [u8; uapi::NONCE_LEN],
}

impl PacketCipher {
    /// `key` 为 AES-128-GCM(16) 或 AES-256-GCM(32)；`iv` 为 12 字节静态 IV。
    pub fn new(key: &[u8], iv: [u8; uapi::NONCE_LEN]) -> io::Result<Self> {
        Ok(Self {
            cipher: AeadCipher::new(key)?,
            iv,
        })
    }

    pub fn is_hardware(&self) -> bool {
        self.cipher.is_hardware()
    }

    pub fn iv(&self) -> [u8; uapi::NONCE_LEN] {
        self.iv
    }

    /// 原地加密：`payload` 明文进、密文出；返回 16 字节 tag。
    pub fn seal_in_place(
        &self,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> io::Result<[u8; uapi::TAG_LEN]> {
        let nonce = nonce_for(&self.iv, pn);
        let sealed = self.cipher.encrypt(&nonce, payload, header)?;
        let body = sealed.get(..payload.len()).ok_or_else(short)?;
        let tag = sealed.get(payload.len()..).ok_or_else(short)?;
        let tag: [u8; uapi::TAG_LEN] = tag.try_into().map_err(|_| short())?;
        payload.copy_from_slice(body);
        Ok(tag)
    }

    /// 原地解密：`payload` 是「密文 ‖ tag」；明文写回开头并返回它。
    pub fn open_in_place<'a>(
        &self,
        pn: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> io::Result<&'a mut [u8]> {
        let nonce = nonce_for(&self.iv, pn);
        let plain = self.cipher.decrypt(&nonce, payload, header)?;
        let len = plain.len();
        if len > payload.len() {
            return Err(short());
        }
        let Some(head) = payload.get_mut(..len) else {
            return Err(short());
        };
        head.copy_from_slice(&plain);
        Ok(head)
    }
}

fn short() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected AEAD output length")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::SoftAead;

    fn iv() -> [u8; uapi::NONCE_LEN] {
        [0x0fu8; uapi::NONCE_LEN]
    }

    #[test]
    fn nonce_xor_rule() {
        let iv = [0u8; uapi::NONCE_LEN];
        assert_eq!(nonce_for(&iv, 0), [0u8; uapi::NONCE_LEN]);

        let n = nonce_for(&iv, 0x0102_0304_0506_0708);
        let mut want = [0u8; uapi::NONCE_LEN];
        want[4..].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(n, want);
    }

    /// 原地结果必须与软件 AEAD 逐字节一致，且返回的 tag 与密文尾部一致。
    #[test]
    fn in_place_matches_software() {
        for key_len in [16usize, 32] {
            let key = vec![0x5Au8; key_len];
            let cipher = PacketCipher::new(&key, iv()).expect("cipher");
            let soft = SoftAead::new(&key).expect("soft");

            for (hdr, payload, pn) in [
                (5usize, 1200usize, 0u64),
                (8, 1, 1),
                (12, 1400, u64::MAX),
                (3, 64, 0x0102_0304),
            ] {
                let header = vec![0x77u8; hdr];
                let mut buf = vec![0xC3u8; payload];
                let tag = cipher.seal_in_place(pn, &header, &mut buf).expect("seal");

                let nonce = nonce_for(&cipher.iv(), pn);
                let want = soft
                    .encrypt(&nonce, &vec![0xC3u8; payload], &header)
                    .expect("soft");
                assert_eq!(&buf[..], &want[..payload], "密文必须与软件一致");
                assert_eq!(&tag[..], &want[payload..], "tag 必须与软件一致");

                let mut opened = buf.clone();
                opened.extend_from_slice(&tag);
                let plain = cipher
                    .open_in_place(pn, &header, &mut opened)
                    .expect("open");
                assert_eq!(plain.len(), payload);
                assert!(plain.iter().all(|&b| b == 0xC3));
            }
        }
    }

    #[test]
    fn tampered_packet_rejected() {
        let key = [0x11u8; 16];
        let cipher = PacketCipher::new(&key, iv()).expect("cipher");
        let header = [0u8; 4];
        let mut buf = vec![0x22u8; 1200];
        let tag = cipher.seal_in_place(7, &header, &mut buf).expect("seal");
        buf[0] ^= 0x01;
        buf.extend_from_slice(&tag);
        assert!(cipher.open_in_place(7, &header, &mut buf).is_err());
    }

    #[test]
    fn rejects_bad_key() {
        assert!(PacketCipher::new(&[0u8; 20], iv()).is_err());
    }
}
