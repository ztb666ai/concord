//! QUIC 1-RTT 载荷保护接到 ZX279133 SEC 硬件 AES-GCM（P0）。
//!
//! 装配点在 [`crate::provider`]：把 aws-lc-rs provider 里
//! `TLS13_AES_128_GCM_SHA256` / `TLS13_AES_256_GCM_SHA384` 两个套件的
//! `quic::Algorithm` 换成 [`SecAlgorithm`]。rustls 的 QUIC 密钥派生
//! （`Suite::keys` / `Secrets::next_packet_keys`）都经这个 `Algorithm` 取
//! `PacketKey`，所以初始/握手/1-RTT 的载荷密钥都会经过这里；头部保护（AES-ECB 单块）
//! 长度、FIPS 标记原样委托给 aws-lc-rs；头部保护（AES-128-ECB 单块）也走
//! `SecHp`，设备不支持 ECB 时回退内层实现。
//!
//! 设备不在（普通主机 / CI）或 `PRISM_NO_HW_SEC=1` 时，`SecAlgorithm` 的
//! `packet_key` / `header_protection_key` 直接把调用交给内层算法，行为与未打
//! 这个模块时逐字节相同——所以可以对 `SecPacketKey` / `SecHpKey` 与内层实现做对拍测试。

use concord_sec::{PacketCipher, SecHp};
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::quic::{Algorithm, HeaderProtectionKey, PacketKey, Tag};
use rustls::{CipherSuite, Error, SupportedCipherSuite, Tls13CipherSuite};

/// AES-GCM 的 QUIC 限制：RFC 9001 附录 B.1，与 aws-lc-rs `KeyBuilder` 的常量一致。
const CONFIDENTIALITY_LIMIT: u64 = 1 << 23;
const INTEGRITY_LIMIT: u64 = 1 << 52;
const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// 一组载荷密钥：底层是 SEC（设备在）或 aws-lc-rs（设备不在）。
pub(crate) struct SecPacketKey {
    cipher: PacketCipher,
}

impl PacketKey for SecPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, Error> {
        let tag = self
            .cipher
            .seal_in_place(packet_number, header, payload)
            .map_err(|_| Error::EncryptError)?;
        Ok(Tag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let plain = self
            .cipher
            .open_in_place(packet_number, header, payload)
            .map_err(|_| Error::DecryptError)?;
        Ok(plain)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        CONFIDENTIALITY_LIMIT
    }

    fn integrity_limit(&self) -> u64 {
        INTEGRITY_LIMIT
    }
}

/// 包在 aws-lc-rs 的 QUIC 算法外面：只有 AES-GCM 的载荷密钥换成 [`SecPacketKey`]。
struct SecAlgorithm {
    inner: &'static dyn Algorithm,
}

impl Algorithm for SecAlgorithm {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        if concord_sec::available()
            && let Some(cipher) = cipher_for(key.as_ref(), iv.as_ref())
        {
            return Box::new(SecPacketKey { cipher });
        }
        self.inner.packet_key(key, iv)
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        if concord_sec::available()
            && let (Some(dev), Some(arena)) =
                (concord_sec::global_device(), concord_sec::global_arena())
            && let Ok(hp) = SecHp::new(dev, arena, key.as_ref())
        {
            return Box::new(SecHpKey { hp });
        }
        self.inner.header_protection_key(key)
    }

    fn aead_key_len(&self) -> usize {
        self.inner.aead_key_len()
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }
}

/// 头部保护密钥：SEC AES-128-ECB 掩码优先，失败时用同一把密钥的软件 ECB 兜底。
struct SecHpKey {
    hp: SecHp,
}

/// RFC 9001 §5.4.1：长包头只异或首字节低 4 位，短包头低 5 位；随后异或 PN 字段。
fn apply_hp_mask(mask: &[u8; 16], first: &mut u8, pn: &mut [u8]) {
    let bits = if *first & 0x80 != 0 { 0x0f } else { 0x1f };
    *first ^= mask[0] & bits;
    for (byte, mask_byte) in pn.iter_mut().zip(mask.iter().skip(1)) {
        *byte ^= mask_byte;
    }
}

impl HeaderProtectionKey for SecHpKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        if sample.len() != 16 || packet_number.len() > 4 {
            return Err(Error::EncryptError);
        }
        let mask = match self.hp.mask(sample) {
            Ok(mask) => mask,
            Err(_) => self.hp.soft_mask(sample),
        };
        apply_hp_mask(&mask, first, packet_number);
        Ok(())
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        if sample.len() != 16 || packet_number.len() > 4 {
            return Err(Error::DecryptError);
        }
        let mask = match self.hp.mask(sample) {
            Ok(mask) => mask,
            Err(_) => self.hp.soft_mask(sample),
        };
        apply_hp_mask(&mask, first, packet_number);
        Ok(())
    }

    fn sample_len(&self) -> usize {
        16
    }
}

fn cipher_for(key: &[u8], iv: &[u8]) -> Option<PacketCipher> {
    let iv: [u8; NONCE_LEN] = iv.try_into().ok()?;
    PacketCipher::new(key, iv).ok()
}

/// 把 provider 里 AES-GCM 的 TLS 1.3 套件换成 [`SecAlgorithm`]。其余套件原样保留。
pub(crate) fn wrap_provider(
    mut provider: rustls::crypto::CryptoProvider,
) -> rustls::crypto::CryptoProvider {
    let suites: Vec<SupportedCipherSuite> = provider
        .cipher_suites
        .iter()
        .map(|suite| wrap_suite(*suite))
        .collect();
    provider.cipher_suites = suites;
    provider
}

fn wrap_suite(suite: SupportedCipherSuite) -> SupportedCipherSuite {
    let SupportedCipherSuite::Tls13(tls13) = suite else {
        return suite;
    };
    let Some(quic) = tls13.quic else {
        return suite;
    };
    if !matches!(
        tls13.common.suite,
        CipherSuite::TLS13_AES_128_GCM_SHA256 | CipherSuite::TLS13_AES_256_GCM_SHA384
    ) {
        return suite;
    }
    let alg: &'static SecAlgorithm = Box::leak(Box::new(SecAlgorithm { inner: quic }));
    let wrapped: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
        common: rustls::CipherSuiteCommon {
            suite: tls13.common.suite,
            hash_provider: tls13.common.hash_provider,
            confidentiality_limit: tls13.common.confidentiality_limit,
        },
        hkdf_provider: tls13.hkdf_provider,
        aead_alg: tls13.aead_alg,
        quic: Some(alg),
    }));
    SupportedCipherSuite::Tls13(wrapped)
}

#[cfg(test)]
mod tests {
    use rustls::Side;
    use rustls::quic::{Keys, Suite, Version};

    use super::*;

    fn is_wrapped(suite: &SupportedCipherSuite) -> bool {
        let SupportedCipherSuite::Tls13(tls13) = suite else {
            return false;
        };
        matches!(
            tls13.common.suite,
            CipherSuite::TLS13_AES_128_GCM_SHA256 | CipherSuite::TLS13_AES_256_GCM_SHA384
        )
    }

    fn quic_alg(suite: &SupportedCipherSuite) -> Option<*const ()> {
        let SupportedCipherSuite::Tls13(tls13) = suite else {
            return None;
        };
        tls13
            .quic
            .map(|alg| alg as *const dyn Algorithm as *const ())
    }

    #[test]
    fn provider_wraps_only_aes_gcm_tls13_suites() {
        let before = rustls::crypto::aws_lc_rs::default_provider();
        let after = wrap_provider(before.clone());
        assert_eq!(after.cipher_suites.len(), before.cipher_suites.len());
        for (b, a) in before.cipher_suites.iter().zip(&after.cipher_suites) {
            if is_wrapped(a) {
                assert_ne!(
                    quic_alg(b),
                    quic_alg(a),
                    "AES-GCM QUIC keys stay SEC-wrapped"
                );
            } else {
                assert_eq!(quic_alg(b), quic_alg(a), "other suites are untouched");
            }
        }
    }

    /// 走 rustls 的 `Suite::keys`：载荷加密/解密必须互逆，篡改必须被拒。
    /// 设备不在时就是 SEC 门面的软件兜底在跑，密文与内层 aws-lc-rs 一致。
    #[test]
    fn wrapped_suite_roundtrips_packet_protection() {
        let provider = wrap_provider(rustls::crypto::aws_lc_rs::default_provider());
        let suite = provider
            .cipher_suites
            .iter()
            .find_map(|s| match s {
                SupportedCipherSuite::Tls13(t)
                    if t.common.suite == CipherSuite::TLS13_AES_256_GCM_SHA384 =>
                {
                    Some(*t)
                }
                _ => None,
            })
            .expect("TLS13_AES_256_GCM_SHA384 in the provider");
        let Some(quic) = suite.quic else {
            panic!("AES-GCM suite without a QUIC algorithm");
        };
        // QUIC 客户端发包用 client.local，服务端收包用 server.remote：同一 Side 的
        // local/remote 是不同方向的密钥，不能互解。
        let client: Keys = Suite { suite, quic }.keys(b"concord-cid", Side::Client, Version::V1);
        let server: Keys = Suite { suite, quic }.keys(b"concord-cid", Side::Server, Version::V1);
        let header = [0xC0u8, 0, 0, 0, 1, 0x08];
        let mut payload = vec![0x5Au8; 1200];
        let tag = client
            .local
            .packet
            .encrypt_in_place(7, &header, payload.as_mut_slice())
            .expect("seal");
        let tag_bytes: &[u8] = tag.as_ref();
        assert_eq!(tag_bytes.len(), TAG_LEN);

        let mut wire = payload.clone();
        wire.extend_from_slice(tag_bytes);
        let plain = server
            .remote
            .packet
            .decrypt_in_place(7, &header, wire.as_mut_slice())
            .expect("open");
        assert_eq!(plain.len(), 1200);
        assert!(plain.iter().all(|&b| b == 0x5A));

        let mut bad = payload.clone();
        if let Some(first) = bad.first_mut() {
            *first ^= 0x01;
        }
        bad.extend_from_slice(tag_bytes);
        assert!(
            server
                .remote
                .packet
                .decrypt_in_place(7, &header, bad.as_mut_slice())
                .is_err()
        );
    }

    /// `SecHpKey` 的软件路径必须与 aws-lc-rs 的 AES-128-ECB 头部保护逐字节一致。
    #[test]
    fn hp_key_matches_inner_aes_ecb() {
        let provider = wrap_provider(rustls::crypto::aws_lc_rs::default_provider());
        let suite = provider
            .cipher_suites
            .iter()
            .find_map(|s| match s {
                SupportedCipherSuite::Tls13(t)
                    if t.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256 =>
                {
                    Some(*t)
                }
                _ => None,
            })
            .expect("TLS13_AES_128_GCM_SHA256 in the provider");
        let quic = suite.quic.expect("AES-GCM suite has a QUIC algorithm");
        let key = [0x5Au8; 32];
        let inner = quic.header_protection_key(AeadKey::from(key));
        let ours = SecHpKey {
            hp: SecHp::software(&key[..16]).expect("16-byte HP key"),
        };
        assert_eq!(ours.sample_len(), inner.sample_len());

        let sample = [0x11u8; 16];
        let mut first_inner = 0x40u8;
        let mut pn_inner = [1u8, 2, 3, 4];
        let mut first_ours = 0x40u8;
        let mut pn_ours = [1u8, 2, 3, 4];
        inner
            .encrypt_in_place(&sample, &mut first_inner, &mut pn_inner)
            .expect("inner hp");
        ours.encrypt_in_place(&sample, &mut first_ours, &mut pn_ours)
            .expect("ours hp");
        assert_eq!((first_ours, pn_ours), (first_inner, pn_inner));
        ours.decrypt_in_place(&sample, &mut first_ours, &mut pn_ours)
            .expect("ours unmask");
        assert_eq!((first_ours, pn_ours), (0x40, [1, 2, 3, 4]));
    }
}
