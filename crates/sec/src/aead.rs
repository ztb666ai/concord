//! AES-GCM 门面：SEC 硬件优先，aws-lc-rs 软件兜底。
//!
//! 与 mihomo-zte 的策略保持一致：
//! - 负载 < [`uapi::MIN_HW_BYTES`] 直接走软件（省掉 ioctl + 自旋）；
//! - 硬件调用失败**静默回落**软件，绝不因此让连接失败；
//! - 密钥对象 Drop 时显式释放会话槽（256 个，泄漏会耗尽）。

use std::io;
use std::sync::Arc;
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
use std::sync::OnceLock;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM};

use crate::device::{Arena, Device};
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
use crate::device::{AAD_OFF, DATA_OFF};
use crate::uapi;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn failed(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn nonce12(nonce: &[u8]) -> io::Result<[u8; uapi::NONCE_LEN]> {
    let bytes: [u8; uapi::NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| invalid("nonce must be 12 bytes"))?;
    Ok(bytes)
}

/// 软件 AES-GCM 兜底实现（aws-lc-rs，与其余 TLS 路径同一个实现）。
pub enum SoftAead {
    Aes128(LessSafeKey),
    Aes256(LessSafeKey),
}

impl SoftAead {
    pub fn new(key: &[u8]) -> io::Result<Self> {
        let (alg, is128) = match key.len() {
            16 => (&AES_128_GCM, true),
            32 => (&AES_256_GCM, false),
            _ => return Err(invalid("unsupported AES-GCM key length")),
        };
        let key = UnboundKey::new(alg, key).map_err(|_| invalid("bad AES-GCM key"))?;
        let key = LessSafeKey::new(key);
        Ok(if is128 {
            Self::Aes128(key)
        } else {
            Self::Aes256(key)
        })
    }

    fn key(&self) -> &LessSafeKey {
        match self {
            Self::Aes128(k) | Self::Aes256(k) => k,
        }
    }

    pub fn encrypt(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = Nonce::assume_unique_for_key(nonce12(nonce)?);
        let mut out = Vec::with_capacity(msg.len() + uapi::TAG_LEN);
        out.extend_from_slice(msg);
        let tag = self
            .key()
            .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut out)
            .map_err(|_| failed("aes-gcm seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    pub fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        if ciphertext.len() < uapi::TAG_LEN {
            return Err(failed("short ciphertext"));
        }
        let nonce = Nonce::assume_unique_for_key(nonce12(nonce)?);
        let mut out = ciphertext.to_vec();
        let plain = self
            .key()
            .open_in_place(nonce, Aad::from(aad), &mut out)
            .map_err(|_| failed("aes-gcm open failed"))?;
        let len = plain.len();
        out.truncate(len);
        Ok(out)
    }
}

/// 绑定一个硬件会话的 AEAD；Drop 时归还会话槽。
pub struct SecAead {
    dev: Arc<Device>,
    /// 硬件提交用的零拷贝 arena。非硬件目标上 `hw` 不会被编译，因此这里不会被读。
    #[cfg_attr(
        not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")),
        allow(dead_code, reason = "仅在硬件 arena 路径读取，非硬件目标不编译该路径")
    )]
    arena: Arc<Arena>,
    sess_id: u32,
    soft: SoftAead,
    min_hw: usize,
}

impl SecAead {
    pub fn new(dev: Arc<Device>, arena: Arc<Arena>, key: &[u8], min_hw: usize) -> io::Result<Self> {
        let alg = uapi::alg_for_aes_gcm_key(key.len())
            .ok_or_else(|| invalid("unsupported AES-GCM key length"))?;
        let soft = SoftAead::new(key)?;
        let sess_id = dev.alloc_session(alg, key)?;
        Ok(Self {
            dev,
            arena,
            sess_id,
            soft,
            min_hw,
        })
    }

    pub fn session_id(&self) -> u32 {
        self.sess_id
    }

    /// 硬件加解密：从 arena 取槽 → 填 `ZxOp` → `SUBMIT_BATCH(count=1)` → 读回结果。
    ///
    /// 任何一步失败都返回 `Err`，由 [`AeadCipher::encrypt`] / [`AeadCipher::decrypt`]
    /// 静默回落到软件实现——硬件不是正确性依赖。
    ///
    /// 与内核 ABI 对齐的细节（都是与 `zx-sec-ctl` 反汇编逐一核对过的）：
    /// - `payload_len` 是**明文**长度，密文长度为 `payload_len + tag_len`；
    /// - 输出原地写回 `data_off`，`dst_off = 0`、`flags = 0`；
    /// - 认证失败时 ioctl 返回 0，`op.status` 为 `-EBADMSG(-74)`。
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    fn hw(&self, nonce: &[u8], buf: &[u8], aad: &[u8], dir: u32) -> io::Result<Vec<u8>> {
        if nonce.len() != uapi::NONCE_LEN {
            return Err(invalid("nonce must be 12 bytes"));
        }
        if aad.len() > uapi::MAX_AAD_LEN {
            return Err(invalid("aad too long for arena slot"));
        }
        let plain_len = match dir {
            uapi::DIR_ENCRYPT => buf.len(),
            _ => buf
                .len()
                .checked_sub(uapi::TAG_LEN)
                .ok_or_else(|| invalid("short ciphertext"))?,
        };
        if plain_len > self.arena.max_payload() {
            return Err(invalid("payload exceeds slot capacity"));
        }

        let slot = self
            .arena
            .acquire()
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "no free arena slot"))?;
        if !slot.write(AAD_OFF, aad) || !slot.write(DATA_OFF, buf) {
            return Err(invalid("payload exceeds slot capacity"));
        }

        let mut iv = [0u8; 16];
        iv[..uapi::NONCE_LEN].copy_from_slice(nonce);
        let mut op = uapi::ZxOp {
            sess_id: self.sess_id,
            dir: dir as u8,
            tag_len: uapi::TAG_LEN as u8,
            aad_len: aad.len() as u16,
            data_off: slot.data_offset(),
            dst_off: 0,
            aad_off: slot.aad_offset(),
            payload_len: plain_len as u32,
            flags: 0,
            status: 0,
            iv,
            user_cookie: 0,
            reserved: 0,
        };
        self.arena.submit(&mut op)?;
        if op.status != 0 {
            return Err(io::Error::from_raw_os_error(-op.status));
        }

        let out_len = match dir {
            uapi::DIR_ENCRYPT => plain_len + uapi::TAG_LEN,
            _ => plain_len,
        };
        slot.read(DATA_OFF, out_len)
            .ok_or_else(|| failed("arena read out of range"))
    }

    #[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
    fn hw(&self, _nonce: &[u8], _buf: &[u8], _aad: &[u8], _dir: u32) -> io::Result<Vec<u8>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SEC submit requires linux/aarch64 + feature=hardware",
        ))
    }

    pub fn encrypt(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        if msg.len() < self.min_hw {
            return self.soft.encrypt(nonce, msg, aad);
        }
        match self.hw(nonce, msg, aad, uapi::DIR_ENCRYPT) {
            Ok(out) => Ok(out),
            Err(_) => self.soft.encrypt(nonce, msg, aad),
        }
    }

    pub fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        if ciphertext.len() < self.min_hw + uapi::TAG_LEN {
            return self.soft.decrypt(nonce, ciphertext, aad);
        }
        match self.hw(nonce, ciphertext, aad, uapi::DIR_DECRYPT) {
            Ok(out) => Ok(out),
            Err(_) => self.soft.decrypt(nonce, ciphertext, aad),
        }
    }
}

impl Drop for SecAead {
    fn drop(&mut self) {
        self.dev.free_session(self.sess_id);
    }
}

/// 统一门面：调用方拿到的永远是它。
pub enum AeadCipher {
    Hw(SecAead),
    Soft(SoftAead),
}

/// 真机 AES-128-GCM NIST 向量对拍（密钥 00..0f、nonce 0f×12、AAD c0 00 00 00 01 08、
/// 明文 c3×128），与 `cryptography` 的 `AESGCM` 逐字节核对过。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
const GCM_SELFTEST_KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
const GCM_SELFTEST_NONCE: [u8; uapi::NONCE_LEN] = [0x0f; uapi::NONCE_LEN];
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
const GCM_SELFTEST_AAD: [u8; 6] = [0xc0, 0, 0, 0, 1, 8];
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
const GCM_SELFTEST_CT16: [u8; 16] = [
    0xb7, 0xc9, 0xbf, 0x81, 0xb4, 0xf3, 0xee, 0xb5, 0xe5, 0xe6, 0x4f, 0xe9, 0x83, 0xb1, 0x2e, 0x4b,
];
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
const GCM_SELFTEST_TAG: [u8; 16] = [
    0x37, 0x18, 0x04, 0xe5, 0xdd, 0x7f, 0xf8, 0x90, 0x5a, 0xdf, 0x93, 0xd6, 0x31, 0x5c, 0xb0, 0xe7,
];

/// 一次性真机 AES-GCM 自检结果；失败只回退 QUIC 载荷路径，不影响 HP/kTLS。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
static GCM_SELFTEST: OnceLock<bool> = OnceLock::new();

/// 首次使用前走真实 `SecAead::hw` 对拍 NIST 向量，逐字节一致才启用 GCM 硬件。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
pub fn gcm_hw_enabled(dev: &Device, arena: &Arc<Arena>) -> bool {
    *GCM_SELFTEST.get_or_init(|| match selftest_gcm(dev, arena) {
        Ok(()) => {
            tracing::info!("SEC GCM: AES-128-GCM NIST vector self-test passed, hardware enabled");
            true
        }
        Err(reason) => {
            tracing::warn!(
                "SEC GCM: NIST vector self-test failed ({reason}); QUIC payload falls back to software AES-GCM"
            );
            false
        }
    })
}

#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
fn selftest_gcm(dev: &Device, arena: &Arc<Arena>) -> Result<(), &'static str> {
    if dev.info().alg_mask & (1u64 << uapi::ALG_AES_128_GCM) == 0 {
        return Err("driver alg_mask has no aes-128-gcm");
    }
    let hw = SecAead::new(
        arena.device(),
        arena.clone(),
        &GCM_SELFTEST_KEY,
        uapi::MIN_HW_BYTES,
    )
    .map_err(|_| "alloc_session(aes-128-gcm) failed")?;
    let msg = [0xc3u8; 128];
    let sealed = hw
        .hw(
            &GCM_SELFTEST_NONCE,
            &msg,
            &GCM_SELFTEST_AAD,
            uapi::DIR_ENCRYPT,
        )
        .map_err(|_| "hardware AES-128-GCM seal failed")?;
    if sealed.len() != msg.len() + uapi::TAG_LEN {
        return Err("hardware AES-128-GCM seal returned wrong length");
    }
    if sealed[..16] != GCM_SELFTEST_CT16 || sealed[msg.len()..] != GCM_SELFTEST_TAG {
        return Err("hardware AES-128-GCM differs from NIST vector");
    }
    let opened = hw
        .hw(
            &GCM_SELFTEST_NONCE,
            &sealed,
            &GCM_SELFTEST_AAD,
            uapi::DIR_DECRYPT,
        )
        .map_err(|_| "hardware AES-128-GCM open failed")?;
    if opened != msg {
        return Err("hardware AES-128-GCM open differs from plaintext");
    }
    Ok(())
}

impl AeadCipher {
    /// 优先硬件；环境变量关闭、真机向量自检失败、设备不可用或 arena 建不起来时返回软件实现。
    pub fn new(key: &[u8]) -> io::Result<Self> {
        let soft = SoftAead::new(key)?;
        if crate::gcm_hardware_ready() {
            if let Some(arena) = crate::global_arena() {
                if let Ok(hw) = SecAead::new(arena.device(), arena.clone(), key, uapi::MIN_HW_BYTES)
                {
                    return Ok(Self::Hw(hw));
                }
            }
        }
        Ok(Self::Soft(soft))
    }

    pub fn is_hardware(&self) -> bool {
        matches!(self, Self::Hw(_))
    }

    pub fn encrypt(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Hw(h) => h.encrypt(nonce, msg, aad),
            Self::Soft(s) => s.encrypt(nonce, msg, aad),
        }
    }

    pub fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Hw(h) => h.decrypt(nonce, ciphertext, aad),
            Self::Soft(s) => s.decrypt(nonce, ciphertext, aad),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key32() -> [u8; 32] {
        [0x42u8; 32]
    }

    #[test]
    fn soft_roundtrip() {
        let a = SoftAead::new(&key32()).unwrap();
        let nonce = [7u8; 12];
        let ct = a.encrypt(&nonce, b"hello sec", b"aad").unwrap();
        assert_ne!(&ct[..6], b"hello ");
        let pt = a.decrypt(&nonce, &ct, b"aad").unwrap();
        assert_eq!(pt, b"hello sec");
    }

    /// 在没有硬件的机器上（CI / 开发机），门面必须静默退回软件且行为正确。
    #[test]
    fn facade_falls_back_to_software() {
        let c = AeadCipher::new(&key32()).unwrap();
        assert!(!c.is_hardware());
        let nonce = [1u8; 12];
        let ct = c.encrypt(&nonce, b"payload-block-4096", b"").unwrap();
        let pt = c.decrypt(&nonce, &ct, b"").unwrap();
        assert_eq!(pt, b"payload-block-4096");
    }

    #[test]
    fn rejects_bad_key_length() {
        assert!(SoftAead::new(&[0u8; 20]).is_err());
        assert!(AeadCipher::new(&[0u8; 20]).is_err());
    }

    #[test]
    fn tag_is_16_bytes() {
        let c = AeadCipher::new(&key32()).unwrap();
        let nonce = [3u8; 12];
        let ct = c.encrypt(&nonce, b"1234567890", b"").unwrap();
        assert_eq!(ct.len(), 10 + uapi::TAG_LEN);
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let c = AeadCipher::new(&key32()).unwrap();
        let nonce = [9u8; 12];
        let mut ct = c.encrypt(&nonce, b"secret", b"").unwrap();
        ct[0] ^= 0xff;
        assert!(c.decrypt(&nonce, &ct, b"").is_err());
    }
}
