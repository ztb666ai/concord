//! QUIC 头部保护的 AES-128-ECB 单块加密（RFC 9001 §5.4.3）：默认软件，SEC 硬件需显式开启并自检。
//!
//! ZX279133 SEC 的 `ZX_SEC_ALG_AES_128_ECB = 17` 支持 16 字节分组、零 IV、
//! 零 tag 的对称加密；因此 QUIC HP 的 16 字节 sample 也能交给硬件算。
//!
//! # 真机自检与熔断
//!
//! 硬件可用性不能只看 `/dev/zx279133-sec` 能否打开：驱动可能声明支持 ECB，
//! 但 UAPI 16 字节单块路径在真机上输出错误掩码（QUIC 握手会静默超时）。
//! 因此进程首次启用 HP 硬件前，用 FIPS-197 向量和一组伪随机样点走**与正式
//! [`SecHp::mask`] 完全相同的 ioctl/arena 路径**与软件 AES-128-ECB 对拍；
//! 只有逐字节一致才允许硬件优先。每条新会话的前两次掩码、以及运行中每 1024 次
//! 抽样掩码再与软件对拍，连续失败即熔断。
//!
//! 真机实测：即便每次掩码都与软件逐字节一致，16 B 单块经 SEC ioctl 仍使 QUIC 握手超时，
//! 故默认关闭 HP 硬件；自检失败/熔断也**只禁用 HP 这一条路径**，不影响 P0 GCM/kTLS/DIRECT。

use std::io;
use std::sync::Arc;

use aes::cipher::{Block, BlockCipherEncrypt, Key, KeyInit};
use aes::Aes128;

#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
use std::sync::OnceLock;

#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
use crate::device::DATA_OFF;
use crate::device::{Arena, Device};
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
use crate::uapi;

/// FIPS-197 Appendix C.1 AES-128 密钥（真机自检与软件单测共用）。
#[allow(dead_code, reason = "仅在真机 ECB 自检或 cfg(test) 单测中读取")]
const SELFTEST_KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
/// FIPS-197 Appendix C.1 明文（也是 RFC 9001 附录 A.2 的 HP sample 形状）。
#[allow(dead_code, reason = "仅在真机 ECB 自检或 cfg(test) 单测中读取")]
const SELFTEST_PLAIN: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
/// FIPS-197 Appendix C.1 期望密文：`AES-128-ECB(SELFTEST_KEY, SELFTEST_PLAIN)`。
#[allow(dead_code, reason = "仅在真机 ECB 自检或 cfg(test) 单测中读取")]
const SELFTEST_CIPHER: [u8; 16] = [
    0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
];
/// 自检样点数：第 0 组用 FIPS-197 向量，其余覆盖多槽与连续提交。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
const SELFTEST_SAMPLES: usize = 16;
/// 连续硬件提交失败达到该阈值时熔断 HP 硬件（仅 HP）。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
const FAILURE_TRIP: u32 = 8;
/// 每多少次成功提交抽样对拍一次软件 AES（1/1024，成本可忽略）。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
const AUDIT_INTERVAL: u64 = 1024;
/// 每条新硬件 HP 密钥的前几次掩码都与软件 AES 对拍，确认该会话密钥本身正确。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
const KEY_VERIFY_OPS: u8 = 2;

#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
static SELFTEST: OnceLock<bool> = OnceLock::new();
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
static TRIPPED: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
static FAILURES: AtomicU32 = AtomicU32::new(0);
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
static OPS: AtomicU64 = AtomicU64::new(0);

/// 构造与 [`SecHp::mask`] 完全一致的 ECB 单块 op（原地写回 `data_off`）。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
fn ecb_op(sess_id: u32, data_off: u32) -> uapi::ZxOp {
    uapi::ZxOp {
        sess_id,
        dir: uapi::DIR_ENCRYPT as u8,
        tag_len: 0,
        aad_len: 0,
        data_off,
        dst_off: 0,
        aad_off: 0,
        payload_len: 16,
        flags: 0,
        status: 0,
        iv: [0u8; 16],
        user_cookie: 0,
        reserved: 0,
    }
}

/// 真机 FIPS-197 + 伪随机样点对拍：只有全部逐字节一致才认为 ECB 硬件可用。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
fn selftest(dev: &Device, arena: &Arc<Arena>) -> Result<(), &'static str> {
    if dev.info().alg_mask & (1u64 << uapi::ALG_AES_128_ECB) == 0 {
        return Err("driver alg_mask has no aes-128-ecb");
    }
    let soft = Aes128::new(&Key::<Aes128>::from(SELFTEST_KEY));
    let sess_id = dev
        .alloc_session(uapi::ALG_AES_128_ECB, &SELFTEST_KEY)
        .map_err(|_| "alloc_session(aes-128-ecb) failed")?;
    let mut reason = "ok";
    for i in 0..SELFTEST_SAMPLES {
        let sample = if i == 0 {
            SELFTEST_PLAIN
        } else {
            let mut s = [0u8; 16];
            for (j, b) in s.iter_mut().enumerate() {
                *b = ((i * 37 + j * 19 + 5) & 0xff) as u8;
            }
            s
        };
        let mut want = Block::<Aes128>::from(sample);
        soft.encrypt_block(&mut want);
        if i == 0 && want.as_slice() != SELFTEST_CIPHER {
            reason = "software AES-128-ECB disagrees with FIPS-197";
            break;
        }
        let Some(slot) = arena.acquire() else {
            reason = "no free arena slot during HP self-test";
            break;
        };
        if !slot.write(DATA_OFF, &sample) {
            reason = "arena slot too small for HP self-test";
            break;
        }
        let mut op = ecb_op(sess_id, slot.data_offset());
        if let Err(err) = arena.submit(&mut op) {
            reason = match err.kind() {
                io::ErrorKind::WouldBlock => "HP self-test submit returned EBUSY",
                _ => "HP self-test submit ioctl failed",
            };
            break;
        }
        if op.status != 0 {
            reason = "HP self-test op returned non-zero status";
            break;
        }
        let Some(got) = slot.read(DATA_OFF, 16) else {
            reason = "short HP self-test mask";
            break;
        };
        if got != want.as_slice() {
            reason = "SEC AES-128-ECB mask differs from software AES-128-ECB";
            break;
        }
    }
    dev.free_session(sess_id);
    if reason == "ok" {
        Ok(())
    } else {
        Err(reason)
    }
}

/// 进程级 HP 硬件开关：首次调用做一次真机自检，之后复用结果。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
pub fn hp_hw_enabled(dev: &Device, arena: &Arc<Arena>) -> bool {
    if TRIPPED.load(Ordering::Relaxed) {
        return false;
    }
    let passed = *SELFTEST.get_or_init(|| match selftest(dev, arena) {
        Ok(()) => {
            tracing::info!(
                "SEC HP: AES-128-ECB self-test passed ({SELFTEST_SAMPLES} vectors), hardware enabled"
            );
            true
        }
        Err(reason) => {
            tracing::warn!(
                "SEC HP: AES-128-ECB self-test failed ({reason}); QUIC header protection falls back to software AES"
            );
            false
        }
    });
    passed && !TRIPPED.load(Ordering::Relaxed)
}

/// HP 硬件熔断：仅影响 QUIC 头部保护，不触碰 P0 AES-GCM / kTLS / DIRECT。
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
fn trip(reason: &str) {
    if !TRIPPED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "SEC HP: {reason}; disabling HP hardware for this process (other SEC paths unaffected)"
        );
    }
}

/// 一条 HP 密钥：软件 AES-128-ECB 永远可用，硬件会话仅在自检通过后启用。
pub struct SecHp {
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    dev: Option<Arc<Device>>,
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    arena: Option<Arc<Arena>>,
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    sess_id: Option<u32>,
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    verify_remaining: AtomicU8,
    soft: Aes128,
}

impl SecHp {
    pub fn new(dev: Arc<Device>, arena: Arc<Arena>, key: &[u8]) -> io::Result<Self> {
        let key16: [u8; 16] = key
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "HP key must be 16 bytes"))?;
        let soft = Aes128::new(&Key::<Aes128>::from(key16));
        #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
        let sess_id = if hp_hw_enabled(&dev, &arena) {
            dev.alloc_session(
                uapi::alg_for_hp_key(16).unwrap_or(uapi::ALG_AES_128_ECB),
                &key16,
            )
            .ok()
        } else {
            None
        };
        #[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
        let _ = (dev, arena);
        Ok(Self {
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            dev: Some(dev),
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            arena: Some(arena),
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            sess_id,
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            verify_remaining: AtomicU8::new(if sess_id.is_some() { KEY_VERIFY_OPS } else { 0 }),
            soft,
        })
    }

    /// 仅软件路径的构造器（无 SEC 设备时也可做对拍测试）。
    pub fn software(key: &[u8]) -> io::Result<Self> {
        let key16: [u8; 16] = key
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "HP key must be 16 bytes"))?;
        Ok(Self {
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            dev: None,
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            arena: None,
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            sess_id: None,
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            verify_remaining: AtomicU8::new(0),
            soft: Aes128::new(&Key::<Aes128>::from(key16)),
        })
    }

    /// 计算 16 字节 HP 掩码；硬件失败时返回 `Err`，由调用方回退 [`Self::soft_mask`]。
    pub fn mask(&self, sample: &[u8]) -> io::Result<[u8; 16]> {
        let sample16: [u8; 16] = sample
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "HP sample must be 16 bytes")
            })?;
        #[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
        let _ = sample16;
        #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
        if let (Some(sess_id), Some(arena)) = (self.sess_id, self.arena.as_ref()) {
            if TRIPPED.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SEC HP hardware tripped",
                ));
            }
            let op = || -> io::Result<[u8; 16]> {
                let slot = arena.acquire().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::WouldBlock, "no free arena slot")
                })?;
                if !slot.write(DATA_OFF, &sample16) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "slot too small",
                    ));
                }
                let mut op = ecb_op(sess_id, slot.data_offset());
                arena.submit(&mut op)?;
                if op.status != 0 {
                    return Err(io::Error::from_raw_os_error(-op.status));
                }
                slot.read(DATA_OFF, 16)
                    .and_then(|v| v.try_into().ok())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short HP mask"))
            };
            match op() {
                Ok(mask) => {
                    // 每条新密钥前几次必对拍；之后低频抽样，抓住"status=0 但掩码静默错误"的故障。
                    let verify = self.verify_remaining.load(Ordering::Relaxed) > 0;
                    let audit =
                        !verify && OPS.fetch_add(1, Ordering::Relaxed) % AUDIT_INTERVAL == 0;
                    if (verify || audit) && self.soft_mask(&sample16) != mask {
                        trip("hardware mask diverged from software AES-128-ECB during audit");
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SEC HP mask audit mismatch",
                        ));
                    }
                    if verify {
                        self.verify_remaining.fetch_sub(1, Ordering::Relaxed);
                    }
                    FAILURES.store(0, Ordering::Relaxed);
                    return Ok(mask);
                }
                Err(err) => {
                    if FAILURES.fetch_add(1, Ordering::Relaxed) + 1 >= FAILURE_TRIP {
                        trip("repeated hardware submit failures");
                    }
                    return Err(err);
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SEC HP requires linux/aarch64 + feature=hardware",
        ))
    }

    /// 软件 AES-128-ECB 掩码，硬件不可用时的兜底。
    pub fn soft_mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut block = Block::<Aes128>::from([0u8; 16]);
        if let Some(first) = sample.get(..16) {
            block.as_mut_slice().copy_from_slice(first);
        }
        self.soft.encrypt_block(&mut block);
        let mut mask = [0u8; 16];
        mask.copy_from_slice(&block);
        mask
    }
}

impl Drop for SecHp {
    fn drop(&mut self) {
        #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
        if let (Some(sess_id), Some(dev)) = (self.sess_id, self.dev.as_ref()) {
            dev.free_session(sess_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_ecb_matches_fips197_vector() {
        let hp = SecHp::software(&SELFTEST_KEY).unwrap();
        assert_eq!(hp.soft_mask(&SELFTEST_PLAIN), SELFTEST_CIPHER);
        assert_eq!(
            hp.mask(&SELFTEST_PLAIN).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(hp.mask(&[0u8; 15]).is_err());
    }
}
