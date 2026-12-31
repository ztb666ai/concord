//! QUIC 头部保护的 AES-128-ECB 单块加密（RFC 9001 §5.4.3）：SEC 硬件优先。
//!
//! ZX279133 SEC 的 `ZX_SEC_ALG_AES_128_ECB = 17` 支持 16 字节分组、零 IV、
//! 零 tag 的对称加密；因此 QUIC HP 的 16 字节 sample 也能交给硬件算，
//! 省掉每个 QUIC 包在 aws-lc-rs 里的 AES-ECB 调用。
//!
//! 设备不支持 ECB、会话槽申请失败或 ioctl 失败时统一返回 `Err`，
//! 调用方（`concord_tls` 的 `SecHpKey`）安静落到软件 AES-128-ECB。

use std::io;
use std::sync::Arc;

use aes::cipher::{Block, BlockCipherEncrypt, Key, KeyInit};
use aes::Aes128;

#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
use crate::device::DATA_OFF;
use crate::device::{Arena, Device};
#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
use crate::uapi;

/// 一条 HP 密钥：软件 AES-128-ECB 永远可用，硬件会话可选。
pub struct SecHp {
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    dev: Option<Arc<Device>>,
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    arena: Option<Arc<Arena>>,
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    sess_id: Option<u32>,
    soft: Aes128,
}

impl SecHp {
    pub fn new(dev: Arc<Device>, arena: Arc<Arena>, key: &[u8]) -> io::Result<Self> {
        let key16: [u8; 16] = key
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "HP key must be 16 bytes"))?;
        let soft = Aes128::new(&Key::<Aes128>::from(key16));
        #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
        let sess_id = dev
            .alloc_session(
                uapi::alg_for_hp_key(16).unwrap_or(uapi::ALG_AES_128_ECB),
                &key16,
            )
            .ok();
        #[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
        let _ = (dev, arena);
        Ok(Self {
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            dev: Some(dev),
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            arena: Some(arena),
            #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
            sess_id,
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
            let slot = arena
                .acquire()
                .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "no free arena slot"))?;
            if !slot.write(DATA_OFF, &sample16) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "slot too small",
                ));
            }
            let mut op = uapi::ZxOp {
                sess_id,
                dir: uapi::DIR_ENCRYPT as u8,
                tag_len: 0,
                aad_len: 0,
                data_off: slot.data_offset(),
                dst_off: 0,
                aad_off: 0,
                payload_len: 16,
                flags: 0,
                status: 0,
                iv: [0u8; 16],
                user_cookie: 0,
                reserved: 0,
            };
            arena.submit(&mut op)?;
            if op.status != 0 {
                return Err(io::Error::from_raw_os_error(-op.status));
            }
            return slot
                .read(DATA_OFF, 16)
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short HP mask"));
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
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let sample = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let hp = SecHp::software(&key).unwrap();
        assert_eq!(
            hp.soft_mask(&sample),
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
        assert_eq!(
            hp.mask(&sample).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(hp.mask(&[0u8; 15]).is_err());
    }
}
