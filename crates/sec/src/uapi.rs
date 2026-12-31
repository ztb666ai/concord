//! 与内核 UAPI 一一对应的常量与结构体。
//!
//! 来源：`ZWRT` 的 `package/zte/zx-sec-ctl/src/zx279133_sec.h`
//! （`SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note`）。
//! 我们只复制 ABI 定义，不复制实现，因此不产生 GPL 传染问题。
//!
//! 所有结构体尺寸都用 `const` 断言钉死；一旦与内核头文件不一致，编译期就失败。

#![allow(
    dead_code,
    reason = "镜像内核 UAPI 头文件，部分常量当前路径未用到"
)]

use core::mem::size_of;

pub const DEV_NAME: &str = "zx279133-sec";
pub const DEV_PATH: &str = "/dev/zx279133-sec";
pub const ABI_VERSION: u32 = 1;

pub const DIR_ENCRYPT: u32 = 0;
pub const DIR_DECRYPT: u32 = 1;

pub const MAX_BATCH: u32 = 64;
pub const MAX_KEY_SIZE: usize = 64;
pub const MAX_SESSIONS: u32 = 256;
/// 槽几何的下限；驱动回报的 `slot_size` 小于它时按 [`DEFAULT_SLOT_SIZE`] 处理。
pub const MIN_SLOT_SIZE: u32 = 4_096;
pub const DEFAULT_SLOT_SIZE: u32 = 65_536;
/// AAD 区容量（每槽 64 B）：SS/SS2022 的 AAD 最长 16 B，留足余量。
pub const MAX_AAD_LEN: usize = 64;
pub const MAX_DATA_LEN: u32 = 65_280;
pub const MIN_ARENA_SIZE: u32 = 65_536;
pub const DEFAULT_ARENA_SIZE: u32 = 1_048_576;
pub const MAX_ARENA_SIZE: u32 = 4_194_304;

/// 单次操作载荷小于该阈值时继续走软件实现（省掉 ioctl + 自旋的开销）。
/// 与 mihomo-zte 的 `DefaultMinHWBytes = 128` 保持一致。
pub const MIN_HW_BYTES: usize = 128;

/// AES-GCM 认证标签长度（字节），硬件与软件路径一致。
pub const TAG_LEN: usize = 16;

/// AES-GCM nonce 长度（字节）：GCM 标准 96 位，对应 `_IOC` 结构里 `iv[16]` 的前 12 字节。
pub const NONCE_LEN: usize = 12;

// ---- 算法编号（enum zx_sec_alg）----
pub const ALG_NONE: u32 = 0;
pub const ALG_AES_128_GCM: u32 = 1;
pub const ALG_AES_256_GCM: u32 = 2;
pub const ALG_AES_128_CCM: u32 = 3;
pub const ALG_AES_128_CTR: u32 = 4;
pub const ALG_AES_256_CTR: u32 = 5;
pub const ALG_AES_128_CBC: u32 = 6;
pub const ALG_AES_256_CBC: u32 = 7;
pub const ALG_SM4_128_CBC: u32 = 8;
pub const ALG_SM4_128_CTR: u32 = 9;
pub const ALG_HMAC_SHA256: u32 = 10;
pub const ALG_HMAC_SM3: u32 = 11;
pub const ALG_AES_192_GCM: u32 = 12;
pub const ALG_AES_192_CTR: u32 = 13;
pub const ALG_AES_192_CBC: u32 = 14;
pub const ALG_DES_CBC: u32 = 15;
pub const ALG_3DES_CBC: u32 = 16;
/// QUIC 头部保护用 AES-128-ECB 单块加密（RFC 9001 §5.4.3）。
pub const ALG_AES_128_ECB: u32 = 17;
pub const ALG_AES_192_ECB: u32 = 18;
pub const ALG_AES_256_ECB: u32 = 19;
pub const ALG_SM4_128_ECB: u32 = 20;
pub const ALG_MAX: u32 = 21;

/// per-op 标志：输出写到 dst_off 而不是原地写 data_off。
pub const OP_F_SEP_DST: u32 = 1 << 0;

/// 把 AES-GCM 密钥长度映射到算法编号。
pub const fn alg_for_aes_gcm_key(key_len: usize) -> Option<u32> {
    match key_len {
        16 => Some(ALG_AES_128_GCM),
        24 => Some(ALG_AES_192_GCM),
        32 => Some(ALG_AES_256_GCM),
        _ => None,
    }
}

/// QUIC 头部保护固定使用 16 字节 AES-128 密钥（即使载荷套件是 AES-256-GCM）。
pub const fn alg_for_hp_key(key_len: usize) -> Option<u32> {
    if key_len == 16 {
        Some(ALG_AES_128_ECB)
    } else {
        None
    }
}

/// struct zx_sec_info（40 字节）
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct ZxSecInfo {
    pub abi_version: u32,
    pub queue_id: u32,
    pub queue_depth: u32,
    pub max_batch: u32,
    pub arena_size: u32,
    pub slot_size: u32,
    pub max_op_len: u32,
    pub max_sessions: u32,
    pub alg_mask: u64,
}

/// struct zx_sec_arena_req（8 字节）
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct ZxArenaReq {
    /// in: 期望大小（页对齐，64 KiB..4 MiB）；out: 实际分配大小
    pub size: u32,
    pub flags: u32,
}

/// struct zx_sec_sess_req（80 字节）
///
/// 不实现 `Copy`：它带 `Drop`（离开作用域时清零密钥），二者互斥。
#[repr(C)]
#[derive(Debug)]
pub struct ZxSessReq {
    pub alg: u32,
    pub key_len: u32,
    /// out: 内核分配的会话号
    pub sess_id: u32,
    pub flags: u32,
    pub key: [u8; MAX_KEY_SIZE],
}

impl Default for ZxSessReq {
    fn default() -> Self {
        Self {
            alg: 0,
            key_len: 0,
            sess_id: 0,
            flags: 0,
            key: [0; MAX_KEY_SIZE],
        }
    }
}

impl Drop for ZxSessReq {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
    }
}

/// struct zx_sec_op（64 字节，正好一个 Cortex-A53 cache line）
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct ZxOp {
    pub sess_id: u32,
    pub dir: u8,
    pub tag_len: u8,
    pub aad_len: u16,
    pub data_off: u32,
    pub dst_off: u32,
    pub aad_off: u32,
    pub payload_len: u32,
    pub flags: u32,
    pub status: i32,
    pub iv: [u8; 16],
    pub user_cookie: u64,
    pub reserved: u64,
}

/// struct zx_sec_batch（24 字节）
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct ZxBatch {
    pub ops_ptr: u64,
    pub count: u32,
    pub done: u32,
    pub poll_completed: u32,
    pub flags: u32,
}

// ---- ioctl 编码：_IOC(dir << 30 | size << 16 | magic << 8 | nr) ----
pub const IOC_NONE: u32 = 0;
pub const IOC_WRITE: u32 = 1;
pub const IOC_READ: u32 = 2;
pub const IOC_MAGIC: u32 = b'Z' as u32;

const fn ioc(dir: u32, size: usize, nr: u32) -> u64 {
    ((dir as u64) << 30) | ((size as u64) << 16) | ((IOC_MAGIC as u64) << 8) | (nr as u64)
}

pub const IOC_GET_INFO: u64 = ioc(IOC_READ, size_of::<ZxSecInfo>(), 0x01);
pub const IOC_INIT_ARENA: u64 = ioc(IOC_READ | IOC_WRITE, size_of::<ZxArenaReq>(), 0x02);
pub const IOC_ALLOC_SESS: u64 = ioc(IOC_READ | IOC_WRITE, size_of::<ZxSessReq>(), 0x03);
pub const IOC_FREE_SESS: u64 = ioc(IOC_WRITE, size_of::<u32>(), 0x04);
pub const IOC_SUBMIT_BATCH: u64 = ioc(IOC_READ | IOC_WRITE, size_of::<ZxBatch>(), 0x05);
pub const IOC_SUBMIT_ONE: u64 = ioc(IOC_READ | IOC_WRITE, size_of::<ZxOp>(), 0x06);

// ---- 编译期 ABI 尺寸断言（与内核头文件逐字节对齐）----
const _: () = assert!(size_of::<ZxSecInfo>() == 40);
const _: () = assert!(size_of::<ZxArenaReq>() == 8);
const _: () = assert!(size_of::<ZxSessReq>() == 80);
const _: () = assert!(size_of::<ZxOp>() == 64);
const _: () = assert!(size_of::<ZxBatch>() == 24);

#[cfg(test)]
mod tests {
    use super::*;

    /// 与 mihomo-zte 的 uapi.go 计算出的编码值对齐，防止常量写错。
    #[test]
    fn ioctl_codes_match_expected_shape() {
        assert_eq!(IOC_GET_INFO & 0xff, 0x01);
        assert_eq!((IOC_GET_INFO >> 8) & 0xff, IOC_MAGIC as u64);
        assert_eq!((IOC_GET_INFO >> 16) & 0x3fff, 40);
        assert_eq!(IOC_GET_INFO >> 30, IOC_READ as u64);

        assert_eq!((IOC_SUBMIT_ONE >> 16) & 0x3fff, 64);
        assert_eq!((IOC_FREE_SESS >> 16) & 0x3fff, 4);
    }

    #[test]
    fn alg_mapping() {
        assert_eq!(alg_for_aes_gcm_key(16), Some(ALG_AES_128_GCM));
        assert_eq!(alg_for_aes_gcm_key(32), Some(ALG_AES_256_GCM));
        assert_eq!(alg_for_aes_gcm_key(20), None);
        assert_eq!(alg_for_hp_key(16), Some(ALG_AES_128_ECB));
        assert_eq!(alg_for_hp_key(32), None);
    }
}
