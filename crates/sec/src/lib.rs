//! `concord-sec`：ZTE ZX279133 / ZX279132 BTTL SEC 硬件 AES-GCM 的 Rust 绑定。
//!
//! 这份 crate 由 `PrismConcordRust/sec` 演化而来，只保留 QUIC 保护需要的那部分：
//! UAPI 常量、`/dev/zx279133-sec` 会话、零拷贝 arena、[`PacketCipher`] 原地 seal/open、
//! 以及 [`SecHp`] 的 AES-128-ECB 头部保护掩码。
//!
//! # 行为约定
//!
//! - 设备不存在、`PRISM_NO_HW_SEC=1`、arena 建不起来时，[`PacketCipher::new`] 静默落到
//!   aws-lc-rs 软件 AES-GCM，调用方不需要分支；
//! - 单次载荷小于 [`uapi::MIN_HW_BYTES`] 也走软件（省掉 ioctl + 自旋）；
//! - 会话槽只有 256 个，其中一半由 mihomo-zte 用；申请失败同样落软件，
//!   绝不因为硬件不可用而让连接失败；
//! - 每条硬件路径（QUIC 载荷 AES-GCM / QUIC HP AES-128-ECB）在首次使用前做一次
//!   真机向量对拍自检；某条路径自检失败或运行时熔断时，**只回退该路径**，
//!   其余硬件路径（含 kTLS、DIRECT）继续保持硬件优先。

pub mod aead;
pub mod device;
pub mod hp;
pub mod ktls;
pub mod quic;
pub mod uapi;

pub use aead::AeadCipher;
pub use hp::SecHp;
pub use quic::PacketCipher;

use std::sync::{Arc, OnceLock};

fn truthy(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => {
            let v = v.trim().to_ascii_lowercase();
            v == "1" || v == "true" || v == "yes"
        }
        Err(_) => false,
    }
}

/// `PRISM_NO_HW_SEC` / `MIHOMO_NO_HW_SEC` / `SINGBOX_NO_HW_SEC` 任一为真即关闭硬件。
///
/// 沿用 prism 已有的变量名（`init.d/prism` 在 `npu_offload=0` 时会导出
/// `PRISM_NO_HW_SEC=1`），这样前端一个开关就能同时管住三个内核。
pub fn disabled_by_env() -> bool {
    truthy("PRISM_NO_HW_SEC") || truthy("MIHOMO_NO_HW_SEC") || truthy("SINGBOX_NO_HW_SEC")
}

pub fn hw_enabled() -> bool {
    !disabled_by_env()
}

/// HP 默认软件 AES-128-ECB（16 B 单块走 SEC ioctl 反而拖垮 QUIC 握手），仅 `PRISM_SEC_HP_HW=1` 显式开启硬件；P0 GCM/kTLS/DIRECT 仍硬件优先。
pub fn hp_disabled_by_env() -> bool {
    disabled_by_env() || truthy("PRISM_NO_HW_HP") || !truthy("PRISM_SEC_HP_HW")
}

/// 仅关闭 QUIC 载荷 AES-GCM 的 SEC 硬件；HP、kTLS、DIRECT 不受影响。
pub fn gcm_disabled_by_env() -> bool {
    disabled_by_env() || truthy("PRISM_NO_HW_QUIC_GCM")
}

/// QUIC 头部保护能否走 SEC 硬件（含一次性真机 FIPS-197 向量对拍）。
pub fn hp_hardware_ready() -> bool {
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    {
        if hp_disabled_by_env() {
            return false;
        }
        match (global_device(), global_arena()) {
            (Some(dev), Some(arena)) => hp::hp_hw_enabled(&dev, &arena),
            _ => false,
        }
    }
    #[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
    {
        false
    }
}

/// QUIC 载荷 AES-GCM 能否走 SEC 硬件（含一次性真机 NIST 向量对拍）。
pub fn gcm_hardware_ready() -> bool {
    #[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
    {
        if gcm_disabled_by_env() {
            return false;
        }
        match (global_device(), global_arena()) {
            (Some(dev), Some(arena)) => aead::gcm_hw_enabled(&dev, &arena),
            _ => false,
        }
    }
    #[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
    {
        false
    }
}

static DEVICE: OnceLock<Option<Arc<Device>>> = OnceLock::new();
use device::Device;

/// 进程级单例：第一次调用时尝试打开设备，失败则永久缓存 `None`。
pub fn global_device() -> Option<Arc<Device>> {
    DEVICE
        .get_or_init(|| Device::open().ok().map(Arc::new))
        .clone()
}

static ARENA: OnceLock<Option<Arc<Arena>>> = OnceLock::new();
use device::Arena;

/// 进程级 arena 单例：设备不可用、arena 建不起来（mmap 失败等）时缓存 `None`，
/// 之后所有 [`AeadCipher::new`] 都安静地走软件实现。
pub fn global_arena() -> Option<Arc<Arena>> {
    ARENA
        .get_or_init(|| {
            let dev = global_device()?;
            Arena::new(dev, recommended_arena_size(mem_total_kib()))
                .ok()
                .map(Arc::new)
        })
        .clone()
}

/// 硬件真的可用吗：设备打开成功，且没有被环境变量关掉。
pub fn available() -> bool {
    hw_enabled() && global_device().is_some()
}

/// `/proc/meminfo` 的 `MemTotal`（KiB）；非 Linux 返回 0。
#[cfg(target_os = "linux")]
pub fn mem_total_kib() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[cfg(not(target_os = "linux"))]
pub fn mem_total_kib() -> u64 {
    0
}

/// 低于 384 MiB 的机型（如 F7005MV3）用 512 KiB arena，其余用 2 MiB。
///
/// 与 Go 版 `RecommendedArenaSize` 一致；上限受 [`uapi::MAX_ARENA_SIZE`] 约束。
pub fn recommended_arena_size(mem_total_kib: u64) -> u32 {
    const LOW_MEM_THRESHOLD_KIB: u64 = 384 * 1024;
    const LOW_MEM_ARENA: u32 = 512 * 1024;
    const DEFAULT_ARENA: u32 = 2 * 1024 * 1024;

    if mem_total_kib > 0 && mem_total_kib < LOW_MEM_THRESHOLD_KIB {
        LOW_MEM_ARENA
    } else {
        DEFAULT_ARENA
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arena_size_tiers() {
        assert_eq!(recommended_arena_size(256 * 1024), 512 * 1024);
        assert_eq!(recommended_arena_size(384 * 1024), 2 * 1024 * 1024);
        assert_eq!(recommended_arena_size(0), 2 * 1024 * 1024);
        assert!(recommended_arena_size(0) <= uapi::MAX_ARENA_SIZE);
    }

    #[test]
    fn device_absent_is_not_fatal() {
        // 开发机 / CI 上没有 /dev/zx279133-sec，必须优雅返回 None（device 与 arena 都是）。
        assert!(global_device().is_none());
        assert!(global_arena().is_none());
    }
}
