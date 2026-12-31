//! kTLS（P1）在 concord-tls 这一侧：把握手导出的 AES-GCM 流量密钥交给
//! [`concord_sec::ktls`]，由后者做 `setsockopt(SOL_TLS)`。
//!
//! 默认**关闭**：内核路径（尤其 TLS 1.3 的 IV 语义）没有在 ZX279133 真机上验过，
//! 只有 `CONCORD_KTLS=1` 时记录层才会尝试；尝试失败（内核没开 `CONFIG_TLS`、
//! 套接字不是裸 TCP、握手没停在记录边界）就照常走用户态记录层。

use concord_sec::ktls::{TLS12_VERSION, TLS13_VERSION, TrafficKey};
use rustls::ConnectionTrafficSecrets;

/// 两个方向的流量密钥与当前序号，足以让内核接手记录层。
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "kTLS is Linux only")
)]
pub(crate) struct Material {
    version: u16,
    tx_seq: u64,
    tx: TrafficKey,
    rx_seq: u64,
    rx: TrafficKey,
}

fn key_of(secrets: &ConnectionTrafficSecrets) -> Option<TrafficKey> {
    match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv }
        | ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let key: &[u8] = key.as_ref();
            let iv: &[u8] = iv.as_ref();
            let iv: [u8; 12] = iv.try_into().ok()?;
            if !matches!(key.len(), 16 | 32) {
                return None;
            }
            Some(TrafficKey {
                key: key.to_vec(),
                iv,
            })
        }
        // ChaCha20 与 CBC 套件不交给 kTLS。
        _ => None,
    }
}

impl Material {
    pub(crate) fn new(
        tls13: bool,
        tx_seq: u64,
        tx: &ConnectionTrafficSecrets,
        rx_seq: u64,
        rx: &ConnectionTrafficSecrets,
    ) -> Option<Self> {
        Some(Self {
            version: if tls13 { TLS13_VERSION } else { TLS12_VERSION },
            tx_seq,
            tx: key_of(tx)?,
            rx_seq,
            rx: key_of(rx)?,
        })
    }
}

/// `CONCORD_KTLS` 为真且 `PRISM_NO_KTLS` 不为真时才尝试 kTLS。
pub(crate) fn requested() -> bool {
    fn truthy(name: &str) -> bool {
        match std::env::var(name) {
            Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
            Err(_) => false,
        }
    }
    !truthy("PRISM_NO_KTLS") && truthy("CONCORD_KTLS")
}

/// 在 `fd` 上装好 kTLS（`tls` ULP + TX/RX 密钥）。只在 Linux 上有实现。
#[cfg(target_os = "linux")]
pub(crate) fn enable(fd: i32, material: &Material) -> std::io::Result<()> {
    concord_sec::ktls::enable(
        fd,
        material.version,
        material.tx_seq,
        &material.tx,
        material.rx_seq,
        &material.rx,
    )
}
