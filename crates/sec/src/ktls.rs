//! kTLS（P1）：把会话的 AES-GCM 流量密钥交给内核，让记录层加解密走
//! `gcm-aes-zx279133`（`CONFIG_TLS`）。UAPI 取自 Linux `include/uapi/linux/tls.h`：
#![allow(unsafe_code, reason = "kTLS 通过 libc setsockopt 调用内核 UAPI")]
//!
//! - `SOL_TLS = 282`，`TLS_TX = 1`，`TLS_RX = 2`，`TCP_ULP = 31`（值 `"tls"`）；
//! - `TLS_CIPHER_AES_GCM_128 = 51`，`TLS_CIPHER_AES_GCM_256 = 52`；
//! - `tls12_crypto_info_aes_gcm_128` 40 字节、`_256` 56 字节。
//!
//! # 两个版本的 IV 语义（都按内核 `tls_set_sw_offload` 的约定填）
//!
//! - TLS 1.2：nonce = salt(4) ‖ 显式 nonce(8)，显式 nonce 就是记录序号。
//!   内核从 `iv` 起按记录递增，所以 `iv` 填当前序号、`rec_seq` 也填当前序号；
//! - TLS 1.3：nonce = 静态 IV(12) XOR 序号。`salt` 填静态 IV 前 4 字节、
//!   `iv` 填后 8 字节，`rec_seq` 填当前序号，由内核做异或。

/// 一个方向的明文密钥：AES-128/256-GCM 的 key 与 12 字节静态 IV。
#[derive(Clone)]
pub struct TrafficKey {
    pub key: Vec<u8>,
    pub iv: [u8; 12],
}

/// TLS 记录层版本号（`tls_crypto_info.version`）。
pub const TLS12_VERSION: u16 = 0x0303;
pub const TLS13_VERSION: u16 = 0x0304;

#[cfg(target_os = "linux")]
mod imp {
    use std::io;

    use super::TrafficKey;

    const SOL_TLS: i32 = 282;
    const TLS_TX: i32 = 1;
    const TLS_RX: i32 = 2;
    const TCP_ULP: i32 = 31;
    const TLS_CIPHER_AES_GCM_128: u16 = 51;
    const TLS_CIPHER_AES_GCM_256: u16 = 52;

    /// `struct tls12_crypto_info_aes_gcm_128`（40 字节）。
    #[repr(C)]
    #[allow(dead_code, reason = "布局与内核结构逐字节对应，字段由构造代码写入")]
    struct Info128 {
        version: u16,
        cipher_type: u16,
        iv: [u8; 8],
        key: [u8; 16],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    /// `struct tls12_crypto_info_aes_gcm_256`（56 字节）。
    #[repr(C)]
    #[allow(dead_code, reason = "布局与内核结构逐字节对应，字段由构造代码写入")]
    struct Info256 {
        version: u16,
        cipher_type: u16,
        iv: [u8; 8],
        key: [u8; 32],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    fn bad(msg: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, msg)
    }

    /// 按 `tls12_crypto_info_aes_gcm_{128,256}` 的布局拼出 setsockopt 的载荷。
    ///
    /// 结构体全是 `u16` 与字节数组，字段之间没有填充——逐字段写入就是内核看到的内存。
    pub fn crypto_info(version: u16, key: &TrafficKey, seq: u64) -> io::Result<Vec<u8>> {
        if key.key.len() != 16 && key.key.len() != 32 {
            return Err(bad("kTLS only takes AES-128/256-GCM keys"));
        }
        let salt = [key.iv[0], key.iv[1], key.iv[2], key.iv[3]];
        let iv: [u8; 8] = if version == super::TLS12_VERSION {
            // 显式 nonce = 序号。
            seq.to_be_bytes()
        } else {
            let mut tail = [0u8; 8];
            tail.copy_from_slice(&key.iv[4..]);
            tail
        };
        let cipher = if key.key.len() == 16 {
            TLS_CIPHER_AES_GCM_128
        } else {
            TLS_CIPHER_AES_GCM_256
        };
        let mut out = Vec::with_capacity(2 + 2 + 8 + key.key.len() + 4 + 8);
        out.extend_from_slice(&version.to_ne_bytes());
        out.extend_from_slice(&cipher.to_ne_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&key.key);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&seq.to_be_bytes());
        Ok(out)
    }

    fn set(fd: i32, level: i32, name: i32, value: &[u8]) -> io::Result<()> {
        // SAFETY: `value` 的缓冲区与长度在调用期间都有效；setsockopt 只读它。
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                value.as_ptr().cast(),
                value.len() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// 在 `fd` 上打开 kTLS：先装 `tls` ULP，再依次设 TX 与 RX 密钥。
    pub fn enable(
        fd: i32,
        version: u16,
        tx_seq: u64,
        tx: &TrafficKey,
        rx_seq: u64,
        rx: &TrafficKey,
    ) -> io::Result<()> {
        set(fd, libc::IPPROTO_TCP, TCP_ULP, b"tls\0")?;
        let tx_info = crypto_info(version, tx, tx_seq)?;
        set(fd, SOL_TLS, TLS_TX, &tx_info)?;
        let rx_info = crypto_info(version, rx, rx_seq)?;
        set(fd, SOL_TLS, TLS_RX, &rx_info)?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn key(len: usize) -> TrafficKey {
            TrafficKey {
                key: vec![0xA5u8; len],
                iv: [0x11u8; 12],
            }
        }

        #[test]
        fn crypto_info_matches_the_kernel_struct_sizes() {
            assert_eq!(core::mem::size_of::<Info128>(), 40);
            assert_eq!(core::mem::size_of::<Info256>(), 56);
            assert_eq!(
                crypto_info(super::super::TLS13_VERSION, &key(16), 7)
                    .unwrap()
                    .len(),
                40
            );
            assert_eq!(
                crypto_info(super::super::TLS13_VERSION, &key(32), 7)
                    .unwrap()
                    .len(),
                56
            );
        }

        #[test]
        fn tls13_puts_the_static_iv_halves_around_the_salt() {
            let info = crypto_info(super::super::TLS13_VERSION, &key(16), 0x0102).unwrap();
            // version, cipher_type
            assert_eq!(&info[..2], &super::super::TLS13_VERSION.to_ne_bytes());
            assert_eq!(
                u16::from_ne_bytes([info[2], info[3]]),
                TLS_CIPHER_AES_GCM_128
            );
            // iv = 静态 IV 的后 8 字节，salt = 前 4 字节
            assert_eq!(&info[4..12], &[0x11u8; 8]);
            assert_eq!(&info[28..32], &[0x11u8; 4]);
            // rec_seq = 序号的大端 8 字节
            assert_eq!(&info[32..40], &0x0102u64.to_be_bytes());
        }

        #[test]
        fn tls12_puts_the_sequence_in_the_explicit_nonce() {
            let info = crypto_info(super::super::TLS12_VERSION, &key(32), 5).unwrap();
            assert_eq!(
                u16::from_ne_bytes([info[2], info[3]]),
                TLS_CIPHER_AES_GCM_256
            );
            assert_eq!(&info[4..12], &5u64.to_be_bytes());
            assert_eq!(&info[44..48], &[0x11u8; 4]);
            assert_eq!(&info[48..56], &5u64.to_be_bytes());
        }

        #[test]
        fn rejects_other_key_lengths() {
            assert!(crypto_info(super::super::TLS13_VERSION, &key(20), 0).is_err());
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;

    use super::TrafficKey;

    /// 非 Linux 上没有 kTLS：调用方会退回用户态记录层。
    pub fn enable(
        _fd: i32,
        _version: u16,
        _tx_seq: u64,
        _tx: &TrafficKey,
        _rx_seq: u64,
        _rx: &TrafficKey,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kTLS is Linux only",
        ))
    }
}

#[cfg(target_os = "linux")]
pub use imp::crypto_info;
pub use imp::enable;
