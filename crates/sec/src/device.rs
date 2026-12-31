//! `/dev/zx279133-sec` 句柄、会话槽与零拷贝 arena。
#![allow(unsafe_code, reason = "SEC 设备通过 libc ioctl 与 mmap 调用内核 UAPI")]
#![allow(
    clippy::disallowed_methods,
    reason = "槽 free-list 用库内 std Mutex，锁中毒时按 into_inner 恢复"
)]
//!
//! 真实实现只在 `aarch64-linux + feature=hardware` 下编译；其余情况走 stub，
//! 保证骨架在任何平台都能 `cargo check` / `cargo test`。
//!
//! ABI 语义已用 ZWRT 自带的 `zx-sec-ctl` 反汇编逐一核对：
//! `INIT_ARENA` → `GET_INFO`（拿真实几何）→ `mmap(MAP_SHARED)`，
//! 每个 op 的 `data_off / aad_off` 都是**相对 arena 起点**的字节偏移，
//! 输出原地写回 `data_off`（`dst_off = 0`、`flags = 0`），
//! `payload_len` 是明文长度（密文 = `payload_len + tag_len`）。

#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
pub use real::{Arena, Device, Slot, AAD_OFF, DATA_OFF};

#[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
pub use stub::{Arena, Device, Slot, AAD_OFF, DATA_OFF};

#[cfg(all(feature = "hardware", target_os = "linux", target_arch = "aarch64"))]
mod real {
    use crate::uapi;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    use std::sync::{Arc, Mutex, OnceLock};

    /// 槽内 AAD 区起点（相对槽首）。SS/SS2022 的 AAD 只有 2~16 B，64 B 足够。
    pub const AAD_OFF: u32 = 0;
    /// 槽内数据区起点（相对槽首）。与 AAD 区留 64 B 间隔，避免越界互相污染。
    pub const DATA_OFF: u32 = 64;

    /// 一个打开的设备句柄。内部持有一个硬件队列的绑定。
    pub struct Device {
        fd: OwnedFd,
        info: uapi::ZxSecInfo,
        /// `init_arena` 之后的真实几何（`arena_size` 只有在分配后才有效）。
        after_init: OnceLock<uapi::ZxSecInfo>,
    }

    unsafe fn ioctl_mut<T>(fd: i32, req: u64, arg: &mut T) -> io::Result<()> {
        // musl/aarch64 上 libc::ioctl 的第二参数是 c_int（libc::Ioctl），不是 c_ulong。
        // ioctl 号本身只有 32 位宽，`as c_int` 只截掉恒为 0 的高位，位模式不变
        // （`_IOC_READ` 产生的 0x8000_0000 在 i32 里是负数，但内核按 unsigned 解析，语义一致）。
        // SAFETY: 调用方保证 `arg` 指向与 `req` 编码相匹配的可写结构体。
        let rc = unsafe { libc::ioctl(fd, req as libc::c_int, arg as *mut T) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    impl Device {
        /// 打开设备并读取队列能力（`ZX_SEC_IOC_GET_INFO`）。
        pub fn open() -> io::Result<Self> {
            let file = File::options()
                .read(true)
                .write(true)
                .open(uapi::DEV_PATH)?;
            // SAFETY: 由 File 交出的 fd 立即转为 OwnedFd 独占管理，不会二次关闭。
            let fd = unsafe { OwnedFd::from_raw_fd(file.into_raw_fd()) };

            let mut info = uapi::ZxSecInfo::default();
            // SAFETY: IOC_GET_INFO 的 size 由 size_of::<ZxSecInfo>() 编码，已用 const 断言固定。
            unsafe { ioctl_mut(fd.as_raw_fd(), uapi::IOC_GET_INFO, &mut info)? };

            if info.abi_version != uapi::ABI_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("zx279133-sec ABI {} != 1", info.abi_version),
                ));
            }
            Ok(Self {
                fd,
                info,
                after_init: OnceLock::new(),
            })
        }

        /// 队列能力。`init_arena` 之后返回的是更新过的几何（含真实 `arena_size`）。
        pub fn info(&self) -> uapi::ZxSecInfo {
            self.after_init.get().copied().unwrap_or(self.info)
        }

        /// 预分配写合并 arena（`ZX_SEC_IOC_INIT_ARENA`），返回初始化后的几何。
        ///
        /// `requested` 为 0 时由驱动决定默认大小；请求值超出机型上限时驱动报 EINVAL，
        /// 由 [`Arena::new`] 负责退回默认值重试。
        pub fn init_arena(&self, requested: u32) -> io::Result<uapi::ZxSecInfo> {
            let mut req = uapi::ZxArenaReq {
                size: requested,
                flags: 0,
            };
            // SAFETY: 结构体尺寸与 ioctl 编码一致。
            unsafe { ioctl_mut(self.fd.as_raw_fd(), uapi::IOC_INIT_ARENA, &mut req)? };

            let mut info = uapi::ZxSecInfo::default();
            // SAFETY: 同上；GET_INFO 只写 40 字节的能力结构。
            unsafe { ioctl_mut(self.fd.as_raw_fd(), uapi::IOC_GET_INFO, &mut info)? };
            if info.arena_size == 0 {
                // 老驱动不回报 arena_size 时以 INIT_ARENA 的回填值为准。
                info.arena_size = req.size;
            }
            let _ = self.after_init.set(info);
            Ok(info)
        }

        /// 申请一个硬件常驻会话（密钥留在硬件内，用户态不再持有明文密钥）。
        pub fn alloc_session(&self, alg: u32, key: &[u8]) -> io::Result<u32> {
            if key.len() > uapi::MAX_KEY_SIZE {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "key too long"));
            }
            let mut req = uapi::ZxSessReq {
                alg,
                key_len: key.len() as u32,
                ..Default::default()
            };
            req.key[..key.len()].copy_from_slice(key);
            // SAFETY: 同上；req 在调用期间独占可变借用。
            unsafe { ioctl_mut(self.fd.as_raw_fd(), uapi::IOC_ALLOC_SESS, &mut req)? };
            Ok(req.sess_id)
            // req 在离开作用域时由 Drop 清零 key。
        }

        /// 释放会话槽。必须在连接关闭时调用，否则 256 个槽位会耗尽。
        pub fn free_session(&self, sess_id: u32) {
            let mut id = sess_id;
            // SAFETY: IOC_FREE_SESS 只读一个 u32。
            let _ = unsafe { ioctl_mut(self.fd.as_raw_fd(), uapi::IOC_FREE_SESS, &mut id) };
        }

        pub fn as_raw_fd(&self) -> i32 {
            self.fd.as_raw_fd()
        }
    }

    /// 零拷贝 arena：每 fd 一块写合并 mmap，按 `slot_size` 切成固定槽。
    ///
    /// 槽位用简单的 free-list 管理，`Slot` 是 RAII 句柄——任何提前返回（含 `?`）
    /// 都会把槽还回，杜绝泄漏。
    pub struct Arena {
        dev: Arc<Device>,
        base: *mut u8,
        len: usize,
        slot_size: u32,
        nslots: u32,
        free: Mutex<Vec<u32>>,
    }

    // SAFETY: `base` 指向 `mmap(MAP_SHARED)` 的 arena，生命周期由 `Drop` 里的
    // `munmap` 独占管理；所有可变访问都通过 slot free-list 串行化（同一槽同一时刻只有一个 Slot）。
    unsafe impl Send for Arena {}
    // SAFETY: 同上，共享访问只发生在不同槽之间。
    unsafe impl Sync for Arena {}

    impl Arena {
        /// `init_arena` → `GET_INFO` → `mmap(MAP_SHARED)`，按槽切分。
        ///
        /// `requested` 为 0 表示用驱动默认值；非法/超限请求会自动退回默认值重试一次。
        pub fn new(dev: Arc<Device>, requested: u32) -> io::Result<Self> {
            let info = if requested == 0 {
                dev.init_arena(0)?
            } else {
                match dev.init_arena(requested) {
                    Ok(info) => info,
                    // 部分机型 arena 上限更小，退回驱动默认几何。
                    Err(_) => dev.init_arena(0)?,
                }
            };

            let slot_size = if info.slot_size >= uapi::MIN_SLOT_SIZE {
                info.slot_size
            } else {
                uapi::DEFAULT_SLOT_SIZE
            };
            let len = info.arena_size as usize;
            if len < slot_size as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("arena {} B < slot_size {} B", len, slot_size),
                ));
            }
            let nslots = ((len / slot_size as usize) as u32).min(uapi::MAX_SESSIONS);
            if nslots == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "arena has no slot",
                ));
            }

            // SAFETY: 这是驱动约定的建图方式：同一个 fd、offset 0、MAP_SHARED，
            // 长度用 GET_INFO 回报的 arena_size。
            let ptr = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    dev.as_raw_fd(),
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }

            Ok(Self {
                dev,
                base: ptr as *mut u8,
                len,
                slot_size,
                nslots,
                free: Mutex::new((0..nslots).collect()),
            })
        }

        pub fn device(&self) -> Arc<Device> {
            self.dev.clone()
        }

        /// 驱动 mmap 出来、实际可用的 arena 字节数。
        pub fn arena_len(&self) -> usize {
            self.len
        }

        pub fn slot_size(&self) -> u32 {
            self.slot_size
        }

        pub fn nslots(&self) -> u32 {
            self.nslots
        }

        pub fn free_slots(&self) -> usize {
            match self.free.lock() {
                Ok(v) => v.len(),
                Err(p) => p.into_inner().len(),
            }
        }

        /// 单槽可承载的最大明文字节数（受驱动 `max_op_len` 与槽几何双重约束）。
        pub fn max_payload(&self) -> usize {
            let by_slot = self.slot_size as usize - DATA_OFF as usize - uapi::TAG_LEN;
            by_slot.min(uapi::MAX_DATA_LEN as usize)
        }

        /// 取一个空槽；槽满时返回 `None`，调用方据此回落到软件实现。
        pub fn acquire(self: &Arc<Self>) -> Option<Slot> {
            let idx = match self.free.lock() {
                Ok(mut v) => v.pop()?,
                Err(p) => p.into_inner().pop()?,
            };
            Some(Slot {
                arena: self.clone(),
                idx,
            })
        }

        fn release(&self, idx: u32) {
            match self.free.lock() {
                Ok(mut v) => v.push(idx),
                Err(p) => p.into_inner().push(idx),
            }
        }

        /// 提交一批 op（驱动上限 [`uapi::MAX_BATCH`]，这里按设备回报的 `max_batch` 再切一次）。
        pub fn submit_batch(&self, ops: &mut [uapi::ZxOp]) -> io::Result<()> {
            if ops.is_empty() {
                return Ok(());
            }
            let max_batch = (self.dev.info().max_batch as usize).clamp(1, uapi::MAX_BATCH as usize);
            for chunk in ops.chunks_mut(max_batch) {
                let mut batch = uapi::ZxBatch {
                    ops_ptr: chunk.as_mut_ptr() as u64,
                    count: chunk.len() as u32,
                    ..Default::default()
                };
                // SAFETY: ZxBatch 尺寸与 ioctl 编码一致；ops 在 ioctl 返回前保持有效。
                unsafe { ioctl_mut(self.dev.as_raw_fd(), uapi::IOC_SUBMIT_BATCH, &mut batch)? };
            }
            Ok(())
        }

        /// 提交单个 op（内部就是 batch=1，与 `zx-sec-ctl` 走的同一条路径）。
        pub fn submit(&self, op: &mut uapi::ZxOp) -> io::Result<()> {
            self.submit_batch(core::slice::from_mut(op))
        }
    }

    impl Drop for Arena {
        fn drop(&mut self) {
            // SAFETY: base/len 来自同一对 mmap 返回值，只在这里 unmap 一次。
            unsafe {
                libc::munmap(self.base as *mut libc::c_void, self.len);
            }
        }
    }

    /// arena 内一个槽的独占句柄；Drop 时自动归还。
    pub struct Slot {
        arena: Arc<Arena>,
        idx: u32,
    }

    impl Slot {
        pub fn index(&self) -> u32 {
            self.idx
        }

        /// op 里用的 `aad_off`（相对 arena 起点）。
        pub fn aad_offset(&self) -> u32 {
            self.idx * self.arena.slot_size + AAD_OFF
        }

        /// op 里用的 `data_off`（相对 arena 起点）。
        pub fn data_offset(&self) -> u32 {
            self.idx * self.arena.slot_size + DATA_OFF
        }

        fn at(&self, off: u32) -> *mut u8 {
            // SAFETY: 偏移由调用方按 slot_size 边界检查过。
            unsafe {
                self.arena
                    .base
                    .add(self.idx as usize * self.arena.slot_size as usize + off as usize)
            }
        }

        /// 把 `bytes` 拷进槽内 `off`（相对槽首）；越界返回 false。
        pub fn write(&self, off: u32, bytes: &[u8]) -> bool {
            if off as usize + bytes.len() > self.arena.slot_size as usize {
                return false;
            }
            // SAFETY: 上面已验证不越过槽尾；槽由本 Slot 独占。
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.at(off), bytes.len()) };
            true
        }

        /// 从槽内 `off` 拷出 `len` 字节；越界返回 None。
        pub fn read(&self, off: u32, len: usize) -> Option<Vec<u8>> {
            if off as usize + len > self.arena.slot_size as usize {
                return None;
            }
            let mut out = vec![0u8; len];
            // SAFETY: 同上，读范围已验证在槽内。
            unsafe { core::ptr::copy_nonoverlapping(self.at(off), out.as_mut_ptr(), len) };
            Some(out)
        }
    }

    impl Drop for Slot {
        fn drop(&mut self) {
            self.arena.release(self.idx);
        }
    }
}

#[cfg(not(all(feature = "hardware", target_os = "linux", target_arch = "aarch64")))]
mod stub {
    use crate::uapi;
    use std::io;
    use std::sync::Arc;

    pub const AAD_OFF: u32 = 0;
    pub const DATA_OFF: u32 = 64;

    pub struct Device {
        _unsupported: (),
    }

    impl Device {
        pub fn open() -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SEC hardware offload requires linux/aarch64 with the zx279133-sec driver",
            ))
        }

        pub fn info(&self) -> uapi::ZxSecInfo {
            unreachable!("Device::open always fails on this target")
        }

        pub fn init_arena(&self, _requested: u32) -> io::Result<uapi::ZxSecInfo> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no SEC device"))
        }

        pub fn alloc_session(&self, _alg: u32, _key: &[u8]) -> io::Result<u32> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no SEC device"))
        }

        pub fn free_session(&self, _sess_id: u32) {}

        pub fn as_raw_fd(&self) -> i32 {
            -1
        }
    }

    /// 非硬件目标上的占位 arena：永远构造失败，因此不会真的用到下面的方法。
    pub struct Arena {
        _unsupported: (),
    }

    impl Arena {
        pub fn new(_dev: Arc<Device>, _requested: u32) -> io::Result<Self> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no SEC device"))
        }

        pub fn device(&self) -> Arc<Device> {
            unreachable!("Arena::new always fails on this target")
        }

        pub fn arena_len(&self) -> usize {
            0
        }

        pub fn slot_size(&self) -> u32 {
            uapi::DEFAULT_SLOT_SIZE
        }

        pub fn nslots(&self) -> u32 {
            0
        }

        pub fn free_slots(&self) -> usize {
            0
        }

        pub fn max_payload(&self) -> usize {
            0
        }

        pub fn acquire(self: &Arc<Self>) -> Option<Slot> {
            None
        }

        pub fn submit_batch(&self, _ops: &mut [uapi::ZxOp]) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no SEC device"))
        }

        pub fn submit(&self, _op: &mut uapi::ZxOp) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no SEC device"))
        }
    }

    pub struct Slot {
        _unsupported: (),
    }

    impl Slot {
        pub fn index(&self) -> u32 {
            0
        }

        pub fn aad_offset(&self) -> u32 {
            AAD_OFF
        }

        pub fn data_offset(&self) -> u32 {
            DATA_OFF
        }

        pub fn write(&self, _off: u32, _bytes: &[u8]) -> bool {
            false
        }

        pub fn read(&self, _off: u32, _len: usize) -> Option<Vec<u8>> {
            None
        }
    }
}
