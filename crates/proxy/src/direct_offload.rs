//! 动态直连卸载（P3）：把已经由 DIRECT 出站连通过的 IP 学进 prism 的 nft 集合
//! `inet prism @dynamic_direct_v4` / `@dynamic_direct_v6`。
//!
//! 与 `mihomo-zte` 的 `zxsec_direct_offload.go` 是同一个思路的简化版：
//! 目标 IP 既然已经证明可以直连，后续到它的连接就不必再过 TUN、交给 Concord 解密——
//! nft 的 `ip daddr @dynamic_direct_v4 return` 会把它们放回内核直连路径，
//! 走 flowtable / NPU 的硬件转发。mihomo-zte 还会把这些 IP 写进 NPU 的
//! `tun_direct_ht`；这里只做 nft 那一半，效果是「整条连接不进 TUN」，
//! 比「进了 TUN 再由 NPU 命中直连表」更省。
//!
//! # 约定
//!
//! - 只有在 `nft list table inet prism` 成功（路由器上 prism 正在跑）时才启动，
//!   其余机器（开发机、CI）第一次 [`note`] 就安静退出；
//! - `PRISM_NO_HW_SEC=1`（prism 关闭 NPU 硬件加速）时不做；
//! - 批量提交：一次 `nft -f -` 最多 [`BATCH_MAX`] 个元素，单个元素 `timeout 1800s`；
//! - 同一批 IP 也会通过 ZWRT 的 `prism-mem direct-add` 写入 NPU `tun_direct_ht`
//!   （0x0e DirectBatch），由 `prism-mem` 自己处理 ZX279132 / ZX279133 的 ioctl 差异；
//!   工具不存在或失败时只记 debug 日志，nft 一侧照常工作；
//! - 去重带时间戳：同一个 IP 在 [`REFRESH_AFTER`] 内只提交一次，过期后会重新学。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use concord_common::Tasks;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

/// 同时记住的 IP 上限（与 prism 里 `size 4096` 的集合一致）。
const CAPACITY: usize = 4096;
/// 一次 `nft -f -` 里最多的元素数。
const BATCH_MAX: usize = 64;
/// 元素在集合里的生存时间（与 prism-ctl 的 `timeout 30m` 一致）。
const TTL_SECS: u64 = 30 * 60;
/// 同一个 IP 两次提交之间的最小间隔：留 5 分钟余量再续期。
const REFRESH_AFTER: Duration = Duration::from_secs(25 * 60);
/// 队列深度：满了直接丢，DIRECT 连接本身不受影响。
const QUEUE: usize = 1024;
/// ZWRT 的 prism-mem 工具：把已学习 IP 同步进 NPU TUN v2 的 `tun_direct_ht`。
const MEM_TOOL: &str = "/usr/libexec/prism/prism-mem";

/// 记一个已经直连成功的目标 IP。同步、非阻塞，队满或未启用时什么都不做。
pub fn note(ip: IpAddr, tasks: &Tasks) {
    if !offloadable(ip) {
        return;
    }
    if let Some(tx) = sender(tasks) {
        let _ = tx.try_send(ip);
    }
}

/// 该 IP 值不值得写进直连集合：环回、未指定、组播、链路本地都不写。
fn offloadable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local())
                && v6
                    .to_ipv4_mapped()
                    .is_none_or(|v4| offloadable(IpAddr::V4(v4)))
        }
    }
}

fn enabled() -> bool {
    fn truthy(name: &str) -> bool {
        match std::env::var(name) {
            Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
            Err(_) => false,
        }
    }
    // prism 关了 NPU 硬件加速或直连卸载（init.d 按 uci 导出）时不做动态直连。
    if truthy("PRISM_NO_HW_SEC") || truthy("PRISM_NO_DIRECT_OFFLOAD") {
        return false;
    }
    match std::env::var("CONCORD_DYNAMIC_DIRECT") {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

fn sender(tasks: &Tasks) -> Option<&'static mpsc::Sender<IpAddr>> {
    static TX: OnceLock<Option<mpsc::Sender<IpAddr>>> = OnceLock::new();
    TX.get_or_init(|| {
        if !enabled() {
            return None;
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        // 队列和 worker 跟进程同寿（与 OnceLock 一致），不随某次引擎停止而结束。
        tasks.spawn_to_end(worker(rx));
        Some(tx)
    })
    .as_ref()
}

async fn worker(mut rx: mpsc::Receiver<IpAddr>) {
    let mut seen: HashMap<IpAddr, Instant> = HashMap::new();
    let mut order: VecDeque<IpAddr> = VecDeque::new();
    // prism-ctl 在核心起来之后（TUN 就绪）才装 `inet prism` 表，而核心启动阶段就会先有
    // DIRECT 拨号（例如上游 DNS）。所以探测失败不能退出 worker，等下一批再试，直到表出现。
    let mut armed = false;
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        while batch.len() < BATCH_MAX {
            match rx.try_recv() {
                Ok(ip) => batch.push(ip),
                Err(_) => break,
            }
        }
        let now = Instant::now();
        let mut fresh: Vec<IpAddr> = Vec::new();
        for ip in batch {
            if fresh.contains(&ip) {
                continue;
            }
            if let Some(at) = seen.get(&ip)
                && now.duration_since(*at) < REFRESH_AFTER
            {
                continue;
            }
            fresh.push(ip);
        }
        if fresh.is_empty() {
            continue;
        }
        if !armed && !probe().await {
            tracing::debug!("direct offload: inet prism table is not up yet, retrying later");
            continue;
        }
        armed = true;
        for ip in &fresh {
            if seen.insert(*ip, now).is_none() {
                order.push_back(*ip);
                while order.len() > CAPACITY {
                    if let Some(old) = order.pop_front() {
                        seen.remove(&old);
                    }
                }
            }
        }
        if let Err(err) = add_elements(&fresh).await {
            // 表被重建或 nft 暂时失败：忘掉这批 IP，下次连接再学；表可能已不在，重新探测。
            tracing::debug!("direct offload: add elements failed: {err}");
            armed = false;
            for ip in &fresh {
                seen.remove(ip);
            }
            order.retain(|ip| !fresh.contains(ip));
            continue;
        }
        // NPU 直连表是附加加速：失败不影响 nft 直连与已建立的 DIRECT 连接。
        if let Err(err) = add_npu_direct_batch(&fresh).await {
            tracing::debug!("direct offload: NPU DirectBatch failed (non-fatal): {err}");
        }
    }
}

/// 通过 prism-mem 的 `direct-add` CLI 把已学习 IP 写入 NPU `tun_direct_ht`。
/// CLI 是 Concord 与 ZWRT 之间唯一契约；ioctl magic / 设备路径 / v2 结构体
/// 由 prism-mem（含 ZX279132 'V' 兼容补丁）负责，Concord 不感知内核 UABI。
async fn add_npu_direct_batch(ips: &[IpAddr]) -> io::Result<()> {
    if !std::path::Path::new(MEM_TOOL).exists() {
        return Ok(());
    }
    for chunk in ips.chunks(BATCH_MAX) {
        let strs: Vec<String> = chunk.iter().map(|ip| ip.to_string()).collect();
        let mut args = vec!["direct-add", "--ttl", "1800"];
        args.extend(strs.iter().map(|s| s.as_str()));
        let st = tokio::process::Command::new(MEM_TOOL)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await?;
        if !st.success() {
            return Err(io::Error::other(format!("prism-mem direct-add: {st}")));
        }
    }
    Ok(())
}

fn set_for(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "dynamic_direct_v4",
        IpAddr::V6(_) => "dynamic_direct_v6",
    }
}

async fn add_elements(ips: &[IpAddr]) -> io::Result<()> {
    let mut script = String::new();
    for ip in ips {
        let set = set_for(*ip);
        script.push_str(&format!(
            "add element inet prism {set} {{ {ip} timeout {TTL_SECS}s }}\n"
        ));
    }
    run_nft(&script).await
}

async fn probe() -> bool {
    let Ok(status) = tokio::process::Command::new("nft")
        .args(["list", "table", "inet", "prism"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
    else {
        return false;
    };
    status.success()
}

async fn run_nft(script: &str) -> io::Result<()> {
    let mut child = tokio::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).await?;
        drop(stdin);
    }
    let status = child.wait().await?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "nft add element failed: {status}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_and_link_local_are_not_offloaded() {
        assert!(!offloadable(IpAddr::from([127, 0, 0, 1])));
        assert!(!offloadable(IpAddr::from([0, 0, 0, 0])));
        assert!(!offloadable(IpAddr::from([169, 254, 1, 1])));
        assert!(!offloadable(IpAddr::from([224, 0, 0, 1])));
        assert!(offloadable(IpAddr::from([1, 1, 1, 1])));
        assert!(offloadable("2001:4860:4860::8888".parse().unwrap()));
        assert!(!offloadable("::1".parse().unwrap()));
        assert!(!offloadable("fe80::1".parse().unwrap()));
        assert!(!offloadable("fc00::1".parse().unwrap()));
        // IPv4-mapped 的环回与链路本地同样要挡住
        assert!(!offloadable("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!offloadable("::ffff:169.254.1.1".parse().unwrap()));
    }

    #[test]
    fn nft_script_uses_the_matching_set() {
        let script = |ip: IpAddr| {
            let mut s = String::new();
            let set = set_for(ip);
            s.push_str(&format!(
                "add element inet prism {set} {{ {ip} timeout {TTL_SECS}s }}\n"
            ));
            s
        };
        assert_eq!(
            script(IpAddr::from([8, 8, 8, 8])),
            "add element inet prism dynamic_direct_v4 { 8.8.8.8 timeout 1800s }\n"
        );
        assert_eq!(
            script("2606:4700:4700::1111".parse().unwrap()),
            "add element inet prism dynamic_direct_v6 { 2606:4700:4700::1111 timeout 1800s }\n"
        );
    }
}
