//! Real-network probe for the reported failure: a `vless + tcp + xtls-rprx-vision`
//! node without a `client-fingerprint` fails its delay test while the same node
//! with `chrome` connects, against a server the bare-TLS probe shows to be
//! engine-agnostic. These tests drive the *full* outbound path — config parse,
//! link build, TLS connect, the vision record layer and the VLESS exchange —
//! against the real server, and print exactly which step fails per backend.
//!
//! They are `#[ignore]`d so regular CI never touches the network; the probe
//! workflow runs them with `--ignored --nocapture`.

#![allow(
    clippy::disallowed_methods,
    reason = "ignored real-network diagnostic resolves and dials outside the app tunnel"
)]

use std::error::Error as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use concord_common::{Address, DialCx, HostResolver, Initiator, IpVersion, LookupIps};
use concord_config::{Capabilities, parse_proxy};
use concord_tls::TrustStore;

use crate::build_outbound;
use crate::ctx::BuildCtx;
use crate::testing::{test_env, test_tasks};

/// The system resolver: the probe dials a real server, so names must resolve.
#[derive(Debug)]
struct SystemResolver;

#[async_trait]
impl HostResolver for SystemResolver {
    async fn lookup(
        &self,
        host: &str,
        version: IpVersion,
        _initiator: Initiator,
    ) -> std::io::Result<LookupIps> {
        let mut found = LookupIps::default();
        for addr in tokio::net::lookup_host((host, 443)).await? {
            let ip: IpAddr = addr.ip();
            if ip.is_ipv4() {
                found.v4.push(ip);
            }
            if ip.is_ipv6() {
                found.v6.push(ip);
            }
        }
        if version == IpVersion::Ipv4 {
            found.v6.clear();
        }
        if version == IpVersion::Ipv6 {
            found.v4.clear();
        }
        if found.v4.is_empty() && found.v6.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no addresses for {host}"),
            ));
        }
        Ok(found)
    }
}

/// The reported node's entry; the `·FIX` profile entry for 日本 02.
const HOST: &str = "jp2.5d3113f6-938b-8fe1-c044-3455419eefe1.947c438c.the-best-airport.com";
/// The subscription's valid UUID (the provider currently ships a masked one).
const UUID: &str = "c817b4a7-62dd-459d-afee-6a6ba5b3be8a";

async fn probe(label: &str, fingerprint: Option<&str>) {
    println!("== [{label}] fingerprint={fingerprint:?}");
    let mut node = json!({
        "name": label,
        "type": "vless",
        "server": HOST,
        "port": 443,
        "uuid": UUID,
        "udp": true,
        "flow": "xtls-rprx-vision",
        "tls": true,
        "skip-cert-verify": true,
        "servername": "baidu.com",
        "alpn": ["h2", "http/1.1"],
    });
    if let Some(fp) = fingerprint {
        node["client-fingerprint"] = json!(fp);
    }
    let Ok(def) = parse_proxy(node.as_object().expect("an object"), &Capabilities::full()) else {
        println!("   config parse FAILED");
        return;
    };
    let ctx = BuildCtx::new(TrustStore::new(b"", Vec::new()), test_tasks());
    let outbound = match build_outbound(&def, &ctx) {
        Ok(outbound) => outbound,
        Err(err) => {
            println!("   build FAILED: {err}");
            return;
        }
    };
    let mut env = test_env();
    env.resolver = Arc::new(SystemResolver);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    let cx = DialCx::new(&env, Initiator::Direct, Some(deadline));
    let started = Instant::now();
    let mut stream = match outbound
        .connect(&cx, &Address::new("www.gstatic.com", 80))
        .await
    {
        Ok(stream) => {
            println!("   vision dial ok in {:?}", started.elapsed());
            stream
        }
        Err(err) => {
            println!(
                "   vision dial FAILED after {:?}: kind={:?} err={err}",
                started.elapsed(),
                err.kind()
            );
            let source = err.source().map(|s| s.to_string()).unwrap_or_default();
            println!("   error source: {source}");
            return;
        }
    };
    let request =
        b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n";
    if let Err(err) = stream.write_all(request).await {
        println!(
            "   request write FAILED after {:?}: kind={:?} err={err}",
            started.elapsed(),
            err.kind()
        );
        return;
    }
    let mut buf = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(8), stream.read_to_end(&mut buf)).await;
    match read {
        Ok(Ok(_)) => println!(
            "   response: {} bytes in {:?}; head: {:?}",
            buf.len(),
            started.elapsed(),
            String::from_utf8_lossy(&buf[..buf.len().min(60)])
        ),
        Ok(Err(err)) => println!(
            "   response read FAILED after {:?}: kind={:?} err={err}",
            started.elapsed(),
            err.kind()
        ),
        Err(_) => println!(
            "   response read: no completion within 8s after {:?}, {} bytes so far",
            started.elapsed(),
            buf.len()
        ),
    }
    let _ = stream.shutdown().await;
}

#[tokio::test]
#[ignore = "real-network vision probe: run with --ignored --nocapture"]
async fn vision_real_without_fingerprint() {
    probe("rustls", None).await;
}

#[tokio::test]
#[ignore = "real-network vision probe: run with --ignored --nocapture"]
async fn vision_real_with_chrome_fingerprint() {
    probe("boring", Some("chrome")).await;
}
