//! One-off probe for the "vless + tcp + vision without a client-fingerprint fails
//! instantly" report: dial a real server with each TLS backend and report exactly
//! which step fails (TCP connect / TLS handshake / first exchange after handshake).
//!
//! Reads no config; all inputs come from the command line, so it stays out of the
//! normal test surface:
//!
//! ```text
//! cargo run -p concord-tls --example vision_probe -- <host> <sni> <ca-bundle-path>
//! ```

use std::str::FromStr;
use std::time::Duration;

use concord_tls::{ClientFingerprint, TlsConnector, TlsOptions, TrustStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use concord_common::stream::IntoBoxStream;

const PORT: u16 = 443;

async fn probe(label: &str, host: &str, sni: &str, ca: &[u8], fingerprint: Option<&str>) {
    println!("== [{label}] server={host}:{PORT} sni={sni} fingerprint={fingerprint:?}");

    let started = std::time::Instant::now();
    let tcp = match TcpStream::connect((host, PORT)).await {
        Ok(tcp) => {
            println!("   TCP connect ok in {:?}", started.elapsed());
            tcp
        }
        Err(err) => {
            println!("   TCP connect FAILED in {:?}: {err}", started.elapsed());
            return;
        }
    };

    let trust = TrustStore::new(ca, Vec::new());
    let options = TlsOptions {
        server_name: Some(sni.to_owned()),
        alpn: vec!["h2".into(), "http/1.1".into()],
        skip_cert_verify: true,
        client_fingerprint: fingerprint.map(|name| name.parse().unwrap()),
        ..TlsOptions::default()
    };
    let connector = match TlsConnector::new(options, trust) {
        Ok(connector) => connector,
        Err(err) => {
            println!("   connector build FAILED: {err}");
            return;
        }
    };

    let dial_host = host.to_owned();
    let started = std::time::Instant::now();
    let conn = connector
        .connect_dialing(
            move || {
                let dial_host = dial_host.clone();
                async move {
                    let tcp = TcpStream::connect((dial_host.as_str(), PORT)).await?;
                    Ok(Box::new(tcp).into_box_stream())
                }
            },
            sni,
        )
        .await;
    let mut conn = match conn {
        Ok(conn) => {
            println!("   TLS handshake ok in {:?}", started.elapsed());
            conn
        }
        Err(err) => {
            println!(
                "   TLS handshake FAILED in {:?}: kind={:?} err={err}",
                started.elapsed(),
                err.kind()
            );
            let source = std::io::Error::from(err);
            println!("   error chain: {source}");
            return;
        }
    };

    // Vision servers answer a real VLESS request and close on a bogus one; either
    // way, observing the first read after the handshake tells us whether the
    // server keeps talking to this ClientHello.
    let started = std::time::Instant::now();
    let mut buf = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(6), conn.read(&mut buf)).await;
    match read {
        Ok(Ok(0)) => println!("   first read: EOF (server closed) after {:?}", started.elapsed()),
        Ok(Ok(n)) => println!(
            "   first read: {} bytes after {:?} (head {:02x?})",
            n,
            started.elapsed(),
            &buf[..n.min(16)]
        ),
        Ok(Err(err)) => println!(
            "   first read FAILED after {:?}: kind={:?} err={err}",
            started.elapsed(),
            err.kind()
        ),
        Err(_) => println!("   first read: no answer within 6s"),
    }
    let _ = conn.shutdown().await;
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let host = args.next().expect("usage: vision_probe <host> <sni> <ca-bundle>");
    let sni = args.next().expect("usage: vision_probe <host> <sni> <ca-bundle>");
    let ca = std::fs::read(args.next().expect("usage: vision_probe <host> <sni> <ca-bundle>"))
        .expect("read ca bundle");

    let _ = ClientFingerprint::from_str("chrome"); // fail fast if fingerprints move

    probe("rustls (no fingerprint)", &host, &sni, &ca, None).await;
    probe("boring (chrome fingerprint)", &host, &sni, &ca, Some("chrome")).await;
}
