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

// One-off interactive diagnostic: it dials outside the app tunnel on purpose.
#![allow(
    clippy::disallowed_methods,
    reason = "interactive one-off diagnostic outside the app tunnel"
)]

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
    let _tcp = match TcpStream::connect((host, PORT)).await {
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
            println!("   error chain: {err}");
            return;
        }
    };
    println!("   negotiated TLS 1.3: {}", conn.is_tls13());

    // A VLESS vision server parses the first record as a padded VLESS request and
    // closes on an invalid UUID. Writing one shows whether the server treats both
    // ClientHellos the same once data flows inside the tunnel.
    let started = std::time::Instant::now();
    if let Err(err) = conn.write_all(&[0u8; 22]).await {
        println!(
            "   first write FAILED after {:?}: kind={:?} err={err}",
            started.elapsed(),
            err.kind()
        );
        return;
    }
    let mut buf = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(6), conn.read(&mut buf)).await;
    match read {
        Ok(Ok(0)) => println!(
            "   read after bogus VLESS header: EOF (server closed) after {:?}",
            started.elapsed()
        ),
        Ok(Ok(n)) => println!(
            "   read after bogus VLESS header: {} bytes after {:?} (head {:02x?})",
            n,
            started.elapsed(),
            &buf[..n.min(16)]
        ),
        Ok(Err(err)) => println!(
            "   read after bogus VLESS header FAILED after {:?}: kind={:?} err={err}",
            started.elapsed(),
            err.kind()
        ),
        Err(_) => println!("   read after bogus VLESS header: no answer within 6s"),
    }
    let _ = conn.shutdown().await;
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let host = args
        .next()
        .expect("usage: vision_probe <host> <sni> <ca-bundle>");
    let sni = args
        .next()
        .expect("usage: vision_probe <host> <sni> <ca-bundle>");
    let ca = std::fs::read(
        args.next()
            .expect("usage: vision_probe <host> <sni> <ca-bundle>"),
    )
    .expect("read ca bundle");

    let _ = ClientFingerprint::from_str("chrome"); // fail fast if fingerprints move

    probe("rustls (no fingerprint)", &host, &sni, &ca, None).await;
    probe(
        "boring (chrome fingerprint)",
        &host,
        &sni,
        &ca,
        Some("chrome"),
    )
    .await;
}
