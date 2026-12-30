//! ohttp-probe: stands in for Apple's device and OHTTP relay when testing
//! the gateway. It listens for plain HTTP, wraps each request in Oblivious
//! HTTP (RFC 9458) with the gateway's published key, posts it to the
//! gateway, and returns the unwrapped answer. Point the canary at it to run
//! the production path: OHTTP gateway -> PIRService.
//!
//!   ohttp-probe <listen-addr> <gateway-url> <target-authority>
//!   ohttp-probe 127.0.0.1:8090 http://127.0.0.1:8082 pir.wdns.test
//!
//! The target authority is the public PIR host the device would name; the
//! gateway allows only it and rewrites it to the internal PIRService.

use axum::{body::Bytes, extract::State, http::{HeaderMap, Method, StatusCode, Uri}, response::IntoResponse, Router};
use bhttp::{Message, Mode};
use ohttp::{ClientRequest, KeyConfig};
use std::{io::Cursor, sync::Arc, time::Instant};

struct Probe {
    gateway: String,
    authority: String,
    config: Vec<u8>,
    http: reqwest::Client,
}

/// Headers the device sends inside the encrypted request.
const FORWARDED: [&str; 4] = ["authorization", "user-identifier", "user-agent", "content-type"];

async fn forward(State(probe): State<Arc<Probe>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let mut message = Message::request(
        method.as_str().as_bytes().to_vec(),
        b"https".to_vec(),
        probe.authority.as_bytes().to_vec(),
        path.as_bytes().to_vec(),
    );
    for name in FORWARDED {
        if let Some(value) = headers.get(name) {
            message.put_header(name, value.as_bytes());
        }
    }
    message.write_content(&body);
    let mut inner = Vec::new();
    if let Err(e) = message.write_bhttp(Mode::KnownLength, &mut inner) {
        return (StatusCode::BAD_GATEWAY, format!("bhttp: {e}")).into_response();
    }
    let mut config = match KeyConfig::decode(&probe.config) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_GATEWAY, format!("key config: {e}")).into_response(),
    };
    let (sealed, opener) = match ClientRequest::from_config(&mut config).and_then(|r| r.encapsulate(&inner)) {
        Ok(pair) => pair,
        Err(e) => return (StatusCode::BAD_GATEWAY, format!("encapsulate: {e}")).into_response(),
    };
    let started = Instant::now();
    let reply = match probe.http.post(format!("{}/gateway", probe.gateway))
        .header("content-type", "message/ohttp-req")
        .body(sealed.clone())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_GATEWAY, format!("gateway: {e}")).into_response(),
    };
    if !reply.status().is_success() {
        return (StatusCode::BAD_GATEWAY, format!("gateway answered {}", reply.status())).into_response();
    }
    let sealed_reply = reply.bytes().await.unwrap_or_default();
    let opened = match opener.decapsulate(&sealed_reply) {
        Ok(o) => o,
        Err(e) => return (StatusCode::BAD_GATEWAY, format!("decapsulate: {e}")).into_response(),
    };
    let answer = match Message::read_bhttp(&mut Cursor::new(&opened)) {
        Ok(m) => m,
        Err(e) => return (StatusCode::BAD_GATEWAY, format!("bhttp reply: {e}")).into_response(),
    };
    let status = answer.control().status().map(u16::from).unwrap_or(502);
    eprintln!(
        "{method} {path} -> {status}: {} B sealed out ({} B inner), {} B sealed back, {} ms through the gateway",
        sealed.len(), inner.len(), sealed_reply.len(), started.elapsed().as_millis()
    );
    (StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY), answer.content().to_vec()).into_response()
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: ohttp-probe <listen-addr> <gateway-url> <target-authority>");
        std::process::exit(2);
    }
    let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).build().expect("http client");
    let reply = http.get(format!("{}/ohttp-configs", args[2])).send().await.expect("gateway key config");
    if !reply.status().is_success() {
        eprintln!("gateway key config: answered {}", reply.status());
        std::process::exit(1);
    }
    let keys = reply.bytes().await.expect("key config body");
    // application/ohttp-keys: each config has a 2-byte length; use the first.
    if keys.len() < 2 {
        eprintln!("gateway key config: {} B, too short for a length prefix", keys.len());
        std::process::exit(1);
    }
    let length = u16::from_be_bytes([keys[0], keys[1]]) as usize;
    if keys.len() < 2 + length {
        eprintln!("gateway key config: {} B, but the first config needs {} B", keys.len(), 2 + length);
        std::process::exit(1);
    }
    let probe = Arc::new(Probe {
        gateway: args[2].clone(),
        authority: args[3].clone(),
        config: keys[2..2 + length].to_vec(),
        http,
    });
    let app = Router::new().fallback(forward).with_state(probe);
    let listener = tokio::net::TcpListener::bind(&args[1]).await.expect("listen");
    eprintln!("ohttp-probe on {} -> {} as {}", args[1], args[2], args[3]);
    axum::serve(listener, app).await.expect("serve");
}
