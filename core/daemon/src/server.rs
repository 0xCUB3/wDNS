//! Serving DNS on a local address over UDP and TCP, for Linux and Windows.

use crate::Service;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 127.0.0.153 on Linux, next to systemd-resolved's 127.0.0.53;
/// 127.0.0.1 and ::1 on Windows.
pub fn default_addresses() -> Vec<SocketAddr> {
    if cfg!(windows) {
        vec!["127.0.0.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()]
    } else {
        vec!["127.0.0.153:53".parse().unwrap()]
    }
}

/// Serves until the service stops. Each address gets a UDP socket and a
/// TCP listener; queries are answered by a pool of worker threads.
pub fn serve(service: Arc<Service>, addresses: &[SocketAddr]) -> std::io::Result<()> {
    let (jobs, queue) = mpsc::sync_channel::<(Arc<UdpSocket>, SocketAddr, Vec<u8>, Instant)>(256);
    let queue = Arc::new(Mutex::new(queue));
    for _ in 0..16 {
        let (queue, service) = (queue.clone(), service.clone());
        std::thread::spawn(move || loop {
            let job = queue.lock().unwrap_or_else(|e| e.into_inner()).recv();
            let Ok((socket, from, query, queued)) = job else { return };
            if queued.elapsed() > Duration::from_secs(2) {
                continue;
            }
            if let Some(response) = service.answer(&query, "") {
                let (max_udp, _) = wdns_core::dns::edns_info(&query);
                let out = wdns_core::dns::truncate_udp(&query, response, max_udp);
                let _ = socket.send_to(&out, from);
            }
        });
    }
    let mut threads = vec![];
    let mut bound = vec![];
    for address in addresses {
        let udp = Arc::new(UdpSocket::bind(address)?);
        let tcp = TcpListener::bind(address)?;
        let local = udp.local_addr()?;
        bound.push(local);
        let (jobs, service2) = (jobs.clone(), service.clone());
        threads.push(std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !service2.stopped() {
                if let Ok((n, from)) = udp.recv_from(&mut buf) {
                    if service2.stopped() {
                        break;
                    }
                    let _ = jobs.try_send((udp.clone(), from, buf[..n].to_vec(), Instant::now()));
                }
            }
        }));
        let service3 = service.clone();
        threads.push(std::thread::spawn(move || {
            while !service3.stopped() {
                if let Ok((stream, _)) = tcp.accept() {
                    if service3.stopped() {
                        break;
                    }
                    let service = service3.clone();
                    std::thread::spawn(move || tcp_client(&service, stream));
                }
            }
        }));
        eprintln!("wdnsd: listening on {address}");
    }
    service.on_stop(Box::new(move || {
        for addr in &bound {
            let _ = TcpStream::connect_timeout(addr, Duration::from_millis(100));
            if let Ok(s) = UdpSocket::bind(if addr.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" }) {
                let _ = s.send_to(&[0], addr);
            }
        }
    }));
    for t in threads {
        let _ = t.join();
    }
    Ok(())
}

/// DNS over TCP: two length bytes, then the message; several per connection.
fn tcp_client(service: &Service, mut stream: TcpStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    loop {
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).is_err() {
            return;
        }
        let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
        if stream.read_exact(&mut query).is_err() {
            return;
        }
        let Some(response) = service.answer(&query, "") else { return };
        let mut out = (response.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&response);
        if stream.write_all(&out).is_err() {
            return;
        }
    }
}
