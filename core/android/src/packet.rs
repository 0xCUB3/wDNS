//! The packets Android's VPN interface hands over: DNS over UDP to the
//! VPN's DNS address, in IPv4 or IPv6. Only the VPN's DNS address is
//! routed into the interface, so nothing else should arrive; anything else
//! is dropped.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const TCP: u8 = 6;
const UDP: u8 = 17;
/// Maximum DNS payload that fits inside Android's 8192-byte TUN MTU (IPv6 40 + UDP 8).
pub const MAX_UDP_DNS: usize = 8192 - 48;

#[derive(Debug, PartialEq)]
pub struct Query<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub dns: &'a [u8],
}

/// A DNS query in a UDP packet to port 53, or None.
pub fn parse(packet: &[u8]) -> Option<Query<'_>> {
    let (src, dst, udp) = match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
            // Fragments (more-fragments set, or an offset) aren't DNS
            // queries this filter can answer.
            let fragment = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x3fff;
            if header < 20 || packet.len() < total || total < header || packet[9] != UDP || fragment != 0 {
                return None;
            }
            let src = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?);
            let dst = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?);
            (IpAddr::V4(src), IpAddr::V4(dst), &packet[header..total])
        }
        6 => {
            if packet.len() < 40 || packet[6] != UDP {
                return None;
            }
            let payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let end = 40usize.checked_add(payload).filter(|&e| e <= packet.len())?;
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
            (IpAddr::V6(src), IpAddr::V6(dst), &packet[40..end])
        }
        _ => return None,
    };
    if udp.len() < 8 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if length < 8 || length > udp.len() {
        return None;
    }
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    if dport != 53 {
        return None;
    }
    Some(Query { src, dst, sport: u16::from_be_bytes([udp[0], udp[1]]), dport, dns: &udp[8..length] })
}

/// The packet answering `query` with `dns`: addresses and ports swapped.
pub fn reply(query: &Query, dns: &[u8]) -> Vec<u8> {
    let udp_len = 8 + dns.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&query.dport.to_be_bytes());
    udp.extend_from_slice(&query.sport.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(dns);
    // The reply goes from the query's destination back to its source.
    let mut pseudo = Vec::with_capacity(40);
    let mut packet = match (query.dst, query.src) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let total = (20 + udp_len) as u16;
            let mut h = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, UDP, 0, 0];
            h[2..4].copy_from_slice(&total.to_be_bytes());
            h.extend_from_slice(&from.octets());
            h.extend_from_slice(&to.octets());
            let sum = checksum(&[&h]);
            h[10..12].copy_from_slice(&sum.to_be_bytes());
            pseudo.extend_from_slice(&from.octets());
            pseudo.extend_from_slice(&to.octets());
            pseudo.extend_from_slice(&[0, UDP]);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            h
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let mut h = vec![0x60, 0, 0, 0];
            h.extend_from_slice(&(udp_len as u16).to_be_bytes());
            h.extend_from_slice(&[UDP, 64]);
            h.extend_from_slice(&from.octets());
            h.extend_from_slice(&to.octets());
            pseudo.extend_from_slice(&from.octets());
            pseudo.extend_from_slice(&to.octets());
            pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, UDP]);
            h
        }
        _ => unreachable!("a packet's addresses are the same family"),
    };
    // A computed 0 is sent as all ones: 0 means "no checksum".
    let sum = match checksum(&[&pseudo, &udp]) {
        0 => 0xffff,
        s => s,
    };
    udp[6..8].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(&udp);
    packet
}

/// If `packet` is a TCP SYN to port 53 (e.g. a client falling back to DNS-over-TCP
/// after TC=1), synthesizes an immediate TCP RST+ACK so the stub fails fast instead
/// of blackholing for 5-15 seconds.
pub fn tcp_rst(packet: &[u8]) -> Option<Vec<u8>> {
    let (src, dst, tcp) = match packet.first()? >> 4 {
        4 => {
            let h = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
            if h < 20 || packet.len() < total || total < h + 20 || packet[9] != TCP {
                return None;
            }
            let src = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?);
            let dst = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?);
            (IpAddr::V4(src), IpAddr::V4(dst), &packet[h..total])
        }
        6 => {
            if packet.len() < 60 || packet[6] != TCP {
                return None;
            }
            let payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let end = 40usize.checked_add(payload).filter(|&e| e <= packet.len() && payload >= 20)?;
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
            (IpAddr::V6(src), IpAddr::V6(dst), &packet[40..end])
        }
        _ => return None,
    };
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    // Respond only to SYN without RST/ACK so we never loop on RSTs.
    if dport != 53 || (flags & 0x16) != 0x02 {
        return None;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let mut seg = [0u8; 20];
    seg[0..2].copy_from_slice(&dport.to_be_bytes());
    seg[2..4].copy_from_slice(&sport.to_be_bytes());
    seg[8..12].copy_from_slice(&seq.wrapping_add(1).to_be_bytes());
    seg[12] = 0x50; // data offset = 5 words (20 bytes)
    seg[13] = 0x14; // RST | ACK
    let mut pseudo = Vec::with_capacity(40);
    let mut out = match (dst, src) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let mut h = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, TCP, 0, 0];
            h.extend_from_slice(&from.octets());
            h.extend_from_slice(&to.octets());
            let sum = checksum(&[&h]);
            h[10..12].copy_from_slice(&sum.to_be_bytes());
            pseudo.extend_from_slice(&from.octets());
            pseudo.extend_from_slice(&to.octets());
            pseudo.extend_from_slice(&[0, TCP, 0, 20]);
            h
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let mut h = vec![0x60, 0, 0, 0, 0, 20, TCP, 64];
            h.extend_from_slice(&from.octets());
            h.extend_from_slice(&to.octets());
            pseudo.extend_from_slice(&from.octets());
            pseudo.extend_from_slice(&to.octets());
            pseudo.extend_from_slice(&20u32.to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, TCP]);
            h
        }
        _ => unreachable!(),
    };
    let sum = checksum(&[&pseudo, &seg]);
    seg[16..18].copy_from_slice(&sum.to_be_bytes());
    out.extend_from_slice(&seg);
    Some(out)
}

/// The internet checksum over the concatenated parts.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut odd: Option<u8> = None;
    for byte in parts.iter().flat_map(|p| p.iter().copied()) {
        match odd.take() {
            Some(high) => sum += u32::from(u16::from_be_bytes([high, byte])),
            None => odd = Some(byte),
        }
    }
    if let Some(high) = odd {
        sum += u32::from(high) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    // An A query for example.org to 10.111.222.3, with its checksums
    // worked out separately (Python's struct, RFC 1071).
    const V4_QUERY: &str = "45000039a2f240004011c6de0a6fde010a6fde03c2a8003500257f44\
                            1a2b01000001000000000000076578616d706c65036f72670000010001";

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn valid(packet: &[u8]) -> bool {
        // A checksum over data that includes it comes out 0.
        let q = parse_any(packet);
        let udp_start = packet.len() - q;
        let udp = &packet[udp_start..];
        let pseudo: Vec<u8> = if packet[0] >> 4 == 4 {
            assert_eq!(checksum(&[&packet[..20]]), 0, "IPv4 header checksum");
            [&packet[12..20], &[0, UDP], &(udp.len() as u16).to_be_bytes()[..]].concat()
        } else {
            [&packet[8..40], &(udp.len() as u32).to_be_bytes()[..], &[0, 0, 0, UDP]].concat()
        };
        checksum(&[&pseudo, udp]) == 0
    }

    /// The UDP part's length.
    fn parse_any(packet: &[u8]) -> usize {
        if packet[0] >> 4 == 4 { packet.len() - 20 } else { packet.len() - 40 }
    }

    #[test]
    fn reads_an_ipv4_query() {
        let packet = hex(V4_QUERY);
        assert!(valid(&packet), "the test packet's own checksums are right");
        let q = parse(&packet).unwrap();
        assert_eq!(q.src, "10.111.222.1".parse::<IpAddr>().unwrap());
        assert_eq!(q.dst, "10.111.222.3".parse::<IpAddr>().unwrap());
        assert_eq!((q.sport, q.dport), (0xc2a8, 53));
        assert_eq!(wdns_core::dns::question(q.dns).unwrap().name, "example.org");
    }

    #[test]
    fn replies_with_swapped_addresses_and_correct_checksums() {
        let packet = hex(V4_QUERY);
        let q = parse(&packet).unwrap();
        let answer = wdns_core::dns::servfail_response(q.dns).unwrap();
        let out = reply(&q, &answer);
        assert!(valid(&out));
        let r = parse_reply(&out);
        assert_eq!((r.src, r.dst, r.sport, r.dport), (q.dst, q.src, 53, q.sport));
        assert_eq!(r.dns, &answer[..]);

        let v6 = Query {
            src: "fd00:6f:de::1".parse().unwrap(),
            dst: "fd00:6f:de::3".parse().unwrap(),
            sport: 40000,
            dport: 53,
            dns: q.dns,
        };
        // An odd length exercises the checksum's last byte.
        let odd = [answer.as_slice(), &[0]].concat();
        let out = reply(&v6, &odd);
        assert!(valid(&out));
        let r = parse_reply(&out);
        assert_eq!((r.src, r.dst, r.sport, r.dport), (v6.dst, v6.src, 53, 40000));
        assert_eq!(r.dns, &odd[..]);
    }

    /// Reads a reply with parse() by pretending it went to port 53.
    fn parse_reply(packet: &[u8]) -> Query<'_> {
        let mut flipped = packet.to_vec();
        let udp = if packet[0] >> 4 == 4 { 20 } else { 40 };
        flipped.swap(udp, udp + 2);
        flipped.swap(udp + 1, udp + 3);
        let q = parse(&flipped).unwrap();
        let dns_at = packet.len() - q.dns.len();
        Query { src: q.src, dst: q.dst, sport: q.dport, dport: q.sport, dns: &packet[dns_at..] }
    }

    #[test]
    fn drops_what_isnt_a_whole_dns_query() {
        let packet = hex(V4_QUERY);
        assert!(parse(&packet[..packet.len() - 1]).is_none(), "cut short");
        let mut tcp = packet.clone();
        tcp[9] = 6;
        assert!(parse(&tcp).is_none(), "TCP");
        let mut fragment = packet.clone();
        fragment[6] |= 0x20;
        assert!(parse(&fragment).is_none(), "a fragment");
        let mut other_port = packet.clone();
        other_port[22..24].copy_from_slice(&443u16.to_be_bytes());
        assert!(parse(&other_port).is_none(), "not port 53");
        let mut bad_length = packet.clone();
        bad_length[24..26].copy_from_slice(&200u16.to_be_bytes());
        assert!(parse(&bad_length).is_none(), "UDP length past the end");
        assert!(parse(&[]).is_none() && parse(&[0x45]).is_none() && parse(&[0x60; 39]).is_none());
    }

    #[test]
    fn synthesizes_tcp_rst_for_syn_to_port_53() {
        let mut syn = vec![0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[8] = 64;
        syn[9] = TCP;
        syn[12..16].copy_from_slice(&[10, 111, 222, 1]);
        syn[16..20].copy_from_slice(&[10, 111, 222, 3]);
        syn[20..22].copy_from_slice(&44444u16.to_be_bytes());
        syn[22..24].copy_from_slice(&53u16.to_be_bytes());
        syn[24..28].copy_from_slice(&100u32.to_be_bytes());
        syn[32] = 0x50;
        syn[33] = 0x02; // SYN
        let rst = tcp_rst(&syn).expect("RST for SYN to port 53");
        assert_eq!(rst.len(), 40);
        assert_eq!(&rst[12..16], &[10, 111, 222, 3]);
        assert_eq!(&rst[16..20], &[10, 111, 222, 1]);
        assert_eq!(u16::from_be_bytes([rst[20], rst[21]]), 53);
        assert_eq!(u16::from_be_bytes([rst[22], rst[23]]), 44444);
        assert_eq!(u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]), 101);
        assert_eq!(rst[33], 0x14); // RST | ACK
        assert_eq!(checksum(&[&rst[..20]]), 0);
        // Must never reply to a RST (no RST loop).
        assert!(tcp_rst(&rst).is_none());
    }
}
