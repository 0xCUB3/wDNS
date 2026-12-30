//! Just enough DNS wire format for the proxy: read the question, and write
//! the answers the proxy makes itself (blocked, local rewrites and
//! SERVFAIL). Everything else is forwarded as raw bytes.

/// Blocked answers live this long, so an allow takes effect quickly.
pub const BLOCKED_TTL: u32 = 10;
/// Short, so a changed rewrite takes effect within a minute.
pub const REWRITE_TTL: u32 = 60;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;

#[derive(Debug, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    /// Lowercase, dotted, no trailing dot. The root is "".
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Bytes from the start of the message to the end of the question.
    pub end: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DnsError {
    Short,
    NotAQuery,
    NoQuestion,
    BadName,
}

pub fn question(msg: &[u8]) -> Result<Question, DnsError> {
    let mut buf = [0u8; 253];
    let (n, qtype, qclass, end) = parse_question(msg, Some(&mut buf))?;
    let name = std::str::from_utf8(&buf[..n]).map_err(|_| DnsError::BadName)?.to_owned();
    Ok(Question { id: u16::from_be_bytes([msg[0], msg[1]]), name, qtype, qclass, end })
}

fn parse_question(msg: &[u8], mut out: Option<&mut [u8; 253]>) -> Result<(usize, u16, u16, usize), DnsError> {
    if msg.len() < 12 {
        return Err(DnsError::Short);
    }
    if msg[2] & 0x80 != 0 {
        return Err(DnsError::NotAQuery);
    }
    if u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return Err(DnsError::NoQuestion);
    }
    let mut at = 12;
    let mut n = 0;
    loop {
        let len = *msg.get(at).ok_or(DnsError::Short)? as usize;
        at += 1;
        if len == 0 {
            break;
        }
        // Questions don't use compression pointers; refuse them rather than follow.
        if len > 63 {
            return Err(DnsError::BadName);
        }
        let label = msg.get(at..at + len).ok_or(DnsError::Short)?;
        let need = len + usize::from(n > 0);
        if n + need > 253 {
            return Err(DnsError::BadName);
        }
        if let Some(buf) = out.as_deref_mut() {
            if n > 0 {
                buf[n] = b'.';
                n += 1;
            }
            for &b in label {
                if b == b'.' || !b.is_ascii_graphic() {
                    return Err(DnsError::BadName);
                }
                buf[n] = b.to_ascii_lowercase();
                n += 1;
            }
        } else {
            if label.iter().any(|&b| b == b'.' || !b.is_ascii_graphic()) {
                return Err(DnsError::BadName);
            }
            n += need;
        }
        at += len;
    }
    let fixed = msg.get(at..at + 4).ok_or(DnsError::Short)?;
    Ok((n, u16::from_be_bytes([fixed[0], fixed[1]]), u16::from_be_bytes([fixed[2], fixed[3]]), at + 4))
}

fn response_header(query: &[u8], end: usize, rcode: u8, answers: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(end + 28);
    out.extend_from_slice(&query[0..2]);
    // QR, the query's opcode and RD; RA; rcode.
    out.push(0x80 | (query[2] & 0x79));
    out.push(0x80 | (rcode & 0x0f));
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&query[12..end]);
    out
}

/// The answer for a blocked name: 0.0.0.0 for A, :: for AAAA, and no
/// records (NOERROR) for every other type, so apps don't retry elsewhere.
pub fn blocked_response(query: &[u8], ttl: u32) -> Result<Vec<u8>, DnsError> {
    address_response(query, ttl, Some([0; 4]), Some([0; 16]))
}

/// An answer with the given addresses, for a name the user points at an
/// address of their own (a local rewrite). A query for a type with no
/// address given gets an empty answer (NODATA), not an error.
pub fn address_response(query: &[u8], ttl: u32, v4: Option<[u8; 4]>, v6: Option<[u8; 16]>) -> Result<Vec<u8>, DnsError> {
    let (_, qtype, qclass, end) = parse_question(query, None)?;
    let rdata: Option<&[u8]> = match qtype {
        TYPE_A => v4.as_ref().map(|a| a.as_slice()),
        TYPE_AAAA => v6.as_ref().map(|a| a.as_slice()),
        _ => None,
    };
    let mut out = response_header(query, end, 0, rdata.is_some() as u16);
    if let Some(rdata) = rdata {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&qclass.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    Ok(out)
}

/// SERVFAIL for a query the proxy can't resolve (resolver unavailable and
/// the user chose not to fall back).
/// "No such name" (NXDOMAIN): what Firefox's and iCloud Private Relay's
/// network checks look for before they turn their own DNS off.
pub fn nxdomain_response(query: &[u8]) -> Result<Vec<u8>, DnsError> {
    let (_, _, _, end) = parse_question(query, None)?;
    Ok(response_header(query, end, 3, 0))
}

pub fn servfail_response(query: &[u8]) -> Result<Vec<u8>, DnsError> {
    let (_, _, _, end) = parse_question(query, None)?;
    Ok(response_header(query, end, 2, 0))
}

/// The OPT pseudo-record (EDNS, RFC 6891) uses its TTL field for flags.
const TYPE_OPT: u16 = 41;

/// Lowers every record TTL in a response to at most `max`, in place, so a
/// cached answer ends soon after the pause or allow that let it through.
pub fn cap_ttl(msg: &mut [u8], max: u32) -> Result<(), DnsError> {
    if msg.len() < 12 {
        return Err(DnsError::Short);
    }
    let count = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]) as usize;
    let (questions, records) = (count(4), count(6) + count(8) + count(10));
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(msg, at)? + 4;
    }
    for _ in 0..records {
        at = skip_name(msg, at)?;
        let fixed = msg.get(at..at + 10).ok_or(DnsError::Short)?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let rdlength = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        if rtype != TYPE_OPT && ttl > max {
            msg[at + 4..at + 8].copy_from_slice(&max.to_be_bytes());
        }
        at += 10 + rdlength;
        if at > msg.len() {
            return Err(DnsError::Short);
        }
    }
    Ok(())
}

/// What a response answers: the names its CNAME records point to and the
/// addresses of its A and AAAA records, from the answer section.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Answers {
    pub cnames: Vec<String>,
    pub addresses: Vec<std::net::IpAddr>,
}

pub fn answers(msg: &[u8]) -> Result<Answers, DnsError> {
    if msg.len() < 12 {
        return Err(DnsError::Short);
    }
    let count = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]) as usize;
    let (questions, records) = (count(4), count(6));
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(msg, at)? + 4;
    }
    let mut out = Answers::default();
    for _ in 0..records {
        at = skip_name(msg, at)?;
        let fixed = msg.get(at..at + 10).ok_or(DnsError::Short)?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let rdlength = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        let data = at + 10;
        let rdata = msg.get(data..data + rdlength).ok_or(DnsError::Short)?;
        match (rtype, rdlength) {
            (TYPE_A, 4) => out.addresses.push(std::net::Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).into()),
            (TYPE_AAAA, 16) => {
                out.addresses.push(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(rdata).unwrap()).into())
            }
            (TYPE_CNAME, _) => out.cnames.push(read_name(msg, data)?),
            _ => {}
        }
        at = data + rdlength;
    }
    Ok(out)
}

pub const TYPE_CNAME: u16 = 5;

/// The name at `at`, following compression pointers (at most 16, so a
/// pointer loop can't hang us), lowercase and dotted.
fn read_name(msg: &[u8], mut at: usize) -> Result<String, DnsError> {
    let mut name = String::with_capacity(64);
    for _ in 0..128 {
        let len = *msg.get(at).ok_or(DnsError::Short)?;
        if len == 0 {
            return Ok(name);
        }
        if len & 0xc0 == 0xc0 {
            let low = *msg.get(at + 1).ok_or(DnsError::Short)?;
            let target = (((len & 0x3f) as usize) << 8) | low as usize;
            if target >= at {
                return Err(DnsError::BadName);
            }
            at = target;
            continue;
        }
        if len > 63 {
            return Err(DnsError::BadName);
        }
        let label = msg.get(at + 1..at + 1 + len as usize).ok_or(DnsError::Short)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|b| b.to_ascii_lowercase() as char));
        if name.len() > 253 {
            return Err(DnsError::BadName);
        }
        at += 1 + len as usize;
    }
    Err(DnsError::BadName)
}

/// The offset just past the name at `at`, which may end in a pointer.
fn skip_name(msg: &[u8], mut at: usize) -> Result<usize, DnsError> {
    loop {
        let len = *msg.get(at).ok_or(DnsError::Short)?;
        match len {
            0 => return Ok(at + 1),
            l if l & 0xc0 == 0xc0 => return if at + 2 <= msg.len() { Ok(at + 2) } else { Err(DnsError::Short) },
            l if l > 63 => return Err(DnsError::BadName),
            l => at += 1 + l as usize,
        }
    }
}

/// Client's advertised EDNS0 UDP payload size (RFC 6891), or 512 when no OPT
/// record is present. Also extracts the DNSSEC OK (DO) bit.
pub fn edns_info(msg: &[u8]) -> (usize, bool) {
    if msg.len() < 12 {
        return (512, false);
    }
    let count = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]) as usize;
    let (questions, skip_rrs, arcount) = (count(4), count(6) + count(8), count(10));
    if arcount == 0 {
        return (512, false);
    }
    let mut at = 12;
    for _ in 0..questions {
        let Ok(next) = skip_name(msg, at) else { return (512, false) };
        at = next + 4;
    }
    for _ in 0..skip_rrs {
        let Ok(next) = skip_name(msg, at) else { return (512, false) };
        let Some(fixed) = msg.get(next..next + 10) else { return (512, false) };
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        at = next + 10 + rdlen;
    }
    for _ in 0..arcount {
        let Ok(next) = skip_name(msg, at) else { return (512, false) };
        let Some(fixed) = msg.get(next..next + 10) else { return (512, false) };
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        if rtype == TYPE_OPT {
            let udp_size = (u16::from_be_bytes([fixed[2], fixed[3]]) as usize).max(512);
            let do_bit = fixed[6] & 0x80 != 0;
            return (udp_size, do_bit);
        }
        at = next + 10 + rdlen;
    }
    (512, false)
}

/// Truncates a DNS response to fit within `max_len` bytes by returning the header
/// + original question with TC=1 so clients cleanly retry over TCP.
pub fn truncate_udp(query: &[u8], response: Vec<u8>, max_len: usize) -> Vec<u8> {
    if response.len() <= max_len {
        return response;
    }
    let Ok((_, _, _, end)) = parse_question(query, None) else {
        return response;
    };
    let rcode = response.get(3).map_or(0, |b| b & 0x0f);
    let mut out = response_header(query, end, rcode, 0);
    // Set TC bit (byte 2, bit 1) so the stub resolver retries via TCP.
    out[2] |= 0x02;
    out
}

/// A minimal query for `name` (RD set, class IN), for tests and tools.
pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A response to `query` with a CNAME to `target` (compressed against
    /// the question) and an A record.
    pub(crate) fn cname_response(name: &str, target: &str, v4: [u8; 4]) -> Vec<u8> {
        let mut msg = query(7, name, TYPE_A);
        msg[2] |= 0x80;
        msg[7] = 2;
        // CNAME: pointer to the question name at 12.
        msg.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
        let mut rdata = Vec::new();
        for label in target.split('.') {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        let target_at = msg.len() + 2;
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rdata);
        // A record for the target, by pointer.
        msg.extend_from_slice(&[0xc0 | (target_at >> 8) as u8, target_at as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        msg.extend_from_slice(&v4);
        msg
    }

    #[test]
    fn reads_cnames_and_addresses_through_compression() {
        let a = answers(&cname_response("metrics.shop.example", "Shop.Tracker.NET", [10, 0, 0, 9])).unwrap();
        assert_eq!(a.cnames, ["shop.tracker.net"]);
        assert_eq!(a.addresses, [std::net::IpAddr::from([10, 0, 0, 9])]);
        // A CNAME target pointing at itself is refused, not followed forever.
        let mut looped = cname_response("a.com", "b.com", [1, 1, 1, 1]);
        let rdata = 12 + "a.com".len() + 2 + 4 + 12;
        looped[rdata] = 0xc0;
        looped[rdata + 1] = rdata as u8;
        assert_eq!(answers(&looped), Err(DnsError::BadName));
    }

    #[test]
    fn nxdomain_answers_the_question_with_no_records() {
        let r = nxdomain_response(&query(9, "use-application-dns.net", TYPE_A)).unwrap();
        assert_eq!(r[3] & 0x0f, 3);
        assert_eq!(answers(&r).unwrap(), Answers::default());
    }

    #[test]
    fn reads_the_question() {
        let q = question(&query(0xbeef, "Ads.Example.COM", TYPE_AAAA)).unwrap();
        assert_eq!((q.id, q.name.as_str(), q.qtype, q.qclass), (0xbeef, "ads.example.com", 28, 1));
        assert_eq!(question(&query(1, "", 2)).unwrap().name, "");
    }

    #[test]
    fn refuses_malformed_queries() {
        assert_eq!(question(&[0; 5]), Err(DnsError::Short));
        let mut response = query(1, "a.com", 1);
        response[2] |= 0x80;
        assert_eq!(question(&response), Err(DnsError::NotAQuery));
        let mut pointer = query(1, "a.com", 1);
        pointer[12] = 0xc0;
        assert_eq!(question(&pointer), Err(DnsError::BadName));
        let truncated = query(1, "a.com", 1);
        assert_eq!(question(&truncated[..truncated.len() - 2]), Err(DnsError::Short));
    }

    #[test]
    fn rewrites_answer_with_the_given_address_or_nodata() {
        let a = address_response(&query(9, "nas.lan", TYPE_A), 60, Some([192, 168, 1, 5]), None).unwrap();
        assert_eq!(&a[6..8], &[0, 1]);
        assert_eq!(&a[a.len() - 6..], &[0, 4, 192, 168, 1, 5]);
        let aaaa = address_response(&query(9, "nas.lan", TYPE_AAAA), 60, Some([192, 168, 1, 5]), None).unwrap();
        assert_eq!(&aaaa[6..8], &[0, 0]);
        assert_eq!(aaaa[3] & 0x0f, 0);
    }

    #[test]
    fn blocked_a_and_aaaa_answer_with_unspecified_addresses() {
        let a = query(7, "ads.example.com", TYPE_A);
        let r = blocked_response(&a, BLOCKED_TTL).unwrap();
        assert_eq!(&r[0..2], &[0, 7]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(r[3] & 0x0f, 0);
        assert_eq!(&r[6..8], &[0, 1]);
        assert_eq!(&r[r.len() - 10..r.len() - 6], &BLOCKED_TTL.to_be_bytes());
        assert_eq!(&r[r.len() - 6..], &[0, 4, 0, 0, 0, 0]);
        let aaaa = blocked_response(&query(7, "ads.example.com", TYPE_AAAA), 10).unwrap();
        assert_eq!(&aaaa[aaaa.len() - 18..aaaa.len() - 16], &[0, 16]);
        assert!(aaaa[aaaa.len() - 16..].iter().all(|&b| b == 0));
    }

    /// example.com A with two answers (the second named by a pointer) and
    /// an OPT record whose TTL field holds EDNS flags.
    fn response() -> Vec<u8> {
        let mut r = query(5, "example.com", TYPE_A);
        r[2] |= 0x80;
        r[7] = 2; // two answers
        r[11] = 1; // one additional
        for (ttl, addr) in [(300u32, [93, 184, 216, 34]), (5, [93, 184, 216, 35])] {
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&[0, 4]);
            r.extend_from_slice(&addr);
        }
        r.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        r
    }

    fn ttls(r: &[u8]) -> Vec<u32> {
        let at = query(5, "example.com", TYPE_A).len();
        (0..2).map(|i| at + i * 16 + 6).map(|o| u32::from_be_bytes(r[o..o + 4].try_into().unwrap())).collect()
    }

    #[test]
    fn caps_answer_ttls_and_leaves_opt_flags() {
        let mut r = response();
        cap_ttl(&mut r, BLOCKED_TTL).unwrap();
        assert_eq!(ttls(&r), [10, 5]);
        let opt = r.len() - 11;
        assert_eq!(&r[opt + 5..opt + 9], &[0, 0, 0x80, 0], "OPT's DO flag must survive");
        let mut long_names = response();
        long_names.truncate(long_names.len() - 3);
        assert_eq!(cap_ttl(&mut long_names, 10), Err(DnsError::Short));
        assert_eq!(cap_ttl(&mut [0u8; 4], 10), Err(DnsError::Short));
    }

    #[test]
    fn other_types_get_no_records_and_servfail_is_rcode_2() {
        let https = blocked_response(&query(7, "ads.example.com", 65), 10).unwrap();
        assert_eq!(&https[6..8], &[0, 0]);
        assert_eq!(https.len(), query(7, "ads.example.com", 65).len());
        let fail = servfail_response(&query(9, "a.com", 1)).unwrap();
        assert_eq!(fail[3] & 0x0f, 2);
        assert_eq!(&fail[6..8], &[0, 0]);
    }
}
