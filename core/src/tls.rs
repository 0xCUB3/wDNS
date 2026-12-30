//! The server name (SNI) in a TLS ClientHello: the hostname an app sends,
//! unencrypted, when it opens an HTTPS connection. The content filter
//! blocks on it for apps that look names up themselves and so skip the DNS
//! proxy. Nothing is decrypted.

#[derive(Debug, PartialEq, Eq)]
pub enum Sni {
    /// Lowercase, no trailing dot.
    Name(String),
    /// A ClientHello so far, but this many bytes from the start are needed.
    Need(usize),
    /// Not a ClientHello, or one without a server name.
    None,
}

const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_NAME: u16 = 0;
const HOST_NAME: u8 = 0;

/// Reads the server name from the start of a TLS connection. Only the first
/// record is read; a ClientHello fits in one (up to 16 KB, which covers
/// post-quantum key shares).
pub fn client_hello_sni(b: &[u8]) -> Sni {
    if b.is_empty() {
        return Sni::Need(5);
    }
    if b[0] != HANDSHAKE {
        return Sni::None;
    }
    if b.len() < 5 {
        return Sni::Need(5);
    }
    // TLS 1.0 to 1.3 records all say 3.x.
    if b[1] != 3 {
        return Sni::None;
    }
    let record_end = 5 + u16::from_be_bytes([b[3], b[4]]) as usize;
    if b.len() < record_end {
        return Sni::Need(record_end);
    }
    parse(&b[5..record_end]).unwrap_or(Sni::None)
}

fn parse(h: &[u8]) -> Option<Sni> {
    let mut r = Reader { b: h, at: 0 };
    if r.u8()? != CLIENT_HELLO {
        return Some(Sni::None);
    }
    let len = r.u24()?;
    let mut r = Reader { b: r.take(len)?, at: 0 };
    r.take(2 + 32)?; // version, random
    let n = r.u8()? as usize;
    r.take(n)?; // session id
    let n = r.u16()? as usize;
    r.take(n)?; // cipher suites
    let n = r.u8()? as usize;
    r.take(n)?; // compression methods
    if r.at == r.b.len() {
        return Some(Sni::None); // no extensions
    }
    let n = r.u16()? as usize;
    let mut ext = Reader { b: r.take(n)?, at: 0 };
    while ext.at < ext.b.len() {
        let kind = ext.u16()?;
        let n = ext.u16()? as usize;
        let body = ext.take(n)?;
        if kind != SERVER_NAME {
            continue;
        }
        let mut list = Reader { b: body, at: 0 };
        let n = list.u16()? as usize;
        let mut names = Reader { b: list.take(n)?, at: 0 };
        while names.at < names.b.len() {
            let kind = names.u8()?;
            let n = names.u16()? as usize;
            let name = names.take(n)?;
            if kind == HOST_NAME {
                let name = std::str::from_utf8(name).ok()?;
                let name = name.trim_end_matches('.').to_ascii_lowercase();
                return Some(if name.is_empty() { Sni::None } else { Sni::Name(name) });
            }
        }
        return Some(Sni::None);
    }
    Some(Sni::None)
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3).map(|s| (s[0] as usize) << 16 | (s[1] as usize) << 8 | s[2] as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_len16(body: &[u8]) -> Vec<u8> {
        let mut v = (body.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    /// A ClientHello record. `pad` adds an extension before SNI, the way a
    /// post-quantum key share makes real ones about 1.8 KB.
    fn client_hello(name: Option<&str>, pad: usize) -> Vec<u8> {
        let mut ext = Vec::new();
        if pad > 0 {
            ext.extend_from_slice(&[0x00, 0x15]); // padding
            ext.extend(with_len16(&vec![0; pad]));
        }
        if let Some(name) = name {
            let mut entry = vec![HOST_NAME];
            entry.extend(with_len16(name.as_bytes()));
            ext.extend_from_slice(&[0, 0]);
            ext.extend(with_len16(&with_len16(&entry)));
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(32);
        body.extend_from_slice(&[9; 32]);
        body.extend(with_len16(&[0x13, 0x01, 0x13, 0x02]));
        body.extend_from_slice(&[1, 0]);
        body.extend(with_len16(&ext));
        let mut hs = vec![CLIENT_HELLO, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend(body);
        let mut rec = vec![HANDSHAKE, 3, 1];
        rec.extend(with_len16(&hs));
        rec
    }

    #[test]
    fn reads_the_server_name() {
        assert_eq!(client_hello_sni(&client_hello(Some("Ads.Example.COM."), 0)), Sni::Name("ads.example.com".into()));
        assert_eq!(client_hello_sni(&client_hello(Some("x.test"), 1500)), Sni::Name("x.test".into()));
    }

    #[test]
    fn asks_for_the_rest_of_a_split_record() {
        let full = client_hello(Some("x.test"), 1500);
        assert_eq!(client_hello_sni(&full[..3]), Sni::Need(5));
        assert_eq!(client_hello_sni(&full[..1200]), Sni::Need(full.len()));
        assert_eq!(client_hello_sni(&[]), Sni::Need(5));
    }

    /// The first bytes macOS's curl sent for https://www.example.com/,
    /// captured with a local listener.
    #[test]
    fn reads_a_real_client_hello() {
        let real = include_bytes!("../tests/fixtures/tls/curl-clienthello.bin");
        assert_eq!(client_hello_sni(real), Sni::Name("www.example.com".into()));
        assert_eq!(client_hello_sni(&real[..100]), Sni::Need(real.len()));
    }

    #[test]
    fn no_name_and_non_tls_are_none() {
        assert_eq!(client_hello_sni(&client_hello(None, 0)), Sni::None);
        assert_eq!(client_hello_sni(b"GET / HTTP/1.1\r\n"), Sni::None);
        let mut garbled = client_hello(Some("x.test"), 0);
        let n = garbled.len();
        garbled[n - 3] = 0xff; // name length runs past the record
        assert_eq!(client_hello_sni(&garbled), Sni::None);
    }
}
