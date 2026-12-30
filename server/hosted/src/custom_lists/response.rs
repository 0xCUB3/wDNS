//! Bounded HTTP response parsing shared by list downloads and cluster requests.

use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_HEADER_BYTES: usize = 32 * 1024;

pub(crate) enum HttpOutcome {
    Redirect(String),
    Body { content_type: String, bytes: Vec<u8> },
}

pub(crate) async fn read_http_response<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_body: usize,
) -> Result<HttpOutcome, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("Response headers were too large.".into());
        }
        let n = stream.read(&mut chunk).await.map_err(|_| "Connection closed while reading response.".to_owned())?;
        if n == 0 {
            return Err("Server closed connection before sending headers.".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| "Invalid HTTP response headers.".to_owned())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("Empty HTTP response.")?;
    let status: u16 =
        status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or("Invalid HTTP status line.")?;

    let mut location: Option<String> = None;
    let mut content_type = String::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("location") {
                location = Some(v.to_owned());
            } else if k.eq_ignore_ascii_case("content-type") {
                content_type = v.to_owned();
            } else if k.eq_ignore_ascii_case("content-length") {
                let len = v.parse::<usize>().map_err(|_| "Invalid Content-Length header.".to_owned())?;
                if content_length.is_some_and(|prev| prev != len) {
                    return Err("Conflicting Content-Length headers.".into());
                }
                content_length = Some(len);
            } else if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }
    if is_chunked && content_length.is_some() {
        return Err("Response combined chunked encoding with Content-Length.".into());
    }

    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let loc = location.ok_or("Redirect response had no Location header.")?;
        return Ok(HttpOutcome::Redirect(loc));
    }
    if status != 200 {
        return Err(format!("Server returned HTTP {status}."));
    }
    if let Some(len) = content_length {
        if len > max_body {
            return Err(format!("Custom list exceeds the {} MB limit.", max_body / (1024 * 1024)));
        }
    }

    let initial_body = &buf[header_end + 4..];
    let bytes = if is_chunked {
        read_chunked(stream, initial_body, max_body).await?
    } else {
        read_plain(stream, initial_body, content_length, max_body).await?
    };
    Ok(HttpOutcome::Body { content_type, bytes })
}

async fn read_plain<R: AsyncRead + Unpin>(
    stream: &mut R,
    initial: &[u8],
    content_length: Option<usize>,
    max_body: usize,
) -> Result<Vec<u8>, String> {
    if initial.len() > max_body {
        return Err(format!("Custom list exceeds the {} MB limit.", max_body / (1024 * 1024)));
    }
    let mut out = Vec::with_capacity(content_length.unwrap_or(initial.len()).min(max_body));
    out.extend_from_slice(initial);
    let mut tmp = [0u8; 8192];
    loop {
        if let Some(target) = content_length {
            if out.len() >= target {
                out.truncate(target);
                break;
            }
        }
        let n = stream.read(&mut tmp).await.map_err(|_| "Connection interrupted while reading list.".to_owned())?;
        if n == 0 {
            if let Some(target) = content_length {
                if out.len() < target {
                    return Err("Connection closed before full response body was received.".into());
                }
            }
            break;
        }
        if out.len().saturating_add(n) > max_body {
            return Err(format!("Custom list exceeds the {} MB limit.", max_body / (1024 * 1024)));
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

async fn read_chunked<R: AsyncRead + Unpin>(
    stream: &mut R,
    initial: &[u8],
    max_body: usize,
) -> Result<Vec<u8>, String> {
    let mut raw = initial.to_vec();
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];

    loop {
        // Read chunk size line up to \r\n.
        let line_end = loop {
            if let Some(rel) = find_crlf(&raw[pos..]) {
                break pos + rel;
            }
            if raw.len() - pos > 1024 {
                return Err("Invalid chunked response.".into());
            }
            let n = stream.read(&mut tmp).await.map_err(|_| "Connection interrupted while reading list.".to_owned())?;
            if n == 0 {
                return Err("Unexpected end of chunked response.".into());
            }
            raw.extend_from_slice(&tmp[..n]);
        };
        let size_str = std::str::from_utf8(&raw[pos..line_end])
            .map_err(|_| "Invalid chunk size.".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| "Invalid chunk size.".to_owned())?;
        pos = line_end + 2;
        if size == 0 {
            break;
        }
        if size > max_body || out.len().saturating_add(size) > max_body {
            return Err(format!("Custom list exceeds the {} MB limit.", max_body / (1024 * 1024)));
        }
        let needed = pos.checked_add(size).and_then(|v| v.checked_add(2)).ok_or("Invalid chunk size.")?;
        while raw.len() < needed {
            let n = stream.read(&mut tmp).await.map_err(|_| "Connection interrupted while reading list.".to_owned())?;
            if n == 0 {
                return Err("Unexpected end of chunked response.".into());
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        if &raw[pos + size..pos + size + 2] != b"\r\n" {
            return Err("Invalid chunk terminator.".into());
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
        // Compact consumed prefix so memory stays bounded.
        if pos >= 64 * 1024 {
            raw.drain(..pos);
            pos = 0;
        }
    }
    Ok(out)
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}
