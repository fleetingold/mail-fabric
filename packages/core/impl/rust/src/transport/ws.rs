// Minimal RFC 6455 WebSocket binding used by ws:// and wss://. One WebSocket
// binary message carries bytes of the mf/0 frame stream; the mf frame codec is
// unchanged. Client-to-server frames must be masked; text frames, reserved bits,
// unsupported opcodes and oversized messages are protocol errors.

use std::io::{self, Read, Write};
use std::sync::Mutex;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha1::{Digest, Sha1};

use super::stream::ReadWrite;
use super::Error;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_MESSAGE: usize = super::protocol::MAX_FRAME_BYTES + 4096;
const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

fn proto(message: impl Into<String>) -> Error {
    Error::new("E_PROTO", message.into())
}

fn too_large(message: impl Into<String>) -> Error {
    Error::new("E_TOO_LARGE", message.into())
}

fn accept_key_of(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    STANDARD.encode(hasher.finalize())
}

fn write_all(stream: &mut dyn Write, data: &[u8]) -> io::Result<()> {
    stream.write_all(data)
}

fn read_http_head<S: Read>(stream: &mut S, limit: usize) -> Result<(String, Vec<u8>), Error> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(index) = find_head_end(&buffer) {
            let head = String::from_utf8(buffer[..index].to_vec())
                .map_err(|_| proto("websocket HTTP head is not UTF-8"))?;
            let rest = buffer[index + 4..].to_vec();
            return Ok((head, rest));
        }
        if buffer.len() > limit {
            return Err(proto("websocket HTTP head is too large"));
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|err| proto(format!("websocket HTTP head read failed: {err}")))?;
        if read == 0 {
            return Err(proto("websocket HTTP head ended early"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn header_map(head: &str) -> (String, Vec<(String, String)>) {
    let mut lines = head.split("\r\n");
    let start = lines.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    (start, headers)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn http_error(stream: &mut dyn Write, status: &str, body: &str) {
    let message = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}\n", body.len() + 1);
    let _ = write_all(stream, message.as_bytes());
}

pub struct WsConn<S> {
    inner: S,
    client: bool,
    raw_pending: Vec<u8>,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_lock: Mutex<()>,
    close_sent: bool,
    last_error: Option<Error>,
}

impl<S: ReadWrite> WsConn<S> {
    fn new(inner: S, client: bool, pending: Vec<u8>) -> Self {
        Self {
            inner,
            client,
            raw_pending: pending,
            read_buf: Vec::new(),
            read_pos: 0,
            write_lock: Mutex::new(()),
            close_sent: false,
            last_error: None,
        }
    }

    fn take_protocol_error(&mut self) -> Option<Error> {
        self.last_error.take()
    }

    fn read_exact_raw(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        if !self.raw_pending.is_empty() {
            let take = out.len().min(self.raw_pending.len());
            out[..take].copy_from_slice(&self.raw_pending[..take]);
            self.raw_pending.drain(..take);
            filled = take;
        }
        if filled < out.len() {
            self.inner.read_exact(&mut out[filled..])?;
        }
        Ok(())
    }

    fn write_frame(&mut self, opcode: u8, payload: &[u8], fin: bool) -> io::Result<()> {
        if payload.len() > MAX_WS_MESSAGE {
            self.last_error = Some(too_large("websocket payload exceeds limit"));
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket payload exceeds limit",
            ));
        }
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(if fin { 0x80 | opcode } else { opcode });
        let masked = self.client;
        let mask_bit = if masked { 0x80 } else { 0 };
        match payload.len() {
            0..=125 => frame.push(mask_bit | payload.len() as u8),
            126..=0xffff => {
                frame.push(mask_bit | 126);
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            _ => {
                frame.push(mask_bit | 127);
                frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
            }
        }
        if masked {
            let mut mask = [0u8; 4];
            let _ = getrandom::getrandom(&mut mask);
            frame.extend_from_slice(&mask);
            let start = frame.len();
            frame.extend_from_slice(payload);
            for (index, byte) in frame[start..].iter_mut().enumerate() {
                *byte ^= mask[index & 3];
            }
        } else {
            frame.extend_from_slice(payload);
        }
        let _guard = self.write_lock.lock().expect("websocket write lock");
        self.inner.write_all(&frame)
    }

    fn send_close(&mut self, code: u16) {
        if self.close_sent {
            return;
        }
        self.close_sent = true;
        let mut body = Vec::with_capacity(2);
        body.extend_from_slice(&code.to_be_bytes());
        let _ = self.write_frame(OP_CLOSE, &body, true);
    }

    fn read_frame(&mut self) -> Result<(u8, bool, Vec<u8>), Error> {
        let mut head = [0u8; 2];
        self.read_exact_raw(&mut head)
            .map_err(|err| proto(format!("websocket frame read failed: {err}")))?;
        let fin = head[0] & 0x80 != 0;
        if head[0] & 0x70 != 0 {
            return Err(proto("websocket reserved bits set"));
        }
        let opcode = head[0] & 0x0f;
        let masked = head[1] & 0x80 != 0;
        let mut length = (head[1] & 0x7f) as usize;
        if opcode >= 0x8 && (!fin || length > 125) {
            return Err(proto("invalid websocket control frame"));
        }
        match length {
            126 => {
                let mut extended = [0u8; 2];
                self.read_exact_raw(&mut extended)
                    .map_err(|err| proto(format!("websocket frame read failed: {err}")))?;
                length = u16::from_be_bytes(extended) as usize;
            }
            127 => {
                let mut extended = [0u8; 8];
                self.read_exact_raw(&mut extended)
                    .map_err(|err| proto(format!("websocket frame read failed: {err}")))?;
                if extended[..4] != [0, 0, 0, 0] {
                    return Err(too_large("websocket payload exceeds limit"));
                }
                length = u32::from_be_bytes([extended[4], extended[5], extended[6], extended[7]])
                    as usize;
            }
            _ => {}
        }
        if length > MAX_WS_MESSAGE {
            return Err(too_large("websocket payload exceeds limit"));
        }
        if self.client && masked {
            return Err(proto("server frame is masked"));
        }
        if !self.client && !masked {
            return Err(proto("client frame is not masked"));
        }
        let mut mask = [0u8; 4];
        if masked {
            self.read_exact_raw(&mut mask)
                .map_err(|err| proto(format!("websocket frame read failed: {err}")))?;
        }
        let mut payload = vec![0u8; length];
        self.read_exact_raw(&mut payload)
            .map_err(|err| proto(format!("websocket frame read failed: {err}")))?;
        if masked {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index & 3];
            }
        }
        Ok((opcode, fin, payload))
    }

    fn read_message(&mut self) -> Result<Vec<u8>, Error> {
        let mut message: Vec<u8> = Vec::new();
        let mut started = false;
        loop {
            let (opcode, fin, payload) = self.read_frame()?;
            match opcode {
                OP_CLOSE => {
                    self.send_close(1000);
                    return Err(proto("websocket closed by peer"));
                }
                OP_PING => {
                    let _ = self.write_frame(OP_PONG, &payload, true);
                    continue;
                }
                OP_PONG => continue,
                OP_TEXT => {
                    return Err(proto("text frames are not accepted; mf frames are binary"))
                }
                OP_BINARY => {
                    if started {
                        return Err(proto("new message before fragmented message ended"));
                    }
                    started = true;
                    message = payload;
                }
                OP_CONTINUATION => {
                    if !started {
                        return Err(proto("unexpected continuation frame"));
                    }
                    message.extend_from_slice(&payload);
                }
                other => {
                    return Err(proto(format!("unsupported websocket opcode {other}")));
                }
            }
            if message.len() > MAX_WS_MESSAGE {
                return Err(too_large("websocket message exceeds limit"));
            }
            if fin {
                if !started {
                    return Err(proto("empty websocket message"));
                }
                return Ok(message);
            }
        }
    }
}

impl<S: ReadWrite> Read for WsConn<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.read_pos >= self.read_buf.len() {
            match self.read_message() {
                Ok(message) => {
                    self.read_buf = message;
                    self.read_pos = 0;
                }
                Err(err) => {
                    let closed = err.message.contains("closed by peer");
                    self.last_error = Some(err);
                    return Err(io::Error::new(
                        if closed {
                            io::ErrorKind::UnexpectedEof
                        } else {
                            io::ErrorKind::InvalidData
                        },
                        "websocket read failed",
                    ));
                }
            }
        }
        let available = &self.read_buf[self.read_pos..];
        let take = available.len().min(out.len());
        out[..take].copy_from_slice(&available[..take]);
        self.read_pos += take;
        Ok(take)
    }
}

impl<S: ReadWrite> Write for WsConn<S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_frame(OP_BINARY, data, true)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<S: ReadWrite> ReadWrite for WsConn<S> {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }

    fn shutdown(&mut self) {
        let _ = self.write_frame(OP_CLOSE, &1000u16.to_be_bytes(), true);
        self.inner.shutdown();
    }

    fn take_error(&mut self) -> Option<Error> {
        self.take_protocol_error()
    }
}

pub fn accept<S: ReadWrite>(
    mut inner: S,
    path: &str,
    timeout: Duration,
) -> Result<WsConn<S>, Error> {
    let _ = inner.set_read_timeout(Some(timeout));
    let (head, pending) = read_http_head(&mut inner, 16 * 1024)?;
    let (start, headers) = header_map(&head);
    let mut parts = start.split(' ');
    let method = parts.next().unwrap_or("");
    let request_path = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method != "GET" {
        http_error(&mut inner, "405 Method Not Allowed", "Method Not Allowed");
        return Err(proto("websocket upgrade must be GET"));
    }
    if request_path != path {
        http_error(&mut inner, "404 Not Found", "Not Found");
        return Err(proto(format!(
            "websocket path {request_path} is not {path}"
        )));
    }
    if !version.starts_with("HTTP/1.1") {
        http_error(&mut inner, "400 Bad Request", "Bad Request");
        return Err(proto("websocket upgrade requires HTTP/1.1"));
    }
    let upgrade = header(&headers, "upgrade").unwrap_or("");
    let connection = header(&headers, "connection").unwrap_or("");
    if !has_token(upgrade, "websocket") || !has_token(connection, "upgrade") {
        http_error(&mut inner, "400 Bad Request", "Bad Request");
        return Err(proto("missing websocket upgrade headers"));
    }
    if header(&headers, "sec-websocket-version") != Some("13") {
        http_error(&mut inner, "426 Upgrade Required", "Upgrade Required");
        return Err(proto("unsupported websocket version"));
    }
    let key = header(&headers, "sec-websocket-key").unwrap_or("");
    let decoded = STANDARD.decode(key).unwrap_or_default();
    if decoded.len() != 16 {
        http_error(&mut inner, "400 Bad Request", "Bad Request");
        return Err(proto("invalid sec-websocket-key"));
    }
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept_key_of(key)
    );
    inner
        .write_all(response.as_bytes())
        .map_err(|err| proto(format!("websocket upgrade write failed: {err}")))?;
    inner
        .flush()
        .map_err(|err| proto(format!("websocket upgrade flush failed: {err}")))?;
    let _ = inner.set_read_timeout(None);
    Ok(WsConn::new(inner, false, pending))
}

pub fn dial<S: ReadWrite>(
    mut inner: S,
    host: &str,
    path: &str,
    timeout: Duration,
) -> Result<WsConn<S>, Error> {
    let mut key_bytes = [0u8; 16];
    let _ = getrandom::getrandom(&mut key_bytes);
    let key = STANDARD.encode(key_bytes);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let _ = inner.set_read_timeout(Some(timeout));
    let _ = inner.set_write_timeout(Some(timeout));
    inner
        .write_all(request.as_bytes())
        .and_then(|()| inner.flush())
        .map_err(|err| proto(format!("websocket upgrade write failed: {err}")))?;
    let (head, pending) = read_http_head(&mut inner, 16 * 1024)?;
    let (start, headers) = header_map(&head);
    if !start.starts_with("HTTP/1.1 101") {
        return Err(proto(format!(
            "websocket upgrade rejected: {start}"
        )));
    }
    let upgrade = header(&headers, "upgrade").unwrap_or("");
    let connection = header(&headers, "connection").unwrap_or("");
    if !has_token(upgrade, "websocket") || !has_token(connection, "upgrade") {
        return Err(proto("101 response is missing websocket upgrade headers"));
    }
    if header(&headers, "sec-websocket-accept") != Some(accept_key_of(&key).as_str()) {
        return Err(proto("101 response has a wrong Sec-WebSocket-Accept"));
    }
    let _ = inner.set_read_timeout(None);
    let _ = inner.set_write_timeout(None);
    Ok(WsConn::new(inner, true, pending))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_key_matches_rfc_example() {
        assert_eq!(
            accept_key_of("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn header_tokens_are_case_insensitive() {
        assert!(has_token("keep-alive, Upgrade", "upgrade"));
        assert!(!has_token("keep-alive", "upgrade"));
    }
}
