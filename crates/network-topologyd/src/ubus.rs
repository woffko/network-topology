// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `OpenWrt` `ubus` and `blobmsg` binary wire protocol (client + server)
//! over Unix domain sockets, with zero C `libubus`/`libubox` linkage.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Number, Value};

/// Default `OpenWrt` `ubusd` Unix socket paths (tried in order).
pub const DEFAULT_UBUS_SOCKETS: [&str; 2] = ["/var/run/ubus/ubus.sock", "/var/run/ubus.sock"];

/// Hard cap matching `OpenWrt`'s `UBUS_MAX_MSGLEN` (1 MiB).
pub const UBUS_MAX_MSGLEN: usize = 1024 * 1024;
/// Hard cap on inbound method invocation argument payloads (16 KiB).
pub const MAX_INVOKE_DATA_LEN: usize = 16 * 1024;
const UBUS_HDR_LEN: usize = 8;
const BLOB_HDR_LEN: usize = 4;
const MAX_NESTING_DEPTH: usize = 16;
const MAX_RPC_DATA_FRAMES: usize = 64;
const MAX_DEFERRED_INCOMING: usize = 256;

// `blob_attr` header bit masks (big-endian on wire).
const BLOB_ATTR_EXTENDED: u32 = 0x8000_0000;
const BLOB_ATTR_ID_MASK: u32 = 0x7f00_0000;
const BLOB_ATTR_ID_SHIFT: u32 = 24;
const BLOB_ATTR_LEN_MASK: u32 = 0x00ff_ffff;

// `ubus_msg_type` wire values (`ubusmsg.h`).
pub const UBUS_MSG_HELLO: u8 = 0;
pub const UBUS_MSG_STATUS: u8 = 1;
pub const UBUS_MSG_DATA: u8 = 2;
pub const UBUS_MSG_PING: u8 = 3;
pub const UBUS_MSG_LOOKUP: u8 = 4;
pub const UBUS_MSG_INVOKE: u8 = 5;
pub const UBUS_MSG_ADD_OBJECT: u8 = 6;
pub const UBUS_MSG_REMOVE_OBJECT: u8 = 7;
pub const UBUS_MSG_SUBSCRIBE: u8 = 8;
pub const UBUS_MSG_UNSUBSCRIBE: u8 = 9;
pub const UBUS_MSG_NOTIFY: u8 = 10;

// `ubus_msg_attr` wire IDs (`ubusmsg.h`).
const UBUS_ATTR_STATUS: u8 = 1;
const UBUS_ATTR_OBJPATH: u8 = 2;
const UBUS_ATTR_OBJID: u8 = 3;
const UBUS_ATTR_METHOD: u8 = 4;
const UBUS_ATTR_SIGNATURE: u8 = 6;
const UBUS_ATTR_DATA: u8 = 7;
const UBUS_ATTR_TARGET: u8 = 8;
const UBUS_ATTR_NO_REPLY: u8 = 10;
const UBUS_ATTR_USER: u8 = 12;
const UBUS_ATTR_GROUP: u8 = 13;

// Well-known `ubusd` system objects.
const UBUS_SYSTEM_OBJECT_EVENT: u32 = 1;

// `ubus_msg_status` wire codes (`ubusmsg.h`).
pub const UBUS_STATUS_OK: u32 = 0;
pub const UBUS_STATUS_INVALID_COMMAND: u32 = 1;
pub const UBUS_STATUS_INVALID_ARGUMENT: u32 = 2;
pub const UBUS_STATUS_METHOD_NOT_FOUND: u32 = 3;
pub const UBUS_STATUS_NOT_FOUND: u32 = 4;
pub const UBUS_STATUS_NO_DATA: u32 = 5;
pub const UBUS_STATUS_PERMISSION_DENIED: u32 = 6;
pub const UBUS_STATUS_TIMEOUT: u32 = 7;
pub const UBUS_STATUS_UNKNOWN_ERROR: u32 = 9;

// `blobmsg_type` wire values (`blobmsg.h`).
pub const BLOBMSG_TYPE_UNSPEC: u8 = 0;
pub const BLOBMSG_TYPE_ARRAY: u8 = 1;
pub const BLOBMSG_TYPE_TABLE: u8 = 2;
pub const BLOBMSG_TYPE_STRING: u8 = 3;
pub const BLOBMSG_TYPE_INT64: u8 = 4;
pub const BLOBMSG_TYPE_INT32: u8 = 5;
pub const BLOBMSG_TYPE_INT16: u8 = 6;
pub const BLOBMSG_TYPE_INT8: u8 = 7;
pub const BLOBMSG_TYPE_DOUBLE: u8 = 8;

/// Method parameter declaration used when registering a ubus server object.
#[derive(Debug, Clone, Copy)]
pub struct MethodArg {
    pub name: &'static str,
    pub blob_type: u8,
}

/// Method signature declaration for `UBUS_MSG_ADD_OBJECT`.
#[derive(Debug, Clone, Copy)]
pub struct MethodSpec {
    pub name: &'static str,
    pub args: &'static [MethodArg],
}

/// Decoded wire ubus frame.
#[derive(Debug, Clone)]
pub struct UbusFrame {
    pub msg_type: u8,
    pub seq: u16,
    pub peer: u32,
    /// Raw root `blob_attr` payload bytes (without the 4-byte root `blob_attr` header).
    pub body: Vec<u8>,
}

/// Incoming asynchronous request/notification delivered from `ubusd`.
#[derive(Debug, Clone)]
pub enum UbusIncoming {
    Invoke {
        seq: u16,
        peer: u32,
        objid: u32,
        method: String,
        data: Value,
        no_reply: bool,
        user: Option<String>,
        group: Option<String>,
    },
    Unsubscribe {
        objid: u32,
    },
    Notify {
        objid: u32,
    },
}

/// Errors returned by ubus client/server operations.
#[derive(Debug)]
pub enum UbusError {
    Io(io::Error),
    Protocol(&'static str),
    Status(u32),
    Timeout,
}

impl std::fmt::Display for UbusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "ubus I/O error: {e}"),
            Self::Protocol(msg) => write!(f, "ubus protocol error: {msg}"),
            Self::Status(code) => write!(f, "ubus status error: {code}"),
            Self::Timeout => write!(f, "ubus request timed out"),
        }
    }
}

impl From<io::Error> for UbusError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[inline]
const fn pad4(len: usize) -> usize {
    (len + 3) & !3
}

/// Builder for top-level `blob_attr` containers and nested `blobmsg` payloads.
#[derive(Debug, Default)]
pub struct BlobBuilder {
    buf: Vec<u8>,
}

impl BlobBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    /// Push a non-extended top-level `blob_attr` (`UBUS_ATTR_*`).
    pub fn put_raw_attr(&mut self, id: u8, payload: &[u8]) {
        let raw_len = BLOB_HDR_LEN + payload.len();
        let hdr = (u32::from(id & 0x7f) << BLOB_ATTR_ID_SHIFT)
            | (u32::try_from(raw_len).unwrap_or(0) & BLOB_ATTR_LEN_MASK);
        self.buf.extend_from_slice(&hdr.to_be_bytes());
        self.buf.extend_from_slice(payload);
        let pad = pad4(raw_len) - raw_len;
        self.buf.resize(self.buf.len() + pad, 0);
    }

    pub fn put_u32_attr(&mut self, id: u8, val: u32) {
        self.put_raw_attr(id, &val.to_be_bytes());
    }

    pub fn put_u8_attr(&mut self, id: u8, val: u8) {
        self.put_raw_attr(id, &[val]);
    }

    pub fn put_string_attr(&mut self, id: u8, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.put_raw_attr(id, &bytes);
    }

    /// Push a `blobmsg` attribute (with extended flag + `blobmsg_hdr`).
    pub fn put_blobmsg(&mut self, btype: u8, name: &str, value_bytes: &[u8]) {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap_or(u16::MAX);
        let name_slice = &name_bytes[..usize::from(name_len)];
        let hdr_len = pad4(2 + name_slice.len() + 1);
        let raw_len = BLOB_HDR_LEN + hdr_len + value_bytes.len();
        let id_len = BLOB_ATTR_EXTENDED
            | (u32::from(btype & 0x7f) << BLOB_ATTR_ID_SHIFT)
            | (u32::try_from(raw_len).unwrap_or(0) & BLOB_ATTR_LEN_MASK);

        self.buf.extend_from_slice(&id_len.to_be_bytes());
        self.buf.extend_from_slice(&name_len.to_be_bytes());
        self.buf.extend_from_slice(name_slice);
        self.buf.push(0);
        let name_pad = hdr_len - (2 + name_slice.len() + 1);
        self.buf.resize(self.buf.len() + name_pad, 0);
        self.buf.extend_from_slice(value_bytes);
        let tail_pad = pad4(raw_len) - raw_len;
        self.buf.resize(self.buf.len() + tail_pad, 0);
    }

    /// Encode a JSON object's fields directly as `blobmsg` attributes (body of `UBUS_ATTR_DATA`).
    pub fn put_json_object_body(&mut self, map: &Map<String, Value>, depth: usize) {
        if depth >= MAX_NESTING_DEPTH {
            return;
        }
        for (k, v) in map {
            self.put_json_value(k, v, depth + 1);
        }
    }

    /// Encode a single named (or unnamed for array items) `serde_json::Value` as `blobmsg`.
    pub fn put_json_value(&mut self, name: &str, val: &Value, depth: usize) {
        if depth >= MAX_NESTING_DEPTH {
            return;
        }
        match val {
            Value::Null => self.put_blobmsg(BLOBMSG_TYPE_UNSPEC, name, &[]),
            Value::Bool(b) => self.put_blobmsg(BLOBMSG_TYPE_INT8, name, &[u8::from(*b)]),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    if let Ok(i32_val) = i32::try_from(i) {
                        self.put_blobmsg(BLOBMSG_TYPE_INT32, name, &i32_val.to_be_bytes());
                    } else {
                        self.put_blobmsg(BLOBMSG_TYPE_INT64, name, &i.to_be_bytes());
                    }
                } else if let Some(u) = n.as_u64() {
                    if let Ok(i32_val) = i32::try_from(u) {
                        self.put_blobmsg(BLOBMSG_TYPE_INT32, name, &i32_val.to_be_bytes());
                    } else {
                        self.put_blobmsg(BLOBMSG_TYPE_INT64, name, &u.to_be_bytes());
                    }
                } else if let Some(f) = n.as_f64() {
                    self.put_blobmsg(BLOBMSG_TYPE_DOUBLE, name, &f.to_bits().to_be_bytes());
                }
            }
            Value::String(s) => {
                let mut bytes = Vec::with_capacity(s.len() + 1);
                bytes.extend_from_slice(s.as_bytes());
                bytes.push(0);
                self.put_blobmsg(BLOBMSG_TYPE_STRING, name, &bytes);
            }
            Value::Array(items) => {
                let mut inner = Self::new();
                for item in items {
                    inner.put_json_value("", item, depth + 1);
                }
                self.put_blobmsg(BLOBMSG_TYPE_ARRAY, name, &inner.buf);
            }
            Value::Object(map) => {
                let mut inner = Self::new();
                inner.put_json_object_body(map, depth + 1);
                self.put_blobmsg(BLOBMSG_TYPE_TABLE, name, &inner.buf);
            }
        }
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Iterate `blob_attr` entries inside a raw byte slice safely.
struct BlobIter<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> BlobIter<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }
}

struct RawBlob<'a> {
    id: u8,
    extended: bool,
    payload: &'a [u8],
}

impl<'a> Iterator for BlobIter<'a> {
    type Item = RawBlob<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.off.saturating_add(BLOB_HDR_LEN) > self.buf.len() {
            return None;
        }
        let id_len = u32::from_be_bytes([
            self.buf[self.off],
            self.buf[self.off + 1],
            self.buf[self.off + 2],
            self.buf[self.off + 3],
        ]);
        let extended = (id_len & BLOB_ATTR_EXTENDED) != 0;
        let id = u8::try_from((id_len & BLOB_ATTR_ID_MASK) >> BLOB_ATTR_ID_SHIFT).unwrap_or(0);
        let raw_len = (id_len & BLOB_ATTR_LEN_MASK) as usize;
        if raw_len < BLOB_HDR_LEN || self.off.saturating_add(raw_len) > self.buf.len() {
            self.off = self.buf.len();
            return None;
        }
        let payload = &self.buf[self.off + BLOB_HDR_LEN..self.off + raw_len];
        let step = pad4(raw_len);
        self.off = self.off.saturating_add(step.max(BLOB_HDR_LEN));
        Some(RawBlob {
            id,
            extended,
            payload,
        })
    }
}

fn decode_cstr(data: &[u8]) -> Option<String> {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    std::str::from_utf8(&data[..end]).ok().map(str::to_owned)
}

fn decode_u32(data: &[u8]) -> Option<u32> {
    if data.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
}

/// Decode a sequence of `blobmsg` entries into a JSON `Value::Object`.
#[must_use]
pub fn decode_blobmsg_table(buf: &[u8], depth: usize) -> Value {
    let mut map = Map::new();
    if depth >= MAX_NESTING_DEPTH {
        return Value::Object(map);
    }
    for attr in BlobIter::new(buf) {
        if let Some((name, val)) = decode_single_blobmsg(&attr, depth) {
            map.insert(name, val);
        }
    }
    Value::Object(map)
}

fn decode_blobmsg_array(buf: &[u8], depth: usize) -> Value {
    let mut items = Vec::new();
    if depth >= MAX_NESTING_DEPTH {
        return Value::Array(items);
    }
    for attr in BlobIter::new(buf) {
        if let Some((_, val)) = decode_single_blobmsg(&attr, depth) {
            items.push(val);
        }
    }
    Value::Array(items)
}

fn decode_single_blobmsg(attr: &RawBlob<'_>, depth: usize) -> Option<(String, Value)> {
    let (name, data) = if attr.extended {
        if attr.payload.len() < 2 {
            return None;
        }
        let namelen = usize::from(u16::from_be_bytes([attr.payload[0], attr.payload[1]]));
        let hdr_len = pad4(2usize.saturating_add(namelen).saturating_add(1));
        if hdr_len > attr.payload.len() || 2usize.saturating_add(namelen) > attr.payload.len() {
            return None;
        }
        let name = std::str::from_utf8(&attr.payload[2..2 + namelen])
            .ok()?
            .to_owned();
        (name, &attr.payload[hdr_len..])
    } else {
        (String::new(), attr.payload)
    };

    let val = match attr.id {
        BLOBMSG_TYPE_ARRAY => decode_blobmsg_array(data, depth + 1),
        BLOBMSG_TYPE_TABLE => decode_blobmsg_table(data, depth + 1),
        BLOBMSG_TYPE_STRING => Value::String(decode_cstr(data).unwrap_or_default()),
        BLOBMSG_TYPE_INT8 if !data.is_empty() => Value::Bool(data[0] != 0),
        BLOBMSG_TYPE_INT16 if data.len() >= 2 => {
            Value::Number(Number::from(i16::from_be_bytes([data[0], data[1]])))
        }
        BLOBMSG_TYPE_INT32 if data.len() >= 4 => Value::Number(Number::from(i32::from_be_bytes([
            data[0], data[1], data[2], data[3],
        ]))),
        BLOBMSG_TYPE_INT64 if data.len() >= 8 => Value::Number(Number::from(i64::from_be_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]))),
        BLOBMSG_TYPE_DOUBLE if data.len() >= 8 => {
            let bits = u64::from_be_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            Number::from_f64(f64::from_bits(bits)).map_or(Value::Null, Value::Number)
        }
        _ => Value::Null,
    };
    Some((name, val))
}

/// Encode a complete ubus wire frame (8-byte `ubus_msghdr` + 4-byte root `blob_attr` + body).
pub fn encode_frame(msg_type: u8, seq: u16, peer: u32, body: &[u8]) -> Result<Vec<u8>, UbusError> {
    let root_raw_len = BLOB_HDR_LEN + body.len();
    if pad4(root_raw_len) > UBUS_MAX_MSGLEN {
        return Err(UbusError::Protocol("ubus outbound frame exceeds 1 MiB cap"));
    }
    let mut out = Vec::with_capacity(UBUS_HDR_LEN + root_raw_len);
    out.push(0); // version = 0
    out.push(msg_type);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&peer.to_be_bytes());

    let root_hdr = u32::try_from(root_raw_len).unwrap_or(0) & BLOB_ATTR_LEN_MASK;
    out.extend_from_slice(&root_hdr.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Bidirectional `OpenWrt` `ubus` Unix socket connection supporting both RPC client calls,
/// event listening, and serving a registered ubus object in a single-threaded event loop.
pub struct UbusConn {
    stream: UnixStream,
    local_id: u32,
    next_seq: u16,
    read_buf: Vec<u8>,
    write_queue: VecDeque<u8>,
    deferred_incoming: VecDeque<UbusIncoming>,
}

impl UbusConn {
    /// Connect to `path` (or try default `OpenWrt` paths if `None`) and wait for `UBUS_MSG_HELLO`.
    pub fn connect(path: Option<&Path>) -> Result<Self, UbusError> {
        let stream = if let Some(p) = path {
            UnixStream::connect(p)?
        } else {
            let mut last_err = None;
            let mut connected = None;
            for cand in DEFAULT_UBUS_SOCKETS {
                match UnixStream::connect(cand) {
                    Ok(s) => {
                        connected = Some(s);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            match connected {
                Some(s) => s,
                None => {
                    return Err(UbusError::Io(last_err.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "ubus socket not found")
                    })));
                }
            }
        };

        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;

        let mut conn = Self {
            stream,
            local_id: 0,
            next_seq: 1,
            read_buf: Vec::with_capacity(4096),
            write_queue: VecDeque::new(),
            deferred_incoming: VecDeque::new(),
        };

        let hello = conn.read_frame_blocking()?;
        if hello.msg_type != UBUS_MSG_HELLO {
            return Err(UbusError::Protocol("expected UBUS_MSG_HELLO on connect"));
        }
        conn.local_id = hello.peer;
        conn.stream.set_nonblocking(true)?;
        Ok(conn)
    }

    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    #[must_use]
    pub const fn local_id(&self) -> u32 {
        self.local_id
    }

    #[must_use]
    pub fn has_pending_writes(&self) -> bool {
        !self.write_queue.is_empty()
    }

    #[must_use]
    pub fn has_deferred_incoming(&self) -> bool {
        !self.deferred_incoming.is_empty()
    }

    /// Pop any asynchronous frames that arrived during an earlier synchronous RPC call.
    pub fn take_deferred_incoming(&mut self) -> Vec<UbusIncoming> {
        self.deferred_incoming.drain(..).collect()
    }

    fn alloc_seq(&mut self) -> u16 {
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        self.next_seq
    }

    /// Queue a frame for non-blocking transmission and flush as much as possible immediately.
    pub fn send_frame_async(
        &mut self,
        msg_type: u8,
        seq: u16,
        peer: u32,
        body: &[u8],
    ) -> Result<(), UbusError> {
        let frame = encode_frame(msg_type, seq, peer, body)?;
        if self.write_queue.len().saturating_add(frame.len()) > 2 * UBUS_MAX_MSGLEN {
            return Err(UbusError::Protocol("ubus outbound queue full"));
        }
        self.write_queue.extend(frame);
        self.flush_writes()
    }

    /// Flush queued outbound bytes (call on `EPOLLOUT`).
    pub fn flush_writes(&mut self) -> Result<(), UbusError> {
        while !self.write_queue.is_empty() {
            let (first, _) = self.write_queue.as_slices();
            if first.is_empty() {
                self.write_queue.make_contiguous();
                continue;
            }
            match self.stream.write(first) {
                Ok(0) => {
                    return Err(UbusError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ubus socket closed during write",
                    )));
                }
                Ok(n) => {
                    self.write_queue.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(UbusError::Io(e)),
            }
        }
        Ok(())
    }

    /// Drain incoming readable bytes and parse complete frames into `UbusIncoming` events.
    pub fn poll_incoming(&mut self) -> Result<Vec<UbusIncoming>, UbusError> {
        let mut out = Vec::new();
        while let Some(ev) = self.deferred_incoming.pop_front() {
            out.push(ev);
        }

        let mut tmp = [0u8; 8192];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    return Err(UbusError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ubusd closed connection",
                    )));
                }
                Ok(n) => {
                    if self.read_buf.len().saturating_add(n) > UBUS_MAX_MSGLEN * 2 {
                        return Err(UbusError::Protocol("ubus read buffer overflow"));
                    }
                    self.read_buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(UbusError::Io(e)),
            }
        }

        while let Some(frame) = self.try_pop_frame()? {
            if let Some(ev) = self.classify_async_frame(&frame)? {
                out.push(ev);
            }
        }
        Ok(out)
    }

    fn classify_async_frame(
        &mut self,
        frame: &UbusFrame,
    ) -> Result<Option<UbusIncoming>, UbusError> {
        match frame.msg_type {
            UBUS_MSG_PING => {
                // Respond to keepalive pings immediately.
                let mut b = BlobBuilder::new();
                b.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                self.send_frame_async(UBUS_MSG_STATUS, frame.seq, frame.peer, &b.into_bytes())?;
                Ok(None)
            }
            UBUS_MSG_INVOKE => Ok(decode_invoke(frame)),
            UBUS_MSG_UNSUBSCRIBE => {
                let objid = find_u32_attr(&frame.body, UBUS_ATTR_OBJID).unwrap_or(0);
                Ok(Some(UbusIncoming::Unsubscribe { objid }))
            }
            UBUS_MSG_NOTIFY => {
                let objid = find_u32_attr(&frame.body, UBUS_ATTR_OBJID).unwrap_or(0);
                Ok(Some(UbusIncoming::Notify { objid }))
            }
            _ => Ok(None),
        }
    }

    fn try_pop_frame(&mut self) -> Result<Option<UbusFrame>, UbusError> {
        if self.read_buf.len() < UBUS_HDR_LEN + BLOB_HDR_LEN {
            return Ok(None);
        }
        let version = self.read_buf[0];
        if version != 0 {
            return Err(UbusError::Protocol("unsupported ubus message version"));
        }
        let msg_type = self.read_buf[1];
        let seq = u16::from_be_bytes([self.read_buf[2], self.read_buf[3]]);
        let peer = u32::from_be_bytes([
            self.read_buf[4],
            self.read_buf[5],
            self.read_buf[6],
            self.read_buf[7],
        ]);
        let root_hdr = u32::from_be_bytes([
            self.read_buf[8],
            self.read_buf[9],
            self.read_buf[10],
            self.read_buf[11],
        ]);
        let root_raw_len = (root_hdr & BLOB_ATTR_LEN_MASK) as usize;
        if root_raw_len < BLOB_HDR_LEN || pad4(root_raw_len) > UBUS_MAX_MSGLEN {
            return Err(UbusError::Protocol("invalid ubus root blob length"));
        }
        let total_frame_len = UBUS_HDR_LEN + root_raw_len;
        if self.read_buf.len() < total_frame_len {
            return Ok(None);
        }
        let body = self.read_buf[UBUS_HDR_LEN + BLOB_HDR_LEN..total_frame_len].to_vec();
        self.read_buf.drain(..total_frame_len);
        Ok(Some(UbusFrame {
            msg_type,
            seq,
            peer,
            body,
        }))
    }

    fn read_frame_blocking(&mut self) -> Result<UbusFrame, UbusError> {
        loop {
            if let Some(frame) = self.try_pop_frame()? {
                return Ok(frame);
            }
            let mut tmp = [0u8; 4096];
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    return Err(UbusError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ubusd closed connection",
                    )));
                }
                Ok(n) => {
                    if self.read_buf.len().saturating_add(n) > UBUS_MAX_MSGLEN * 2 {
                        return Err(UbusError::Protocol("ubus read buffer overflow"));
                    }
                    self.read_buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return Err(UbusError::Timeout);
                }
                Err(e) => return Err(UbusError::Io(e)),
            }
        }
    }

    fn wait_rpc_reply(
        &mut self,
        expected_seq: u16,
        timeout_ms: i32,
    ) -> Result<(Vec<UbusFrame>, u32), UbusError> {
        // Flush any queued outbound writes first using poll(2).
        let deadline = crate::types::monotonic_millis()
            .saturating_add(u64::try_from(timeout_ms.max(100)).unwrap_or(1000));
        let mut data_frames = Vec::new();

        loop {
            self.flush_writes()?;
            while let Some(frame) = self.try_pop_frame()? {
                if frame.seq == expected_seq
                    && (frame.msg_type == UBUS_MSG_DATA || frame.msg_type == UBUS_MSG_STATUS)
                {
                    match frame.msg_type {
                        UBUS_MSG_DATA => {
                            if data_frames.len() >= MAX_RPC_DATA_FRAMES {
                                return Err(UbusError::Protocol(
                                    "ubus RPC data frame limit exceeded",
                                ));
                            }
                            data_frames.push(frame);
                        }
                        UBUS_MSG_STATUS => {
                            let status = find_u32_attr(&frame.body, UBUS_ATTR_STATUS)
                                .unwrap_or(UBUS_STATUS_UNKNOWN_ERROR);
                            return Ok((data_frames, status));
                        }
                        _ => {}
                    }
                } else if let Some(ev) = self.classify_async_frame(&frame)? {
                    if self.deferred_incoming.len() < MAX_DEFERRED_INCOMING {
                        self.deferred_incoming.push_back(ev);
                    }
                }
            }

            let now = crate::types::monotonic_millis();
            if now >= deadline {
                return Err(UbusError::Timeout);
            }
            let remaining = i32::try_from(deadline - now).unwrap_or(1000);
            let mut events = libc::POLLIN;
            if self.has_pending_writes() {
                events |= libc::POLLOUT;
            }
            let mut pfd = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid stack `pollfd` pointer and `nfds == 1`.
            let rc = unsafe { libc::poll(&raw mut pfd, 1, remaining) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(UbusError::Io(err));
            }
            if rc == 0 {
                return Err(UbusError::Timeout);
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && (pfd.revents & libc::POLLIN) == 0
            {
                return Err(UbusError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "ubus socket hangup",
                )));
            }
            if (pfd.revents & libc::POLLIN) != 0 {
                let mut tmp = [0u8; 8192];
                match self.stream.read(&mut tmp) {
                    Ok(0) => {
                        return Err(UbusError::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "ubusd closed connection",
                        )));
                    }
                    Ok(n) => {
                        if self.read_buf.len().saturating_add(n) > UBUS_MAX_MSGLEN * 2 {
                            return Err(UbusError::Protocol("ubus read buffer overflow"));
                        }
                        self.read_buf.extend_from_slice(&tmp[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(UbusError::Io(e)),
                }
            }
        }
    }

    /// Look up all ubus object paths matching a wildcard prefix (e.g., `"hostapd.*"`).
    pub fn lookup_prefix(
        &mut self,
        pattern: &str,
        timeout_ms: i32,
    ) -> Result<Vec<(String, u32)>, UbusError> {
        let seq = self.alloc_seq();
        let mut b = BlobBuilder::new();
        b.put_string_attr(UBUS_ATTR_OBJPATH, pattern);
        self.send_frame_async(UBUS_MSG_LOOKUP, seq, 0, &b.into_bytes())?;
        let (frames, status) = self.wait_rpc_reply(seq, timeout_ms)?;
        if status == UBUS_STATUS_NOT_FOUND {
            return Ok(Vec::new());
        }
        if status != UBUS_STATUS_OK {
            return Err(UbusError::Status(status));
        }
        let mut out = Vec::new();
        for frame in frames {
            if out.len() >= 64 {
                break;
            }
            if let (Some(path), Some(id)) = (
                find_raw_attr(&frame.body, UBUS_ATTR_OBJPATH).and_then(decode_cstr),
                find_u32_attr(&frame.body, UBUS_ATTR_OBJID),
            ) {
                out.push((path, id));
            }
        }
        out.sort();
        Ok(out)
    }

    /// Look up a ubus object path (e.g., `"network.interface"`) and return its numeric ID.
    pub fn lookup(&mut self, objpath: &str, timeout_ms: i32) -> Result<u32, UbusError> {
        let seq = self.alloc_seq();
        let mut b = BlobBuilder::new();
        b.put_string_attr(UBUS_ATTR_OBJPATH, objpath);
        self.send_frame_async(UBUS_MSG_LOOKUP, seq, 0, &b.into_bytes())?;
        let (frames, status) = self.wait_rpc_reply(seq, timeout_ms)?;
        if status != UBUS_STATUS_OK {
            return Err(UbusError::Status(status));
        }
        for frame in frames {
            if let Some(id) = find_u32_attr(&frame.body, UBUS_ATTR_OBJID) {
                return Ok(id);
            }
        }
        Err(UbusError::Status(UBUS_STATUS_NOT_FOUND))
    }

    /// Invoke a method on an object path with JSON object arguments and return the JSON response.
    pub fn call(
        &mut self,
        objpath: &str,
        method: &str,
        args: &Map<String, Value>,
        timeout_ms: i32,
    ) -> Result<Value, UbusError> {
        let objid = self.lookup(objpath, timeout_ms)?;
        self.call_by_id(objid, method, args, timeout_ms)
    }

    /// Invoke a method on a known object ID.
    pub fn call_by_id(
        &mut self,
        objid: u32,
        method: &str,
        args: &Map<String, Value>,
        timeout_ms: i32,
    ) -> Result<Value, UbusError> {
        let seq = self.alloc_seq();
        let mut data_blob = BlobBuilder::new();
        data_blob.put_json_object_body(args, 0);

        let mut b = BlobBuilder::new();
        b.put_u32_attr(UBUS_ATTR_OBJID, objid);
        b.put_string_attr(UBUS_ATTR_METHOD, method);
        b.put_raw_attr(UBUS_ATTR_DATA, &data_blob.into_bytes());

        self.send_frame_async(UBUS_MSG_INVOKE, seq, objid, &b.into_bytes())?;
        let (frames, status) = self.wait_rpc_reply(seq, timeout_ms)?;
        if status != UBUS_STATUS_OK {
            return Err(UbusError::Status(status));
        }
        for frame in frames {
            if let Some(payload) = find_raw_attr(&frame.body, UBUS_ATTR_DATA) {
                return Ok(decode_blobmsg_table(payload, 0));
            }
        }
        Ok(Value::Object(Map::new()))
    }

    /// Register a published ubus server object with methods and return its assigned object ID.
    pub fn add_object(
        &mut self,
        name: &str,
        methods: &[MethodSpec],
        timeout_ms: i32,
    ) -> Result<u32, UbusError> {
        let seq = self.alloc_seq();
        let mut sig = BlobBuilder::new();
        for m in methods {
            let mut m_args = BlobBuilder::new();
            for arg in m.args {
                m_args.put_blobmsg(
                    BLOBMSG_TYPE_INT32,
                    arg.name,
                    &u32::from(arg.blob_type).to_be_bytes(),
                );
            }
            sig.put_blobmsg(BLOBMSG_TYPE_TABLE, m.name, &m_args.into_bytes());
        }

        let mut b = BlobBuilder::new();
        b.put_string_attr(UBUS_ATTR_OBJPATH, name);
        b.put_raw_attr(UBUS_ATTR_SIGNATURE, &sig.into_bytes());

        self.send_frame_async(UBUS_MSG_ADD_OBJECT, seq, 0, &b.into_bytes())?;
        let (frames, status) = self.wait_rpc_reply(seq, timeout_ms)?;
        if status != UBUS_STATUS_OK {
            return Err(UbusError::Status(status));
        }
        for frame in frames {
            if let Some(id) = find_u32_attr(&frame.body, UBUS_ATTR_OBJID) {
                return Ok(id);
            }
        }
        Err(UbusError::Protocol("ubusd did not return object ID"))
    }

    /// Register an anonymous local object (used as a subscriber or event listener) and return its ID.
    pub fn add_anonymous_object(&mut self, timeout_ms: i32) -> Result<u32, UbusError> {
        let seq = self.alloc_seq();
        self.send_frame_async(UBUS_MSG_ADD_OBJECT, seq, 0, &[])?;
        let (frames, status) = self.wait_rpc_reply(seq, timeout_ms)?;
        if status != UBUS_STATUS_OK {
            return Err(UbusError::Status(status));
        }
        for frame in frames {
            if let Some(id) = find_u32_attr(&frame.body, UBUS_ATTR_OBJID) {
                return Ok(id);
            }
        }
        Err(UbusError::Protocol("missing anonymous object objid"))
    }

    /// Subscribe a local anonymous object (`subscriber_objid`) to notifications from `target_objid`.
    pub fn subscribe(
        &mut self,
        subscriber_objid: u32,
        target_objid: u32,
        timeout_ms: i32,
    ) -> Result<(), UbusError> {
        let seq = self.alloc_seq();
        let mut b = BlobBuilder::new();
        b.put_u32_attr(UBUS_ATTR_OBJID, subscriber_objid);
        b.put_u32_attr(UBUS_ATTR_TARGET, target_objid);
        self.send_frame_async(UBUS_MSG_SUBSCRIBE, seq, 0, &b.into_bytes())?;
        let (_frames, status) = self.wait_rpc_reply(seq, timeout_ms)?;
        if status != UBUS_STATUS_OK {
            return Err(UbusError::Status(status));
        }
        Ok(())
    }

    /// Register an anonymous event listener object and subscribe to `pattern` (e.g. `"network.interface*"`).
    pub fn register_event_listener(
        &mut self,
        pattern: &str,
        timeout_ms: i32,
    ) -> Result<u32, UbusError> {
        let objid = self.add_anonymous_object(timeout_ms)?;
        let mut args = Map::new();
        args.insert("object".to_owned(), Value::Number(Number::from(objid)));
        args.insert("pattern".to_owned(), Value::String(pattern.to_owned()));
        let _ = self.call_by_id(UBUS_SYSTEM_OBJECT_EVENT, "register", &args, timeout_ms)?;
        Ok(objid)
    }

    /// Send a `UBUS_MSG_DATA` reply payload for an incoming `UBUS_MSG_INVOKE`.
    pub fn send_reply(
        &mut self,
        peer: u32,
        seq: u16,
        objid: u32,
        reply: &Map<String, Value>,
    ) -> Result<(), UbusError> {
        let mut data_blob = BlobBuilder::new();
        data_blob.put_json_object_body(reply, 0);

        let mut b = BlobBuilder::new();
        b.put_u32_attr(UBUS_ATTR_OBJID, objid);
        b.put_raw_attr(UBUS_ATTR_DATA, &data_blob.into_bytes());
        self.send_frame_async(UBUS_MSG_DATA, seq, peer, &b.into_bytes())
    }

    /// Send final `UBUS_MSG_STATUS` completing an incoming `UBUS_MSG_INVOKE`.
    pub fn send_status(
        &mut self,
        peer: u32,
        seq: u16,
        objid: u32,
        status: u32,
    ) -> Result<(), UbusError> {
        let mut b = BlobBuilder::new();
        b.put_u32_attr(UBUS_ATTR_STATUS, status);
        b.put_u32_attr(UBUS_ATTR_OBJID, objid);
        self.send_frame_async(UBUS_MSG_STATUS, seq, peer, &b.into_bytes())
    }
}

fn find_raw_attr(body: &[u8], attr_id: u8) -> Option<&[u8]> {
    for attr in BlobIter::new(body) {
        if !attr.extended && attr.id == attr_id {
            return Some(attr.payload);
        }
    }
    None
}

fn find_u32_attr(body: &[u8], attr_id: u8) -> Option<u32> {
    find_raw_attr(body, attr_id).and_then(decode_u32)
}

fn decode_invoke(frame: &UbusFrame) -> Option<UbusIncoming> {
    let objid = find_u32_attr(&frame.body, UBUS_ATTR_OBJID)?;
    let method = find_raw_attr(&frame.body, UBUS_ATTR_METHOD).and_then(decode_cstr)?;
    let data = match find_raw_attr(&frame.body, UBUS_ATTR_DATA) {
        Some(d) if d.len() <= MAX_INVOKE_DATA_LEN => decode_blobmsg_table(d, 0),
        Some(_) => Value::Null, // Oversized args rejected by method handlers as invalid argument.
        None => Value::Object(Map::new()),
    };
    let no_reply = find_raw_attr(&frame.body, UBUS_ATTR_NO_REPLY)
        .and_then(|d| d.first().copied())
        .is_some_and(|v| v != 0);
    let user = find_raw_attr(&frame.body, UBUS_ATTR_USER).and_then(decode_cstr);
    let group = find_raw_attr(&frame.body, UBUS_ATTR_GROUP).and_then(decode_cstr);

    Some(UbusIncoming::Invoke {
        seq: frame.seq,
        peer: frame.peer,
        objid,
        method,
        data,
        no_reply,
        user,
        group,
    })
}

/// Optional `rpcd` session ID loader (used only if an init helper provisions a session file
/// for calling `rpcd`-hosted objects like `ha-cluster` as non-root `ntopo`).
#[must_use]
pub fn read_rpcd_session_id(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(64).read_to_string(&mut text).ok()?;
    let id = text.trim();
    if id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Some(id.to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn blobmsg_json_roundtrip_all_types() {
        let input = serde_json::json!({
            "str": "hello-world",
            "bool_t": true,
            "bool_f": false,
            "int_small": 42,
            "int_big": 10_000_000_000i64,
            "flt": 1.25,
            "null_v": null,
            "arr": ["a", 1, true, {"nested": "ok"}],
            "obj": {"k": "v"}
        });
        let mut b = BlobBuilder::new();
        b.put_json_object_body(input.as_object().expect("obj"), 0);
        let bytes = b.into_bytes();
        let decoded = decode_blobmsg_table(&bytes, 0);
        assert_eq!(decoded, input);
    }

    #[test]
    fn truncated_blobmsg_never_panics() {
        let bad = [0x83, 0x00, 0x00, 0xff, 0x00, 0x10];
        let val = decode_blobmsg_table(&bad, 0);
        assert_eq!(val, Value::Object(Map::new()));
    }

    #[test]
    fn mock_ubusd_handshake_lookup_call_and_add_object() {
        let sock_path = std::env::temp_dir().join(format!(
            "ntopo-mock-ubus-{}-{}.sock",
            std::process::id(),
            crate::types::monotonic_millis()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind mock ubus");

        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            // 1. Send UBUS_MSG_HELLO with client id 0x1234.
            let hello = encode_frame(UBUS_MSG_HELLO, 0, 0x1234, &[]).expect("hello");
            s.write_all(&hello).expect("write hello");

            // Helper to read one client frame.
            let read_one = |stream: &mut UnixStream| -> UbusFrame {
                let mut hdr = [0u8; 12];
                stream.read_exact(&mut hdr).expect("read hdr");
                let root_len = (u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]])
                    & BLOB_ATTR_LEN_MASK) as usize;
                let mut body = vec![0u8; root_len - BLOB_HDR_LEN];
                stream.read_exact(&mut body).expect("read body");
                UbusFrame {
                    msg_type: hdr[1],
                    seq: u16::from_be_bytes([hdr[2], hdr[3]]),
                    peer: u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]),
                    body,
                }
            };

            // 2. Expect ADD_OBJECT
            let add_req = read_one(&mut s);
            assert_eq!(add_req.msg_type, UBUS_MSG_ADD_OBJECT);
            let mut b = BlobBuilder::new();
            b.put_u32_attr(UBUS_ATTR_OBJID, 999);
            let data = encode_frame(UBUS_MSG_DATA, add_req.seq, 0, &b.into_bytes()).expect("f");
            s.write_all(&data).expect("w");
            let mut st = BlobBuilder::new();
            st.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
            let status =
                encode_frame(UBUS_MSG_STATUS, add_req.seq, 0, &st.into_bytes()).expect("s");
            s.write_all(&status).expect("w");

            // 3. Expect LOOKUP
            let lk = read_one(&mut s);
            assert_eq!(lk.msg_type, UBUS_MSG_LOOKUP);
            let mut b = BlobBuilder::new();
            b.put_u32_attr(UBUS_ATTR_OBJID, 77);
            let data = encode_frame(UBUS_MSG_DATA, lk.seq, 0, &b.into_bytes()).expect("f");
            s.write_all(&data).expect("w");
            let mut st = BlobBuilder::new();
            st.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
            s.write_all(&encode_frame(UBUS_MSG_STATUS, lk.seq, 0, &st.into_bytes()).expect("s"))
                .expect("w");

            // 4. Expect INVOKE
            let inv = read_one(&mut s);
            assert_eq!(inv.msg_type, UBUS_MSG_INVOKE);
            let mut reply_payload = BlobBuilder::new();
            let reply_json = serde_json::json!({"ok": true, "count": 3});
            reply_payload.put_json_object_body(reply_json.as_object().expect("obj"), 0);
            let mut b = BlobBuilder::new();
            b.put_u32_attr(UBUS_ATTR_OBJID, 77);
            b.put_raw_attr(UBUS_ATTR_DATA, &reply_payload.into_bytes());
            s.write_all(&encode_frame(UBUS_MSG_DATA, inv.seq, 0x1234, &b.into_bytes()).expect("d"))
                .expect("w");
            let mut st = BlobBuilder::new();
            st.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
            s.write_all(
                &encode_frame(UBUS_MSG_STATUS, inv.seq, 0x1234, &st.into_bytes()).expect("s"),
            )
            .expect("w");
        });

        let methods = [MethodSpec {
            name: "status",
            args: &[],
        }];
        let mut conn = UbusConn::connect(Some(&sock_path)).expect("connect");
        assert_eq!(conn.local_id(), 0x1234);

        let objid = conn
            .add_object("network-topology", &methods, 1000)
            .expect("add_object");
        assert_eq!(objid, 999);

        let res = conn
            .call("network.interface", "dump", &Map::new(), 1000)
            .expect("call");
        assert_eq!(res["ok"], Value::Bool(true));
        assert_eq!(res["count"], Value::Number(Number::from(3)));

        server.join().expect("server thread");
        let _ = std::fs::remove_file(&sock_path);
    }
}
