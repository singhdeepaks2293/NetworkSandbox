//! Minimal WebSocket (RFC 6455) framing: server side only.
//! Client frames arrive masked; server frames are sent unmasked.
//! Fragmented messages are reassembled; ping/close are surfaced
//! to the caller as control events.

use std::io::{self, Read, Write};

pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// Complete (reassembled) text/binary message payload.
    Message(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
}

/// Read one complete message/control event. Returns Ok(None) on EOF.
pub fn read_event<R: Read>(reader: &mut R) -> io::Result<Option<Event>> {
    let mut assembled: Vec<u8> = Vec::new();
    loop {
        let mut head = [0u8; 2];
        match reader.read_exact(&mut head) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let fin = head[0] & 0x80 != 0;
        let opcode = head[0] & 0x0F;
        let masked = head[1] & 0x80 != 0;
        let mut len = (head[1] & 0x7F) as u64;
        if len == 126 {
            let mut b = [0u8; 2];
            reader.read_exact(&mut b)?;
            len = u16::from_be_bytes(b) as u64;
        } else if len == 127 {
            let mut b = [0u8; 8];
            reader.read_exact(&mut b)?;
            len = u64::from_be_bytes(b);
        }
        if len > 16 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket frame too large",
            ));
        }
        let mut mask = [0u8; 4];
        if masked {
            reader.read_exact(&mut mask)?;
        }
        let mut payload = vec![0u8; len as usize];
        reader.read_exact(&mut payload)?;
        if masked {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i % 4];
            }
        }
        match opcode {
            OP_PING => return Ok(Some(Event::Ping(payload))),
            OP_PONG => return Ok(Some(Event::Pong)),
            OP_CLOSE => return Ok(Some(Event::Close)),
            OP_TEXT | OP_BINARY | 0x0 => {
                assembled.extend_from_slice(&payload);
                if fin {
                    return Ok(Some(Event::Message(assembled)));
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown websocket opcode",
                ))
            }
        }
    }
}

/// Encode one server frame (FIN set, unmasked).
pub fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | opcode);
    let len = payload.len();
    if len < 126 {
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

pub fn write_frame<W: Write>(writer: &mut W, opcode: u8, payload: &[u8]) -> io::Result<()> {
    writer.write_all(&encode_frame(opcode, payload))?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Build a masked client frame the way a browser would.
    fn client_frame(opcode: u8, payload: &[u8], fin: bool) -> Vec<u8> {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut out = vec![(if fin { 0x80 } else { 0 }) | opcode];
        let len = payload.len();
        if len < 126 {
            out.push(0x80 | len as u8);
        } else if len <= u16::MAX as usize {
            out.push(0x80 | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        out
    }

    #[test]
    fn decode_masked_text_rfc6455_example() {
        // RFC 6455 §5.7: masked "Hello".
        let bytes = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        let ev = read_event(&mut Cursor::new(bytes.to_vec())).unwrap();
        assert_eq!(ev, Some(Event::Message(b"Hello".to_vec())));
    }

    #[test]
    fn encode_server_frame_rfc6455_example() {
        // RFC 6455 §5.7: unmasked "Hello".
        assert_eq!(
            encode_frame(OP_TEXT, b"Hello"),
            [0x81, 0x05, b'H', b'e', b'l', b'l', b'o']
        );
    }

    #[test]
    fn extended_lengths_and_fragmentation() {
        for size in [0usize, 125, 126, 1000, 70000] {
            let payload = vec![b'x'; size];
            let wire = client_frame(OP_BINARY, &payload, true);
            let ev = read_event(&mut Cursor::new(wire)).unwrap();
            assert_eq!(ev, Some(Event::Message(payload)));
        }
        // Fragmented message: text FIN=0 + continuation FIN=1.
        let mut wire = client_frame(OP_TEXT, b"show ", false);
        wire.extend(client_frame(0x0, b"version\n", true));
        let ev = read_event(&mut Cursor::new(wire)).unwrap();
        assert_eq!(ev, Some(Event::Message(b"show version\n".to_vec())));
    }

    #[test]
    fn control_frames_and_eof() {
        let wire = client_frame(OP_PING, b"hb", true);
        assert_eq!(
            read_event(&mut Cursor::new(wire)).unwrap(),
            Some(Event::Ping(b"hb".to_vec()))
        );
        assert_eq!(read_event(&mut Cursor::new(Vec::new())).unwrap(), None);
    }
}
