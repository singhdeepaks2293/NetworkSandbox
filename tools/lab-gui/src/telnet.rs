//! Telnet (RFC 854) IAC filtering for console streams.
//!
//! Node consoles may speak telnet option negotiation. The browser
//! terminal must never see IAC bytes; we answer minimally:
//! `DO x` -> `WONT x`, `WILL x` -> `DONT x`, subnegotiation
//! (`SB ... SE`) is swallowed, `IAC IAC` is a literal 0xFF.
//! Stateful across chunk boundaries.

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

#[derive(PartialEq, Clone, Copy)]
enum State {
    Data,
    Iac,
    /// Saw IAC + WILL/WONT/DO/DONT, waiting for the option byte.
    Option(u8),
    SubNeg,
    SubNegIac,
}

pub struct TelnetFilter {
    state: State,
}

impl Default for TelnetFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl TelnetFilter {
    pub fn new() -> Self {
        TelnetFilter { state: State::Data }
    }

    /// Feed raw console bytes; returns (clean data for the browser,
    /// negotiation replies to write back to the console).
    pub fn process(&mut self, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut data = Vec::with_capacity(input.len());
        let mut replies = Vec::new();
        for &b in input {
            match self.state {
                State::Data => {
                    if b == IAC {
                        self.state = State::Iac;
                    } else {
                        data.push(b);
                    }
                }
                State::Iac => match b {
                    IAC => {
                        data.push(IAC);
                        self.state = State::Data;
                    }
                    WILL | WONT | DO | DONT => self.state = State::Option(b),
                    SB => self.state = State::SubNeg,
                    _ => self.state = State::Data, // NOP, GA, stray SE...
                },
                State::Option(cmd) => {
                    match cmd {
                        DO => replies.extend_from_slice(&[IAC, WONT, b]),
                        WILL => replies.extend_from_slice(&[IAC, DONT, b]),
                        _ => {}
                    }
                    self.state = State::Data;
                }
                State::SubNeg => {
                    if b == IAC {
                        self.state = State::SubNegIac;
                    }
                }
                State::SubNegIac => {
                    self.state = if b == SE { State::Data } else { State::SubNeg };
                }
            }
        }
        (data, replies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_negotiation_and_replies() {
        let mut f = TelnetFilter::new();
        // IAC WILL ECHO, "hi", IAC DO SGA, "!", IAC SB ... IAC SE, "x"
        let input = [
            IAC, WILL, 1, b'h', b'i', IAC, DO, 3, b'!', IAC, SB, 24, 0, b'x', IAC, SE, b'y',
        ];
        let (data, replies) = f.process(&input);
        assert_eq!(data, b"hi!y");
        assert_eq!(replies, [IAC, DONT, 1, IAC, WONT, 3]);
    }

    #[test]
    fn escaped_iac_and_split_chunks() {
        let mut f = TelnetFilter::new();
        let (d1, _) = f.process(&[b'a', IAC]);
        assert_eq!(d1, b"a");
        let (d2, r2) = f.process(&[IAC, b'b', IAC, DO]);
        assert_eq!(d2, [IAC, b'b']);
        assert!(r2.is_empty());
        let (d3, r3) = f.process(&[31]); // NAWS option byte in next chunk
        assert!(d3.is_empty());
        assert_eq!(r3, [IAC, WONT, 31]);
    }

    #[test]
    fn plain_text_untouched() {
        let mut f = TelnetFilter::new();
        let (data, replies) = f.process(b"switch1#show version\r\n");
        assert_eq!(data, b"switch1#show version\r\n");
        assert!(replies.is_empty());
    }
}
