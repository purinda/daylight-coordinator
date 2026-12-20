//! Fixed-size rendezvous packets. Return traffic never exceeds the request.
//! A cookie establishes address reachability, never a peer's identity.
use crate::Clock;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::SocketAddrV4;

const MAGIC: &[u8; 4] = b"DLR1";
const PROBE: u8 = 1;
const OBSERVED: u8 = 2;
const REGISTER: u8 = 3;
const MATCHED: u8 = 4;
const WAITING: u8 = 5;
const HEADER: usize = 56;
const CLAIM_START: usize = 88;
const COOKIE_MS: u64 = 30_000;
pub const SIZE: usize = 408;
pub type Frame = [u8; SIZE];
pub type PairId = [u8; 32];
pub type SessionId = [u8; 16];

#[derive(Clone)]
pub struct Cookies(Hmac<Sha256>);

impl Cookies {
    pub fn new(key: &[u8; 32]) -> Self {
        Self(Hmac::new_from_slice(key).expect("SHA-256 supports a 32-byte key"))
    }

    // The issue time uses the server's monotonic clock. The key is random
    // per process. A refresh or restart cannot bring back expired cookies.
    fn mac(&self, raw: &Frame, address: &[u8; 6], issued: &[u8]) -> Hmac<Sha256> {
        let mut mac = self.0.clone();
        mac.update(b"DLR1 cookie");
        mac.update(address);
        mac.update(&raw[5..6]);
        mac.update(&raw[24..HEADER]);
        mac.update(issued);
        mac
    }

    pub fn parse<'a>(
        &self,
        bytes: &'a [u8],
        sender: SocketAddrV4,
        clock: Clock,
    ) -> Option<Request<'a>> {
        let raw: &Frame = bytes.try_into().ok()?;
        if raw[..4] != *MAGIC
            || !matches!(raw[5], 1 | 2)
            || raw[6..8] != [0; 2]
            || raw[8..24] == [0; 16]
            || raw[24..HEADER] == [0; 32]
            || matches!(sender.ip().octets()[0], 0 | 224..)
            || sender.port() == 0
        {
            return None;
        }
        let mut address = [0; 6];
        address[..4].copy_from_slice(&sender.ip().octets());
        address[4..].copy_from_slice(&sender.port().to_be_bytes());
        let mut response = [0; SIZE];
        response[..HEADER].copy_from_slice(&raw[..HEADER]);
        let claim = match raw[4] {
            PROBE if raw[HEADER..].iter().all(|&byte| byte == 0) => {
                response[4] = OBSERVED;
                let issued = clock.ms.to_be_bytes();
                let tag = self.mac(raw, &address, &issued).finalize().into_bytes();
                response[56..64].copy_from_slice(&issued);
                response[64..CLAIM_START].copy_from_slice(&tag[..24]);
                response[CLAIM_START..CLAIM_START + 6].copy_from_slice(&address);
                None
            }
            REGISTER => {
                let issued = &raw[56..64];
                let elapsed = clock
                    .ms
                    .checked_sub(u64::from_be_bytes(issued.try_into().ok()?))?;
                if elapsed >= COOKIE_MS {
                    return None;
                }
                self.mac(raw, &address, issued)
                    .verify_truncated_left(&raw[64..CLAIM_START])
                    .ok()?;
                let claim = Claim(raw[CLAIM_START..].try_into().ok()?);
                if claim.0[..6] != address
                    || claim.0[6..8] != [0; 2]
                    || !claim.fresh(clock.unix)
                    || claim.session() == [0; 16]
                    || claim.0[32..64] == [0; 32]
                    || claim.0[64..].iter().all(|&byte| byte == 0)
                {
                    return None;
                }
                response[4] = WAITING;
                Some(claim)
            }
            _ => return None,
        };
        Some(Request {
            raw,
            response,
            claim,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Claim([u8; SIZE - CLAIM_START]);

impl Claim {
    pub fn issued(&self) -> u64 {
        u64::from_be_bytes(self.0[8..16].try_into().unwrap())
    }

    pub fn fresh(&self, unix: u64) -> bool {
        self.issued().abs_diff(unix) <= 30
    }

    pub fn session(&self) -> SessionId {
        self.0[16..32].try_into().unwrap()
    }
}

pub struct Request<'a> {
    raw: &'a Frame,
    response: Frame,
    pub claim: Option<Claim>,
}

impl Request<'_> {
    pub fn role(&self) -> usize {
        (self.raw[5] - 1).into()
    }

    pub fn pair(&self) -> PairId {
        self.raw[24..HEADER].try_into().unwrap()
    }

    pub fn answer(mut self, peer: Option<Claim>) -> Frame {
        if let Some(peer) = peer {
            self.response[4] = MATCHED;
            self.response[CLAIM_START..].copy_from_slice(&peer.0);
        }
        self.response
    }
}
