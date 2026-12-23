//! Leaf-key pinning, authoritative for the leaf it names: a pin is base64 of SHA-256 over the leaf's `SubjectPublicKeyInfo`, with an optional `sha256/` prefix, so a chain this device cannot build still verifies against that key; an empty set pins and refuses nothing.

use crate::b64;
use crate::foxy::inline::InlineString;
use sha2::{Digest, Sha256};

/// The DER of the leaf's `SubjectPublicKeyInfo`, or `None` when the certificate is not the X.509 structure this walk expects.
#[must_use]
pub fn leaf_spki(leaf_der: &[u8]) -> Option<&[u8]> {
    let (tag, tbs, _) = element(leaf_der, 0)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, tbs, _) = element(leaf_der, tbs)?;
    if tag != SEQUENCE {
        return None;
    }
    let mut at = tbs;
    let (tag, _, after) = element(leaf_der, at)?;
    at = after;
    if tag == CONTEXT_0 {
        let (tag, _, after) = element(leaf_der, at)?;
        at = after;
        if tag != INTEGER {
            return None;
        }
    }
    for want in [SEQUENCE; 4] {
        let (tag, _, after) = element(leaf_der, at)?;
        if tag != want {
            return None;
        }
        at = after;
    }
    let start = at;
    let (tag, _, end) = element(leaf_der, at)?;
    if tag != SEQUENCE {
        return None;
    }
    Some(&leaf_der[start..end])
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const CONTEXT_0: u8 = 0xA0;

/// Returns the tag, the offset of the first content byte and the offset past this element, refusing any length that does not fit the buffer.
fn element(der: &[u8], at: usize) -> Option<(u8, usize, usize)> {
    let tag = *der.get(at)?;
    let first = *der.get(at + 1)?;
    let (len, body) = if first < 0x80 {
        (usize::from(first), at + 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 8 {
            return None;
        }
        let mut len = 0usize;
        for index in 0..count {
            len = len
                .checked_mul(256)?
                .checked_add(usize::from(*der.get(at + 2 + index)?))?;
        }
        (len, at + 2 + count)
    };
    let end = body.checked_add(len)?;
    if end > der.len() {
        return None;
    }
    Some((tag, body, end))
}

#[must_use]
pub fn digest(leaf_der: &[u8]) -> Option<[u8; 32]> {
    let spki = leaf_spki(leaf_der)?;
    Some(Sha256::digest(spki).into())
}

#[must_use]
pub fn spki_pin(leaf_der: &[u8]) -> Option<InlineString<51>> {
    let digest = digest(leaf_der)?;
    let mut pin = [0u8; 51];
    pin[..7].copy_from_slice(b"sha256/");
    let length = b64::encode_into(&digest, &mut pin[7..]).ok()?;
    Some(InlineString::from_inline_array(pin, 7 + length))
}

/// The leaf keys a lane accepts, behind one allocation: a config names them and never changes them, and a dial copies this set per flow, so a copy that shared the bytes costs a reference count rather than a buffer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pins {
    entries: std::sync::Arc<[[u8; 32]]>,
}

fn decode_pin(raw: &str) -> Option<[u8; 32]> {
    let bytes = raw.as_bytes();
    let canonical = if bytes.len() == 44 && bytes[43] == b'=' {
        Some(&bytes[..43])
    } else if bytes.len() == 43 {
        Some(bytes)
    } else {
        None
    };
    if let Some(text) = canonical {
        let mut out = [std::mem::MaybeUninit::<u8>::uninit(); 64];
        if let Some(decoded) = b64::decode_canonical_into(text, &mut out)
            && let Ok(entry) = <[u8; 32]>::try_from(decoded)
        {
            return Some(entry);
        }
    }
    let bytes = b64::decode(bytes)?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

impl Pins {
    #[must_use]
    pub fn parse<I>(pins: I) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let mut entries = Vec::new();
        for pin in pins {
            let pin = pin.as_ref();
            let raw = pin.strip_prefix("sha256/").unwrap_or(pin);
            if let Some(entry) = decode_pin(raw) {
                entries.push(entry);
            }
        }
        Self {
            entries: std::sync::Arc::from(entries),
        }
    }

    /// Parse a configured set, refusing any entry that is not base64 over exactly 32 bytes: a mistyped pin must fail the dial, not silently unpin it.
    #[must_use]
    pub fn parse_checked<I>(pins: I) -> Option<Self>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let mut entries = Vec::new();
        for pin in pins {
            let pin = pin.as_ref();
            let raw = pin.strip_prefix("sha256/").unwrap_or(pin);
            entries.push(decode_pin(raw)?);
        }
        Some(Self {
            entries: std::sync::Arc::from(entries),
        })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn holds(&self, leaf_der: &[u8]) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        digest(leaf_der).is_some_and(|digest| self.entries.contains(&digest))
    }
}

#[cfg(test)]
pub(crate) mod build {
    pub(crate) fn length(len: usize) -> Vec<u8> {
        if len < 0x80 {
            return vec![len as u8];
        }
        let bytes = len.to_be_bytes();
        let start = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        let mut out = vec![0x80 | (bytes.len() - start) as u8];
        out.extend_from_slice(&bytes[start..]);
        out
    }

    pub(crate) fn element(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&length(body.len()));
        out.extend_from_slice(body);
        out
    }

    pub(crate) fn filler(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| (index as u8).wrapping_mul(37) ^ 0x5a)
            .collect()
    }

    /// A tbsCertificate with an optional version and five parts before the key, whose issuer width decides whether a long-form length is needed on the way in.
    pub(crate) fn certificate(issuer_width: usize) -> (Vec<u8>, Vec<u8>) {
        let spki = element(0x30, &filler(29));
        let mut body = element(0xA0, &element(0x02, &[2]));
        body.extend_from_slice(&element(0x02, &[5]));
        for width in [7, issuer_width, 9, 13] {
            body.extend_from_slice(&element(0x30, &filler(width)));
        }
        body.extend_from_slice(&spki);
        let tbs = element(0x30, &body);
        let mut cert = tbs.clone();
        cert.extend_from_slice(&element(0x30, &filler(7)));
        cert.extend_from_slice(&element(0x03, &filler(17)));
        (element(0x30, &cert), spki)
    }
}

#[cfg(test)]
mod tests {
    use super::build::certificate;
    use super::*;

    #[test]
    fn the_walk_finds_the_key_in_a_short_and_a_long_certificate() {
        for width in [11, 200] {
            let (leaf, spki) = certificate(width);
            assert_eq!(leaf_spki(&leaf), Some(spki.as_slice()), "issuer {width}");
        }
    }

    #[test]
    fn the_walk_ignores_what_follows_the_key() {
        let (leaf, spki) = certificate(11);
        let mut longer = leaf.clone();
        longer.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(leaf_spki(&leaf), Some(spki.as_slice()));
        assert_eq!(leaf_spki(&longer), Some(spki.as_slice()));
    }

    #[test]
    fn an_unparseable_certificate_yields_no_key_and_no_pin() {
        let (leaf, _) = certificate(11);
        for cut in 1..leaf.len() {
            assert!(digest(&leaf[..cut]).is_none(), "cut {cut} yielded a pin");
        }
        assert!(digest(&leaf).is_some());
    }

    #[test]
    fn two_certificates_with_one_key_pin_the_same_and_a_third_does_not() {
        let (a, _) = certificate(11);
        let (b, _) = certificate(200);
        let (mut c, spki) = certificate(11);
        let inside = c
            .windows(spki.len())
            .position(|window| window == spki.as_slice())
            .expect("the key is in the certificate");
        c[inside] ^= 0x01;
        assert_eq!(spki_pin(a.as_ref()), spki_pin(b.as_ref()));
        assert_ne!(spki_pin(a.as_ref()), spki_pin(c.as_ref()));
    }

    #[test]
    fn a_mistyped_pin_refuses_the_set_instead_of_unpinning() {
        let (leaf, _) = certificate(11);
        let good = spki_pin(&leaf).expect("pin");
        assert!(Pins::parse_checked([good.as_str(), ""]).is_none());
        assert!(Pins::parse_checked([good]).is_some());
        assert!(
            Pins::parse_checked(std::iter::empty::<String>()).is_some_and(|pins| pins.is_empty())
        );
    }

    #[test]
    fn an_unparseable_leaf_matches_no_pin() {
        let zero = Pins::parse([format!("sha256/{}", crate::b64::encode(&[0u8; 32]))]);
        assert_eq!(zero.len(), 1);
        assert!(
            !zero.holds(&[]),
            "a leaf that yields no key is no match, not the all-zero digest"
        );
        assert!(
            Pins::parse(std::iter::empty::<String>()).holds(&[]),
            "an empty set still pins and refuses nothing"
        );
    }

    #[test]
    fn a_plain_psiphon_pin_parses_beside_the_prefixed_form() {
        let (leaf, _) = certificate(11);
        let prefixed = spki_pin(&leaf).expect("pin");
        let plain = prefixed.trim_start_matches("sha256/").to_owned();
        let pins = Pins::parse([prefixed.as_str(), plain.as_str()]);
        assert_eq!(pins.len(), 2);
        assert!(pins.holds(&leaf));
    }
}
