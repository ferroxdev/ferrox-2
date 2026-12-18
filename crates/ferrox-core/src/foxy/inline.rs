use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::ops::Deref;

#[derive(Clone)]
pub struct InlineBytes<const N: usize> {
    inline: [u8; N],
    heap: Option<Vec<u8>>,
    len: usize,
}

impl<const N: usize> InlineBytes<N> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inline: [0; N],
            heap: None,
            len: 0,
        }
    }

    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        if capacity > N {
            Self {
                inline: [0; N],
                heap: Some(Vec::with_capacity(capacity)),
                len: 0,
            }
        } else {
            Self::new()
        }
    }

    pub fn push_byte(&mut self, byte: u8) {
        self.extend_from_slice(&[byte]);
    }

    pub fn extend_from_slice(&mut self, add: &[u8]) {
        if add.is_empty() {
            return;
        }
        let new_len = self.len + add.len();
        if let Some(heap) = &mut self.heap {
            heap.extend_from_slice(add);
            self.len = new_len;
            return;
        }
        if new_len <= N {
            self.inline[self.len..new_len].copy_from_slice(add);
            self.len = new_len;
            return;
        }
        let mut heap = Vec::with_capacity(new_len);
        heap.extend_from_slice(&self.inline[..self.len]);
        heap.extend_from_slice(add);
        self.heap = Some(heap);
        self.len = new_len;
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match &self.heap {
            Some(heap) => heap.as_slice(),
            None => &self.inline[..self.len],
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn into_string_lossy(self) -> InlineString<N> {
        if std::str::from_utf8(self.as_slice()).is_ok() {
            InlineString { bytes: self }
        } else {
            InlineString::from_owned(String::from_utf8_lossy(self.as_slice()).into_owned())
        }
    }
}

impl<const N: usize> Default for InlineBytes<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for InlineBytes<N> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> AsRef<[u8]> for InlineBytes<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> Borrow<[u8]> for InlineBytes<N> {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> fmt::Debug for InlineBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_slice(), f)
    }
}

#[derive(Clone, Default)]
pub struct InlineString<const N: usize> {
    bytes: InlineBytes<N>,
}

impl<const N: usize> InlineString<N> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: InlineBytes::new(),
        }
    }

    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: InlineBytes::with_capacity(capacity),
        }
    }

    #[must_use]
    pub fn from_text(text: &str) -> Self {
        let mut out = Self::with_capacity(text.len());
        out.push_str(text);
        out
    }

    fn from_owned(text: String) -> Self {
        if text.len() <= N {
            return Self::from_text(&text);
        }
        let bytes = text.into_bytes();
        let len = bytes.len();
        Self {
            bytes: InlineBytes {
                inline: [0; N],
                heap: Some(bytes),
                len,
            },
        }
    }

    pub fn push_str(&mut self, text: &str) {
        self.bytes.extend_from_slice(text.as_bytes());
    }

    pub fn push(&mut self, ch: char) {
        let mut buf = [0u8; 4];
        self.bytes
            .extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.bytes.as_slice()).expect("inline string holds UTF-8")
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl<const N: usize> Deref for InlineString<N> {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> AsRef<str> for InlineString<N> {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> AsRef<[u8]> for InlineString<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<const N: usize> Borrow<str> for InlineString<N> {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> From<&str> for InlineString<N> {
    fn from(value: &str) -> Self {
        Self::from_text(value)
    }
}

impl<const N: usize> fmt::Debug for InlineString<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for InlineString<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<const N: usize> fmt::Write for InlineString<N> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push_str(text);
        Ok(())
    }
}

impl<const N: usize> PartialEq for InlineString<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl<const N: usize> Eq for InlineString<N> {}

impl<const N: usize> PartialEq<str> for InlineString<N> {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl<const N: usize> PartialEq<&str> for InlineString<N> {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl<const N: usize> PartialEq<String> for InlineString<N> {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl<const N: usize> Ord for InlineString<N> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl<const N: usize> PartialOrd for InlineString<N> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
