use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::mem::MaybeUninit;
use std::ops::Deref;

use smallvec::SmallVec;

pub struct InlineBytes<const N: usize> {
    bytes: SmallVec<[u8; N]>,
}

impl<const N: usize> Clone for InlineBytes<N> {
    #[inline]
    fn clone(&self) -> Self {
        Self::from_slice(self.as_slice())
    }
}

impl<const N: usize> InlineBytes<N> {
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: SmallVec::new(),
        }
    }

    #[inline]
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: SmallVec::with_capacity(capacity),
        }
    }

    #[inline]
    pub fn push_byte(&mut self, byte: u8) {
        if !self.bytes.spilled() && self.bytes.len() < N {
            let len = self.bytes.len();
            // SAFETY: the inline buffer has room at `len`.
            unsafe {
                *self.bytes.as_mut_ptr().add(len) = byte;
                self.bytes.set_len(len + 1);
            }
            return;
        }
        self.bytes.push(byte);
    }

    #[inline]
    pub fn push_char(&mut self, ch: char) {
        if ch.is_ascii() {
            self.bytes.push(ch as u8);
        } else {
            let mut buf = [0u8; 4];
            self.bytes
                .extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }

    #[inline]
    pub fn extend_from_slice(&mut self, add: &[u8]) {
        let len = self.bytes.len();
        let end = len + add.len();
        if !self.bytes.spilled() && end <= N {
            // SAFETY: the inline buffer has room for the appended bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    add.as_ptr(),
                    self.bytes.as_mut_ptr().add(len),
                    add.len(),
                );
                self.bytes.set_len(end);
            }
            return;
        }
        self.bytes.extend_from_slice(add);
    }

    #[inline]
    pub(crate) fn from_slice(bytes: &[u8]) -> Self {
        Self {
            bytes: SmallVec::from_slice(bytes),
        }
    }

    /// # Safety
    /// Bytes in `0..len` must be initialised.
    #[inline]
    pub(crate) unsafe fn from_inline_buf_unchecked(data: MaybeUninit<[u8; N]>, len: usize) -> Self {
        debug_assert!(len <= N);
        // SAFETY: the caller guarantees bytes 0..len are initialised.
        let bytes = unsafe { SmallVec::from_buf_and_len_unchecked(data, len) };
        Self { bytes }
    }

    #[inline]
    pub(crate) fn from_inline_array(data: [u8; N], len: usize) -> Self {
        Self {
            bytes: SmallVec::from_buf_and_len(data, len),
        }
    }

    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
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
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: InlineBytes::new(),
        }
    }

    #[inline]
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: InlineBytes::with_capacity(capacity),
        }
    }

    #[must_use]
    pub fn from_text(text: &str) -> Self {
        if text.len() <= N {
            return Self {
                bytes: InlineBytes::from_slice(text.as_bytes()),
            };
        }
        Self::from_owned(text.to_owned())
    }

    #[inline]
    pub(crate) fn from_inline_array(data: [u8; N], len: usize) -> Self {
        let bytes = InlineBytes::from_inline_array(data, len);
        debug_assert!(
            std::str::from_utf8(bytes.as_slice()).is_ok(),
            "inline string holds UTF-8"
        );
        Self { bytes }
    }

    #[inline]
    pub(crate) fn from_owned(text: String) -> Self {
        if text.len() <= N {
            return Self::from_text(&text);
        }
        Self {
            bytes: InlineBytes {
                bytes: SmallVec::from_vec(text.into_bytes()),
            },
        }
    }

    #[inline]
    pub fn push_str(&mut self, text: &str) {
        self.bytes.extend_from_slice(text.as_bytes());
    }

    #[inline]
    pub fn push(&mut self, ch: char) {
        self.bytes.push_char(ch);
    }

    #[inline]
    pub fn push_byte(&mut self, byte: u8) {
        if byte.is_ascii() {
            self.bytes.push_byte(byte);
        } else {
            self.bytes.push_char(char::from(byte));
        }
    }

    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        // SAFETY: every constructor and mutator keeps the bytes valid UTF-8.
        unsafe { std::str::from_utf8_unchecked(self.bytes.as_slice()) }
    }

    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[inline]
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
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> Eq for InlineString<N> {}

impl<const N: usize> Hash for InlineString<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl<const N: usize> PartialEq<str> for InlineString<N> {
    fn eq(&self, other: &str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> PartialEq<&str> for InlineString<N> {
    fn eq(&self, other: &&str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> PartialEq<String> for InlineString<N> {
    fn eq(&self, other: &String) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> Ord for InlineString<N> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl<const N: usize> PartialOrd for InlineString<N> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(crate) struct InlineWriter<const N: usize> {
    data: MaybeUninit<[u8; N]>,
    len: usize,
}

impl<const N: usize> InlineWriter<N> {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            data: MaybeUninit::uninit(),
            len: 0,
        }
    }

    #[inline]
    fn write_byte(&mut self, byte: u8) {
        // SAFETY: callers proved len < N, so the slot lies inside the array.
        unsafe { *self.data.as_mut_ptr().cast::<u8>().add(self.len) = byte };
        self.len += 1;
    }

    #[inline]
    pub(crate) fn push_byte(&mut self, byte: u8) {
        assert!(self.len < N);
        self.write_byte(byte);
    }

    #[inline]
    pub(crate) fn try_push_str(&mut self, text: &str) -> bool {
        self.try_extend_from_slice(text.as_bytes())
    }

    #[inline]
    pub(crate) fn try_push_char(&mut self, ch: char) -> bool {
        if ch.is_ascii() {
            return self.try_push_byte(ch as u8);
        }
        let mut buf = [0u8; 4];
        self.try_extend_from_slice(ch.encode_utf8(&mut buf).as_bytes())
    }

    #[inline]
    pub(crate) fn try_extend_from_slice(&mut self, add: &[u8]) -> bool {
        let Some(end) = self.len.checked_add(add.len()) else {
            return false;
        };
        if end > N {
            return false;
        }
        self.extend_from_slice(add);
        true
    }

    #[inline]
    pub(crate) fn try_push_byte(&mut self, byte: u8) -> bool {
        if self.len == N {
            return false;
        }
        self.write_byte(byte);
        true
    }

    #[inline]
    pub(crate) fn push_char(&mut self, ch: char) {
        if ch.is_ascii() {
            self.push_byte(ch as u8);
        } else {
            let mut buf = [0u8; 4];
            self.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }

    #[inline]
    pub(crate) fn push_ascii_case(&mut self, text: &str, upper: bool) {
        let add = text.as_bytes();
        let end = self.len + add.len();
        assert!(end <= N);
        // SAFETY: assert proved the slice fits inside the uninitialised window, and the transform keeps UTF-8 valid.
        unsafe {
            let dst = std::slice::from_raw_parts_mut(
                self.data.as_mut_ptr().cast::<u8>().add(self.len),
                add.len(),
            );
            for (slot, &byte) in dst.iter_mut().zip(add) {
                *slot = if upper {
                    byte.to_ascii_uppercase()
                } else {
                    byte.to_ascii_lowercase()
                };
            }
        }
        self.len = end;
    }

    #[inline]
    pub(crate) fn push_str(&mut self, text: &str) {
        self.extend_from_slice(text.as_bytes());
    }

    #[inline]
    pub(crate) fn extend_from_slice(&mut self, add: &[u8]) {
        let end = self.len + add.len();
        assert!(end <= N);
        // SAFETY: assert proved the destination fits and add initialises every written byte.
        unsafe {
            std::ptr::copy_nonoverlapping(
                add.as_ptr(),
                self.data.as_mut_ptr().cast::<u8>().add(self.len),
                add.len(),
            );
        }
        self.len = end;
    }

    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        // SAFETY: bytes 0..len were initialised as they were written.
        unsafe { std::slice::from_raw_parts(self.data.as_ptr().cast::<u8>(), self.len) }
    }

    #[inline]
    pub(crate) fn finish(self) -> InlineBytes<N> {
        // SAFETY: len is within N and every byte before it was written.
        unsafe { InlineBytes::from_inline_buf_unchecked(self.data, self.len) }
    }
}
