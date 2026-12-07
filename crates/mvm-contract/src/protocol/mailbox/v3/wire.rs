//! Bounded reader and writer for the V3 byte rules: unsigned big-endian
//! integers, length-prefixed variable fields, zero-or-one presence bytes and
//! counted lists. Every length is checked against its bound before anything is
//! allocated or read.

use alloc::vec::Vec;
use core::fmt;

/// Why bytes were refused. Each variant is one refusal rule of the format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// The input ended before the field did.
    Truncated,
    /// Bytes remain after the last field.
    TrailingBytes,
    /// A length exceeds its bound.
    TooLong,
    /// A presence or flag byte was neither 0 nor 1.
    BadPresence,
    /// A list count is outside its bounds.
    BadCount,
    /// A list is not strictly ascending.
    Unordered,
    /// A version, type, suite, algorithm, enum value or length is not allowed.
    UnknownValue,
    /// A reserved bit is set.
    ReservedBits,
    /// The record does not start with the V3 magic.
    BadMagic,
    /// A field required by another field is absent.
    Missing,
    /// A field is present where another field forbids it.
    Unexpected,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "input ended inside a field",
            Self::TrailingBytes => "bytes remain after the record",
            Self::TooLong => "a length exceeds its bound",
            Self::BadPresence => "a presence byte is not 0 or 1",
            Self::BadCount => "a list count is out of bounds",
            Self::Unordered => "a list is not strictly ascending",
            Self::UnknownValue => "a value is not defined",
            Self::ReservedBits => "a reserved bit is set",
            Self::BadMagic => "the magic is not MVM3",
            Self::Missing => "a required field is absent",
            Self::Unexpected => "a field is present that must be absent",
        })
    }
}

impl core::error::Error for WireError {}

/// Reads fields from a byte slice, never past its end.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Start reading `bytes`.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// Bytes not yet read.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if n > self.rest.len() {
            return Err(WireError::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    /// One byte.
    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.array::<1>()?[0])
    }

    /// A flag byte: 0 or 1.
    pub fn flag(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::UnknownValue),
        }
    }

    /// Two bytes, big-endian.
    pub fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Four bytes, big-endian.
    pub fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Eight bytes, big-endian.
    pub fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Exactly `N` bytes.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// A field with a 2-byte length, at most `max` bytes.
    pub fn var16(&mut self, max: usize) -> Result<&'a [u8], WireError> {
        let len = usize::from(self.u16()?);
        if len > max {
            return Err(WireError::TooLong);
        }
        self.take(len)
    }

    /// A field with a 4-byte length, at most `max` bytes.
    pub fn var32(&mut self, max: usize) -> Result<&'a [u8], WireError> {
        let len = self.u32()?;
        match usize::try_from(len) {
            Ok(len) if len <= max => self.take(len),
            _ => Err(WireError::TooLong),
        }
    }

    /// An optional field: a byte 0 or 1, then the field only when 1.
    pub fn option<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, WireError>,
    ) -> Result<Option<T>, WireError> {
        match self.u8()? {
            0 => Ok(None),
            1 => f(self).map(Some),
            _ => Err(WireError::BadPresence),
        }
    }

    /// A list with a 1-byte count between `min` and `max`.
    pub fn list8<T>(
        &mut self,
        min: usize,
        max: usize,
        f: impl FnMut(&mut Self) -> Result<T, WireError>,
    ) -> Result<Vec<T>, WireError> {
        let count = usize::from(self.u8()?);
        self.list(count, min, max, f)
    }

    /// A list with a 2-byte count between `min` and `max`.
    pub fn list16<T>(
        &mut self,
        min: usize,
        max: usize,
        f: impl FnMut(&mut Self) -> Result<T, WireError>,
    ) -> Result<Vec<T>, WireError> {
        let count = usize::from(self.u16()?);
        self.list(count, min, max, f)
    }

    fn list<T>(
        &mut self,
        count: usize,
        min: usize,
        max: usize,
        mut f: impl FnMut(&mut Self) -> Result<T, WireError>,
    ) -> Result<Vec<T>, WireError> {
        if count < min || count > max {
            return Err(WireError::BadCount);
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(f(self)?);
        }
        Ok(out)
    }

    /// Consume `n` bytes and say whether all are zero.
    pub fn array_pad_is_zero(&mut self, n: usize) -> Result<bool, WireError> {
        Ok(self.take(n)?.iter().all(|b| *b == 0))
    }

    /// Refuse any byte left over.
    pub fn finish(self) -> Result<(), WireError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

/// Builds the bytes of a record, refusing what the reader would refuse.
#[derive(Default)]
pub struct Writer {
    out: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// One byte.
    pub fn u8(&mut self, v: u8) {
        self.out.push(v);
    }

    /// A flag byte: 0 or 1.
    pub fn flag(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    /// Two bytes, big-endian.
    pub fn u16(&mut self, v: u16) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }

    /// Four bytes, big-endian.
    pub fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }

    /// Eight bytes, big-endian.
    pub fn u64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }

    /// Raw bytes, no length.
    pub fn bytes(&mut self, v: &[u8]) {
        self.out.extend_from_slice(v);
    }

    /// A field with a 2-byte length, at most `max` bytes.
    pub fn var16(&mut self, v: &[u8], max: usize) -> Result<(), WireError> {
        let len = u16::try_from(v.len()).map_err(|_| WireError::TooLong)?;
        if v.len() > max {
            return Err(WireError::TooLong);
        }
        self.u16(len);
        self.bytes(v);
        Ok(())
    }

    /// A field with a 4-byte length, at most `max` bytes.
    pub fn var32(&mut self, v: &[u8], max: usize) -> Result<(), WireError> {
        let len = u32::try_from(v.len()).map_err(|_| WireError::TooLong)?;
        if v.len() > max {
            return Err(WireError::TooLong);
        }
        self.u32(len);
        self.bytes(v);
        Ok(())
    }

    /// An optional field: 0, or 1 and the field.
    pub fn option<T>(
        &mut self,
        v: Option<&T>,
        f: impl FnOnce(&mut Self, &T) -> Result<(), WireError>,
    ) -> Result<(), WireError> {
        match v {
            None => self.u8(0),
            Some(t) => {
                self.u8(1);
                f(self, t)?;
            }
        }
        Ok(())
    }

    /// A list with a 1-byte count between `min` and `max`.
    pub fn list8<T>(
        &mut self,
        items: &[T],
        min: usize,
        max: usize,
        f: impl FnMut(&mut Self, &T) -> Result<(), WireError>,
    ) -> Result<(), WireError> {
        let count = u8::try_from(items.len()).map_err(|_| WireError::BadCount)?;
        self.list(items, min, max, f, |w| w.u8(count))
    }

    /// A list with a 2-byte count between `min` and `max`.
    pub fn list16<T>(
        &mut self,
        items: &[T],
        min: usize,
        max: usize,
        f: impl FnMut(&mut Self, &T) -> Result<(), WireError>,
    ) -> Result<(), WireError> {
        let count = u16::try_from(items.len()).map_err(|_| WireError::BadCount)?;
        self.list(items, min, max, f, |w| w.u16(count))
    }

    fn list<T>(
        &mut self,
        items: &[T],
        min: usize,
        max: usize,
        mut f: impl FnMut(&mut Self, &T) -> Result<(), WireError>,
        count: impl FnOnce(&mut Self),
    ) -> Result<(), WireError> {
        if items.len() < min || items.len() > max {
            return Err(WireError::BadCount);
        }
        count(self);
        items.iter().try_for_each(|item| f(self, item))
    }

    /// The bytes written so far.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }
}

/// Refuse a sequence that is not strictly ascending, so a list has one order
/// and no duplicates.
pub fn strictly_ascending<K: Ord>(mut items: impl Iterator<Item = K>) -> Result<(), WireError> {
    let Some(mut prev) = items.next() else {
        return Ok(());
    };
    for next in items {
        if next <= prev {
            return Err(WireError::Unordered);
        }
        prev = next;
    }
    Ok(())
}
