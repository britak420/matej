//! Canonical bounded binary codec (big-endian, length-prefixed, no padding).
//!
//! Same shape as the codec in `mini-transport-security`, kept local so this
//! crate stays a small leaf. Every read is bounds-checked and every variable
//! length field takes an explicit maximum, so a hostile length prefix cannot
//! cause an allocation.

use crate::{AnonError, Result};

#[derive(Debug, Default)]
pub(crate) struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    pub(crate) fn u8(&mut self, v: u8) {
        self.bytes.push(v);
    }
    pub(crate) fn u16(&mut self, v: u16) {
        self.bytes.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn u32(&mut self, v: u32) {
        self.bytes.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn u64(&mut self, v: u64) {
        self.bytes.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn raw(&mut self, v: &[u8]) {
        self.bytes.extend_from_slice(v);
    }
    pub(crate) fn bytes(&mut self, v: &[u8]) -> Result<()> {
        let n = u32::try_from(v.len()).map_err(|_| AnonError::LimitExceeded)?;
        self.u32(n);
        self.raw(v);
        Ok(())
    }
    pub(crate) fn string(&mut self, v: &str) -> Result<()> {
        self.bytes(v.as_bytes())
    }
    pub(crate) fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

#[derive(Debug)]
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(n).ok_or(AnonError::Malformed)?;
        let out = self
            .bytes
            .get(self.position..end)
            .ok_or(AnonError::Truncated)?;
        self.position = end;
        Ok(out)
    }
    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| AnonError::Malformed)?;
        Ok(u16::from_be_bytes(b))
    }
    pub(crate) fn u32(&mut self) -> Result<u32> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| AnonError::Malformed)?;
        Ok(u32::from_be_bytes(b))
    }
    pub(crate) fn u64(&mut self) -> Result<u64> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| AnonError::Malformed)?;
        Ok(u64::from_be_bytes(b))
    }
    pub(crate) fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(AnonError::LimitExceeded);
        }
        self.take(n)
    }
    pub(crate) fn string(&mut self, max: usize) -> Result<&'a str> {
        core::str::from_utf8(self.bytes(max)?).map_err(|_| AnonError::Malformed)
    }
    pub(crate) fn finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}
