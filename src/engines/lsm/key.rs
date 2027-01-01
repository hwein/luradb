//! MVCC Key structures for LSM-Tree
//!
//! This module implements the internal key representation for MVCC support.
//! Physical keys in the LSM are composed of: escaped user key, terminator,
//! inverted timestamp.

use std::borrow::Cow;
use std::cmp::Ordering;

/// Ends the user key in an encoded key. Every 0xFF before it is doubled, so
/// it sorts between 0xFE and 0xFF and is found in no other place.
const TERMINATOR: [u8; 2] = [0xFF, 0x00];

/// A timestamp used for MVCC.
/// Internally stored as u64, but inverted for sorting (newest first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Creates a new timestamp from a raw u64 value.
    pub fn new(ts: u64) -> Self {
        Self(ts)
    }

    /// Returns the raw timestamp value.
    pub fn as_u64(&self) -> u64 {
        self.0
    }

    /// Returns the inverted timestamp for storage (newest first in sort order).
    pub fn inverted(&self) -> u64 {
        u64::MAX - self.0
    }

    /// Creates a timestamp from an inverted value (as stored on disk).
    pub fn from_inverted(inverted: u64) -> Self {
        Self(u64::MAX - inverted)
    }

    /// Encodes the timestamp as big-endian bytes (inverted for sorting).
    pub fn to_be_bytes(&self) -> [u8; 8] {
        self.inverted().to_be_bytes()
    }

    /// Decodes a timestamp from big-endian bytes (inverted).
    pub fn from_be_bytes(bytes: [u8; 8]) -> Self {
        let inverted = u64::from_be_bytes(bytes);
        Self::from_inverted(inverted)
    }
}

impl PartialOrd for Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Timestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        // When comparing timestamps, newer (larger) timestamps come first
        // This is achieved by comparing the inverted values in reverse
        other.0.cmp(&self.0)
    }
}

/// Internal key representation: UserKey + Timestamp.
///
/// The physical layout on disk is: [user_key, each 0xFF doubled][0xFF 0x00][inverted_timestamp_be]
/// All versions of a user key stand together in sort order, the newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalKey {
    user_key: Vec<u8>,
    timestamp: Timestamp,
}

impl InternalKey {
    /// Creates a new internal key.
    pub fn new(user_key: Vec<u8>, timestamp: Timestamp) -> Self {
        Self { user_key, timestamp }
    }

    /// Returns the user key portion.
    pub fn user_key(&self) -> &[u8] {
        &self.user_key
    }

    pub fn into_user_key(self) -> Vec<u8> {
        self.user_key
    }

    /// Returns the timestamp.
    pub fn timestamp(&self) -> Timestamp {
        self.timestamp
    }

    /// Encodes the internal key into a byte vector.
    /// Format: [user_key, each 0xFF doubled][0xFF 0x00][timestamp_inverted_be]
    pub fn encode(&self) -> Vec<u8> {
        [&*Self::encode_prefix(&self.user_key), &TERMINATOR, &self.timestamp.to_be_bytes()].concat()
    }

    /// What exactly the encoded keys whose user key starts with `prefix`
    /// start with.
    pub fn encode_prefix(prefix: &[u8]) -> Cow<'_, [u8]> {
        if !prefix.contains(&0xFF) {
            return Cow::Borrowed(prefix);
        }
        let doubled = prefix.iter().flat_map(|&byte| std::iter::repeat_n(byte, if byte == 0xFF { 2 } else { 1 }));
        Cow::Owned(doubled.collect())
    }

    /// Decodes an internal key from a byte slice.
    /// Returns None if the slice is no encoded key.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let user_key = Self::extract_user_key(bytes)?.into_owned();
        Some(Self { user_key, timestamp: Self::extract_timestamp(bytes)? })
    }

    /// Extracts the user key from an encoded internal key; allocates only
    /// for one with a 0xFF.
    pub fn extract_user_key(encoded: &[u8]) -> Option<Cow<'_, [u8]>> {
        let (escaped, _) = Self::split(encoded)?;
        if !escaped.contains(&0xFF) {
            return Some(Cow::Borrowed(escaped));
        }
        let mut user_key = Vec::with_capacity(escaped.len());
        let mut bytes = escaped.iter();
        while let Some(&byte) = bytes.next() {
            if byte == 0xFF && bytes.next() != Some(&0xFF) {
                return None;
            }
            user_key.push(byte);
        }
        Some(Cow::Owned(user_key))
    }

    /// Extracts the timestamp from an encoded internal key.
    pub fn extract_timestamp(encoded: &[u8]) -> Option<Timestamp> {
        Self::split(encoded).map(|(_, timestamp)| timestamp)
    }

    /// The escaped user key and the timestamp around the terminator.
    fn split(encoded: &[u8]) -> Option<(&[u8], Timestamp)> {
        let (key, timestamp) = encoded.split_last_chunk::<8>()?;
        Some((key.strip_suffix(&TERMINATOR)?, Timestamp::from_be_bytes(*timestamp)))
    }

    /// Compares two keys, given as user key and timestamp, as their
    /// encodings compare.
    pub fn cmp_parts(a: (&[u8], Timestamp), b: (&[u8], Timestamp)) -> Ordering {
        let common = a.0.iter().zip(b.0).take_while(|(x, y)| x == y).count();
        // Twice the byte where the keys part, so the end of a key fits
        // between 0xFE and 0xFF.
        let rank = |key: &[u8]| key.get(common).map_or(2 * 0xFF - 1, |&byte| 2 * u16::from(byte));
        rank(a.0).cmp(&rank(b.0)).then_with(|| a.1.cmp(&b.1))
    }
}

impl PartialOrd for InternalKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for InternalKey {
    fn cmp(&self, other: &Self) -> Ordering {
        Self::cmp_parts((&self.user_key, self.timestamp), (&other.user_key, other.timestamp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_timestamp_inversion() {
        let ts1 = Timestamp::new(100);
        let ts2 = Timestamp::new(200);

        // Newer timestamp should compare as "less" (comes first)
        assert!(ts2 < ts1);

        // Inverted values should sort correctly
        assert!(ts1.inverted() > ts2.inverted());
    }

    #[test]
    fn test_timestamp_encoding() {
        let ts = Timestamp::new(12345);
        let bytes = ts.to_be_bytes();
        let decoded = Timestamp::from_be_bytes(bytes);
        assert_eq!(ts, decoded);
    }

    #[test]
    fn test_internal_key_encoding() {
        let key = InternalKey::new(b"user_key".to_vec(), Timestamp::new(100));
        let encoded = key.encode();
        let decoded = InternalKey::decode(&encoded).unwrap();

        assert_eq!(key, decoded);
        assert_eq!(key.user_key(), b"user_key");
        assert_eq!(key.timestamp(), Timestamp::new(100));
    }

    #[test]
    fn test_internal_key_ordering() {
        let key1 = InternalKey::new(b"key_a".to_vec(), Timestamp::new(100));
        let key2 = InternalKey::new(b"key_a".to_vec(), Timestamp::new(200));
        let key3 = InternalKey::new(b"key_b".to_vec(), Timestamp::new(100));

        // Same user key, newer timestamp comes first
        assert!(key2 < key1);

        // Different user keys
        assert!(key1 < key3);
    }

    #[test]
    fn test_extract_user_key() {
        let key = InternalKey::new(b"test_key".to_vec(), Timestamp::new(42));
        let encoded = key.encode();

        let extracted = InternalKey::extract_user_key(&encoded).unwrap();
        assert_eq!(&*extracted, b"test_key");
    }

    // Sorted by their bytes, the versions of a key stand together, the newest
    // first, also of keys that start with another one; `cmp` is that order.
    #[test]
    fn key_order_encoding_keeps_versions_together_and_round_trips() {
        let user_keys: [&[u8]; 8] = [b"", b"k", b"k\x00", b"k\xFE", b"k\xFE\x01", b"k\xFF", b"k\xFF\x00", b"kx"];
        let stamps = [1, 150, 1 << 56, u64::MAX - 1];
        let mut keys = Vec::new();
        for user_key in user_keys {
            for stamp in stamps {
                let key = InternalKey::new(user_key.to_vec(), Timestamp::new(stamp));
                assert_eq!(InternalKey::decode(&key.encode()), Some(key.clone()));
                assert_eq!(InternalKey::extract_user_key(&key.encode()).as_deref(), Some(user_key));
                assert_eq!(InternalKey::extract_timestamp(&key.encode()), Some(Timestamp::new(stamp)));
                keys.push(key);
            }
        }
        for a in &keys {
            for b in &keys {
                assert_eq!(a.cmp(b), a.encode().cmp(&b.encode()), "{a:?} and {b:?}");
            }
        }

        keys.sort_by_key(InternalKey::encode);
        let sorted: Vec<(&[u8], u64)> = keys.iter().map(|key| (key.user_key(), key.timestamp().as_u64())).collect();
        let order: [&[u8]; 8] = [b"", b"k\x00", b"kx", b"k\xFE\x01", b"k\xFE", b"k", b"k\xFF\x00", b"k\xFF"];
        let expected: Vec<(&[u8], u64)> = [&order[1..], &order[..1]]
            .concat()
            .into_iter()
            .flat_map(|user_key| stamps.iter().rev().map(move |stamp| (user_key, *stamp)))
            .collect();
        assert_eq!(sorted, expected);

        // Without the terminator, with half a doubled byte, or too short.
        let stamp = Timestamp::new(7).to_be_bytes();
        for body in [&b"k"[..], b"longer-key", b"\x00", b"", b"k\xFF\x01", b"k\xFF\xFF\x00", b"k\xFFa\xFF\x00"] {
            let encoded = [body, &stamp].concat();
            assert_eq!(InternalKey::decode(&encoded), None, "{body:?}");
            assert_eq!(InternalKey::extract_user_key(&encoded), None, "{body:?}");
        }
    }

    // Only a key with 0xFF is copied to be read.
    #[test]
    fn key_order_user_keys_are_borrowed_from_their_encoding() {
        for (user_key, borrowed) in [(&b"k\xFE"[..], true), (b"k\xFF", false)] {
            let encoded = InternalKey::new(user_key.to_vec(), Timestamp::new(7)).encode();
            let extracted = InternalKey::extract_user_key(&encoded).unwrap();
            assert_eq!(matches!(extracted, Cow::Borrowed(_)), borrowed, "{user_key:?}");
        }
    }

    #[test]
    fn test_extract_timestamp() {
        let key = InternalKey::new(b"test_key".to_vec(), Timestamp::new(42));
        let encoded = key.encode();

        let extracted = InternalKey::extract_timestamp(&encoded).unwrap();
        assert_eq!(extracted, Timestamp::new(42));
    }
}
