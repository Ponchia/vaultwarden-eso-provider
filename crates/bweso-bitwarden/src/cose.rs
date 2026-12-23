//! COSE messages and keys used by Bitwarden account encryption V2.
//!
//! V2 vaults store encrypted values as untagged `COSE_Encrypt0` messages
//! (RFC 9052) and symmetric keys as `COSE_Key` maps. This module implements the
//! decrypting half that the provider needs. Every message must name the
//! algorithm and key identifier of the key that opens it, and the content type
//! its caller expects, before any plaintext is released.

use aes::{
    cipher::{BlockCipherEncrypt, KeyInit},
    Aes256,
};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm,
};
use chacha20poly1305::XChaCha20Poly1305;
use ciborium::Value;
use serde::de::DeserializeOwned;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::CryptoError;

const KEY_LENGTH: usize = 32;
const KEY_ID_LENGTH: usize = 16;
const GCM_NONCE_LENGTH: usize = 12;
const EXTENDED_NONCE_LENGTH: usize = 24;
const AES_BLOCK_LENGTH: usize = 16;

// COSE header and key labels, RFC 9052 sections 3.1 and 7.1.
const HEADER_ALGORITHM: i64 = 1;
const HEADER_CRITICAL: i64 = 2;
const HEADER_CONTENT_TYPE: i64 = 3;
const HEADER_KEY_ID: i64 = 4;
const HEADER_IV: i64 = 5;
const KEY_TYPE: i64 = 1;
const KEY_ID: i64 = 2;
const KEY_ALGORITHM: i64 = 3;
const KEY_BYTES: i64 = -1;
const KEY_TYPE_SYMMETRIC: i64 = 4;

// Bitwarden private-use headers that separate envelope purposes.
const HEADER_ENVELOPE_CONTENT: i64 = -80_001;
const HEADER_ENVELOPE_KIND: i64 = -80_002;
const ENVELOPE_CONTENT_VAULT_ITEM: i64 = 1;
const ENVELOPE_KIND_DATA: i64 = 2;

const COAP_COSE_KEY: i64 = 101;
const PADDED_UTF8: &str = "application/x.bitwarden.utf8-padded";
const PADDED_CBOR: &str = "application/x.bitwarden.cbor-padded";
const BITWARDEN_KEY: &str = "application/x.bitwarden.legacy-key";

#[derive(Clone, Copy, Eq, PartialEq)]
enum Algorithm {
    Aes256Gcm,
    XAes256Gcm,
    XChaCha20Poly1305,
}

impl Algorithm {
    fn parse(value: &Value) -> Result<Self, CryptoError> {
        match integer(value) {
            Some(3) => Ok(Self::Aes256Gcm),
            Some(-70_010) => Ok(Self::XAes256Gcm),
            Some(-70_000) => Ok(Self::XChaCha20Poly1305),
            Some(algorithm) => Err(CryptoError::UnsupportedAlgorithm { algorithm }),
            None => Err(CryptoError::InvalidCose),
        }
    }
}

/// Authenticated content type of a message.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum ContentType {
    /// Text padded to hide its length.
    PaddedUtf8,
    /// Serialized structure padded to hide its length.
    PaddedCbor,
    /// Key bytes in the encoding shared by V1 and V2 accounts.
    BitwardenKey,
    /// An unpadded `COSE_Key` map.
    CoseKey,
}

impl ContentType {
    fn parse(value: &Value) -> Result<Self, CryptoError> {
        match value {
            Value::Text(text) if text == PADDED_UTF8 => Ok(Self::PaddedUtf8),
            Value::Text(text) if text == PADDED_CBOR => Ok(Self::PaddedCbor),
            Value::Text(text) if text == BITWARDEN_KEY => Ok(Self::BitwardenKey),
            value if integer(value) == Some(COAP_COSE_KEY) => Ok(Self::CoseKey),
            _ => Err(CryptoError::UnexpectedContentType),
        }
    }
}

/// A symmetric key carrying its own algorithm and identifier.
pub struct CoseKey {
    algorithm: Algorithm,
    id: [u8; KEY_ID_LENGTH],
    bytes: [u8; KEY_LENGTH],
}

impl CoseKey {
    /// Parse a serialized `COSE_Key` map.
    pub(crate) fn from_slice(raw: &[u8]) -> Result<Self, CryptoError> {
        let mut map = Map::parse(raw)?;
        // Take the secret first so that every later failure still wipes it.
        let secret = map.take(KEY_BYTES).map(into_bytes).transpose()?;
        let secret = Zeroizing::new(secret.ok_or(CryptoError::InvalidCose)?);

        if map.get(KEY_TYPE).and_then(integer) != Some(KEY_TYPE_SYMMETRIC) {
            return Err(CryptoError::InvalidCose);
        }
        let algorithm = Algorithm::parse(map.get(KEY_ALGORITHM).ok_or(CryptoError::InvalidCose)?)?;
        let id = map
            .get(KEY_ID)
            .and_then(Value::as_bytes)
            .and_then(|id| id.as_slice().try_into().ok())
            .ok_or(CryptoError::InvalidCose)?;
        if secret.len() != KEY_LENGTH {
            return Err(CryptoError::InvalidCose);
        }
        let mut bytes = [0_u8; KEY_LENGTH];
        bytes.copy_from_slice(&secret);

        Ok(Self {
            algorithm,
            id,
            bytes,
        })
    }
}

impl Drop for CoseKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Decrypt a `COSE_Encrypt0` message and return its content type and content,
/// with any padding removed.
pub(crate) fn decrypt(
    raw: &[u8],
    key: &CoseKey,
) -> Result<(ContentType, Zeroizing<Vec<u8>>), CryptoError> {
    let message = Message::parse(raw)?;
    message.decrypt(key)
}

/// Decrypt a sealed vault item into its serialized structure.
pub(crate) fn decrypt_vault_item<T: DeserializeOwned>(
    raw: &[u8],
    key: &CoseKey,
) -> Result<T, CryptoError> {
    let message = Message::parse(raw)?;
    for (label, expected) in [
        (HEADER_ENVELOPE_KIND, ENVELOPE_KIND_DATA),
        (HEADER_ENVELOPE_CONTENT, ENVELOPE_CONTENT_VAULT_ITEM),
    ] {
        // Early envelopes omit these headers. A different purpose is refused.
        if message
            .protected
            .get(label)
            .is_some_and(|value| integer(value) != Some(expected))
        {
            return Err(CryptoError::UnexpectedContentType);
        }
    }

    match message.decrypt(key)? {
        (ContentType::PaddedCbor, content) => from_cbor(&content),
        _ => Err(CryptoError::UnexpectedContentType),
    }
}

/// Remove the padding used for V2 keys, text and sealed items: the last `N`
/// bytes all hold the value `N`, with at least one byte of padding.
pub(crate) fn unpad(padded: &[u8]) -> Result<&[u8], CryptoError> {
    let last = *padded.last().ok_or(CryptoError::InvalidPadding)?;
    let length = padded
        .len()
        .checked_sub(usize::from(last))
        .filter(|_| last != 0)
        .ok_or(CryptoError::InvalidPadding)?;
    let (content, padding) = padded.split_at(length);
    if padding.iter().any(|byte| *byte != last) {
        return Err(CryptoError::InvalidPadding);
    }
    Ok(content)
}

struct Message {
    protected_bytes: Vec<u8>,
    protected: Map,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl Message {
    fn parse(raw: &[u8]) -> Result<Self, CryptoError> {
        let Value::Array(parts) = from_cbor::<Value>(raw)? else {
            return Err(CryptoError::InvalidCose);
        };
        let [protected, unprotected, ciphertext] =
            <[Value; 3]>::try_from(parts).map_err(|_| CryptoError::InvalidCose)?;
        let protected_bytes = into_bytes(protected)?;
        let protected = Map::parse(&protected_bytes)?;
        if protected.get(HEADER_CRITICAL).is_some() {
            // Extensions that a sender marks critical must be understood.
            return Err(CryptoError::InvalidCose);
        }
        let mut unprotected = Map::try_from(unprotected)?;
        let iv = into_bytes(
            unprotected
                .take(HEADER_IV)
                .ok_or(CryptoError::InvalidCose)?,
        )?;

        Ok(Self {
            protected_bytes,
            protected,
            iv,
            ciphertext: into_bytes(ciphertext)?,
        })
    }

    fn decrypt(self, key: &CoseKey) -> Result<(ContentType, Zeroizing<Vec<u8>>), CryptoError> {
        let header = |label| self.protected.get(label).ok_or(CryptoError::InvalidCose);
        let algorithm = Algorithm::parse(header(HEADER_ALGORITHM)?)?;
        let content_type = ContentType::parse(header(HEADER_CONTENT_TYPE)?)?;
        let key_id = header(HEADER_KEY_ID)?.as_bytes();
        if algorithm != key.algorithm || key_id.map(Vec::as_slice) != Some(key.id.as_slice()) {
            return Err(CryptoError::KeyMismatch);
        }

        // Enc_structure, RFC 9052 section 5.3, with no external data.
        let mut aad = Vec::with_capacity(self.protected_bytes.len() + 16);
        ciborium::into_writer(
            &Value::Array(vec![
                Value::from("Encrypt0"),
                Value::Bytes(self.protected_bytes),
                Value::Bytes(Vec::new()),
            ]),
            &mut aad,
        )
        .map_err(|_| CryptoError::InvalidCose)?;

        let plain = Zeroizing::new(open(
            algorithm,
            &key.bytes,
            &self.iv,
            &self.ciphertext,
            &aad,
        )?);
        let content = match content_type {
            ContentType::PaddedUtf8 | ContentType::PaddedCbor => {
                Zeroizing::new(unpad(&plain)?.to_vec())
            }
            ContentType::BitwardenKey | ContentType::CoseKey => plain,
        };
        Ok((content_type, content))
    }
}

fn open(
    algorithm: Algorithm,
    key: &[u8; KEY_LENGTH],
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    match algorithm {
        Algorithm::Aes256Gcm => {
            let nonce: [u8; GCM_NONCE_LENGTH] = nonce(iv)?;
            Aes256Gcm::new(key.into()).decrypt(&nonce.into(), payload)
        }
        Algorithm::XAes256Gcm => {
            let nonce: [u8; EXTENDED_NONCE_LENGTH] = nonce(iv)?;
            let (prefix, suffix) = nonce.split_at(GCM_NONCE_LENGTH);
            let suffix: [u8; GCM_NONCE_LENGTH] = self::nonce(suffix)?;
            let derived = derive_xaes_key(key, prefix);
            Aes256Gcm::new((&*derived).into()).decrypt(&suffix.into(), payload)
        }
        Algorithm::XChaCha20Poly1305 => {
            let nonce: [u8; EXTENDED_NONCE_LENGTH] = nonce(iv)?;
            XChaCha20Poly1305::new(key.into()).decrypt(&nonce.into(), payload)
        }
    }
    .map_err(|_| CryptoError::DecryptFailed)
}

fn nonce<const N: usize>(raw: &[u8]) -> Result<[u8; N], CryptoError> {
    raw.try_into().map_err(|_| CryptoError::InvalidCose)
}

/// Derive the per-message key of <https://c2sp.org/XAES-256-GCM>.
fn derive_xaes_key(key: &[u8; KEY_LENGTH], nonce_prefix: &[u8]) -> Zeroizing<[u8; KEY_LENGTH]> {
    let cipher = Aes256::new(key.into());

    // CMAC subkey K1: double the encrypted zero block in GF(2^128).
    let mut zero_block = aes::Block::default();
    cipher.encrypt_block(&mut zero_block);
    let doubled = Zeroizing::new(u128::from_be_bytes(zero_block.into()));
    zero_block.zeroize();
    let subkey = Zeroizing::new(((*doubled << 1) ^ ((*doubled >> 127) * 0x87)).to_be_bytes());

    let mut derived = Zeroizing::new([0_u8; KEY_LENGTH]);
    let (halves, _) = derived.as_chunks_mut::<AES_BLOCK_LENGTH>();
    for (counter, half) in (1_u8..).zip(halves) {
        let mut block = aes::Block::default();
        block[1] = counter;
        block[2] = b'X';
        block[4..].copy_from_slice(nonce_prefix);
        for (byte, mask) in block.iter_mut().zip(subkey.iter()) {
            *byte ^= mask;
        }
        cipher.encrypt_block(&mut block);
        half.copy_from_slice(&block);
        block.zeroize();
    }
    derived
}

/// A CBOR map with integer or text labels and no duplicates.
struct Map(Vec<(Value, Value)>);

impl Map {
    fn parse(raw: &[u8]) -> Result<Self, CryptoError> {
        Self::try_from(from_cbor::<Value>(raw)?)
    }

    fn get(&self, label: i64) -> Option<&Value> {
        self.0
            .iter()
            .find(|(key, _)| integer(key) == Some(label))
            .map(|(_, value)| value)
    }

    fn take(&mut self, label: i64) -> Option<Value> {
        let index = self
            .0
            .iter()
            .position(|(key, _)| integer(key) == Some(label))?;
        Some(self.0.swap_remove(index).1)
    }
}

impl TryFrom<Value> for Map {
    type Error = CryptoError;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        let Value::Map(entries) = value else {
            return Err(CryptoError::InvalidCose);
        };
        let duplicated = entries
            .iter()
            .enumerate()
            .any(|(index, (key, _))| entries[..index].iter().any(|(earlier, _)| earlier == key));
        if duplicated {
            return Err(CryptoError::InvalidCose);
        }
        Ok(Self(entries))
    }
}

fn from_cbor<T: DeserializeOwned>(raw: &[u8]) -> Result<T, CryptoError> {
    let mut rest = raw;
    let value = ciborium::from_reader(&mut rest).map_err(|_| CryptoError::InvalidCose)?;
    if !rest.is_empty() {
        return Err(CryptoError::InvalidCose);
    }
    Ok(value)
}

fn integer(value: &Value) -> Option<i64> {
    value
        .as_integer()
        .and_then(|integer| integer.try_into().ok())
}

fn into_bytes(value: Value) -> Result<Vec<u8>, CryptoError> {
    value.into_bytes().map_err(|_| CryptoError::InvalidCose)
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Published by <https://c2sp.org/XAES-256-GCM>. The keys exercise both
    /// branches of the CMAC subkey derivation.
    #[test]
    fn opens_published_xaes_vectors() -> TestResult {
        for (key, aad, ciphertext) in [
            (
                [1_u8; KEY_LENGTH],
                "",
                "zlRu9jycxgdlkjYJszqaGXTpblLa8vz3B14icQ==",
            ),
            (
                [3_u8; KEY_LENGTH],
                "c2sp.org/XAES-256-GCM",
                "mG7BgyWT31RDoXlDf9CDvz/bQavXQKIfcet2nQ==",
            ),
        ] {
            let plain = open(
                Algorithm::XAes256Gcm,
                &key,
                b"ABCDEFGHIJKLMNOPQRSTUVWX",
                &STANDARD.decode(ciphertext)?,
                aad.as_bytes(),
            )?;
            assert_eq!(plain, b"XAES-256-GCM");
        }
        Ok(())
    }

    /// Published in draft-irtf-cfrg-xchacha-03, appendix A.3.1.
    #[test]
    fn opens_published_xchacha_vector() -> TestResult {
        const CIPHERTEXT: &str = "vW0XnT6D1DuVdleUk8DpOVcqFwAlK/rMvtKQLCE5bLtzHH8bC0qmRAvzqC9O2n45rmTGcIxUwhbLlrcuEhO0Ui+Mm6QNtdlFsRtpuYLBu54/P6wrw2lIj3ayODVl0//5IflmTJdjfal2iBL2FcaLE7UuwIdZJMHHmHlH3q/YeArPSQ==";
        let key: Vec<u8> = (0x80..0xa0).collect();
        let iv: Vec<u8> = (0x40..0x58).collect();
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];

        let plain = open(
            Algorithm::XChaCha20Poly1305,
            key.as_slice().try_into()?,
            &iv,
            &STANDARD.decode(CIPHERTEXT)?,
            &aad,
        )?;
        assert!(plain.starts_with(b"Ladies and Gentlemen of the class of '99"));
        Ok(())
    }

    #[test]
    fn unpads_only_well_formed_padding() {
        assert!(matches!(unpad(b"key\x02\x02"), Ok(b"key")));
        assert!(matches!(unpad(b"\x01"), Ok(b"")));
        for malformed in [&b""[..], b"key\x00", b"key\x09", b"key\x01\x02"] {
            assert!(matches!(unpad(malformed), Err(CryptoError::InvalidPadding)));
        }
    }

    #[test]
    fn rejects_ambiguous_or_malformed_keys() -> TestResult {
        let entries = |algorithm: i64, secret: usize| {
            vec![
                (Value::from(KEY_TYPE), Value::from(KEY_TYPE_SYMMETRIC)),
                (Value::from(KEY_ID), Value::Bytes(vec![7; KEY_ID_LENGTH])),
                (Value::from(KEY_ALGORITHM), Value::from(algorithm)),
                (Value::from(KEY_BYTES), Value::Bytes(vec![9; secret])),
            ]
        };
        let encode = |entries| {
            let mut raw = Vec::new();
            ciborium::into_writer(&Value::Map(entries), &mut raw).map(|()| raw)
        };

        assert!(CoseKey::from_slice(&encode(entries(-70_010, KEY_LENGTH))?).is_ok());
        assert!(matches!(
            CoseKey::from_slice(&encode(entries(-70_011, KEY_LENGTH))?),
            Err(CryptoError::UnsupportedAlgorithm { algorithm: -70_011 })
        ));

        let short = encode(entries(-70_010, KEY_LENGTH - 1))?;
        let mut duplicated = entries(-70_010, KEY_LENGTH);
        duplicated.push((Value::from(KEY_BYTES), Value::Bytes(vec![1; KEY_LENGTH])));
        let mut trailing = encode(entries(-70_010, KEY_LENGTH))?;
        trailing.push(0);
        for malformed in [short, encode(duplicated)?, trailing] {
            assert!(matches!(
                CoseKey::from_slice(&malformed),
                Err(CryptoError::InvalidCose)
            ));
        }
        Ok(())
    }
}
