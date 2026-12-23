//! Bitwarden-compatible symmetric crypto primitives.

use std::str::FromStr;

use aes::Aes256;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use cbc::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::cose::{self, ContentType, CoseKey};

type Aes256CbcDecryptor = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const AES_256_KEY_LENGTH: usize = 32;
const AUTHENTICATED_KEY_LENGTH: usize = 64;
const AES_CBC_IV_LENGTH: usize = 16;
const HMAC_SHA256_LENGTH: usize = 32;

/// Bitwarden encrypted string format.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct EncryptedString {
    payload: Payload,
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum Payload {
    AesCbcHmac {
        iv: [u8; AES_CBC_IV_LENGTH],
        data: Vec<u8>,
        mac: Vec<u8>,
    },
    CoseEncrypt0(Vec<u8>),
}

impl EncryptedString {
    /// Return the parsed encryption type.
    #[must_use]
    pub fn encryption_type(&self) -> EncryptionType {
        match self.payload {
            Payload::AesCbcHmac { .. } => EncryptionType::AesCbc256HmacSha256B64,
            Payload::CoseEncrypt0(_) => EncryptionType::CoseEncrypt0B64,
        }
    }

    /// Decrypt an encrypted value to UTF-8.
    ///
    /// # Errors
    ///
    /// Returns an error when the key does not fit the encrypted string,
    /// authentication or decryption fails, or the plaintext is not text.
    pub fn decrypt_utf8(&self, key: &SymmetricKey) -> Result<String, CryptoError> {
        let (None | Some(ContentType::PaddedUtf8), mut plain) = self.decrypt(key)? else {
            return Err(CryptoError::UnexpectedContentType);
        };
        String::from_utf8(std::mem::take(&mut *plain)).map_err(|source| {
            let mut bytes = source.into_bytes();
            bytes.zeroize();
            CryptoError::InvalidUtf8
        })
    }

    /// Unwrap an encrypted symmetric key.
    ///
    /// # Errors
    ///
    /// Returns an error when the wrapping key does not fit the encrypted
    /// string, authentication or decryption fails, or the plaintext is not a
    /// supported key.
    pub fn decrypt_key(&self, wrapping_key: &SymmetricKey) -> Result<SymmetricKey, CryptoError> {
        match self.decrypt(wrapping_key)? {
            (None | Some(ContentType::BitwardenKey), plain) => {
                SymmetricKey::try_from(plain.as_slice())
            }
            (Some(ContentType::CoseKey), plain) => {
                CoseKey::from_slice(&plain).map(SymmetricKey::Cose)
            }
            _ => Err(CryptoError::UnexpectedContentType),
        }
    }

    /// Only COSE messages carry a content type.
    fn decrypt(
        &self,
        key: &SymmetricKey,
    ) -> Result<(Option<ContentType>, Zeroizing<Vec<u8>>), CryptoError> {
        match (&self.payload, key) {
            (Payload::AesCbcHmac { iv, data, mac }, SymmetricKey::AesCbcHmac(key)) => {
                verify_mac(key.authentication_key(), iv, data, mac)?;

                let mut data = Zeroizing::new(data.clone());
                let plain = Aes256CbcDecryptor::new(key.encryption_key().into(), iv.into())
                    .decrypt_padded::<Pkcs7>(&mut data)
                    .map_err(|_| CryptoError::DecryptFailed)?
                    .to_vec();
                Ok((None, Zeroizing::new(plain)))
            }
            (Payload::CoseEncrypt0(message), SymmetricKey::Cose(key)) => {
                cose::decrypt(message, key).map(|(content_type, plain)| (Some(content_type), plain))
            }
            _ => Err(CryptoError::KeyMismatch),
        }
    }
}

impl FromStr for EncryptedString {
    type Err = CryptoError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let Some((header, payload)) = raw.split_once('.') else {
            return Err(CryptoError::LegacyNoMacDisabled);
        };

        match EncryptionType::parse(header)? {
            EncryptionType::AesCbc256HmacSha256B64 => {}
            EncryptionType::CoseEncrypt0B64 => {
                return Ok(Self {
                    payload: Payload::CoseEncrypt0(decode_base64("data", payload)?),
                });
            }
        }

        let mut pieces = payload.split('|');
        let Some(iv) = pieces.next() else {
            return Err(CryptoError::InvalidPartCount);
        };
        let Some(data) = pieces.next() else {
            return Err(CryptoError::InvalidPartCount);
        };
        let Some(mac) = pieces.next() else {
            return Err(CryptoError::InvalidPartCount);
        };
        if pieces.next().is_some() {
            return Err(CryptoError::InvalidPartCount);
        }

        let iv = decode_base64("iv", iv)?;
        let data = decode_base64("data", data)?;
        let mac = decode_base64("mac", mac)?;

        if iv.len() != AES_CBC_IV_LENGTH {
            return Err(CryptoError::InvalidIvLength { actual: iv.len() });
        }
        if mac.len() != HMAC_SHA256_LENGTH {
            return Err(CryptoError::InvalidMacLength { actual: mac.len() });
        }
        if data.is_empty() || data.len() % AES_CBC_IV_LENGTH != 0 {
            return Err(CryptoError::InvalidCiphertextLength { actual: data.len() });
        }

        let iv: [u8; AES_CBC_IV_LENGTH] = iv
            .try_into()
            .unwrap_or_else(|_| unreachable!("length checked above"));

        Ok(Self {
            payload: Payload::AesCbcHmac { iv, data, mac },
        })
    }
}

/// Supported Bitwarden encryption types.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum EncryptionType {
    /// AES-256-CBC with HMAC-SHA256, serialized as `2.iv|data|mac`.
    AesCbc256HmacSha256B64,
    /// A COSE message naming its own algorithm, serialized as `7.message`.
    CoseEncrypt0B64,
}

impl EncryptionType {
    fn parse(raw: &str) -> Result<Self, CryptoError> {
        let encryption_type = raw
            .parse::<u8>()
            .map_err(|_| CryptoError::InvalidEncryptionTypeHeader)?;

        match encryption_type {
            0 => Err(CryptoError::LegacyNoMacDisabled),
            2 => Ok(Self::AesCbc256HmacSha256B64),
            7 => Ok(Self::CoseEncrypt0B64),
            value => Err(CryptoError::UnsupportedEncryptionType {
                encryption_type: value,
            }),
        }
    }
}

/// A Bitwarden symmetric key of either account encryption version.
pub enum SymmetricKey {
    /// V1 key: AES-256-CBC with HMAC-SHA256.
    AesCbcHmac(AuthenticatedSymmetricKey),
    /// V2 key: names its own algorithm and identifier.
    Cose(CoseKey),
}

impl SymmetricKey {
    /// Parse a base64-encoded symmetric key.
    ///
    /// # Errors
    ///
    /// Returns an error when the input is not valid base64 or is not a
    /// supported key.
    pub fn from_base64(raw: &str) -> Result<Self, CryptoError> {
        let decoded = Zeroizing::new(decode_base64("key", raw)?);
        Self::try_from(decoded.as_slice())
    }
}

impl From<AuthenticatedSymmetricKey> for SymmetricKey {
    fn from(key: AuthenticatedSymmetricKey) -> Self {
        Self::AesCbcHmac(key)
    }
}

/// Key bytes are told apart by length: a V1 key is exactly 64 bytes, and a V2
/// key is a `COSE_Key` padded beyond that.
impl TryFrom<&[u8]> for SymmetricKey {
    type Error = CryptoError;

    fn try_from(raw: &[u8]) -> Result<Self, Self::Error> {
        if raw.len() > AUTHENTICATED_KEY_LENGTH {
            CoseKey::from_slice(cose::unpad(raw)?).map(Self::Cose)
        } else {
            AuthenticatedSymmetricKey::try_from(raw).map(Self::AesCbcHmac)
        }
    }
}

/// A 64-byte Bitwarden symmetric key split into encryption and MAC keys.
pub struct AuthenticatedSymmetricKey {
    encryption_key: [u8; AES_256_KEY_LENGTH],
    authentication_key: [u8; AES_256_KEY_LENGTH],
}

impl AuthenticatedSymmetricKey {
    /// Parse a base64-encoded 64-byte symmetric key.
    ///
    /// # Errors
    ///
    /// Returns an error when the input is not valid base64 or does not decode
    /// to the expected 64-byte key format.
    pub fn from_base64(raw: &str) -> Result<Self, CryptoError> {
        let mut decoded = decode_base64("key", raw)?;
        let key = Self::try_from(decoded.as_slice());
        decoded.zeroize();
        key
    }

    /// Return the AES-256-CBC key half.
    #[must_use]
    pub fn encryption_key(&self) -> &[u8; AES_256_KEY_LENGTH] {
        &self.encryption_key
    }

    /// Return the HMAC-SHA256 key half.
    #[must_use]
    pub fn authentication_key(&self) -> &[u8; AES_256_KEY_LENGTH] {
        &self.authentication_key
    }
}

impl TryFrom<&[u8]> for AuthenticatedSymmetricKey {
    type Error = CryptoError;

    fn try_from(raw: &[u8]) -> Result<Self, Self::Error> {
        if raw.len() != AUTHENTICATED_KEY_LENGTH {
            return Err(CryptoError::InvalidKeyLength { actual: raw.len() });
        }

        let mut encryption_key = [0_u8; AES_256_KEY_LENGTH];
        encryption_key.copy_from_slice(&raw[..AES_256_KEY_LENGTH]);

        let mut authentication_key = [0_u8; AES_256_KEY_LENGTH];
        authentication_key.copy_from_slice(&raw[AES_256_KEY_LENGTH..]);

        Ok(Self {
            encryption_key,
            authentication_key,
        })
    }
}

impl Drop for AuthenticatedSymmetricKey {
    fn drop(&mut self) {
        self.encryption_key.zeroize();
        self.authentication_key.zeroize();
    }
}

/// Crypto errors.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// The key does not use the authenticated 64-byte Bitwarden format.
    #[error("invalid symmetric key length {actual}, expected 64 bytes")]
    InvalidKeyLength {
        /// Actual decoded byte length.
        actual: usize,
    },
    /// The encrypted string has an invalid type header.
    #[error("invalid encrypted string type header")]
    InvalidEncryptionTypeHeader,
    /// Legacy unauthenticated AES-CBC is disabled.
    #[error("legacy unauthenticated AES-CBC encrypted strings are disabled")]
    LegacyNoMacDisabled,
    /// The encrypted string type is not supported.
    #[error("unsupported encryption type {encryption_type}")]
    UnsupportedEncryptionType {
        /// Numeric Bitwarden encryption type.
        encryption_type: u8,
    },
    /// The encrypted string does not have the expected number of parts.
    #[error("invalid encrypted string part count")]
    InvalidPartCount,
    /// Base64 decoding failed.
    #[error("invalid base64 in {part}")]
    InvalidBase64 {
        /// Failed field name.
        part: &'static str,
        /// Base64 decoder source error.
        #[source]
        source: base64::DecodeError,
    },
    /// AES-CBC IV has an invalid length.
    #[error("invalid AES-CBC IV length {actual}, expected 16 bytes")]
    InvalidIvLength {
        /// Actual decoded byte length.
        actual: usize,
    },
    /// HMAC-SHA256 tag has an invalid length.
    #[error("invalid HMAC-SHA256 length {actual}, expected 32 bytes")]
    InvalidMacLength {
        /// Actual decoded byte length.
        actual: usize,
    },
    /// Ciphertext length is invalid for AES-CBC.
    #[error("invalid AES-CBC ciphertext length {actual}")]
    InvalidCiphertextLength {
        /// Actual decoded byte length.
        actual: usize,
    },
    /// MAC verification failed.
    #[error("encrypted string MAC verification failed")]
    MacVerificationFailed,
    /// Decryption or its authentication failed.
    #[error("decryption failed")]
    DecryptFailed,
    /// The key does not match the algorithm or key named by the message.
    #[error("symmetric key does not match the encrypted message")]
    KeyMismatch,
    /// A message or key names an algorithm this provider does not implement.
    #[error("unsupported COSE algorithm {algorithm}")]
    UnsupportedAlgorithm {
        /// COSE algorithm identifier.
        algorithm: i64,
    },
    /// A COSE message, COSE key or its CBOR content is malformed.
    #[error("malformed COSE message or key")]
    InvalidCose,
    /// The authenticated content type does not fit the requested use.
    #[error("encrypted message has an unexpected content type")]
    UnexpectedContentType,
    /// V2 padding is malformed.
    #[error("decrypted content has invalid padding")]
    InvalidPadding,
    /// A sealed vault item has an unknown or malformed container.
    #[error("unsupported or malformed sealed vault item")]
    InvalidSealedItem,
    /// Plaintext was not valid UTF-8.
    #[error("decrypted value is not valid UTF-8")]
    InvalidUtf8,
}

pub(crate) fn decode_base64(part: &'static str, raw: &str) -> Result<Vec<u8>, CryptoError> {
    STANDARD
        .decode(raw)
        .map_err(|source| CryptoError::InvalidBase64 { part, source })
}

fn verify_mac(
    authentication_key: &[u8],
    iv: &[u8],
    data: &[u8],
    mac: &[u8],
) -> Result<(), CryptoError> {
    let mut verifier = HmacSha256::new_from_slice(authentication_key).map_err(|_| {
        CryptoError::InvalidKeyLength {
            actual: authentication_key.len(),
        }
    })?;
    verifier.update(iv);
    verifier.update(data);
    verifier
        .verify_slice(mac)
        .map_err(|_| CryptoError::MacVerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_B64: &str =
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==";
    const DATABASE_URL: &str =
        "2.QEFCQ0RFRkdISUpLTE1OTw==|SgvILpma5dxrOQiNaAGR699WX5rwBVaPsidtZD2BxAKBaMLSm4jnP2eD70tV04Nh|SH6OgAyy4VoHgC7ilEbBcvDKZUdH330hZpp5ImjlwU0=";

    #[test]
    fn decrypts_authenticated_encrypted_string() -> Result<(), Box<dyn std::error::Error>> {
        let key = SymmetricKey::from_base64(KEY_B64)?;
        let encrypted = DATABASE_URL.parse::<EncryptedString>()?;

        assert_eq!(
            encrypted.decrypt_utf8(&key)?,
            "postgres://app:secret@db:5432/app"
        );
        Ok(())
    }

    #[test]
    fn rejects_tampered_mac() -> Result<(), Box<dyn std::error::Error>> {
        let key = SymmetricKey::from_base64(KEY_B64)?;
        let mut encrypted = DATABASE_URL.parse::<EncryptedString>()?;
        let Payload::AesCbcHmac { mac, .. } = &mut encrypted.payload else {
            unreachable!("fixture is a V1 string");
        };
        mac.fill(0);

        let Err(error) = encrypted.decrypt_utf8(&key) else {
            unreachable!("tampered MAC should fail");
        };

        assert!(matches!(error, CryptoError::MacVerificationFailed));
        Ok(())
    }

    #[test]
    fn rejects_legacy_no_mac_strings() {
        let Err(error) = "0.aXY=|ZGF0YQ==".parse::<EncryptedString>() else {
            unreachable!("legacy no-MAC encrypted string should fail");
        };

        assert!(matches!(error, CryptoError::LegacyNoMacDisabled));
    }

    #[test]
    fn rejects_empty_or_unaligned_ciphertext() {
        let Err(empty) = "2.AAECAwQFBgcICQoLDA0ODw==||AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
            .parse::<EncryptedString>()
        else {
            unreachable!("empty ciphertext should fail");
        };
        assert!(matches!(
            empty,
            CryptoError::InvalidCiphertextLength { actual: 0 }
        ));

        let Err(unaligned) =
            "2.AAECAwQFBgcICQoLDA0ODw==|AAE=|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
                .parse::<EncryptedString>()
        else {
            unreachable!("unaligned ciphertext should fail");
        };
        assert!(matches!(
            unaligned,
            CryptoError::InvalidCiphertextLength { actual: 2 }
        ));
    }

    #[test]
    fn rejects_wrong_length_iv() {
        // 12-byte IV (AES-CBC requires exactly 16). Mac/data content is irrelevant — the IV
        // length check runs before mac or ciphertext validation.
        let Err(error) =
            "2.AAECAwQFBgcICQoL|AAECAwQFBgcICQoLDA0ODw==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
                .parse::<EncryptedString>()
        else {
            unreachable!("12-byte IV should be rejected");
        };
        assert!(matches!(error, CryptoError::InvalidIvLength { actual: 12 }));
    }

    #[test]
    fn reports_encryption_type() -> Result<(), Box<dyn std::error::Error>> {
        for (raw, expected) in [
            (DATABASE_URL, EncryptionType::AesCbc256HmacSha256B64),
            ("7.gA==", EncryptionType::CoseEncrypt0B64),
        ] {
            assert_eq!(raw.parse::<EncryptedString>()?.encryption_type(), expected);
        }
        Ok(())
    }

    /// Change the parts of a V1 string and, given its key, sign it again.
    fn alter(
        raw: &str,
        signer: Option<&SymmetricKey>,
        change: impl FnOnce(&mut [u8; AES_CBC_IV_LENGTH], &mut Vec<u8>),
    ) -> Result<EncryptedString, CryptoError> {
        let mut encrypted = raw.parse::<EncryptedString>()?;
        let Payload::AesCbcHmac { iv, data, mac } = &mut encrypted.payload else {
            unreachable!("fixture is a V1 string");
        };
        change(iv, data);
        if let Some(SymmetricKey::AesCbcHmac(key)) = signer {
            let mut signer = HmacSha256::new_from_slice(key.authentication_key())
                .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
            signer.update(iv);
            signer.update(data);
            *mac = signer.finalize().into_bytes().to_vec();
        }
        Ok(encrypted)
    }

    #[test]
    fn rejects_malformed_encrypted_string_parts_without_echoing_inputs() {
        let iv = STANDARD.encode([0_u8; AES_CBC_IV_LENGTH]);
        let ciphertext = STANDARD.encode([0_u8; AES_CBC_IV_LENGTH]);
        let mac = STANDARD.encode([0_u8; HMAC_SHA256_LENGTH]);

        for (part, raw) in [
            ("iv", format!("2.!|{ciphertext}|{mac}")),
            ("data", format!("2.{iv}|!|{mac}")),
            ("mac", format!("2.{iv}|{ciphertext}|!")),
        ] {
            let error = raw.parse::<EncryptedString>().err();
            assert!(matches!(
                error,
                Some(CryptoError::InvalidBase64 { part: actual, .. }) if actual == part
            ));
            let output = raw
                .parse::<EncryptedString>()
                .err()
                .map(|error| error.to_string());
            assert!(
                output
                    .as_deref()
                    .is_some_and(|message| !message.contains(&raw)),
                "errors must not echo encrypted input"
            );
        }

        for raw in [
            format!("2.{iv}|{ciphertext}"),
            format!("2.{iv}|{ciphertext}|{mac}|extra"),
        ] {
            assert!(matches!(
                raw.parse::<EncryptedString>(),
                Err(CryptoError::InvalidPartCount)
            ));
        }

        let short_mac = STANDARD.encode([0_u8; HMAC_SHA256_LENGTH - 1]);
        let error = format!("2.{iv}|{ciphertext}|{short_mac}")
            .parse::<EncryptedString>()
            .err();
        assert!(matches!(
            error,
            Some(CryptoError::InvalidMacLength { actual: 31 })
        ));

        for (header, expected_legacy) in [("0", true), ("1", false), ("3", false)] {
            let raw = format!("{header}.{iv}|{ciphertext}|{mac}");
            let error = raw.parse::<EncryptedString>().err();
            if expected_legacy {
                assert!(matches!(error, Some(CryptoError::LegacyNoMacDisabled)));
            } else {
                assert!(matches!(
                    error,
                    Some(CryptoError::UnsupportedEncryptionType { .. })
                ));
            }
        }
        assert!(matches!(
            "not-a-type.payload".parse::<EncryptedString>(),
            Err(CryptoError::InvalidEncryptionTypeHeader)
        ));
    }

    #[test]
    fn authenticates_iv_ciphertext_and_key_before_decryption(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = SymmetricKey::from_base64(KEY_B64)?;

        let altered_iv = alter(DATABASE_URL, None, |iv, _| iv[0] ^= 0x80)?;
        assert!(matches!(
            altered_iv.decrypt(&key),
            Err(CryptoError::MacVerificationFailed)
        ));

        let altered_ciphertext = alter(DATABASE_URL, None, |_, data| data[0] ^= 0x80)?;
        assert!(matches!(
            altered_ciphertext.decrypt(&key),
            Err(CryptoError::MacVerificationFailed)
        ));

        let wrong_key = SymmetricKey::try_from([0x55_u8; AUTHENTICATED_KEY_LENGTH].as_slice())?;
        let original = DATABASE_URL.parse::<EncryptedString>()?;
        assert!(matches!(
            original.decrypt(&wrong_key),
            Err(CryptoError::MacVerificationFailed)
        ));
        Ok(())
    }

    #[test]
    fn authenticated_ciphertext_with_invalid_padding_is_rejected(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = SymmetricKey::from_base64(KEY_B64)?;
        // A valid MAC must not make invalid PKCS#7 padding acceptable.
        let encrypted = alter(DATABASE_URL, Some(&key), |_, data| data.fill(0))?;

        assert!(matches!(
            encrypted.decrypt(&key),
            Err(CryptoError::DecryptFailed)
        ));
        Ok(())
    }

    #[test]
    fn authenticated_invalid_utf8_is_rejected_without_plaintext_in_error(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = SymmetricKey::from_base64(KEY_B64)?;
        // Changing the CBC IV changes the first plaintext byte, but leaves the
        // final block's valid padding intact. Re-sign so the MAC still verifies.
        let encrypted = alter(DATABASE_URL, Some(&key), |iv, _| iv[0] ^= 0xff)?;

        assert!(std::str::from_utf8(&encrypted.decrypt(&key)?.1).is_err());
        let error = encrypted.decrypt_utf8(&key).err();
        assert!(matches!(error, Some(CryptoError::InvalidUtf8)));
        assert!(!format!("{error:?}").contains("postgres"));
        Ok(())
    }

    #[test]
    fn validates_key_length() {
        let Err(error) = SymmetricKey::try_from([0_u8; 32].as_slice()) else {
            unreachable!("32-byte no-MAC key should fail");
        };

        assert!(matches!(
            error,
            CryptoError::InvalidKeyLength { actual: 32 }
        ));
    }
}
