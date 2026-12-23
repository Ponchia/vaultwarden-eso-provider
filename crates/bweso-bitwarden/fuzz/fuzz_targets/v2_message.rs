#![no_main]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use bweso_bitwarden::{EncryptedString, SymmetricKey};
use libfuzzer_sys::fuzz_target;

// Synthetic XAES-256-GCM COSE_Key:
// {1: 4, 2: 16 bytes of 07, 3: -70010, -1: 32 bytes of 09}.
const KEY: &str =
    "pAEEAlAHBwcHBwcHBwcHBwcHBwcHAzoAARF5IFggCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";

// Property: arbitrary key and message bytes must never panic. Any malformed
// input must surface as a typed error.
fuzz_target!(|data: &[u8]| {
    let _ = SymmetricKey::try_from(data);

    let mut key = STANDARD.decode(KEY).unwrap();
    let padding = 65_usize.saturating_sub(key.len()).max(1);
    key.resize(key.len() + padding, u8::try_from(padding).unwrap());
    let key = SymmetricKey::try_from(key.as_slice()).unwrap();
    let message = format!("7.{}", STANDARD.encode(data));
    let _ = message
        .parse::<EncryptedString>()
        .and_then(|message| message.decrypt_key(&key));
});
