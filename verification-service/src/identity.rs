use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use sha2::{Sha256, Digest};
use std::env;

pub struct AgeVerificationResult {
    pub is_adult: bool,
    pub valid_until: DateTime<Utc>,
}

pub fn load_or_generate_issuer_key() -> SigningKey {
    let allow_ephemeral = env::var("ALLOW_EPHEMERAL_KEY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    match env::var("ISSUER_PRIVATE_KEY") {
        Ok(hex_key) if hex_key.len() == 64 => {
            let bytes = hex::decode(&hex_key).expect("Invalid ISSUER_PRIVATE_KEY hex");
            let arr: [u8; 32] = bytes.try_into().expect("Key must be 32 bytes");
            tracing::info!("Loaded ISSUER_PRIVATE_KEY from environment");
            SigningKey::from_bytes(&arr)
        }
        _ => {
            if allow_ephemeral {
                let key = SigningKey::generate(&mut OsRng);
                tracing::warn!(
                    "ISSUER_PRIVATE_KEY not set — generated EPHEMERAL key (proofs will not survive restart!): {}",
                    hex::encode(key.to_bytes())
                );
                key
            } else {
                panic!(
                    "ISSUER_PRIVATE_KEY must be set to a 64-char hex string. \
                     Set ALLOW_EPHEMERAL_KEY=1 to allow ephemeral keys in development."
                );
            }
        }
    }
}

pub fn hash_user_pubkey(pubkey_b64: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(pubkey_b64.as_bytes());
    hasher.finalize().to_vec()
}

pub fn compute_commitment_hash(
    user_hash: &[u8],
    verification_type: &str,
    result: bool,
    valid_until: &DateTime<Utc>,
    issuer_sig: &[u8],
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(user_hash);
    hasher.update(verification_type.as_bytes());
    hasher.update(if result { &[1u8] } else { &[0u8] });
    hasher.update(valid_until.timestamp().to_le_bytes());
    hasher.update(issuer_sig);
    hasher.finalize().to_vec()
}

/// Mock identity provider: returns boolean age result from hardcoded test profiles.
/// PESEL is processed in memory and never persisted.
pub fn mock_verify_age(test_scenario: &str, min_age: u32) -> AgeVerificationResult {
    let pesel = match test_scenario {
        "adult_35" => "90051512345",
        "adult_18" => "08231512345",
        "minor_16" => "09251512345",
        "minor_turning_18_soon" => "08261512345",
        "elderly_64" => "61051512345",
        _ => "90051512345", // default: adult
    };

    let age = calculate_age_from_pesel(pesel);
    let is_adult = age >= min_age;

    let valid_until = if is_adult {
        Utc::now() + Duration::days(3650)
    } else {
        Utc::now() + Duration::days(90)
    };

    // PESEL variable goes out of scope here — never stored
    AgeVerificationResult { is_adult, valid_until }
}

fn calculate_age_from_pesel(pesel: &str) -> u32 {
    if pesel.len() < 6 {
        tracing::error!("Invalid PESEL: too short ({} chars)", pesel.len());
        return 0;
    }
    let bytes = pesel.as_bytes();
    let year_part: u32 = ((bytes[0] - b'0') as u32) * 10 + (bytes[1] - b'0') as u32;
    let month_raw: u32 = ((bytes[2] - b'0') as u32) * 10 + (bytes[3] - b'0') as u32;
    let day: u32 = ((bytes[4] - b'0') as u32) * 10 + (bytes[5] - b'0') as u32;

    let (century, month) = if month_raw > 80 {
        (1800, month_raw - 80)
    } else if month_raw > 60 {
        (2200, month_raw - 60)
    } else if month_raw > 40 {
        (2100, month_raw - 40)
    } else if month_raw > 20 {
        (2000, month_raw - 20)
    } else {
        (1900, month_raw)
    };

    let birth_year = century + year_part;
    let now = Utc::now();
    let current_year = now.year() as u32;
    let current_month = now.month();
    let current_day = now.day();

    let mut age = current_year - birth_year;
    if current_month < month || (current_month == month && current_day < day) {
        age -= 1;
    }
    age
}

use chrono::Datelike;
