use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct AgeVerificationRequest {
    pub user_pubkey: String,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default = "default_min_age")]
    pub min_age: u32,
    pub test_scenario: Option<String>,
}

fn default_source() -> String { "mock".into() }
fn default_min_age() -> u32 { 18 }

#[derive(Debug, Serialize)]
pub struct VerificationResponse {
    pub verification_id: Uuid,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct VerificationStatus {
    pub verification_id: Uuid,
    pub status: String,
    pub result: Option<bool>,
    pub valid_until: Option<DateTime<Utc>>,
    pub commitment_hash: Option<String>,
    pub on_chain_tx_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ProofResponse {
    pub zk_proof: String,
    pub public_inputs: PublicInputs,
    pub zk_public_inputs: Vec<String>,
    pub circuit_type: String,
}

#[derive(Debug, Serialize)]
pub struct PublicInputs {
    pub commitment_hash: String,
    pub verification_type: String,
    pub issuer_pubkey: String,
    pub timestamp: i64,
}

#[derive(Debug, Serialize)]
pub struct IssuerPubkeyResponse {
    pub pubkey: String,
    pub algorithm: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub commitment_hash: String,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub db_connected: bool,
}
