use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
pub struct ZkGenerateRequest {
    pub user_hash: String,
    pub result: bool,
    pub expiry_timestamp: u64,
    pub current_timestamp: u64,
}

#[derive(Debug, Deserialize)]
pub struct ZkGenerateResponse {
    pub proof: String,
    pub public_inputs: Vec<String>,
    pub commitment: String,
    pub circuit_type: String,
    pub constraints: u32,
    pub proving_time_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct ZkVerifyRequest {
    pub proof: String,
    pub public_inputs: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ZkVerifyResponse {
    pub valid: bool,
    pub circuit_type: String,
    pub verification_time_ms: u64,
}

pub async fn generate_proof(
    client: &reqwest::Client,
    zk_url: &str,
    req: &ZkGenerateRequest,
) -> Result<ZkGenerateResponse, String> {
    let url = format!("{}/generate_proof", zk_url);
    let resp = client
        .post(&url)
        .json(req)
        .send()
        .await
        .map_err(|e| format!("ZK Service unreachable: {}", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("ZK Service error {}: {}", status, body));
    }

    resp.json::<ZkGenerateResponse>()
        .await
        .map_err(|e| format!("ZK response parse error: {}", e))
}

pub async fn verify_proof(
    client: &reqwest::Client,
    zk_url: &str,
    req: &ZkVerifyRequest,
) -> Result<ZkVerifyResponse, String> {
    let url = format!("{}/verify_proof", zk_url);
    let resp = client
        .post(&url)
        .json(req)
        .send()
        .await
        .map_err(|e| format!("ZK Service unreachable: {}", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("ZK Service error {}: {}", status, body));
    }

    resp.json::<ZkVerifyResponse>()
        .await
        .map_err(|e| format!("ZK response parse error: {}", e))
}
