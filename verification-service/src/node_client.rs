use ed25519_dalek::SigningKey;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct NodeInfo {
    latest_block_id: u32,
    pricing: i16,
}

#[derive(Debug, Deserialize)]
struct PostTxResponse {
    status: String,
    transaction_id: Option<String>,
    details: Option<String>,
}

pub async fn anchor_commitment(
    http: &reqwest::Client,
    node_url: &str,
    node_key: &SigningKey,
    commitment_hash_hex: &str,
    verification_type: &str,
    valid_until_ts: i64,
) -> Result<String, String> {
    let info: NodeInfo = http
        .get(format!("{}/", node_url))
        .send()
        .await
        .map_err(|e| format!("node info: {e}"))?
        .json()
        .await
        .map_err(|e| format!("parse node info: {e}"))?;

    let block_id = info.latest_block_id + 1;
    let pricing = -(info.pricing.abs());

    let value = serde_json::json!({
        "t": verification_type,
        "v": valid_until_ts,
    })
    .to_string();

    let tx_bytes = logpass_tx_builder::build_add_entry_tx(
        block_id,
        pricing,
        "LOGPASSVC",
        commitment_hash_hex,
        &value,
        node_key,
    )
    .map_err(|e| format!("build tx: {e}"))?;

    let resp: PostTxResponse = http
        .post(format!("{}/transactions", node_url))
        .body(tx_bytes)
        .send()
        .await
        .map_err(|e| format!("post tx: {e}"))?
        .json()
        .await
        .map_err(|e| format!("parse tx resp: {e}"))?;

    if resp.status == "SUCCESS" {
        match resp.transaction_id {
            Some(tx_id) if !tx_id.is_empty() => Ok(tx_id),
            _ => {
                tracing::warn!("Node returned SUCCESS but no transaction_id");
                Ok("unknown".to_string())
            }
        }
    } else {
        Err(format!(
            "tx rejected: {} {}",
            resp.status,
            resp.details.unwrap_or_default()
        ))
    }
}
