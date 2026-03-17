use actix_web::{web, HttpResponse};
use ed25519_dalek::Signer;
use uuid::Uuid;

use crate::models::*;
use crate::identity;
use crate::node_client;
use crate::zk_client;
use crate::AppState;

pub async fn health(state: web::Data<AppState>) -> HttpResponse {
    let db_ok = sqlx::query("SELECT 1").fetch_one(&state.db).await.is_ok();
    HttpResponse::Ok().json(HealthResponse {
        status: if db_ok { "ok".into() } else { "degraded".into() },
        version: env!("CARGO_PKG_VERSION").into(),
        db_connected: db_ok,
    })
}

pub async fn issuer_pubkey(state: web::Data<AppState>) -> HttpResponse {
    let pubkey = state.issuer_keypair.verifying_key();
    HttpResponse::Ok().json(IssuerPubkeyResponse {
        pubkey: hex::encode(pubkey.as_bytes()),
        algorithm: "Ed25519".into(),
    })
}

pub async fn verify_age(
    state: web::Data<AppState>,
    body: web::Json<AgeVerificationRequest>,
) -> HttpResponse {
    let source = body.source.as_str();
    if body.min_age < 1 || body.min_age > 120 {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "min_age must be between 1 and 120"
        }));
    }
    if source != "mock" {
        return HttpResponse::NotImplemented().json(serde_json::json!({
            "error": format!("Source '{}' not yet implemented. Use 'mock'.", source)
        }));
    }

    let allow_mock_scenario = std::env::var("ALLOW_EPHEMERAL_KEY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let scenario = if let Some(ref ts) = body.test_scenario {
        if !allow_mock_scenario {
            return HttpResponse::Forbidden().json(serde_json::json!({
                "error": "test_scenario is only allowed in development mode (ALLOW_EPHEMERAL_KEY=1)"
            }));
        }
        const ALLOWED_SCENARIOS: &[&str] = &[
            "adult_35", "adult_18", "minor_16", "minor_turning_18_soon", "elderly_64",
        ];
        if !ALLOWED_SCENARIOS.contains(&ts.as_str()) {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": format!("Invalid test_scenario. Allowed: {:?}", ALLOWED_SCENARIOS)
            }));
        }
        ts.as_str()
    } else {
        "adult_35"
    };
    let age_result = identity::mock_verify_age(scenario, body.min_age);

    let user_hash = identity::hash_user_pubkey(&body.user_pubkey);
    let verification_type = format!("age_{}", body.min_age);

    let sig_payload = format!(
        "{}:{}:{}:{}",
        hex::encode(&user_hash),
        verification_type,
        age_result.is_adult,
        age_result.valid_until.timestamp()
    );
    let signature = state.issuer_keypair.sign(sig_payload.as_bytes());
    let sig_bytes = signature.to_bytes().to_vec();

    let commitment_hash = identity::compute_commitment_hash(
        &user_hash,
        &verification_type,
        age_result.is_adult,
        &age_result.valid_until,
        &sig_bytes,
    );

    // Placeholder for Poseidon hash — using SHA-256 truncated for now
    let commitment_hash_zk = {
        use sha2::{Sha256, Digest};
        let mut h = Sha256::new();
        h.update(b"poseidon_placeholder:");
        h.update(&commitment_hash);
        h.finalize().to_vec()
    };

    let id = Uuid::new_v4();

    let insert_result = sqlx::query(
        r#"INSERT INTO verification_records
            (id, user_hash, verification_type, result, valid_until,
             issuer, issuer_signature, commitment_hash, commitment_hash_zk,
             issued_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())"#
    )
    .bind(id)
    .bind(&user_hash)
    .bind(&verification_type)
    .bind(age_result.is_adult)
    .bind(age_result.valid_until)
    .bind("mock")
    .bind(&sig_bytes)
    .bind(&commitment_hash)
    .bind(&commitment_hash_zk)
    .execute(&state.db)
    .await;

    match insert_result {
        Ok(_) => {
            tracing::info!(verification_id = %id, result = age_result.is_adult, "Age verification completed");

            if let (Some(node_url), Some(node_key)) =
                (&state.node_api_url, &state.node_signing_key)
            {
                let commitment_hex = hex::encode(&commitment_hash);
                match node_client::anchor_commitment(
                    &state.http_client,
                    node_url,
                    node_key,
                    &commitment_hex,
                    &verification_type,
                    age_result.valid_until.timestamp(),
                )
                .await
                {
                    Ok(tx_id) => {
                        tracing::info!(tx_id = %tx_id, "On-chain anchor SUCCESS");
                        if let Err(db_err) = sqlx::query(
                            "UPDATE verification_records SET on_chain_tx_id = $1 WHERE id = $2",
                        )
                        .bind(&tx_id)
                        .bind(id)
                        .execute(&state.db)
                        .await
                        {
                            tracing::error!(
                                "Failed to store on_chain_tx_id for verification {}: {}",
                                id, db_err
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!("On-chain anchoring failed (non-fatal): {}", e);
                    }
                }
            }

            HttpResponse::Ok().json(VerificationResponse {
                verification_id: id,
                status: "completed".into(),
            })
        }
        Err(e) => {
            tracing::error!("DB insert failed: {}", e);
            HttpResponse::InternalServerError().json(serde_json::json!({
                "error": "Internal server error"
            }))
        }
    }
}

pub async fn verification_status(
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> HttpResponse {
    let id = path.into_inner();

    let row = sqlx::query_as::<_, (Uuid, String, bool, chrono::DateTime<chrono::Utc>, Vec<u8>, Option<String>, bool)>(
        r#"SELECT id, verification_type, result, valid_until, commitment_hash, on_chain_tx_id, revoked
           FROM verification_records WHERE id = $1"#
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await;

    match row {
        Ok(Some((vid, _vtype, result, valid_until, commitment, tx_id, revoked))) => {
            let status = if revoked { "revoked" } else { "completed" };
            HttpResponse::Ok().json(VerificationStatus {
                verification_id: vid,
                status: status.into(),
                result: Some(result),
                valid_until: Some(valid_until),
                commitment_hash: Some(hex::encode(&commitment)),
                on_chain_tx_id: tx_id,
            })
        }
        Ok(None) => HttpResponse::NotFound().json(serde_json::json!({"error": "Not found"})),
        Err(e) => {
            tracing::error!("DB query failed: {}", e);
            HttpResponse::InternalServerError().json(serde_json::json!({"error": "Internal error"}))
        }
    }
}

pub async fn get_proof(
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> HttpResponse {
    let id = path.into_inner();

    let row = sqlx::query_as::<_, (Vec<u8>, String, bool, chrono::DateTime<chrono::Utc>, Vec<u8>)>(
        r#"SELECT commitment_hash, verification_type, result, valid_until, user_hash
           FROM verification_records WHERE id = $1 AND revoked = FALSE"#
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await;

    match row {
        Ok(Some((_commitment, vtype, result, valid_until, user_hash))) => {
            let now = chrono::Utc::now().timestamp() as u64;
            let expiry = valid_until.timestamp() as u64;

            let user_hash_hex = hex::encode(&user_hash);

            let zk_req = zk_client::ZkGenerateRequest {
                user_hash: user_hash_hex,
                result,
                expiry_timestamp: expiry,
                current_timestamp: now,
            };

            match zk_client::generate_proof(
                &state.http_client,
                &state.zk_service_url,
                &zk_req,
            ).await {
                Ok(zk_resp) => {
                    let pubkey = state.issuer_keypair.verifying_key();
                    HttpResponse::Ok().json(ProofResponse {
                        zk_proof: zk_resp.proof,
                        public_inputs: PublicInputs {
                            commitment_hash: zk_resp.commitment.clone(),
                            verification_type: vtype,
                            issuer_pubkey: hex::encode(pubkey.as_bytes()),
                            timestamp: now as i64,
                        },
                        zk_public_inputs: zk_resp.public_inputs,
                        circuit_type: zk_resp.circuit_type,
                    })
                }
                Err(e) => {
                    tracing::error!("ZK proof generation failed: {}", e);
                    HttpResponse::ServiceUnavailable().json(serde_json::json!({
                        "error": "ZK Service unavailable"
                    }))
                }
            }
        }
        Ok(None) => HttpResponse::NotFound().json(serde_json::json!({"error": "Not found or revoked"})),
        Err(e) => {
            tracing::error!("DB query failed: {}", e);
            HttpResponse::InternalServerError().json(serde_json::json!({"error": "Internal error"}))
        }
    }
}

pub async fn revoke(
    state: web::Data<AppState>,
    body: web::Json<RevokeRequest>,
) -> HttpResponse {
    let hash_bytes = match hex::decode(&body.commitment_hash) {
        Ok(b) if b.len() == 32 => b,
        Ok(_) => return HttpResponse::BadRequest().json(serde_json::json!({"error": "commitment_hash must be 32 bytes (64 hex chars)"})),
        Err(_) => return HttpResponse::BadRequest().json(serde_json::json!({"error": "Invalid hex"})),
    };

    let result = sqlx::query(
        "UPDATE verification_records SET revoked = TRUE, revoked_at = NOW() WHERE commitment_hash = $1"
    )
    .bind(&hash_bytes)
    .execute(&state.db)
    .await;

    match result {
        Ok(r) if r.rows_affected() > 0 => {
            HttpResponse::Ok().json(serde_json::json!({"status": "revoked"}))
        }
        Ok(_) => HttpResponse::NotFound().json(serde_json::json!({"error": "Not found"})),
        Err(e) => {
            tracing::error!("Revoke failed: {}", e);
            HttpResponse::InternalServerError().json(serde_json::json!({"error": "Internal error"}))
        }
    }
}

pub async fn placeholder_501() -> HttpResponse {
    HttpResponse::NotImplemented().json(serde_json::json!({
        "error": "This verification type is not yet implemented",
        "status": "coming_soon"
    }))
}
