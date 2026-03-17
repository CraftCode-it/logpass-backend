use actix_web::{web, HttpResponse};
use chrono::Utc;
use uuid::Uuid;

use crate::zk_client;
use crate::AppState;

#[derive(Debug, serde::Deserialize)]
pub struct CreateRequestBody {
    pub verifier_name: Option<String>,
    pub request_type: Option<String>,
    pub min_age: Option<i32>,
}

#[derive(Debug, serde::Serialize)]
pub struct RequestResponse {
    pub request_id: Uuid,
    pub status: String,
    pub qr_payload: String,
}

#[derive(Debug, serde::Serialize)]
pub struct RequestStatus {
    pub request_id: Uuid,
    pub status: String,
    pub verifier_name: String,
    pub request_type: String,
    pub min_age: i32,
    pub proof_valid: Option<bool>,
    pub fulfilled_at: Option<String>,
    pub expires_at: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct FulfillBody {
    pub zk_proof: String,
    pub zk_public_inputs: Vec<String>,
}

pub async fn create_request(
    state: web::Data<AppState>,
    body: web::Json<CreateRequestBody>,
) -> HttpResponse {
    let verifier_name = body.verifier_name.clone().unwrap_or_else(|| "anonymous".into());
    if verifier_name.len() > 64 {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "verifier_name must be at most 64 characters"}));
    }
    let request_type = body.request_type.clone().unwrap_or_else(|| "age_18".into());
    if request_type.len() > 32 {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "request_type must be at most 32 characters"}));
    }
    let min_age = body.min_age.unwrap_or(18);
    if min_age < 1 || min_age > 120 {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "min_age must be between 1 and 120"}));
    }

    let id = Uuid::new_v4();

    let result = sqlx::query(
        r#"INSERT INTO verification_requests (id, verifier_name, request_type, min_age)
           VALUES ($1, $2, $3, $4)"#,
    )
    .bind(id)
    .bind(&verifier_name)
    .bind(&request_type)
    .bind(min_age)
    .execute(&state.db)
    .await;

    match result {
        Ok(_) => {
            let qr_payload = serde_json::json!({
                "type": "logpass_verify",
                "request_id": id.to_string(),
                "verifier": verifier_name,
                "request_type": request_type,
                "min_age": min_age,
            })
            .to_string();

            HttpResponse::Ok().json(RequestResponse {
                request_id: id,
                status: "pending".into(),
                qr_payload,
            })
        }
        Err(e) => {
            tracing::error!("Failed to create request: {}", e);
            HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": "Internal error"}))
        }
    }
}

pub async fn get_request_status(
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> HttpResponse {
    let id = path.into_inner();

    let row = sqlx::query_as::<_, (Uuid, String, String, String, i32, Option<bool>, Option<chrono::DateTime<Utc>>, chrono::DateTime<Utc>)>(
        r#"SELECT id, status, verifier_name, request_type, min_age, proof_valid, fulfilled_at, expires_at
           FROM verification_requests WHERE id = $1"#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await;

    match row {
        Ok(Some((rid, status, vname, rtype, mage, pvalid, fulfilled, expires))) => {
            if status == "pending" && expires < Utc::now() {
                let _ = sqlx::query(
                    "UPDATE verification_requests SET status = 'expired' WHERE id = $1 AND status = 'pending'"
                )
                    .bind(id)
                    .execute(&state.db)
                    .await;
                return HttpResponse::Ok().json(RequestStatus {
                    request_id: rid,
                    status: "expired".into(),
                    verifier_name: vname,
                    request_type: rtype,
                    min_age: mage,
                    proof_valid: None,
                    fulfilled_at: None,
                    expires_at: expires.to_rfc3339(),
                });
            }
            HttpResponse::Ok().json(RequestStatus {
                request_id: rid,
                status,
                verifier_name: vname,
                request_type: rtype,
                min_age: mage,
                proof_valid: pvalid,
                fulfilled_at: fulfilled.map(|f| f.to_rfc3339()),
                expires_at: expires.to_rfc3339(),
            })
        }
        Ok(None) => HttpResponse::NotFound().json(serde_json::json!({"error": "Not found"})),
        Err(e) => {
            tracing::error!("DB query failed: {}", e);
            HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": "Internal error"}))
        }
    }
}

pub async fn fulfill_request(
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    body: web::Json<FulfillBody>,
) -> HttpResponse {
    let id = path.into_inner();

    let verify_req = zk_client::ZkVerifyRequest {
        proof: body.zk_proof.clone(),
        public_inputs: body.zk_public_inputs.clone(),
    };

    let is_valid = match zk_client::verify_proof(
        &state.http_client,
        &state.zk_service_url,
        &verify_req,
    )
    .await
    {
        Ok(resp) => resp.valid,
        Err(e) => {
            tracing::error!("ZK verification failed: {}", e);
            return HttpResponse::ServiceUnavailable()
                .json(serde_json::json!({"error": "ZK service unavailable"}));
        }
    };

    let new_status = if is_valid { "fulfilled" } else { "rejected" };
    let pi_json = serde_json::to_value(&body.zk_public_inputs).unwrap_or_default();

    let update_result = sqlx::query(
        r#"UPDATE verification_requests
           SET status = $1, zk_proof = $2, zk_public_inputs = $3, proof_valid = $4, fulfilled_at = NOW()
           WHERE id = $5 AND status = 'pending' AND expires_at > NOW()"#,
    )
    .bind(new_status)
    .bind(&body.zk_proof)
    .bind(&pi_json)
    .bind(is_valid)
    .bind(id)
    .execute(&state.db)
    .await;

    match update_result {
        Ok(r) if r.rows_affected() == 1 => {
            HttpResponse::Ok().json(serde_json::json!({
                "request_id": id,
                "status": new_status,
                "proof_valid": is_valid,
            }))
        }
        Ok(_) => {
            let row = sqlx::query_as::<_, (String,)>(
                "SELECT status FROM verification_requests WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&state.db)
            .await;

            match row {
                Ok(Some((status,))) => HttpResponse::Conflict().json(serde_json::json!({
                    "error": format!("Request cannot be fulfilled (current status: {})", status)
                })),
                Ok(None) => HttpResponse::NotFound().json(serde_json::json!({"error": "Not found"})),
                Err(e) => {
                    tracing::error!("DB query failed: {}", e);
                    HttpResponse::InternalServerError()
                        .json(serde_json::json!({"error": "Internal error"}))
                }
            }
        }
        Err(e) => {
            tracing::error!("DB update failed: {}", e);
            HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": "Internal error"}))
        }
    }
}
