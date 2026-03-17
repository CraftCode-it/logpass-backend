use actix_web::{web, App, HttpServer, HttpResponse};
use ark_bn254::{Bn254, Fr};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, PreparedVerifyingKey, ProvingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use base64::{Engine as _, engine::general_purpose};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

mod circuits;
use circuits::age_verification::AgeVerificationCircuit;

struct ZkState {
    pk: ProvingKey<Bn254>,
    pvk: PreparedVerifyingKey<Bn254>,
}

#[derive(Debug, Deserialize)]
struct GenerateProofRequest {
    user_hash: String,
    result: bool,
    expiry_timestamp: u64,
    current_timestamp: u64,
}

#[derive(Debug, Serialize)]
struct GenerateProofResponse {
    proof: String,
    public_inputs: Vec<String>,
    commitment: String,
    circuit_type: String,
    constraints: u32,
    proving_time_ms: u64,
}

#[derive(Debug, Deserialize)]
struct VerifyProofRequest {
    proof: String,
    public_inputs: Vec<String>,
}

#[derive(Debug, Serialize)]
struct VerifyProofResponse {
    valid: bool,
    circuit_type: String,
    verification_time_ms: u64,
}

async fn health(state: web::Data<Arc<ZkState>>) -> HttpResponse {
    let _ = &state.pk;
    HttpResponse::Ok().json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "circuits": ["age_verification_v1"],
        "groth16_ready": true
    }))
}

async fn generate_proof(
    body: web::Json<GenerateProofRequest>,
    state: web::Data<Arc<ZkState>>,
) -> HttpResponse {
    let start = std::time::Instant::now();

    let hex_str = body.user_hash.trim_start_matches("0x");
    if hex_str.len() > 16 {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid user_hash format"
        }));
    }
    let user_hash_u64 = match u64::from_str_radix(hex_str, 16) {
        Ok(v) => v,
        Err(_) => {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid user_hash format"
            }));
        }
    };

    let user_hash = Fr::from(user_hash_u64);
    let result_field = if body.result { Fr::from(1u64) } else { Fr::from(0u64) };
    let expiry_ts = Fr::from(body.expiry_timestamp);
    let current_ts = Fr::from(body.current_timestamp);

    let commitment = user_hash + result_field * Fr::from(997u64);

    let circuit = AgeVerificationCircuit::new(
        user_hash, result_field, expiry_ts, commitment, current_ts,
    );

    let mut rng = ark_std::rand::thread_rng();
    let proof = match Groth16::<Bn254>::prove(&state.pk, circuit, &mut rng) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("Proof generation failed: {}", e);
            return HttpResponse::InternalServerError().json(serde_json::json!({
                "error": "Proof generation failed"
            }));
        }
    };

    let elapsed = start.elapsed().as_millis() as u64;

    let mut proof_bytes = Vec::new();
    if let Err(e) = proof.serialize_compressed(&mut proof_bytes) {
        tracing::error!("Failed to serialize proof: {}", e);
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "Proof serialization failed"
        }));
    }
    let proof_b64 = general_purpose::STANDARD.encode(&proof_bytes);

    let public_inputs = vec![commitment, current_ts];
    let mut pi_hex: Vec<String> = Vec::with_capacity(public_inputs.len());
    for f in &public_inputs {
        let mut buf = Vec::new();
        if let Err(e) = f.serialize_compressed(&mut buf) {
            tracing::error!("Failed to serialize public input: {}", e);
            return HttpResponse::InternalServerError().json(serde_json::json!({
                "error": "Public input serialization failed"
            }));
        }
        pi_hex.push(hex::encode(&buf));
    }

    let mut commitment_bytes = Vec::new();
    if let Err(e) = commitment.serialize_compressed(&mut commitment_bytes) {
        tracing::error!("Failed to serialize commitment: {}", e);
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "Commitment serialization failed"
        }));
    }

    tracing::info!(
        "Proof generated in {}ms, proof_size={}B",
        elapsed,
        proof_bytes.len()
    );

    HttpResponse::Ok().json(GenerateProofResponse {
        proof: proof_b64,
        public_inputs: pi_hex,
        commitment: hex::encode(&commitment_bytes),
        circuit_type: "age_verification_v1".into(),
        constraints: 200,
        proving_time_ms: elapsed,
    })
}

async fn verify_proof(
    body: web::Json<VerifyProofRequest>,
    state: web::Data<Arc<ZkState>>,
) -> HttpResponse {
    let start = std::time::Instant::now();

    let proof_bytes = match general_purpose::STANDARD.decode(&body.proof) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("Invalid proof encoding: {}", e);
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid proof encoding"
            }));
        }
    };

    let proof = match ark_groth16::Proof::<Bn254>::deserialize_compressed(&proof_bytes[..]) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("Invalid proof deserialization: {}", e);
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid proof format"
            }));
        }
    };

    let mut public_inputs = Vec::new();
    for pi_hex in &body.public_inputs {
        let bytes = match hex::decode(pi_hex) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!("Invalid public input encoding: {}", e);
                return HttpResponse::BadRequest().json(serde_json::json!({
                    "error": "Invalid public input encoding"
                }));
            }
        };
        match Fr::deserialize_compressed(&bytes[..]) {
            Ok(f) => public_inputs.push(f),
            Err(e) => {
                tracing::error!("Invalid public input deserialization: {}", e);
                return HttpResponse::BadRequest().json(serde_json::json!({
                    "error": "Invalid public input format"
                }));
            }
        }
    }

    let valid = match Groth16::<Bn254>::verify_with_processed_vk(&state.pvk, &public_inputs, &proof) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("Verification failed: {}", e);
            return HttpResponse::InternalServerError().json(serde_json::json!({
                "error": "Verification failed"
            }));
        }
    };

    let elapsed = start.elapsed().as_millis() as u64;

    tracing::info!("Proof verification: valid={}, time={}ms", valid, elapsed);

    HttpResponse::Ok().json(VerifyProofResponse {
        valid,
        circuit_type: "age_verification_v1".into(),
        verification_time_ms: elapsed,
    })
}

async fn verifying_key(state: web::Data<Arc<ZkState>>) -> HttpResponse {
    let vk = &state.pvk.vk;
    let mut vk_bytes = Vec::new();
    if let Err(e) = vk.serialize_compressed(&mut vk_bytes) {
        tracing::error!("Failed to serialize verifying key: {}", e);
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "Failed to export verifying key"
        }));
    }
    HttpResponse::Ok().json(serde_json::json!({
        "verifying_key": general_purpose::STANDARD.encode(&vk_bytes),
        "circuit_type": "age_verification_v1",
        "curve": "BN254"
    }))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let params_dir = std::env::var("ZK_PARAMS_DIR").unwrap_or_else(|_| "/app/params".to_string());
    let params_dir = Path::new(&params_dir);
    let pk_path = params_dir.join("pk.bin");
    let vk_path = params_dir.join("vk.bin");

    let setup_start = std::time::Instant::now();

    let (pk, pvk) = if pk_path.exists() && vk_path.exists() {
        tracing::info!("Loading existing Groth16 keys from {} ...", params_dir.display());
        let pk_bytes = std::fs::read(&pk_path).expect("Failed to read pk.bin");
        let vk_bytes = std::fs::read(&vk_path).expect("Failed to read vk.bin");
        let pk = ProvingKey::<Bn254>::deserialize_compressed(&pk_bytes[..])
            .expect("Failed to deserialize proving key");
        let vk = ark_groth16::VerifyingKey::<Bn254>::deserialize_compressed(&vk_bytes[..])
            .expect("Failed to deserialize verifying key");
        let pvk = Groth16::<Bn254>::process_vk(&vk)
            .expect("Failed to process verifying key");
        tracing::info!(
            "Loaded Groth16 keys in {}ms",
            setup_start.elapsed().as_millis()
        );
        (pk, pvk)
    } else {
        tracing::info!("Generating new Groth16 proving/verifying keys (trusted setup)...");
        let circuit = AgeVerificationCircuit::empty();
        let mut rng = ark_std::rand::thread_rng();
        let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit, &mut rng)
            .expect("Failed to generate proving key");
        let pvk = Groth16::<Bn254>::process_vk(&vk)
            .expect("Failed to process verifying key");

        if let Err(e) = std::fs::create_dir_all(params_dir) {
            tracing::warn!("Could not create params dir: {e}");
        } else {
            let mut pk_buf = Vec::new();
            pk.serialize_compressed(&mut pk_buf).unwrap();
            std::fs::write(&pk_path, &pk_buf).expect("Failed to write pk.bin");

            let mut vk_buf = Vec::new();
            vk.serialize_compressed(&mut vk_buf).unwrap();
            std::fs::write(&vk_path, &vk_buf).expect("Failed to write vk.bin");
            tracing::info!("Persisted Groth16 keys to {}", params_dir.display());
        }

        tracing::info!(
            "Trusted setup complete in {}ms",
            setup_start.elapsed().as_millis()
        );
        (pk, pvk)
    };

    let state = Arc::new(ZkState { pk, pvk });

    tracing::info!("Starting ZK Service on 0.0.0.0:8081");

    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(state.clone()))
            .route("/health", web::get().to(health))
            .route("/generate_proof", web::post().to(generate_proof))
            .route("/verify_proof", web::post().to(verify_proof))
            .route("/verifying_key", web::get().to(verifying_key))
    })
    .client_request_timeout(std::time::Duration::from_secs(120))
    .bind("0.0.0.0:8081")?
    .run()
    .await
}
