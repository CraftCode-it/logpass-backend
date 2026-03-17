use actix_web::{web, App, HttpServer};
use sqlx::postgres::PgPoolOptions;
use std::env;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

mod identity;
mod middleware;
mod models;
mod node_client;
mod routes;
mod verifier_routes;
mod zk_client;

pub struct AppState {
    pub db: sqlx::PgPool,
    pub issuer_keypair: ed25519_dalek::SigningKey,
    pub api_key: String,
    pub zk_service_url: String,
    pub node_api_url: Option<String>,
    pub node_signing_key: Option<ed25519_dalek::SigningKey>,
    pub http_client: reqwest::Client,
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let database_url = env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set");
    let api_key = env::var("API_KEY")
        .expect("API_KEY must be set");
    let zk_service_url = env::var("ZK_SERVICE_URL")
        .unwrap_or_else(|_| "http://zk-service:8081".to_string());
    let node_api_url = env::var("NODE_API_URL").ok();

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await
        .expect("Failed to connect to PostgreSQL");

    tracing::info!("Connected to PostgreSQL");

    let issuer_keypair = identity::load_or_generate_issuer_key();

    let node_signing_key = env::var("NODE_SIGNING_KEY").ok().and_then(|hex_key| {
        if hex_key.len() != 64 {
            tracing::warn!("NODE_SIGNING_KEY has invalid length, ignoring");
            return None;
        }
        let bytes = hex::decode(&hex_key).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(ed25519_dalek::SigningKey::from_bytes(&arr))
    });

    if node_api_url.is_some() && node_signing_key.is_some() {
        tracing::info!("LogPass Node API: {} — on-chain anchoring ENABLED", node_api_url.as_ref().unwrap());
    } else if node_api_url.is_some() {
        tracing::warn!("NODE_API_URL set but NODE_SIGNING_KEY missing — on-chain anchoring disabled");
    } else {
        tracing::warn!("NODE_API_URL not set — on-chain anchoring disabled");
    }

    let state = web::Data::new(AppState {
        db: pool,
        issuer_keypair,
        api_key,
        zk_service_url,
        node_api_url,
        node_signing_key,
        http_client: reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("Failed to build HTTP client"),
    });

    tracing::info!("Starting Verification Service on 0.0.0.0:8080");

    HttpServer::new(move || {
        App::new()
            .app_data(state.clone())
            .wrap(middleware::ApiKeyAuth::new(state.api_key.clone()))
            .route("/health", web::get().to(routes::health))
            .route("/issuer/pubkey", web::get().to(routes::issuer_pubkey))
            .route("/verify/age", web::post().to(routes::verify_age))
            .route("/verify/{id}/status", web::get().to(routes::verification_status))
            .route("/verify/{id}/proof", web::get().to(routes::get_proof))
            .route("/verify/residency", web::post().to(routes::placeholder_501))
            .route("/verify/license", web::post().to(routes::placeholder_501))
            .route("/verify/kyc", web::post().to(routes::placeholder_501))
            .route("/verify/health", web::post().to(routes::placeholder_501))
            .route("/issuer/revoke", web::post().to(routes::revoke))
            .route("/verifier/request", web::post().to(verifier_routes::create_request))
            .route("/verifier/request/{id}", web::get().to(verifier_routes::get_request_status))
            .route("/verifier/fulfill/{id}", web::post().to(verifier_routes::fulfill_request))
    })
    .bind("0.0.0.0:8080")?
    .run()
    .await
}
