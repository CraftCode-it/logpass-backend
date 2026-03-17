use actix_web::{
    body::EitherBody,
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    Error, HttpResponse,
};
use std::future::{ready, Ready, Future};
use std::pin::Pin;
use std::sync::Arc;
use subtle::ConstantTimeEq;

pub struct ApiKeyAuth {
    api_key: Arc<String>,
}

impl ApiKeyAuth {
    pub fn new(api_key: String) -> Self {
        Self {
            api_key: Arc::new(api_key),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for ApiKeyAuth
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = ApiKeyAuthMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(ApiKeyAuthMiddleware {
            service,
            api_key: self.api_key.clone(),
        }))
    }
}

pub struct ApiKeyAuthMiddleware<S> {
    service: S,
    api_key: Arc<String>,
}

const PUBLIC_PATHS: &[&str] = &["/health", "/issuer/pubkey"];
const PUBLIC_PREFIXES: &[&str] = &["/verifier/fulfill/"];
const PUBLIC_EXACT_GET_PREFIXES: &[&str] = &["/verifier/request/"];

impl<S, B> Service<ServiceRequest> for ApiKeyAuthMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let path = req.path().to_string();

        let method = req.method().clone();
        let is_public = PUBLIC_PATHS.iter().any(|p| path == *p)
            || PUBLIC_PREFIXES.iter().any(|p| path.starts_with(p))
            || (method == actix_web::http::Method::GET
                && PUBLIC_EXACT_GET_PREFIXES.iter().any(|p| path.starts_with(p)));
        if is_public {
            let fut = self.service.call(req);
            return Box::pin(async move {
                let res = fut.await?;
                Ok(res.map_into_left_body())
            });
        }

        let key_header = req
            .headers()
            .get("X-API-Key")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let valid = key_header
            .as_ref()
            .map(|k| k.as_bytes().ct_eq(self.api_key.as_bytes()).into())
            .unwrap_or(false);

        if !valid {
            let response = HttpResponse::Unauthorized()
                .json(serde_json::json!({"error": "Missing or invalid API key"}));
            return Box::pin(async move {
                Ok(req.into_response(response).map_into_right_body())
            });
        }

        let fut = self.service.call(req);
        Box::pin(async move {
            let res = fut.await?;
            Ok(res.map_into_left_body())
        })
    }
}
