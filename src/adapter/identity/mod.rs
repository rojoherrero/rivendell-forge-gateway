use std::time::Duration;

use async_trait::async_trait;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue};
use opentelemetry::trace::Status;
use serde::{Deserialize, Serialize};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::config::UpstreamsConfig;
use crate::domain::errors::GatewayError;
use crate::domain::model::{AuthUser, ServiceHealthMap, SessionTokens};
use crate::domain::ports::{HealthProber, IdentityClient};
use crate::observability::inject_current_http_headers;

#[derive(Serialize)]
struct LoginBody<'a> {
    email: &'a str,
    password: &'a str,
}

#[derive(Serialize)]
struct RefreshBody<'a> {
    refresh_token: &'a str,
}

#[derive(Deserialize)]
struct IdentityTokenResponse {
    access_token: String,
    refresh_token: String,
}

#[derive(Deserialize)]
struct UpstreamErrorBody {
    #[serde(default)]
    message: String,
}

/// HTTP adapter calling `rivendell-forge-identity` for BFF login, refresh, logout, and `/me`.
pub struct HttpIdentityClient {
    base_url: String,
    client: reqwest::Client,
}

impl HttpIdentityClient {
    pub fn new(base_url: String, timeout: Duration) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder().timeout(timeout).build()?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
        })
    }

    fn base_headers(request_id: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        if let Ok(val) = HeaderValue::from_str(request_id) {
            headers.insert("x-request-id", val);
        }
        headers
    }

    fn map_transport_err(err: reqwest::Error, op: &str, span: &tracing::Span) -> GatewayError {
        let gw_err = if err.is_timeout() {
            GatewayError::GatewayTimeout(format!("identity {op} timed out"))
        } else {
            GatewayError::BadGateway(format!("identity {op} unavailable"))
        };
        span.record("otel.status_code", "ERROR");
        span.set_status(Status::error(gw_err.to_string()));
        gw_err
    }

    fn record_response_status(resp: &reqwest::Response, span: &tracing::Span) {
        let status = resp.status();
        span.record("http.response.status_code", i64::from(status.as_u16()));
        if status.is_server_error() {
            span.record("otel.status_code", "ERROR");
            span.set_status(Status::error(format!("HTTP {}", status.as_u16())));
        }
    }

    async fn map_error_status(resp: reqwest::Response, fallback: &str) -> GatewayError {
        let status = resp.status().as_u16();
        let msg = resp
            .json::<UpstreamErrorBody>()
            .await
            .ok()
            .map(|e| e.message)
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| fallback.to_string());
        match status {
            400 => GatewayError::BadRequest(msg),
            401 => GatewayError::Unauthorized(msg),
            403 => GatewayError::Forbidden(msg),
            429 => GatewayError::RateLimited {
                retry_after_secs: 60,
            },
            503 => GatewayError::ServiceUnavailable(msg),
            504 => GatewayError::GatewayTimeout(msg),
            _ => GatewayError::BadGateway(msg),
        }
    }
}

#[async_trait]
impl IdentityClient for HttpIdentityClient {
    async fn login(
        &self,
        email: &str,
        password: &str,
        request_id: &str,
    ) -> Result<SessionTokens, GatewayError> {
        let url = format!("{}/v1/auth/login", self.base_url);
        let span = tracing::info_span!(
            "http.client.identity.login",
            otel.name = "POST /v1/auth/login",
            otel.kind = "client",
            http.request.method = "POST",
            url.full = %url,
            http.response.status_code = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        );
        let mut headers = Self::base_headers(request_id);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let resp = async {
            inject_current_http_headers(&mut headers);
            self.client
                .post(&url)
                .headers(headers)
                .json(&LoginBody { email, password })
                .send()
                .await
        }
        .instrument(span.clone())
        .await
        .map_err(|e| Self::map_transport_err(e, "login", &span))?;

        Self::record_response_status(&resp, &span);
        if !resp.status().is_success() {
            return Err(Self::map_error_status(resp, "invalid email or password").await);
        }
        let body: IdentityTokenResponse = resp
            .json()
            .await
            .map_err(|_| GatewayError::BadGateway("invalid identity login response".into()))?;
        Ok(SessionTokens {
            access_token: body.access_token,
            refresh_token: body.refresh_token,
        })
    }

    async fn refresh(
        &self,
        refresh_token: &str,
        request_id: &str,
    ) -> Result<SessionTokens, GatewayError> {
        let url = format!("{}/v1/auth/refresh", self.base_url);
        let span = tracing::info_span!(
            "http.client.identity.refresh",
            otel.name = "POST /v1/auth/refresh",
            otel.kind = "client",
            http.request.method = "POST",
            url.full = %url,
            http.response.status_code = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        );
        let mut headers = Self::base_headers(request_id);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let resp = async {
            inject_current_http_headers(&mut headers);
            self.client
                .post(&url)
                .headers(headers)
                .json(&RefreshBody { refresh_token })
                .send()
                .await
        }
        .instrument(span.clone())
        .await
        .map_err(|e| Self::map_transport_err(e, "refresh", &span))?;

        Self::record_response_status(&resp, &span);
        if !resp.status().is_success() {
            return Err(Self::map_error_status(resp, "session expired").await);
        }
        let body: IdentityTokenResponse = resp
            .json()
            .await
            .map_err(|_| GatewayError::BadGateway("invalid identity refresh response".into()))?;
        Ok(SessionTokens {
            access_token: body.access_token,
            refresh_token: body.refresh_token,
        })
    }

    async fn logout(&self, refresh_token: &str, request_id: &str) -> Result<(), GatewayError> {
        let url = format!("{}/v1/auth/logout", self.base_url);
        let span = tracing::info_span!(
            "http.client.identity.logout",
            otel.name = "POST /v1/auth/logout",
            otel.kind = "client",
            http.request.method = "POST",
            url.full = %url,
            http.response.status_code = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        );
        let mut headers = Self::base_headers(request_id);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        if let Ok(resp) = async {
            inject_current_http_headers(&mut headers);
            self.client
                .post(&url)
                .headers(headers)
                .json(&RefreshBody { refresh_token })
                .send()
                .await
        }
        .instrument(span.clone())
        .await
        {
            Self::record_response_status(&resp, &span);
        }
        Ok(())
    }

    async fn get_me(&self, access_token: &str, request_id: &str) -> Result<AuthUser, GatewayError> {
        let url = format!("{}/v1/auth/me", self.base_url);
        let span = tracing::info_span!(
            "http.client.identity.me",
            otel.name = "GET /v1/auth/me",
            otel.kind = "client",
            http.request.method = "GET",
            url.full = %url,
            http.response.status_code = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        );
        let mut headers = Self::base_headers(request_id);
        let bearer = HeaderValue::from_str(&format!("Bearer {access_token}"))
            .map_err(|_| GatewayError::Unauthorized("invalid access token format".into()))?;
        headers.insert(AUTHORIZATION, bearer);

        let resp = async {
            inject_current_http_headers(&mut headers);
            self.client.get(&url).headers(headers).send().await
        }
        .instrument(span.clone())
        .await
        .map_err(|e| Self::map_transport_err(e, "me", &span))?;

        Self::record_response_status(&resp, &span);
        if !resp.status().is_success() {
            return Err(Self::map_error_status(resp, "unable to load user profile").await);
        }
        resp.json::<AuthUser>()
            .await
            .map_err(|_| GatewayError::BadGateway("invalid identity profile response".into()))
    }
}

/// Concurrent `/readyz` prober for `GET /bff/health`.
pub struct HttpHealthProber {
    upstreams: UpstreamsConfig,
    client: reqwest::Client,
}

impl HttpHealthProber {
    pub fn new(upstreams: UpstreamsConfig, timeout: Duration) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder().timeout(timeout).build()?;
        Ok(Self { upstreams, client })
    }

    async fn probe_one(&self, base_url: &str, request_id: &str) -> bool {
        let url = format!("{}/readyz", base_url.trim_end_matches('/'));
        let mut headers = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(request_id) {
            headers.insert("x-request-id", val);
        }
        self.client
            .get(url)
            .headers(headers)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }
}

#[async_trait]
impl HealthProber for HttpHealthProber {
    async fn probe_all(&self, request_id: &str) -> ServiceHealthMap {
        let (identity, smiths, materials, commissions) = tokio::join!(
            self.probe_one(&self.upstreams.identity, request_id),
            self.probe_one(&self.upstreams.smiths, request_id),
            self.probe_one(&self.upstreams.materials, request_id),
            self.probe_one(&self.upstreams.commissions, request_id),
        );
        ServiceHealthMap {
            identity,
            smiths,
            materials,
            commissions,
        }
    }
}
