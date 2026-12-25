use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use futures::TryStreamExt;
use http::header::{AUTHORIZATION, COOKIE, HOST};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use tracing::Instrument;

use crate::config::UpstreamsConfig;
use crate::domain::errors::GatewayError;
use crate::domain::model::{RouteDecision, UpstreamKind};
use crate::observability::inject_current_http_headers;

/// Parameters for a single proxied HTTP request.
pub struct ForwardRequest<'a> {
    pub decision: &'a RouteDecision,
    pub method: Method,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub incoming_headers: &'a HeaderMap,
    pub body_bytes: bytes::Bytes,
    pub request_id: &'a str,
    pub resolved_bearer: Option<&'a str>,
}

/// Streaming HTTP reverse proxy forwarding requests to microservices and MFE containers.
/// Preserves `Cache-Control`, `Content-Type`, `Content-Encoding`, and streams `.wasm` bodies
/// with constant memory.
#[derive(Clone)]
pub struct HttpReverseProxy {
    upstreams: UpstreamsConfig,
    client: reqwest::Client,
    max_body_bytes: usize,
}

impl HttpReverseProxy {
    pub fn new(
        upstreams: UpstreamsConfig,
        request_timeout: Duration,
        max_body_bytes: usize,
    ) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .timeout(request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            upstreams,
            client,
            max_body_bytes,
        })
    }

    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    pub fn target_url(&self, decision: &RouteDecision, path: &str, query: Option<&str>) -> String {
        let base = match decision.upstream {
            UpstreamKind::Identity => &self.upstreams.identity,
            UpstreamKind::Smiths => &self.upstreams.smiths,
            UpstreamKind::Materials => &self.upstreams.materials,
            UpstreamKind::Commissions => &self.upstreams.commissions,
            UpstreamKind::Web => &self.upstreams.web,
            UpstreamKind::MfInventory => &self.upstreams.mf_inventory,
            UpstreamKind::MfWorkforce => &self.upstreams.mf_workforce,
            UpstreamKind::MfCommerce => &self.upstreams.mf_commerce,
        };
        let upstream_path = if let Some(rewrite) = decision.rewrite_path {
            rewrite.to_string()
        } else if let Some(prefix) = decision.strip_prefix {
            let rest = path.strip_prefix(prefix).unwrap_or(path);
            if rest.is_empty() {
                "/".to_string()
            } else {
                rest.to_string()
            }
        } else {
            path.to_string()
        };

        let base = base.trim_end_matches('/');
        match query.filter(|q| !q.is_empty()) {
            Some(q) => format!("{base}{upstream_path}?{q}"),
            None => format!("{base}{upstream_path}"),
        }
    }

    pub async fn forward(&self, req: ForwardRequest<'_>) -> Result<Response, GatewayError> {
        let url = self.target_url(req.decision, req.path, req.query);
        let mut out_headers = HeaderMap::new();

        for (name, value) in req.incoming_headers {
            if is_hop_by_hop(name) || *name == HOST {
                continue;
            }
            if req.decision.strip_cookies && *name == COOKIE {
                continue;
            }
            if req.resolved_bearer.is_some() && *name == AUTHORIZATION {
                continue;
            }
            out_headers.append(name.clone(), value.clone());
        }

        if let Some(token) = req.resolved_bearer {
            let val = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| GatewayError::Unauthorized("invalid bearer token".into()))?;
            out_headers.insert(AUTHORIZATION, val);
        }

        if let Ok(req_id) = HeaderValue::from_str(req.request_id) {
            out_headers.insert("x-request-id", req_id);
        }

        // Propagate W3C traceparent/tracestate from the gateway's active SERVER span.
        inject_current_http_headers(&mut out_headers);

        let span = tracing::info_span!(
            "http.client.proxy",
            otel.name = %format!("{} {}", req.method, req.path),
            otel.kind = "client",
            http.request.method = %req.method,
            url.full = %url,
        );

        let upstream_resp = self
            .client
            .request(req.method, &url)
            .headers(out_headers)
            .body(req.body_bytes)
            .send()
            .instrument(span)
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    GatewayError::GatewayTimeout("upstream service timed out".to_string())
                } else {
                    GatewayError::BadGateway("upstream service unavailable".to_string())
                }
            })?;

        let status = StatusCode::from_u16(upstream_resp.status().as_u16())
            .unwrap_or(StatusCode::BAD_GATEWAY);
        let mut builder = Response::builder().status(status);
        if let Some(headers) = builder.headers_mut() {
            for (name, value) in upstream_resp.headers() {
                if is_hop_by_hop(name) {
                    continue;
                }
                headers.append(name.clone(), value.clone());
            }
        }

        let stream = upstream_resp.bytes_stream().map_err(std::io::Error::other);
        builder
            .body(Body::from_stream(stream))
            .map_err(|e| GatewayError::Internal(format!("build proxy response: {e}")))
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
