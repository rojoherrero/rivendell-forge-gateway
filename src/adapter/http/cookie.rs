use std::time::Duration;

use http::header::COOKIE;
use http::HeaderMap;

/// Extracts a named cookie value from incoming `Cookie` headers.
pub fn extract_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if k.trim() == cookie_name {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

/// Builds a hardened `Set-Cookie` header value (`HttpOnly; SameSite=Lax; Path=/`).
pub fn build_session_cookie(
    cookie_name: &str,
    sealed_value: &str,
    max_age: Duration,
    secure: bool,
) -> String {
    let mut header = format!(
        "{cookie_name}={sealed_value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        max_age.as_secs()
    );
    if secure {
        header.push_str("; Secure");
    }
    header
}

/// Builds a `Set-Cookie` header that immediately expires and clears the session cookie.
pub fn build_clear_cookie(cookie_name: &str, secure: bool) -> String {
    let mut header = format!("{cookie_name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    if secure {
        header.push_str("; Secure");
    }
    header
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn extracts_and_formats_session_cookies() {
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            HeaderValue::from_static("other=1; forge_session=v1.abc123; theme=dark"),
        );
        assert_eq!(
            extract_cookie(&headers, "forge_session").as_deref(),
            Some("v1.abc123")
        );
        assert!(extract_cookie(&headers, "missing").is_none());

        let set = build_session_cookie("forge_session", "v1.xyz", Duration::from_secs(3600), true);
        assert!(set.contains("HttpOnly"));
        assert!(set.contains("SameSite=Lax"));
        assert!(set.contains("Max-Age=3600"));
        assert!(set.contains("Secure"));

        let cleared = build_clear_cookie("forge_session", false);
        assert!(cleared.contains("Max-Age=0"));
        assert!(!cleared.contains("Secure"));
    }
}
