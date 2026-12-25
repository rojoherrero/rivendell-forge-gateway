use std::time::Duration;

use serde::{de, Deserialize, Deserializer};

/// Parses Go/YAML-style durations (`ms`, `s`, `m`, `h`) into `std::time::Duration`.
pub fn parse_duration_str(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("duration must not be empty".to_string());
    }
    if let Some(num) = s.strip_suffix("ms") {
        let v: u64 = num
            .trim()
            .parse()
            .map_err(|_| format!("invalid millisecond duration {raw:?}"))?;
        return Ok(Duration::from_millis(v));
    }
    if let Some(num) = s.strip_suffix('s') {
        let v: u64 = num
            .trim()
            .parse()
            .map_err(|_| format!("invalid second duration {raw:?}"))?;
        return Ok(Duration::from_secs(v));
    }
    if let Some(num) = s.strip_suffix('m') {
        let v: u64 = num
            .trim()
            .parse()
            .map_err(|_| format!("invalid minute duration {raw:?}"))?;
        return Ok(Duration::from_secs(v.saturating_mul(60)));
    }
    if let Some(num) = s.strip_suffix('h') {
        let v: u64 = num
            .trim()
            .parse()
            .map_err(|_| format!("invalid hour duration {raw:?}"))?;
        return Ok(Duration::from_secs(v.saturating_mul(3600)));
    }
    Err(format!(
        "unsupported duration format {raw:?} (expected ms, s, m, or h)"
    ))
}

pub fn deserialize_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    parse_duration_str(&raw).map_err(de::Error::custom)
}
