#![forbid(unsafe_code)]
//! Cloudflare trace parsing and an opt-in HTTP/3 canary.
//!
//! The default build has no HTTP client. Enable `h3-canary` to pull in
//! `reqwest` with its HTTP/3 support.

use std::collections::BTreeMap;

/// Parsed `/cdn-cgi/trace` response plus an optional measured request time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfTrace {
    pub colo: String,
    pub asn: String,
    pub warp: String,
    /// Elapsed time for the HTTP/3 trace request, in milliseconds.
    pub h3_rtt_ms: Option<u32>,
}

/// Parse Cloudflare's `key=value` trace body.
///
/// Unknown keys are ignored and missing keys become `?` (or `off` for warp).
pub fn parse_trace(body: &str, h3_rtt_ms: Option<u32>) -> CfTrace {
    let map: BTreeMap<&str, &str> = body
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();

    CfTrace {
        colo: map.get("colo").copied().unwrap_or("?").to_string(),
        asn: map.get("asn").copied().unwrap_or("?").to_string(),
        warp: map.get("warp").copied().unwrap_or("off").to_string(),
        h3_rtt_ms,
    }
}

/// Build a client that speaks HTTP/3 directly, without TCP fallback.
#[cfg(feature = "h3-canary")]
pub fn h3_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .http3_prior_knowledge()
        .timeout(std::time::Duration::from_secs(5))
        .build()
}

/// Fetch the Cloudflare trace over HTTP/3 and measure the elapsed request time.
#[cfg(feature = "h3-canary")]
pub async fn fetch_cf_trace_h3(client: &reqwest::Client) -> Result<CfTrace, reqwest::Error> {
    let started = std::time::Instant::now();
    let text = client
        .get("https://speed.cloudflare.com/cdn-cgi/trace")
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    Ok(parse_trace(&text, Some(elapsed_ms)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_fields() {
        let body = "\
fl=123f45
h=speed.cloudflare.com
ip=203.0.113.7
asn=13335
ts=1700000000.123
visit_scheme=https
uag=curl/8.0
colo=SJC
sliver=none
http=http/3
loc=US
tls=TLSv1.3
sni=plaintext
warp=on
gateway=off
rbi=off
kex=X25519
";
        let trace = parse_trace(body, Some(23));
        assert_eq!(trace.colo, "SJC");
        assert_eq!(trace.asn, "13335");
        assert_eq!(trace.warp, "on");
        assert_eq!(trace.h3_rtt_ms, Some(23));
    }

    #[test]
    fn missing_fields_get_defaults() {
        let trace = parse_trace("colo=IAD\n", None);
        assert_eq!(trace.colo, "IAD");
        assert_eq!(trace.asn, "?");
        assert_eq!(trace.warp, "off");
        assert_eq!(trace.h3_rtt_ms, None);
    }

    #[test]
    fn ignores_malformed_lines_and_duplicates_take_last() {
        let trace = parse_trace("not-a-pair\ncolo=LAX\ncolo=SFO\n", None);
        assert_eq!(trace.colo, "SFO");
    }
}
