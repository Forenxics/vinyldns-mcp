//! AWS Signature Version 4 request signing, as verified by the VinylDNS API.
//!
//! VinylDNS authenticates API calls with an AWS SigV4-style `Authorization`
//! header (see `Aws4Authenticator.scala` in the VinylDNS repository). The
//! server re-derives the signature from the request, so the canonical form
//! produced here must match the server's exactly:
//!
//! * the path is the *decoded* request path;
//! * query parameters are decoded, re-encoded with RFC 3986 unreserved
//!   characters left as-is, and sorted by `(key, value)`;
//! * only the headers listed in `SignedHeaders` are canonicalised. We sign
//!   `host` and `x-amz-date`, which the server reads verbatim from the request.
//!
//! The region and service name are part of the credential scope but are not
//! checked by VinylDNS, so any stable values work.

use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const SIGNED_HEADERS: &str = "host;x-amz-date";

/// Characters that are percent-encoded in query strings: everything except
/// the RFC 3986 unreserved set (`A-Z a-z 0-9 - _ . ~`).
pub const QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

/// Encodes a single query-string component the way the VinylDNS server does.
pub fn encode_component(s: &str) -> String {
    utf8_percent_encode(s, QUERY_ENCODE_SET).to_string()
}

/// Headers to attach to a signed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    /// Value for the `Authorization` header.
    pub authorization: String,
    /// Value for the `X-Amz-Date` header.
    pub x_amz_date: String,
}

/// Signs requests with a VinylDNS access key and secret key.
///
/// The secret key, and the signing keys derived from it, are wiped from
/// memory when dropped.
#[derive(Clone)]
pub struct Signer {
    access_key: String,
    secret_key: Zeroizing<String>,
    region: String,
    service: String,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("region", &self.region)
            .field("service", &self.service)
            .finish()
    }
}

impl Signer {
    pub fn new(
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        region: impl Into<String>,
        service: impl Into<String>,
    ) -> Self {
        Self {
            access_key: access_key.into(),
            secret_key: Zeroizing::new(secret_key.into()),
            region: region.into(),
            service: service.into(),
        }
    }

    /// The access key, which is not secret.
    pub fn access_key(&self) -> &str {
        &self.access_key
    }

    /// Produces the `Authorization` and `X-Amz-Date` headers for a request.
    pub fn sign(&self, method: &str, url: &Url, body: &[u8], now: SystemTime) -> SignedHeaders {
        let amz_date = amz_date(now);
        let date = amz_date[..8].to_string();
        let scope = format!("{date}/{}/{}/aws4_request", self.region, self.service);

        let canonical = canonical_request(method, url, &amz_date, body);
        let string_to_sign = format!("{ALGORITHM}\n{amz_date}\n{scope}\n{}", sha256_hex(canonical.as_bytes()));

        let mut key = Zeroizing::new(format!("AWS4{}", self.secret_key.as_str()).into_bytes());
        for part in scope.split('/') {
            key = Zeroizing::new(hmac_sha256(&key, part.as_bytes()));
        }
        let signature = hex::encode(hmac_sha256(&key, string_to_sign.as_bytes()));

        SignedHeaders {
            authorization: format!(
                "{ALGORITHM} Credential={}/{scope}, SignedHeaders={SIGNED_HEADERS}, Signature={signature}",
                self.access_key
            ),
            x_amz_date: amz_date,
        }
    }
}

/// Value of the `Host` header an HTTP client sends for `url`
/// (the port is included only when it is not the scheme default).
pub fn host_header(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

/// Builds the SigV4 canonical request string.
pub fn canonical_request(method: &str, url: &Url, amz_date: &str, body: &[u8]) -> String {
    let path = percent_decode_str(url.path()).decode_utf8_lossy();
    let path = if path.is_empty() { "/".into() } else { path };

    let mut params: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (encode_component(&k), encode_component(&v)))
        .collect();
    params.sort();
    let query = params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    format!(
        "{method}\n{path}\n{query}\nhost:{}\nx-amz-date:{amz_date}\n\n{SIGNED_HEADERS}\n{}",
        host_header(url),
        sha256_hex(body)
    )
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Formats a time as the UTC `x-amz-date` value, `YYYYMMDDTHHMMSSZ`. Times
/// before 1970 are clamped to the epoch; the clock is never that far off.
fn amz_date(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).map_or_else(
        |_| {
            tracing::warn!("system clock is before 1970; request signatures will be rejected");
            0
        },
        |d| d.as_secs(),
    );
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Converts days since 1970-01-01 to a proleptic Gregorian (year, month, day),
/// using Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// 2015-08-30T12:36:00Z, the time used by the AWS SigV4 test suite.
    fn fixed_time() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_440_938_160)
    }

    #[test]
    fn formats_amz_dates() {
        let at = |secs| amz_date(UNIX_EPOCH + Duration::from_secs(secs));
        assert_eq!(amz_date(fixed_time()), "20150830T123600Z");
        assert_eq!(at(0), "19700101T000000Z");
        assert_eq!(at(951_782_400), "20000229T000000Z"); // leap day in a year divisible by 400
        assert_eq!(at(4_107_542_399), "21000228T235959Z"); // 2100 is not a leap year
        assert_eq!(at(4_107_542_400), "21000301T000000Z");
        assert_eq!(at(1_798_761_599), "20261231T235959Z");
        assert_eq!(amz_date(UNIX_EPOCH - Duration::from_secs(1)), "19700101T000000Z");
    }

    /// Every day from 1970 to about 2380 follows the previous one, and
    /// February has 29 days exactly in Gregorian leap years.
    #[test]
    fn civil_dates_are_consecutive() {
        let leap = |y: u64| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
        let days_in = |y: u64, m: u64| match m {
            2 if leap(y) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        let mut prev = civil_from_days(0);
        assert_eq!(prev, (1970, 1, 1));
        for days in 1..=150_000 {
            let (y, m, d) = prev;
            let expected = if d < days_in(y, m) {
                (y, m, d + 1)
            } else if m < 12 {
                (y, m + 1, 1)
            } else {
                (y + 1, 1, 1)
            };
            let got = civil_from_days(days);
            assert_eq!(got, expected, "day {days}");
            prev = got;
        }
    }

    /// The `get-vanilla` case from the AWS SigV4 test suite.
    #[test]
    fn matches_aws_get_vanilla_test_vector() {
        let signer = Signer::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "service",
        );
        let url = Url::parse("https://example.amazonaws.com/").unwrap();
        let signed = signer.sign("GET", &url, b"", fixed_time());

        assert_eq!(signed.x_amz_date, "20150830T123600Z");
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn query_parameters_are_decoded_reencoded_and_sorted() {
        let url = Url::parse("http://localhost:9000/zones?nameFilter=a%20b*&maxItems=10&b=~x").unwrap();
        let canonical = canonical_request("GET", &url, "20150830T123600Z", b"");
        let lines: Vec<&str> = canonical.lines().collect();
        assert_eq!(lines[0], "GET");
        assert_eq!(lines[1], "/zones");
        assert_eq!(lines[2], "b=~x&maxItems=10&nameFilter=a%20b%2A");
        assert_eq!(lines[3], "host:localhost:9000");
    }

    #[test]
    fn host_header_omits_default_port() {
        assert_eq!(
            host_header(&Url::parse("https://dns.example.com:443/x").unwrap()),
            "dns.example.com"
        );
        assert_eq!(
            host_header(&Url::parse("http://localhost:9000/x").unwrap()),
            "localhost:9000"
        );
    }

    /// Cross-checked against an independent Python port of the VinylDNS
    /// server's `Aws4Authenticator` canonicalisation (see `docs/DEVELOPMENT.md`).
    #[test]
    fn matches_vinyldns_server_algorithm_for_post_with_query() {
        let signer = Signer::new("testUserAccessKey", "testUserSecretKey", "us-east-1", "VinylDNS");
        let url = Url::parse("http://localhost:9000/zones/batchrecordchanges?allowManualReview=false").unwrap();
        let body = br#"{"changes":[]}"#;
        let signed = signer.sign("POST", &url, body, fixed_time());
        assert_eq!(
            signed.authorization,
            format!(
                "AWS4-HMAC-SHA256 Credential=testUserAccessKey/20150830/us-east-1/VinylDNS/aws4_request, \
                 SignedHeaders=host;x-amz-date, Signature={}",
                include_str!("../tests/fixtures/post_with_query.sig").trim()
            )
        );
    }

    #[test]
    fn debug_output_redacts_secret() {
        let signer = Signer::new("ak", "super-secret", "r", "s");
        let dbg = format!("{signer:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(dbg.contains("<redacted>"));
    }
}
