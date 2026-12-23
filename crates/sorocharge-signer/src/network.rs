use crate::SorochargeError;

#[cfg(feature = "http")]
use std::time::Duration;

const PUBNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

/// Maximum number of attempts for [`retry_get`] before giving up.
#[cfg(feature = "http")]
const MAX_RETRY_ATTEMPTS: u32 = 3;

/// Configuration for [`retry_get_with_config`], controlling attempts,
/// base delay, and maximum delay bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryConfig {
    /// Maximum number of attempt tries (default 3).
    pub max_attempts: u32,
    /// Base delay for exponential backoff (default 1 second).
    pub base_delay: Duration,
    /// Maximum delay cap for exponential backoff (default 30 seconds).
    pub max_delay: Duration,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: MAX_RETRY_ATTEMPTS,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
        }
    }
}

/// Maps a Stellar network passphrase to its CAIP-2 identifier.
///
/// Exists so the x402 and MPP adapters share one mapping instead of each
/// keeping a copy that could drift. Any passphrase other than mainnet's or
/// testnet's fails closed rather than guessing a network.
///
/// # Errors
///
/// Returns [`SorochargeError::UnsupportedNetwork`] for any other passphrase.
///
/// # Examples
///
/// ```
/// use sorocharge_signer::{caip2_for_passphrase, SorochargeError};
///
/// assert_eq!(
///     caip2_for_passphrase("Test SDF Network ; September 2015"),
///     Ok("stellar:testnet"),
/// );
/// assert_eq!(
///     caip2_for_passphrase("Public Global Stellar Network ; September 2015"),
///     Ok("stellar:pubnet"),
/// );
///
/// // Anything else fails closed — including a CAIP-2 id passed where a
/// // passphrase was expected — and the error carries the input verbatim.
/// assert_eq!(
///     caip2_for_passphrase("stellar:testnet"),
///     Err(SorochargeError::UnsupportedNetwork {
///         network: "stellar:testnet".to_string(),
///     }),
/// );
/// ```
pub fn caip2_for_passphrase(network_passphrase: &str) -> Result<&'static str, SorochargeError> {
    match network_passphrase {
        PUBNET_PASSPHRASE => Ok("stellar:pubnet"),
        TESTNET_PASSPHRASE => Ok("stellar:testnet"),
        other => Err(SorochargeError::UnsupportedNetwork {
            network: other.to_string(),
        }),
    }
}

/// Retries an HTTP GET request with bounded backoff for transient failures.
///
/// This is the single home of the retry/backoff logic shared by the
/// `sorocharge-x402` and `sorocharge-mpp` clients. Each client supplies its
/// own `map_error` closure so the error type stays crate-specific; the
/// retry/backoff semantics themselves live here and cannot drift between the
/// two adapters.
///
/// - Retries up to [`MAX_RETRY_ATTEMPTS`] times.
/// - Only connection-level failures (the `Err` arm of `send()`) are retried.
///   Protocol-level responses (`200`, `402`, `5xx`, …) are returned to the
///   caller immediately — they are deliberate server responses, not transient
///   failures.
/// - On each retry, waits with exponential backoff (`1s`, `2s`, `4s`, …).
/// - Every attempt respects the HTTP client's `request_timeout`, so total
///   wall-clock time is bounded by `timeout * attempts` plus backoff.
/// - On success, returns the successful response immediately.
/// - On final failure, returns the last error, produced by `map_error`.
///
/// # Parameters
///
/// - `http` — the (already timeout-configured) `reqwest::Client`.
/// - `url` — the URL to GET, cloned per attempt.
/// - `map_error` — converts a failure reason string into the caller's error
///   type.
#[cfg(feature = "http")]
pub async fn retry_get<F, E>(
    http: &reqwest::Client,
    url: impl reqwest::IntoUrl + Clone,
    map_error: F,
) -> Result<reqwest::Response, E>
where
    F: Fn(String) -> E,
{
    retry_get_with_config(http, url, RetryConfig::default(), map_error).await
}

/// Retries an HTTP GET request with caller-configurable attempts, base delay,
/// maximum delay, and jittered exponential backoff.
///
/// Jitter formula applied:
/// `jittered_delay = base_delay * 2^(attempt - 1)` capped at `max_delay`, 
/// with full jitter applied via `getrandom` entropy mapped into `[0, jittered_delay)`.
pub async fn retry_get_with_config<F, E>(
    http: &reqwest::Client,
    url: impl reqwest::IntoUrl + Clone,
    config: RetryConfig,
    map_error: F,
) -> Result<reqwest::Response, E>
where
    F: Fn(String) -> E,
{
    let max_attempts = if config.max_attempts == 0 { 1 } else { config.max_attempts };
    let mut attempt = 0u32;
    let mut last_error = map_error("exhausted retries".to_string());
    while attempt < max_attempts {
        attempt += 1;
        match http.get(url.clone()).send().await {
            Ok(resp) => {
                return Ok(resp);
            }
            Err(e) => {
                last_error = map_error(format!("request attempt {attempt} failed: {e}"));
                if attempt < max_attempts {
                    let exponential_secs = config.base_delay
                        .as_secs_f64()
                        .mul_add(2.0f64.powi(i32::try_from(attempt.saturating_sub(1)).unwrap_or(31)), 0.0);
                    let base_backoff = Duration::from_secs_f64(exponential_secs);
                    let capped_backoff = if base_backoff > config.max_delay {
                        config.max_delay
                    } else {
                        base_backoff
                    };
                    
                    // Full jitter: pick a random duration between 0 and capped_backoff
                    let jittered = if capped_backoff.as_nanos() > 0 {
                        let mut buf = [0u8; 8];
                        let jitter_dur = if getrandom::fill(&mut buf).is_ok() {
                            let rand_val = u64::from_le_bytes(buf);
                            let nanos = capped_backoff.as_nanos();
                            let chosen = (u128::from(rand_val)) % nanos;
                            Duration::from_nanos(u64::try_from(chosen).unwrap_or(u64::MAX))
                        } else {
                            capped_backoff / 2
                        };
                        jitter_dur
                    } else {
                        Duration::ZERO
                    };

                    tokio::time::sleep(jittered).await;
                }
            }
        }
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_known_passphrases_to_caip2() {
        assert_eq!(
            caip2_for_passphrase(PUBNET_PASSPHRASE),
            Ok("stellar:pubnet")
        );
        assert_eq!(
            caip2_for_passphrase(TESTNET_PASSPHRASE),
            Ok("stellar:testnet")
        );
    }

    /// `UnsupportedNetwork` is the only failure here, and it carries the
    /// rejected passphrase verbatim — including a CAIP-2 id mistakenly
    /// passed where a passphrase was expected.
    #[test]
    fn unknown_passphrase_is_unsupported_network_carrying_it_verbatim() {
        for bad in [
            "stellar:testnet",
            "",
            "Test SDF Future Network ; October 2022",
        ] {
            assert_eq!(
                caip2_for_passphrase(bad),
                Err(SorochargeError::UnsupportedNetwork {
                    network: bad.to_string(),
                })
            );
        }
    }

    #[cfg(all(test, feature = "http"))]
    mod retry_get_tests {
        use super::*;

        /// A connection-refused address: nothing is listening, so every
        /// attempt fails at the transport level immediately. This exercises
        /// the retry-exhaustion path without needing an HTTP server.
        async fn refused_client() -> (reqwest::Client, String) {
            // Bind then drop so the port is (almost certainly) closed.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind ephemeral port");
            let addr = listener.local_addr().expect("read bound address");
            drop(listener);
            let url = format!("http://{addr}/");
            let http = reqwest::Client::builder()
                .timeout(Duration::from_millis(10))
                .build()
                .expect("http client");
            (http, url)
        }

        #[tokio::test]
        async fn connection_refusal_exhausts_all_attempts_and_reports_final_attempt() {
            let (http, url) = refused_client().await;
            let result = retry_get(&http, url, |reason| TestError { reason }).await;
            assert!(
                matches!(result, Err(TestError { ref reason }) if reason.contains("request attempt 3")),
                "expected all {MAX_RETRY_ATTEMPTS} attempts to be reported, got {result:?}"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn retry_respects_custom_config_and_paused_time_bounds() {
            let (http, url) = refused_client().await;
            let config = RetryConfig {
                max_attempts: 3,
                base_delay: Duration::from_millis(200),
                max_delay: Duration::from_secs(2),
            };
            let start = tokio::time::Instant::now();
            let result = retry_get_with_config(&http, url, config, |reason| TestError { reason }).await;
            let elapsed = start.elapsed();
            assert!(
                matches!(result, Err(TestError { ref reason }) if reason.contains("request attempt 3")),
                "expected 3 attempts, got {result:?}"
            );
            // With full jitter and exponential backoff (200ms base for attempt 1, 400ms for attempt 2),
            // total elapsed time under paused time must not exceed the sum of upper bounds.
            assert!(elapsed <= Duration::from_millis(600), "delay exceeded max jittered bounds: {elapsed:?}");
        }

        #[derive(Debug, PartialEq, Eq)]
        struct TestError {
            reason: String,
        }
    }
}
