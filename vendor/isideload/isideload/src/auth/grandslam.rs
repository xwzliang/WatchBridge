use super::middleware::WasmProxyMiddleware;
use plist::Dictionary;
use plist_macro::plist_to_xml_string;
#[cfg(not(feature = "wasm"))]
use reqwest::Certificate;
use reqwest::{
    ClientBuilder,
    header::{HeaderMap, HeaderValue},
};
use reqwest_middleware::ClientBuilder as MwClientBuilder;
use rootcause::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{debug, warn};

#[cfg(not(feature = "wasm"))]
use crate::sideload::cert_identity::APPLE_ROOT;
use crate::{SideloadError, anisette::AnisetteClientInfo, util::plist::PlistDataExtract};

const URL_BAG: &str = "https://gsa.apple.com/grandslam/GsService2/lookup";

/// GrandSlam status code: Apple rejects the OS version claimed by the client
/// identity for the account ("A Mac with macOS version 10.13 or later…").
const ERROR_STALE_CLIENT_IDENTITY: i64 = -23782;

pub struct GrandSlam {
    pub client: reqwest_middleware::ClientWithMiddleware,
    pub client_info: AnisetteClientInfo,
    fallback_client_info: Option<AnisetteClientInfo>,
    fallback_used: AtomicBool,
    url_bag: Dictionary,
}

#[cfg(target_os = "macos")]
struct AppleOnly;

#[cfg(target_os = "macos")]
impl AppleOnly {
    fn permitted(url: &reqwest::Url) -> bool {
        url.scheme() == "https"
            && matches!(url.host_str(), Some("gsa.apple.com" | "developerservices2.apple.com" |
                "developer.apple.com" | "idmsa.apple.com" | "appleid.apple.com"))
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    }
}

#[cfg(target_os = "macos")]
#[async_trait::async_trait]
impl reqwest_middleware::Middleware for AppleOnly {
    async fn handle(
        &self,
        request: reqwest::Request,
        extensions: &mut http::Extensions,
        next: reqwest_middleware::Next<'_>,
    ) -> reqwest_middleware::Result<reqwest::Response> {
        if !Self::permitted(request.url()) {
            return Err(reqwest_middleware::Error::middleware(std::io::Error::other(
                "Apple Account requests require an approved Apple HTTPS endpoint",
            )));
        }
        next.run(request, extensions).await
    }
}

impl GrandSlam {
    #[cfg(test)]
    pub(crate) fn for_certificate_policy_tests(
        client: reqwest_middleware::ClientWithMiddleware,
    ) -> Self {
        Self {
            client,
            client_info: AnisetteClientInfo {
                client_info: "synthetic-test".into(),
                user_agent: "synthetic-test".into(),
            },
            fallback_client_info: None,
            fallback_used: AtomicBool::new(false),
            url_bag: Dictionary::new(),
        }
    }

    /// Create a new GrandSlam instance
    ///
    /// # Arguments
    /// - `client`: The reqwest client to use for requests
    /// - `fallback_client_info`: Identity to switch to once Apple rejects the
    ///   reported one with -23782 (the request is retried with it)
    pub async fn new(
        client_info: AnisetteClientInfo,
        fallback_client_info: Option<AnisetteClientInfo>,
        debug: bool,
        proxy_url: Option<String>,
    ) -> Result<Self, Report> {
        let client =
            Self::build_reqwest_client(debug, proxy_url).context("Failed to build HTTP client")?;
        let base_headers = Self::base_headers(&client_info, false)?;
        let url_bag = Self::fetch_url_bag(&client, base_headers).await?;
        Ok(Self {
            client,
            client_info,
            fallback_client_info,
            fallback_used: AtomicBool::new(false),
            url_bag,
        })
    }

    /// Fetch the URL bag from GrandSlam and cache it
    pub async fn fetch_url_bag(
        client: &reqwest_middleware::ClientWithMiddleware,
        base_headers: HeaderMap,
    ) -> Result<Dictionary, Report> {
        debug!("Fetching URL bag from GrandSlam");
        let resp = client
            .get(URL_BAG)
            .headers(base_headers)
            .send()
            .await
            .context("Failed to fetch URL Bag")?
            .text()
            .await
            .context("Failed to read URL Bag response text")?;

        let dict: Dictionary =
            plist::from_bytes(resp.as_bytes()).context("Failed to parse URL Bag plist")?;
        let urls = dict
            .get("urls")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| report!("URL Bag plist missing 'urls' dictionary"))?;

        Ok(urls)
    }

    pub fn get_url(&self, key: &str) -> Result<String, Report> {
        let url = self
            .url_bag
            .get_string(key)
            .context("Unable to find key in URL bag")?;
        Ok(url)
    }

    pub fn get(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .get(url)
            .headers(Self::base_headers(self.active_client_info(), false)?);

        Ok(builder)
    }

    pub fn get_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .get(url)
            .headers(Self::base_headers(self.active_client_info(), true)?);

        Ok(builder)
    }

    pub fn put_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .put(url)
            .headers(Self::base_headers(self.active_client_info(), true)?);

        Ok(builder)
    }

    pub fn post(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .post(url)
            .headers(Self::base_headers(self.active_client_info(), false)?);

        Ok(builder)
    }

    pub fn post_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .post(url)
            .headers(Self::base_headers(self.active_client_info(), true)?);

        Ok(builder)
    }

    pub fn patch(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .patch(url)
            .headers(Self::base_headers(self.active_client_info(), false)?);

        Ok(builder)
    }

    pub async fn plist_request(
        &self,
        url: &str,
        body: &Dictionary,
        additional_headers: Option<HeaderMap>,
        retry_limit: Option<u32>,
    ) -> Result<Dictionary, Report> {
        let result = self
            .post(url)?
            .headers(
                additional_headers
                    .clone()
                    .unwrap_or_else(reqwest::header::HeaderMap::new),
            )
            .body(plist_to_xml_string(body))
            .send()
            .await
            .context("Failed to send grandslam request")?;

        if let Some(retries) = retry_limit {
            if result.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                if retries == 0 {
                    bail!("Received 429 Too Many Requests, no retries left");
                }
                warn!(
                    "Received 429 Too Many Requests, retrying request ({} retries left)",
                    retries
                );
                return Box::pin(self.plist_request(
                    url,
                    body,
                    additional_headers,
                    Some(retries - 1),
                ))
                .await;
            }
        }

        let resp = result
            .error_for_status()
            .context("Received error response from grandslam")?
            .text()
            .await
            .context("Failed to read grandslam response as text")?;

        let dict: Dictionary = plist::from_bytes(resp.as_bytes())
            .context("Failed to parse grandslam response plist")?;

        let response_plist = dict
            .get("Response")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| report!("grandslam response missing 'Response'"))?;

        // On -23782, Apple rejected the server-reported identity for this
        // account: switch to the fallback once and resend the request.
        if self.fallback_client_info.is_some()
            && is_stale_identity_rejection(&response_plist)
            && !self.fallback_used.swap(true, Ordering::Relaxed)
        {
            warn!(
                "GrandSlam rejected the reported client identity (error {}), retrying with a modern Mac identity",
                ERROR_STALE_CLIENT_IDENTITY
            );
            return Box::pin(self.plist_request(url, body, additional_headers, retry_limit)).await;
        }

        Ok(response_plist)
    }

    /// The identity to sign requests with: the server-reported one, or the
    /// fallback once Apple has rejected the reported one
    fn active_client_info(&self) -> &AnisetteClientInfo {
        if self.fallback_used.load(Ordering::Relaxed) {
            self.fallback_client_info.as_ref().expect("fallback identity set")
        } else {
            &self.client_info
        }
    }

    fn base_headers(
        client_info: &AnisetteClientInfo,
        sms: bool,
    ) -> Result<reqwest::header::HeaderMap, Report> {
        let mut headers = reqwest::header::HeaderMap::new();
        if !sms {
            headers.insert("Content-Type", HeaderValue::from_static("text/x-xml-plist"));
            headers.insert("Accept", HeaderValue::from_static("text/x-xml-plist"));
        } else {
            headers.insert("Content-Type", HeaderValue::from_static("application/json"));
            headers.insert("Accept", HeaderValue::from_static("application/json"));
        }
        headers.insert(
            "X-Mme-Client-Info",
            HeaderValue::from_str(&client_info.client_info)?,
        );
        headers.insert(
            "User-Agent",
            HeaderValue::from_str(&client_info.user_agent)?,
        );
        headers.insert("X-Apple-Client-App-Name", HeaderValue::from_static("Xcode"));
        headers.insert(
            "X-Apple-I-Client-Bundle-Id",
            HeaderValue::from_static("com.apple.dt.Xcode"),
        );
        headers.insert(
            "X-Xcode-Version",
            HeaderValue::from_static("27.0 (27A5218g)"),
        );
        headers.insert(
            "X-Apple-App-Info",
            HeaderValue::from_static("com.apple.gs.xcode.auth"),
        );
        headers.insert(
            reqwest::header::CONNECTION,
            HeaderValue::from_static("close"),
        );

        Ok(headers)
    }

    /// Build a reqwest client with the Apple root certificate
    ///
    /// # Arguments
    /// - `debug`: DANGER, If true, accept invalid certificates and enable verbose connection logging
    /// # Errors
    /// Returns an error if the reqwest client cannot be built
    pub fn build_reqwest_client(
        debug: bool,
        proxy_url: Option<String>,
    ) -> Result<reqwest_middleware::ClientWithMiddleware, Report> {
        #[cfg(not(feature = "wasm"))]
        let cert = Certificate::from_der(APPLE_ROOT)?;
        #[cfg(target_os = "macos")]
        if debug || proxy_url.is_some() {
            bail!("Apple Account requests on macOS require verified, direct TLS");
        }

        #[cfg(not(feature = "wasm"))]
        let client = ClientBuilder::new()
            .add_root_certificate(cert)
            .http1_title_case_headers()
            .danger_accept_invalid_certs(debug)
            .connection_verbose(debug);
        #[cfg(feature = "wasm")]
        let client = ClientBuilder::new();
        #[cfg(target_os = "macos")]
        let client = client
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .pool_max_idle_per_host(0);

        let builder = MwClientBuilder::new(client.build()?);
        #[cfg(target_os = "macos")]
        let builder = builder.with(AppleOnly);
        let builder = if let Some(proxy_url) = proxy_url {
            builder.with(WasmProxyMiddleware::new(proxy_url))
        } else {
            builder
        };
        Ok(builder.build())
    }
}

pub trait GrandSlamErrorChecker {
    fn check_grandslam_error(self) -> Result<Dictionary, Report<SideloadError>>;
}

impl GrandSlamErrorChecker for Dictionary {
    fn check_grandslam_error(self) -> Result<Self, Report<SideloadError>> {
        let result = match self.get("Status") {
            Some(plist::Value::Dictionary(d)) => d,
            _ => &self,
        };

        if result.get_signed_integer("ec").unwrap_or(0) != 0 {
            bail!(SideloadError::AuthWithMessage(
                result.get_signed_integer("ec").unwrap_or(-1),
                result.get_str("em").unwrap_or("Unknown error").to_string(),
            ))
        }

        Ok(self)
    }
}

/// Whether the GrandSlam response carries Apple's -23782 rejection.
fn is_stale_identity_rejection(response: &Dictionary) -> bool {
    // Mirror `check_grandslam_error`: the status code sits in a nested `Status`
    // dictionary for some endpoints and at the top level for others.
    let result = match response.get("Status") {
        Some(plist::Value::Dictionary(status)) => status,
        _ => response,
    };
    result.get_signed_integer("ec").ok() == Some(ERROR_STALE_CLIENT_IDENTITY)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_with_ec(ec: i64) -> Dictionary {
        let mut status = Dictionary::new();
        status.insert("ec".into(), plist::Value::Integer(ec.into()));
        let mut response = Dictionary::new();
        response.insert("Status".into(), plist::Value::Dictionary(status));
        response
    }

    #[test]
    fn stale_identity_rejection_matches_error_code_minus_23782_only() {
        assert!(is_stale_identity_rejection(&response_with_ec(
            ERROR_STALE_CLIENT_IDENTITY
        )));
        assert!(!is_stale_identity_rejection(&response_with_ec(-22421)));
        assert!(!is_stale_identity_rejection(&Dictionary::new()));
    }

    #[test]
    fn base_headers_identify_client_app_for_grandslam() {
        let info = AnisetteClientInfo {
            client_info: "synthetic-client".into(),
            user_agent: "akd/1.0".into(),
        };
        let headers = GrandSlam::base_headers(&info, false).unwrap();
        assert_eq!(
            headers.get("X-Apple-Client-App-Name").and_then(|v| v.to_str().ok()),
            Some("Xcode")
        );
        assert_eq!(
            headers.get("X-Apple-I-Client-Bundle-Id").and_then(|v| v.to_str().ok()),
            Some("com.apple.dt.Xcode")
        );
        let cpd = crate::anisette::AnisetteData::for_certificate_policy_tests().get_client_provided_data();
        assert_eq!(cpd.get("capp").and_then(plist::Value::as_string), Some("Xcode"));
    }

    #[test]
    fn stale_identity_rejection_accepts_a_top_level_status_code() {
        let mut response = Dictionary::new();
        response.insert(
            "ec".into(),
            plist::Value::Integer(ERROR_STALE_CLIENT_IDENTITY.into()),
        );
        assert!(is_stale_identity_rejection(&response));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_network_tests {
    use super::*;

    #[test]
    fn apple_destinations_require_exact_hosts_and_direct_https() {
        for target in [
            "https://gsa.apple.com/grandslam/GsService2",
            "https://developerservices2.apple.com/services/QH65B2/listTeams.action?clientId=client",
        ] {
            assert!(AppleOnly::permitted(&reqwest::Url::parse(target).unwrap()));
        }
        for target in [
            "http://gsa.apple.com",
            "https://gsa.apple.com.example.com",
            "https://apple.com.example.com",
            "https://apple.com@gsa.apple.com",
            "https://gsa.apple.com:8080",
            "https://gsa.apple.com/#fragment",
            "https://127.0.0.1",
        ] {
            assert!(!AppleOnly::permitted(&reqwest::Url::parse(target).unwrap()));
        }
    }

    #[tokio::test]
    async fn account_client_rejects_an_external_recipient_without_sending() {
        let client = GrandSlam::build_reqwest_client(false, None).unwrap();
        let error = client
            .post("https://example.invalid/")
            .body("synthetic proof")
            .send()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("approved Apple HTTPS endpoint"));
        assert!(GrandSlam::build_reqwest_client(true, None).is_err());
        assert!(GrandSlam::build_reqwest_client(false, Some("http://127.0.0.1:3128".into())).is_err());
    }
}
