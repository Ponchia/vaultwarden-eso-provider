//! Bitwarden-compatible HTTP API client and sync resolver.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use bweso_core::SecretDocument;
use reqwest::{Client as HttpClient, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock, Semaphore};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    BitwardenAuth, BitwardenClientError, BitwardenEndpoint, BitwardenEndpoints, BitwardenProvider,
    BitwardenSelector, DecryptedCipher, EncryptedCipher, KdfConfig, MasterPasswordUnlockData,
    SymmetricKey,
};

// Vaultwarden 1.38 refuses V2 accounts to clients older than 2026.10.1, or
// 2026.10.2 for desktop device types. Raise this only with support for the
// formats that the named client version understands.
const BITWARDEN_CLIENT_VERSION: &str = "2026.10.2";
const DEFAULT_DEVICE_TYPE_SERVER: u8 = 22;
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60);
const DEFAULT_CACHE_REFRESH_RETRY_INTERVAL: Duration = Duration::from_secs(15);
const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(25);
const TOKEN_EXPIRY_REFRESH_SKEW: Duration = Duration::from_secs(30);
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_ARGON2_MEMORY_LIMIT_MIB: u32 = 64;

/// Bitwarden-compatible HTTP API client.
#[derive(Clone)]
pub struct BitwardenApiClient {
    endpoints: BitwardenEndpoints,
    auth: BitwardenAuth,
    http: HttpClient,
    device: BitwardenDevice,
    cache_config: BitwardenCacheConfig,
    cache: Arc<RwLock<Option<CachedVault>>>,
    // Serializes refresh and retains the cooldown after a failed attempt.
    refresh_lock: Arc<Mutex<Option<Instant>>>,
    unlock_semaphore: Arc<Semaphore>,
    argon2_memory_limit_mib: u32,
    metrics: Arc<CacheMetricState>,
}

impl BitwardenApiClient {
    /// Build an API client from a fully-populated options struct.
    ///
    /// Use [`BitwardenApiClientOptions::single_origin`] for Vaultwarden /
    /// self-hosted Bitwarden, or [`BitwardenApiClientOptions::split`] for
    /// Bitwarden Cloud and other split identity/API deployments.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client cannot be constructed.
    pub fn with_options(options: BitwardenApiClientOptions) -> Result<Self, BitwardenApiError> {
        let BitwardenApiClientOptions {
            endpoints,
            auth,
            device,
            cache_config,
            http_config,
            argon2_memory_limit_mib,
        } = options;
        if !(16..=1024).contains(&argon2_memory_limit_mib) {
            return Err(BitwardenApiError::InvalidKdfMemoryLimit);
        }

        let mut builder = HttpClient::builder()
            .user_agent("vaultwarden-eso-provider")
            .connect_timeout(http_config.connect_timeout)
            .timeout(http_config.request_timeout)
            .redirect(reqwest::redirect::Policy::none());
        for certificate in http_config.extra_root_certificates {
            builder = builder.add_root_certificate(certificate);
        }
        let http = builder.build()?;

        Ok(Self {
            endpoints,
            auth,
            http,
            device,
            cache_config,
            cache: Arc::new(RwLock::new(None)),
            refresh_lock: Arc::new(Mutex::new(None)),
            unlock_semaphore: Arc::new(Semaphore::new(1)),
            argon2_memory_limit_mib,
            metrics: Arc::new(CacheMetricState::default()),
        })
    }

    /// Fetch the password prelogin KDF configuration for an email address.
    ///
    /// # Errors
    ///
    /// Returns an error for transport failures, non-success status codes,
    /// malformed responses, or KDF downgrade/resource validation failures.
    pub async fn prelogin(&self, email: &str) -> Result<KdfConfig, BitwardenClientError> {
        let url = Self::endpoint_url(
            self.endpoints.identity_url(),
            &["accounts", "prelogin", "password"],
        )?;
        let response = self
            .http
            .post(url)
            .bitwarden_headers()
            .json(&PreloginRequest { email })
            .send()
            .await
            .map_err(BitwardenApiError::from)?;
        let response = decode_json::<PreloginResponse>(response, "prelogin").await?;

        Ok(response.try_into()?)
    }

    /// Authenticate with the configured user API key and unlock the user key.
    ///
    /// # Errors
    ///
    /// Returns an error when authentication, response parsing, or local unlock
    /// fails.
    pub async fn login_with_api_key(&self) -> Result<BitwardenSession, BitwardenClientError> {
        let url = Self::endpoint_url(self.endpoints.identity_url(), &["connect", "token"])?;
        let scope = if self.auth.client_id.starts_with("organization.") {
            "api.organization"
        } else {
            "api"
        };
        let request = ApiKeyTokenRequest {
            grant_type: "client_credentials",
            scope,
            client_id: &self.auth.client_id,
            client_secret: self.auth.client_secret.expose_secret(),
            device_identifier: &self.device.identifier,
            device_name: &self.device.name,
            device_type: self.device.device_type,
        };

        let response = self
            .http
            .post(url)
            .bitwarden_headers()
            .form(&request)
            .send()
            .await
            .map_err(BitwardenApiError::from)?;
        let response = decode_json::<TokenResponse>(response, "token").await?;

        // KDF work is CPU/memory intensive. Keep it off async workers and
        // retain the permit inside the blocking task even if a caller is
        // cancelled: spawn_blocking tasks cannot be aborted once running.
        let permit = self
            .unlock_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| BitwardenApiError::UnlockTaskFailed)?;
        let password = self.auth.master_password.clone();
        let memory_limit = self.argon2_memory_limit_mib;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Self::unlock_session(response, password.expose_secret(), memory_limit)
        })
        .await
        .map_err(|_| BitwardenApiError::UnlockTaskFailed)?
    }

    /// Fetch a full vault sync response with an authenticated session.
    ///
    /// # Errors
    ///
    /// Returns an error when the sync request fails or the response cannot be
    /// decoded.
    pub async fn sync(
        &self,
        session: &BitwardenSession,
    ) -> Result<SyncResponse, BitwardenClientError> {
        let mut url = Self::endpoint_url(self.endpoints.api_url(), &["sync"])?;
        url.query_pairs_mut().append_pair("excludeDomains", "true");

        let response = self
            .http
            .get(url)
            .bitwarden_headers()
            .bearer_auth(session.access_token.expose_secret())
            .send()
            .await
            .map_err(BitwardenApiError::from)?;

        Ok(decode_json::<SyncResponse>(response, "sync").await?)
    }

    fn unlock_session(
        mut response: TokenResponse,
        master_password: &str,
        argon2_memory_limit_mib: u32,
    ) -> Result<BitwardenSession, BitwardenClientError> {
        let unlock = response
            .user_decryption_options
            .take()
            .and_then(|options| options.master_password_unlock)
            .ok_or(BitwardenApiError::MissingMasterPasswordUnlock)?;
        let unlock_data = MasterPasswordUnlockData::try_from(unlock)?;
        if let KdfConfig::Argon2id { memory_mib, .. } = &unlock_data.kdf {
            if *memory_mib > argon2_memory_limit_mib {
                return Err(crate::KeyDerivationError::KdfTooExpensive {
                    parameter: "argon2_memory_mib",
                    actual: *memory_mib,
                    maximum: argon2_memory_limit_mib,
                }
                .into());
            }
        }
        let user_key = unlock_data.unlock_user_key(master_password)?;

        Ok(BitwardenSession {
            access_token: std::mem::take(&mut response.access_token).into(),
            expires_in: response.expires_in,
            token_type: response
                .token_type
                .take()
                .unwrap_or_else(|| "Bearer".to_string()),
            user_key,
        })
    }

    async fn resolve_with_cached_sync(
        &self,
        selector: BitwardenSelector,
    ) -> Result<SecretDocument, BitwardenClientError> {
        self.ensure_fresh_cached_sync().await?;

        let cache = self.cache.read().await;
        let cached = cache.as_ref().ok_or(BitwardenApiError::MissingCachedSync)?;
        let cipher =
            Self::resolve_synced_cipher(&cached.sync, &cached.session.user_key, &selector.key)?;
        if cipher.organization_id.is_some() {
            return Err(BitwardenApiError::UnsupportedSharedItem.into());
        }

        if let Some(property) = selector.property {
            let value = cipher.extract_property(&property)?;
            let mut document = SecretDocument::single("value", value.clone());
            if property != "value" {
                document.data.insert(property, value);
            }
            return Ok(document);
        }

        Ok(cipher.to_secret_document()?)
    }

    async fn ensure_fresh_cached_sync(&self) -> Result<(), BitwardenClientError> {
        if self.reuse_cached_sync_if_available().await {
            return Ok(());
        }

        let mut retry_after = self.refresh_lock.lock().await;
        if self.reuse_cached_sync_if_available().await {
            return Ok(());
        }

        if retry_after.is_some_and(|deadline| Instant::now() < deadline) {
            return Err(BitwardenApiError::RefreshThrottled.into());
        }

        let refreshed = match self.fetch_vault().await {
            Ok(refreshed) => {
                *retry_after = None;
                self.metrics
                    .refresh_successes
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics.record_last_success_now();
                refreshed
            }
            Err(error) => {
                // Share the cooldown even for a cold cache or auth failure.
                // This never grants stale reads: the separate eligibility
                // check below remains authoritative for serving any value.
                let now = Instant::now();
                *retry_after = now.checked_add(self.cache_config.refresh_retry_interval);
                self.metrics
                    .refresh_failures
                    .fetch_add(1, Ordering::Relaxed);
                if self.serve_stale_after_error(&error).await {
                    return Ok(());
                }
                return Err(error);
            }
        };
        let mut cache = self.cache.write().await;
        *cache = Some(refreshed);
        Ok(())
    }

    async fn reuse_cached_sync_if_available(&self) -> bool {
        let cache = self.cache.read().await;
        let Some(cached) = cache.as_ref() else {
            return false;
        };
        let now = Instant::now();

        if cached.is_fresh_at(self.cache_config.ttl, now) {
            self.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if cached.can_defer_refresh_at(self.cache_config, now) {
            self.metrics.stale_serves.fetch_add(1, Ordering::Relaxed);
            return true;
        }

        false
    }

    async fn serve_stale_after_error(&self, error: &BitwardenClientError) -> bool {
        if !error.permits_stale_cache() {
            return false;
        }

        let now = Instant::now();
        let mut cache = self.cache.write().await;
        let Some(cached) = cache.as_mut() else {
            return false;
        };
        if !cached.is_within_stale_if_error_at(self.cache_config, now) {
            return false;
        }

        cached.defer_refresh_until(
            now.checked_add(self.cache_config.refresh_retry_interval)
                .unwrap_or(now),
        );
        self.metrics.stale_serves.fetch_add(1, Ordering::Relaxed);
        true
    }

    async fn fetch_vault(&self) -> Result<CachedVault, BitwardenClientError> {
        let session = self.login_with_api_key().await?;
        let sync = self.sync(&session).await?;

        Ok(CachedVault::new(session, sync, Instant::now()))
    }

    fn resolve_synced_cipher(
        sync: &SyncResponse,
        user_key: &SymmetricKey,
        key: &str,
    ) -> Result<DecryptedCipher, BitwardenClientError> {
        match CipherLookup::from_key(key)? {
            CipherLookup::Id(id) => Self::resolve_synced_cipher_by_id(sync, user_key, id),
            CipherLookup::Name(name) => Self::resolve_synced_cipher_by_name(sync, user_key, name),
        }
    }

    fn resolve_synced_cipher_by_id(
        sync: &SyncResponse,
        user_key: &SymmetricKey,
        id: &str,
    ) -> Result<DecryptedCipher, BitwardenClientError> {
        let cipher = Self::find_cipher_by_id(sync, id)?;
        if cipher.organization_id.is_some() {
            return Err(BitwardenApiError::UnsupportedSharedItem.into());
        }
        cipher.decrypt(user_key).map_err(BitwardenClientError::from)
    }

    fn find_cipher_by_id<'a>(
        sync: &'a SyncResponse,
        id: &str,
    ) -> Result<&'a EncryptedCipher, BitwardenApiError> {
        sync.ciphers
            .iter()
            .find(|cipher| cipher.id == id && cipher.deleted_date.is_none())
            .ok_or(BitwardenApiError::CipherNotFound)
    }

    fn resolve_synced_cipher_by_name(
        sync: &SyncResponse,
        user_key: &SymmetricKey,
        name: &str,
    ) -> Result<DecryptedCipher, BitwardenClientError> {
        let mut name_match = None;

        let mut has_shared_items = false;
        for cipher in &sync.ciphers {
            if cipher.deleted_date.is_some() {
                continue;
            }
            if cipher.organization_id.is_some() {
                has_shared_items = true;
                continue;
            }
            // Never turn a decryption failure into absence: ESO interprets
            // absence as a deletion signal. Exact id selectors avoid a scan.
            let decrypted = cipher.decrypt(user_key)?;
            if decrypted.name.as_deref() == Some(name) {
                if name_match.is_some() {
                    return Err(BitwardenApiError::AmbiguousCipherName.into());
                }
                name_match = Some(decrypted);
            }
        }

        name_match.ok_or_else(|| {
            if has_shared_items {
                BitwardenApiError::UnsupportedSharedItem.into()
            } else {
                BitwardenApiError::CipherNotFound.into()
            }
        })
    }

    fn endpoint_url(base_url: &Url, segments: &[&str]) -> Result<Url, BitwardenApiError> {
        let mut url = base_url.clone();
        url.set_query(None);
        url.set_fragment(None);

        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| BitwardenApiError::InvalidBaseUrl)?;
            path.pop_if_empty();
            for segment in segments {
                path.push(segment);
            }
        }

        Ok(url)
    }
}

#[async_trait]
impl BitwardenProvider for BitwardenApiClient {
    async fn resolve(
        &self,
        selector: BitwardenSelector,
    ) -> Result<SecretDocument, BitwardenClientError> {
        self.resolve_with_cached_sync(selector).await
    }

    fn cache_metrics(&self) -> Option<BitwardenCacheMetrics> {
        Some(self.metrics.snapshot())
    }
}

enum CipherLookup<'a> {
    Id(&'a str),
    Name(&'a str),
}

impl<'a> CipherLookup<'a> {
    fn from_key(key: &'a str) -> Result<Self, BitwardenClientError> {
        if let Some(id) = key.strip_prefix("id:") {
            return Ok(Self::Id(id));
        }
        if let Some(name) = key.strip_prefix("name:") {
            return Ok(Self::Name(name));
        }
        Err(BitwardenClientError::UnprefixedSelectorKey)
    }
}

/// Construction options for [`BitwardenApiClient`].
///
/// Build the struct directly or via the [`BitwardenApiClientOptions::single_origin`]
/// and [`BitwardenApiClientOptions::split`] helpers, then hand it to
/// [`BitwardenApiClient::with_options`].
pub struct BitwardenApiClientOptions {
    /// Identity and API endpoint bases.
    pub endpoints: BitwardenEndpoints,
    /// User API-key credentials and master password.
    pub auth: BitwardenAuth,
    /// Stable device identity sent during API-key login.
    pub device: BitwardenDevice,
    /// Vault sync cache settings.
    pub cache_config: BitwardenCacheConfig,
    /// HTTP transport timeouts.
    pub http_config: BitwardenHttpConfig,
    /// Operator memory budget for Argon2id, in MiB (16..=1024; default 64).
    /// Accounts exceeding it fail before allocation; increase pod memory too.
    pub argon2_memory_limit_mib: u32,
}

impl BitwardenApiClientOptions {
    /// Options for a single-origin Vaultwarden or self-hosted Bitwarden server.
    #[must_use]
    pub fn single_origin(endpoint: BitwardenEndpoint, auth: BitwardenAuth) -> Self {
        Self {
            endpoints: BitwardenEndpoints::from_single_origin(endpoint),
            auth,
            device: BitwardenDevice::default(),
            cache_config: BitwardenCacheConfig::default(),
            http_config: BitwardenHttpConfig::default(),
            argon2_memory_limit_mib: DEFAULT_ARGON2_MEMORY_LIMIT_MIB,
        }
    }

    /// Options for split identity / API endpoints (Bitwarden Cloud).
    #[must_use]
    pub fn split(endpoints: BitwardenEndpoints, auth: BitwardenAuth) -> Self {
        Self {
            endpoints,
            auth,
            device: BitwardenDevice::default(),
            cache_config: BitwardenCacheConfig::default(),
            http_config: BitwardenHttpConfig::default(),
            argon2_memory_limit_mib: DEFAULT_ARGON2_MEMORY_LIMIT_MIB,
        }
    }

    /// Override the device identity.
    #[must_use]
    pub fn with_device(mut self, device: BitwardenDevice) -> Self {
        self.device = device;
        self
    }

    /// Override the sync cache config.
    #[must_use]
    pub fn with_cache_config(mut self, cache_config: BitwardenCacheConfig) -> Self {
        self.cache_config = cache_config;
        self
    }

    /// Override the HTTP transport config.
    #[must_use]
    pub fn with_http_config(mut self, http_config: BitwardenHttpConfig) -> Self {
        self.http_config = http_config;
        self
    }
}

/// In-memory cache settings for the API provider.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct BitwardenCacheConfig {
    /// Maximum age for fresh reuse of the cached unlocked user key plus
    /// encrypted sync response. A zero duration disables fresh reuse.
    pub ttl: Duration,
    /// Maximum additional age beyond [`Self::ttl`] for serving a cached sync
    /// after a transient upstream refresh failure. A zero duration keeps
    /// fail-closed behavior.
    pub stale_if_error: Duration,
    /// Minimum delay before retrying any failed upstream refresh, including
    /// a cold cache or authentication error. This does not permit stale reads.
    /// A zero duration retries on every resolve.
    pub refresh_retry_interval: Duration,
}

impl BitwardenCacheConfig {
    /// Build cache settings with an explicit TTL.
    #[must_use]
    pub const fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            stale_if_error: Duration::ZERO,
            refresh_retry_interval: DEFAULT_CACHE_REFRESH_RETRY_INTERVAL,
        }
    }

    /// Permit bounded stale reads after transient upstream refresh failures.
    #[must_use]
    pub const fn with_stale_if_error(mut self, stale_if_error: Duration) -> Self {
        self.stale_if_error = stale_if_error;
        self
    }

    /// Override the cooldown following a failed upstream refresh.
    #[must_use]
    pub const fn with_refresh_retry_interval(mut self, refresh_retry_interval: Duration) -> Self {
        self.refresh_retry_interval = refresh_retry_interval;
        self
    }

    /// Disable both fresh and stale cache reuse across requests.
    #[must_use]
    pub const fn disabled() -> Self {
        Self::new(Duration::ZERO)
    }
}

impl Default for BitwardenCacheConfig {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_TTL)
    }
}

/// HTTP transport settings for the Bitwarden-compatible API client.
#[derive(Debug, Clone)]
pub struct BitwardenHttpConfig {
    connect_timeout: Duration,
    request_timeout: Duration,
    extra_root_certificates: Vec<reqwest::Certificate>,
}

impl BitwardenHttpConfig {
    /// Build HTTP settings with explicit connect and whole-request timeouts.
    #[must_use]
    pub fn new(connect_timeout: Duration, request_timeout: Duration) -> Self {
        Self {
            connect_timeout,
            request_timeout,
            extra_root_certificates: Vec::new(),
        }
    }

    /// Add additional root certificates to the HTTP client's trust store.
    ///
    /// Certificates supplement the bundled Web PKI trust roots. Use this
    /// for Vaultwarden installs on a private CA.
    #[must_use]
    pub fn with_extra_root_certificates(mut self, certificates: Vec<reqwest::Certificate>) -> Self {
        self.extra_root_certificates = certificates;
        self
    }
}

impl Default for BitwardenHttpConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_HTTP_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_HTTP_REQUEST_TIMEOUT,
            extra_root_certificates: Vec::new(),
        }
    }
}

/// Snapshot of sync cache metrics.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct BitwardenCacheMetrics {
    /// Number of resolve requests served from a fresh sync cache.
    pub cache_hits: u64,
    /// Number of successful full vault refreshes.
    pub refresh_successes: u64,
    /// Number of failed full vault refresh attempts.
    pub refresh_failures: u64,
    /// Number of resolve requests served stale after a transient refresh
    /// failure.
    pub stale_serves: u64,
    /// Unix timestamp of the latest successful refresh.
    pub last_success_unix_seconds: Option<u64>,
    /// Age in seconds of the latest successful refresh at snapshot time.
    pub last_success_age_seconds: Option<u64>,
}

#[derive(Debug, Default)]
struct CacheMetricState {
    cache_hits: AtomicU64,
    refresh_successes: AtomicU64,
    refresh_failures: AtomicU64,
    stale_serves: AtomicU64,
    last_success_unix_seconds: AtomicU64,
}

impl CacheMetricState {
    fn record_last_success_now(&self) {
        self.last_success_unix_seconds
            .store(unix_now_seconds(), Ordering::Relaxed);
    }

    fn snapshot(&self) -> BitwardenCacheMetrics {
        let last_success = self.last_success_unix_seconds.load(Ordering::Relaxed);
        let last_success_unix_seconds = (last_success > 0).then_some(last_success);
        let last_success_age_seconds =
            last_success_unix_seconds.map(|timestamp| unix_now_seconds().saturating_sub(timestamp));

        BitwardenCacheMetrics {
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            refresh_successes: self.refresh_successes.load(Ordering::Relaxed),
            refresh_failures: self.refresh_failures.load(Ordering::Relaxed),
            stale_serves: self.stale_serves.load(Ordering::Relaxed),
            last_success_unix_seconds,
            last_success_age_seconds,
        }
    }
}

fn unix_now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

struct CachedVault {
    session: BitwardenSession,
    sync: SyncResponse,
    fetched_at: Instant,
    expires_at: Option<Instant>,
    refresh_retry_after: Option<Instant>,
}

impl CachedVault {
    fn new(session: BitwardenSession, sync: SyncResponse, fetched_at: Instant) -> Self {
        let expires_at = session
            .expires_in
            .and_then(|seconds| fetched_at.checked_add(Duration::from_secs(seconds)));

        Self {
            session,
            sync,
            fetched_at,
            expires_at,
            refresh_retry_after: None,
        }
    }

    fn is_fresh_at(&self, ttl: Duration, now: Instant) -> bool {
        if ttl.is_zero() || now.duration_since(self.fetched_at) >= ttl {
            return false;
        }

        match self.expires_at {
            Some(expires_at) => expires_at
                .checked_sub(TOKEN_EXPIRY_REFRESH_SKEW)
                .is_some_and(|refresh_deadline| now < refresh_deadline),
            None => true,
        }
    }

    fn is_within_stale_if_error_at(&self, config: BitwardenCacheConfig, now: Instant) -> bool {
        !config.stale_if_error.is_zero()
            && now.duration_since(self.fetched_at)
                < config.ttl.saturating_add(config.stale_if_error)
    }

    fn can_defer_refresh_at(&self, config: BitwardenCacheConfig, now: Instant) -> bool {
        self.is_within_stale_if_error_at(config, now)
            && self
                .refresh_retry_after
                .is_some_and(|refresh_retry_after| now < refresh_retry_after)
    }

    fn defer_refresh_until(&mut self, refresh_retry_after: Instant) {
        self.refresh_retry_after = Some(refresh_retry_after);
    }
}

/// Stable device identity sent during API-key login.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct BitwardenDevice {
    /// Bitwarden device type numeric value.
    pub device_type: u8,
    /// Stable device identifier.
    pub identifier: String,
    /// Human-readable device name.
    pub name: String,
}

impl Default for BitwardenDevice {
    fn default() -> Self {
        Self {
            device_type: DEFAULT_DEVICE_TYPE_SERVER,
            identifier: "vaultwarden-eso-provider".to_string(),
            name: "Vaultwarden ESO Provider".to_string(),
        }
    }
}

/// Authenticated Bitwarden-compatible session with an unlocked user key.
pub struct BitwardenSession {
    access_token: SecretString,
    /// Server token expiry in seconds.
    pub expires_in: Option<u64>,
    /// Token type returned by the server.
    pub token_type: String,
    /// Locally unlocked user key.
    pub user_key: SymmetricKey,
}

/// Minimal sync response fields needed by the provider.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    /// Vault ciphers visible to the authenticated user.
    #[serde(alias = "Ciphers")]
    pub ciphers: Vec<EncryptedCipher>,
}

#[derive(Serialize)]
struct PreloginRequest<'a> {
    email: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreloginResponse {
    #[serde(alias = "Kdf")]
    kdf: u8,
    #[serde(alias = "KdfIterations")]
    kdf_iterations: u32,
    #[serde(default, alias = "KdfMemory")]
    kdf_memory: Option<u32>,
    #[serde(default, alias = "KdfParallelism")]
    kdf_parallelism: Option<u32>,
}

impl TryFrom<PreloginResponse> for KdfConfig {
    type Error = BitwardenApiError;

    fn try_from(response: PreloginResponse) -> Result<Self, Self::Error> {
        kdf_from_parts(
            response.kdf,
            response.kdf_iterations,
            response.kdf_memory,
            response.kdf_parallelism,
        )
    }
}

#[derive(Serialize)]
struct ApiKeyTokenRequest<'a> {
    #[serde(rename = "grant_type")]
    grant_type: &'static str,
    scope: &'static str,
    #[serde(rename = "client_id")]
    client_id: &'a str,
    #[serde(rename = "client_secret")]
    client_secret: &'a str,
    #[serde(rename = "deviceIdentifier")]
    device_identifier: &'a str,
    #[serde(rename = "deviceName")]
    device_name: &'a str,
    #[serde(rename = "deviceType")]
    device_type: u8,
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(alias = "accessToken")]
    access_token: String,
    #[serde(default)]
    #[serde(alias = "expiresIn")]
    expires_in: Option<u64>,
    #[serde(default)]
    #[serde(alias = "tokenType")]
    token_type: Option<String>,
    #[serde(
        default,
        rename = "userDecryptionOptions",
        alias = "UserDecryptionOptions"
    )]
    user_decryption_options: Option<UserDecryptionOptionsResponse>,
}

impl Drop for TokenResponse {
    fn drop(&mut self) {
        self.access_token.zeroize();
    }
}

#[derive(Deserialize)]
struct UserDecryptionOptionsResponse {
    #[serde(
        default,
        rename = "masterPasswordUnlock",
        alias = "MasterPasswordUnlock"
    )]
    master_password_unlock: Option<MasterPasswordUnlockResponse>,
}

#[derive(Deserialize)]
struct MasterPasswordUnlockResponse {
    #[serde(rename = "kdf", alias = "Kdf")]
    kdf: TokenKdfResponse,
    #[serde(
        default,
        rename = "masterKeyWrappedUserKey",
        alias = "MasterKeyWrappedUserKey"
    )]
    master_key_wrapped_user_key: Option<String>,
    #[serde(
        default,
        rename = "masterKeyEncryptedUserKey",
        alias = "MasterKeyEncryptedUserKey"
    )]
    master_key_encrypted_user_key: Option<String>,
    #[serde(rename = "salt", alias = "Salt")]
    salt: String,
}

impl TryFrom<MasterPasswordUnlockResponse> for MasterPasswordUnlockData {
    type Error = BitwardenApiError;

    fn try_from(response: MasterPasswordUnlockResponse) -> Result<Self, Self::Error> {
        let master_key_wrapped_user_key = response
            .master_key_wrapped_user_key
            .or(response.master_key_encrypted_user_key)
            .ok_or(BitwardenApiError::MissingMasterKeyWrappedUserKey)?;

        Ok(Self {
            salt: response.salt,
            kdf: response.kdf.try_into()?,
            master_key_wrapped_user_key,
        })
    }
}

#[derive(Deserialize)]
struct TokenKdfResponse {
    #[serde(rename = "kdfType", alias = "KdfType")]
    kdf_type: u8,
    #[serde(alias = "Iterations")]
    iterations: u32,
    #[serde(default, alias = "Memory")]
    memory: Option<u32>,
    #[serde(default, alias = "Parallelism")]
    parallelism: Option<u32>,
}

impl TryFrom<TokenKdfResponse> for KdfConfig {
    type Error = BitwardenApiError;

    fn try_from(response: TokenKdfResponse) -> Result<Self, Self::Error> {
        kdf_from_parts(
            response.kdf_type,
            response.iterations,
            response.memory,
            response.parallelism,
        )
    }
}

fn kdf_from_parts(
    kdf_type: u8,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
) -> Result<KdfConfig, BitwardenApiError> {
    match kdf_type {
        0 => Ok(KdfConfig::Pbkdf2Sha256 { iterations }),
        1 => Ok(KdfConfig::Argon2id {
            iterations,
            memory_mib: memory.ok_or(BitwardenApiError::MissingKdfParameter {
                parameter: "memory",
            })?,
            parallelism: parallelism.ok_or(BitwardenApiError::MissingKdfParameter {
                parameter: "parallelism",
            })?,
        }),
        value => Err(BitwardenApiError::UnsupportedKdfType { kdf_type: value }),
    }
}

async fn decode_json<T>(
    response: reqwest::Response,
    endpoint: &'static str,
) -> Result<T, BitwardenApiError>
where
    T: for<'de> Deserialize<'de>,
{
    let status = response.status();
    if !status.is_success() {
        return Err(BitwardenApiError::HttpStatus {
            endpoint,
            status: status.as_u16(),
        });
    }

    decode_json_body(response, endpoint, MAX_UPSTREAM_RESPONSE_BYTES).await
}

async fn decode_json_body<T>(
    mut response: reqwest::Response,
    endpoint: &'static str,
    limit: usize,
) -> Result<T, BitwardenApiError>
where
    T: for<'de> Deserialize<'de>,
{
    // Token responses contain bearer credentials. Wipe the collected copy on
    // every exit, including JSON errors and oversized response failures.
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        let Some(next_len) = body.len().checked_add(chunk.len()) else {
            return Err(BitwardenApiError::ResponseTooLarge { endpoint, limit });
        };
        if next_len > limit {
            return Err(BitwardenApiError::ResponseTooLarge { endpoint, limit });
        }
        body.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&body)
        .map_err(|source| BitwardenApiError::InvalidJson { endpoint, source })
}

trait BitwardenRequestHeaders {
    fn bitwarden_headers(self) -> Self;
}

impl BitwardenRequestHeaders for reqwest::RequestBuilder {
    fn bitwarden_headers(self) -> Self {
        self.header("Bitwarden-Client-Version", BITWARDEN_CLIENT_VERSION)
    }
}

/// Bitwarden-compatible API errors.
#[derive(Debug, Error)]
pub enum BitwardenApiError {
    /// The operator configured an invalid Argon2 allocation budget.
    #[error("Argon2 memory limit must be between 16 and 1024 MiB")]
    InvalidKdfMemoryLimit,
    /// A recent refresh failed and the retry cooldown has not elapsed.
    #[error("upstream refresh retry is temporarily deferred")]
    RefreshThrottled,
    /// A bounded blocking unlock task could not complete.
    #[error("vault unlock worker could not complete")]
    UnlockTaskFailed,
    /// HTTP client error.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// Base URL cannot be used for endpoint construction.
    #[error("Bitwarden-compatible base URL cannot be used to build API endpoints")]
    InvalidBaseUrl,
    /// Server returned a non-success status.
    #[error("Bitwarden-compatible {endpoint} request returned HTTP {status}")]
    HttpStatus {
        /// Logical endpoint name.
        endpoint: &'static str,
        /// HTTP status code.
        status: u16,
    },
    /// A successful response exceeded the configured safety limit.
    #[error("Bitwarden-compatible {endpoint} response exceeded {limit} bytes")]
    ResponseTooLarge {
        /// Logical endpoint name.
        endpoint: &'static str,
        /// Maximum accepted body size.
        limit: usize,
    },
    /// A successful response body was not valid JSON.
    #[error("Bitwarden-compatible {endpoint} response was not valid JSON")]
    InvalidJson {
        /// Logical endpoint name.
        endpoint: &'static str,
        /// JSON decoding error.
        #[source]
        source: serde_json::Error,
    },
    /// KDF type is unknown.
    #[error("unsupported Bitwarden-compatible KDF type {kdf_type}")]
    UnsupportedKdfType {
        /// Numeric KDF type returned by the server.
        kdf_type: u8,
    },
    /// KDF response is missing a required parameter.
    #[error("Bitwarden-compatible KDF response is missing {parameter}")]
    MissingKdfParameter {
        /// Missing parameter name.
        parameter: &'static str,
    },
    /// API-key login did not return master-password unlock data.
    #[error("Bitwarden-compatible token response did not include master-password unlock data")]
    MissingMasterPasswordUnlock,
    /// API-key login did not return the wrapped user key needed for local unlock.
    #[error("Bitwarden-compatible token response did not include a master-key-wrapped user key")]
    MissingMasterKeyWrappedUserKey,
    /// Cache refresh did not produce a sync response.
    #[error("Bitwarden-compatible sync cache is empty after refresh")]
    MissingCachedSync,
    /// Requested cipher was not present in the sync response.
    #[error("Bitwarden-compatible cipher was not found")]
    CipherNotFound,
    /// More than one cipher matched the requested item name.
    #[error("Bitwarden-compatible cipher name is ambiguous")]
    AmbiguousCipherName,
    /// Selected item is a shared organization item that this release does not
    /// decrypt intentionally.
    #[error("shared organization vault items are not supported by this provider release")]
    UnsupportedSharedItem,
}

impl BitwardenApiError {
    fn permits_stale_cache(&self) -> bool {
        match self {
            Self::Http(_) => true,
            Self::HttpStatus { status, .. } => {
                matches!(*status, 408 | 429) || (500..=599).contains(status)
            }
            _ => false,
        }
    }
}

impl BitwardenClientError {
    fn permits_stale_cache(&self) -> bool {
        matches!(self, Self::Api(error) if error.permits_stale_cache())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::{
            atomic::{AtomicU16, AtomicUsize, Ordering},
            Arc,
        },
        time::Duration,
    };

    use axum::{
        extract::State,
        http::{header, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::{get, post},
        Form, Json, Router,
    };
    use bweso_core::RemoteRef;
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const PASSWORD: &str = "correct horse battery staple";
    const KEY_B64: &str =
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==";
    const WRAPPED_CIPHER_TEST_KEY: &str =
        "2.AAECAwQFBgcICQoLDA0ODw==|rjzJWhStJXa0gPxMK+QGHB11ccKE8Q8NPFwsxqnI2yjMiiEWnwgY5nr1JWhyD4A5Sk4zDqfAoY91Gkr2QBfYQW14lXNe3qb+pHOsLqJ2Qa0=|Jsse4qMpeoqJ6VzlA9ta9PXyWNBJGfyPgRxFo5RupbE=";
    const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIDETCCAfmgAwIBAgIUSlo2f67ehKubY3NrE56UeO6UtEgwDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNYndlc28tdGVzdC1jYTAeFw0yNjA1MTcxMjAyMzRaFw0y
NjA1MTgxMjAyMzRaMBgxFjAUBgNVBAMMDWJ3ZXNvLXRlc3QtY2EwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQC9TjwVnieLgFTIsMdx9iM/wiE0792d3VHV
u9/rC0d59O0yWHtlFAsRT4qKQgIVw2TaAp3IrkykmhPlxoX/gbWSsxTnpmBeVG2D
y8FOmLnkb5u+mA238/BDYHvitxflQwSd4L/JNVi913nbYgTtmDqWGpWP643PlPXm
NryDkHuzauJM0q5m7r+Lo1rTS/WXbuc4ArEYQvRowYEteehlo622pfGSJXPdKHaM
Zgzol5l0xClWMeWskIaZOKlksPXAT1/n7hvBQQUr28+w+n/xXu/p4/89jEqRLx5w
jSnahgc93orpO3UWRDibypg0MEVcOsAPCk9BGpZDZeKPCDFeNVORAgMBAAGjUzBR
MB0GA1UdDgQWBBQhSR0/X5F8Xv6ctTjZIdciJxKOFDAfBgNVHSMEGDAWgBQhSR0/
X5F8Xv6ctTjZIdciJxKOFDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUA
A4IBAQCgEju0Nv7tdND/QBV/2P2kg3QTpuwTJp3Ik1IrlvNWSfp8RLIR0Dio6VLx
tMvljLF7PI0x6rKUGSxHjrD+pFi8tJE7jQVUcKMsvylZWXBPot5t140ATOlDa3Ds
GRhGSvWALmr7f4FRONCi/+mPoYLShQnlMjpsyQCFD/krnaflxEYT8jaaehio8XlF
Ss8xqydle1hGxqAcjwm5U2+WNdWrgbgEN8lkMADBu4Sq8lG4RxFPehXsFqc1ETNc
cUZqSvmpFg+x1PNHCg8Fh1WuysQRSoLFPW5szcmj+P3Q/v/L7PuEarqvluQzz4vf
frW69DSxg6/fcNRyvdTH+twvVnzH
-----END CERTIFICATE-----
";
    const LOGIN_CIPHER_JSON: &str = r#"
{
  "id": "cipher-login",
  "type": 1,
  "organizationId": null,
  "name": "2.UFFSU1RVVldYWVpbXF1eXw==|StyR/qx1FDl2IiD+llUqbw==|mX23ZTaSooPqZL9DzozpOa4pZH6Q3EO1oEyCfLHAUTA=",
  "notes": "2.gIGCg4SFhoeIiYqLjI2Ojw==|iFVXYOIlaeVXv98BkXhsX9RonhSa845FON4Gz7ibpKk=|OLWFugRmFHwv6y45LU3rP+5CYeUrnlCsOtZGoJIWELI=",
  "fields": [
    {
      "name": "2.kJGSk5SVlpeYmZqbnJ2enw==|2xgwPgtCaGbLNZe2aV+eQA==|rTu4SR2oEKPpx9fpaTt4sBwPF1e2m6D9yS7uoTyNsqg=",
      "value": "2.QEFCQ0RFRkdISUpLTE1OTw==|SgvILpma5dxrOQiNaAGR699WX5rwBVaPsidtZD2BxAKBaMLSm4jnP2eD70tV04Nh|SH6OgAyy4VoHgC7ilEbBcvDKZUdH330hZpp5ImjlwU0=",
      "type": 1
    }
  ],
  "login": {
    "username": "2.YGFiY2RlZmdoaWprbG1ubw==|b+km1T/4QuXHSTO/qKV9+g==|t1Dmr15Mywo7Z0kRd0wlFsoj31Pa+HRs8v/8QC2nG5Q=",
    "password": "2.cHFyc3R1dnd4eXp7fH1+fw==|VOCFi5yrDwretU6eHBCbMLgy3Arezxhx4kmIp9olCcY=|AV5iXNORGRrVvOAyXdJ2aGMu+tv9wPJvpbxUEO8y2/8=",
    "totp": null
  }
}
"#;

    #[derive(Clone)]
    struct FakeState {
        cipher: serde_json::Value,
        counters: FakeCounters,
    }

    #[derive(Clone, Default)]
    struct FakeCounters {
        token_requests: Arc<AtomicUsize>,
        sync_requests: Arc<AtomicUsize>,
        token_status: Arc<AtomicU16>,
    }

    impl FakeCounters {
        fn token_requests(&self) -> usize {
            self.token_requests.load(Ordering::SeqCst)
        }

        fn sync_requests(&self) -> usize {
            self.sync_requests.load(Ordering::SeqCst)
        }

        fn set_token_status(&self, status: StatusCode) {
            self.token_status.store(status.as_u16(), Ordering::SeqCst);
        }
    }

    #[derive(Debug, Deserialize)]
    struct FakePreloginRequest {
        email: String,
    }

    #[derive(Debug, Deserialize)]
    struct FakeTokenForm {
        grant_type: String,
        scope: String,
        client_id: String,
        client_secret: String,
        #[serde(rename = "deviceIdentifier")]
        device_identifier: String,
        #[serde(rename = "deviceName")]
        device_name: String,
        #[serde(rename = "deviceType")]
        device_type: u8,
    }

    #[test]
    fn builds_single_origin_vaultwarden_endpoint_paths() -> TestResult {
        let endpoint = BitwardenEndpoint::parse("https://vault.example.test/base/")?;
        let endpoints = BitwardenEndpoints::from_single_origin(endpoint);
        let prelogin = BitwardenApiClient::endpoint_url(
            endpoints.identity_url(),
            &["accounts", "prelogin", "password"],
        )?;
        let token =
            BitwardenApiClient::endpoint_url(endpoints.identity_url(), &["connect", "token"])?;
        let sync = BitwardenApiClient::endpoint_url(endpoints.api_url(), &["sync"])?;

        assert_eq!(
            prelogin.as_str(),
            "https://vault.example.test/base/identity/accounts/prelogin/password"
        );
        assert_eq!(
            token.as_str(),
            "https://vault.example.test/base/identity/connect/token"
        );
        assert_eq!(sync.as_str(), "https://vault.example.test/base/api/sync");
        Ok(())
    }

    #[test]
    fn builds_split_bitwarden_cloud_endpoint_paths() -> TestResult {
        let endpoints = BitwardenEndpoints::parse_split(
            "https://identity.bitwarden.com/",
            "https://api.bitwarden.com/",
        )?;
        let prelogin = BitwardenApiClient::endpoint_url(
            endpoints.identity_url(),
            &["accounts", "prelogin", "password"],
        )?;
        let token =
            BitwardenApiClient::endpoint_url(endpoints.identity_url(), &["connect", "token"])?;
        let sync = BitwardenApiClient::endpoint_url(endpoints.api_url(), &["sync"])?;

        assert_eq!(
            prelogin.as_str(),
            "https://identity.bitwarden.com/accounts/prelogin/password"
        );
        assert_eq!(
            token.as_str(),
            "https://identity.bitwarden.com/connect/token"
        );
        assert_eq!(sync.as_str(), "https://api.bitwarden.com/sync");
        Ok(())
    }

    #[test]
    fn http_config_keeps_extra_root_certificates() -> TestResult {
        let certificates = reqwest::Certificate::from_pem_bundle(TEST_CA_PEM.as_bytes())?;
        let config = BitwardenHttpConfig::new(Duration::from_secs(1), Duration::from_secs(2))
            .with_extra_root_certificates(certificates);

        assert_eq!(config.extra_root_certificates.len(), 1);
        assert_eq!(config.connect_timeout, Duration::from_secs(1));
        assert_eq!(config.request_timeout, Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn cache_config_defaults_to_fail_closed() {
        let config = BitwardenCacheConfig::default();

        assert_eq!(config.ttl, Duration::from_secs(60));
        assert_eq!(config.stale_if_error, Duration::ZERO);
        assert_eq!(
            config.refresh_retry_interval,
            DEFAULT_CACHE_REFRESH_RETRY_INTERVAL
        );
    }

    #[tokio::test]
    async fn parses_prelogin_kdf_response() -> TestResult {
        let client = fake_client().await?;

        assert_eq!(
            client.prelogin("User@Example.COM").await?,
            KdfConfig::Pbkdf2Sha256 { iterations: 5_000 }
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_oversized_success_response_before_json_decode() -> TestResult {
        let app = Router::new().route("/", get(|| async { "0123456789" }));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, app).await {
                eprintln!("oversized response test server failed: {error}");
            }
        });

        let response = reqwest::Client::new()
            .get(format!("http://{address}/"))
            .send()
            .await?;
        let Err(error) = decode_json_body::<serde_json::Value>(response, "test", 8).await else {
            unreachable!("response should exceed the test limit");
        };

        assert!(matches!(
            error,
            BitwardenApiError::ResponseTooLarge {
                endpoint: "test",
                limit: 8
            }
        ));
        Ok(())
    }

    #[tokio::test]
    async fn resolves_cipher_property_with_split_bitwarden_endpoints() -> TestResult {
        let (client, counters) =
            fake_split_client_with_cache(BitwardenCacheConfig::default()).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        let document = client.resolve(selector).await?;

        assert_eq!(
            document.data.get("DATABASE_URL"),
            Some(&"postgres://app:secret@db:5432/app".to_string())
        );
        assert_eq!(
            document.data.get("value"),
            Some(&"postgres://app:secret@db:5432/app".to_string())
        );
        assert_eq!(counters.token_requests(), 1);
        assert_eq!(counters.sync_requests(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn resolves_explicit_id_selector() -> TestResult {
        let client = fake_client().await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "id:cipher-login".to_string(),
            property: Some("username".to_string()),
            version: None,
        })?;

        let document = client.resolve(selector).await?;

        assert_eq!(document.data.get("username"), Some(&"app".to_string()));
        Ok(())
    }

    #[tokio::test]
    async fn resolves_explicit_name_selector() -> TestResult {
        let client = fake_client().await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("username".to_string()),
            version: None,
        })?;

        let document = client.resolve(selector).await?;

        assert_eq!(document.data.get("username"), Some(&"app".to_string()));
        Ok(())
    }

    #[tokio::test]
    async fn explicit_id_selector_does_not_fall_back_to_name() -> TestResult {
        let client = fake_client().await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "id:app/database".to_string(),
            property: Some("username".to_string()),
            version: None,
        })?;

        let Err(error) = client.resolve(selector).await else {
            unreachable!("explicit id selector should not fall back to item names");
        };

        assert!(matches!(
            error,
            BitwardenClientError::Api(BitwardenApiError::CipherNotFound)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn resolves_cipher_property_through_api_key_login_and_sync() -> TestResult {
        let client = fake_client().await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        let document = client.resolve(selector).await?;

        assert_eq!(
            document.data.get("DATABASE_URL"),
            Some(&"postgres://app:secret@db:5432/app".to_string())
        );
        assert_eq!(
            document.data.get("value"),
            Some(&"postgres://app:secret@db:5432/app".to_string())
        );
        Ok(())
    }

    #[tokio::test]
    async fn resolves_whole_cipher_to_secret_document() -> TestResult {
        let client = fake_client().await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "id:cipher-login".to_string(),
            property: None,
            version: None,
        })?;

        let document = client.resolve(selector).await?;

        assert_eq!(document.data.get("username"), Some(&"app".to_string()));
        assert_eq!(
            document.data.get("DATABASE_URL"),
            Some(&"postgres://app:secret@db:5432/app".to_string())
        );
        assert!(document.metadata.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn selected_organization_item_fails_explicitly() -> TestResult {
        let mut cipher = serde_json::from_str::<serde_json::Value>(LOGIN_CIPHER_JSON)?;
        cipher["organizationId"] = json!("organization-id");
        let (client, _) = fake_client_with_cipher(cipher, BitwardenCacheConfig::default()).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "id:cipher-login".to_string(),
            property: Some("username".to_string()),
            version: None,
        })?;

        let Err(error) = client.resolve(selector).await else {
            unreachable!("organization item should fail explicitly");
        };

        assert!(matches!(
            error,
            BitwardenClientError::Api(BitwardenApiError::UnsupportedSharedItem)
        ));
        Ok(())
    }

    #[test]
    fn name_lookup_rejects_ambiguous_cipher_names() -> TestResult {
        let user_key = SymmetricKey::from_base64(KEY_B64)?;
        let first = serde_json::from_str::<EncryptedCipher>(LOGIN_CIPHER_JSON)?;
        let mut second = serde_json::from_str::<EncryptedCipher>(LOGIN_CIPHER_JSON)?;
        second.id = "cipher-login-copy".to_string();
        let sync = SyncResponse {
            ciphers: vec![first, second],
        };

        let Err(error) =
            BitwardenApiClient::resolve_synced_cipher(&sync, &user_key, "name:app/database")
        else {
            unreachable!("duplicate item names should be ambiguous");
        };

        assert!(matches!(
            error,
            BitwardenClientError::Api(BitwardenApiError::AmbiguousCipherName)
        ));
        Ok(())
    }

    #[test]
    fn explicit_name_lookup_rejects_ambiguous_cipher_names() -> TestResult {
        let user_key = SymmetricKey::from_base64(KEY_B64)?;
        let first = serde_json::from_str::<EncryptedCipher>(LOGIN_CIPHER_JSON)?;
        let mut second = serde_json::from_str::<EncryptedCipher>(LOGIN_CIPHER_JSON)?;
        second.id = "cipher-login-copy".to_string();
        let sync = SyncResponse {
            ciphers: vec![first, second],
        };

        let Err(error) =
            BitwardenApiClient::resolve_synced_cipher(&sync, &user_key, "name:app/database")
        else {
            unreachable!("duplicate explicit item names should be ambiguous");
        };

        assert!(matches!(
            error,
            BitwardenClientError::Api(BitwardenApiError::AmbiguousCipherName)
        ));
        Ok(())
    }

    #[test]
    fn name_lookup_reports_unsupported_shared_item() -> TestResult {
        let user_key = SymmetricKey::from_base64(KEY_B64)?;
        let mut cipher = serde_json::from_str::<EncryptedCipher>(LOGIN_CIPHER_JSON)?;
        cipher.organization_id = Some("organization-id".to_string());
        let sync = SyncResponse {
            ciphers: vec![cipher],
        };

        let Err(error) =
            BitwardenApiClient::resolve_synced_cipher(&sync, &user_key, "name:app/database")
        else {
            unreachable!("shared item selected by name should fail explicitly");
        };

        assert!(matches!(
            error,
            BitwardenClientError::Api(BitwardenApiError::UnsupportedSharedItem)
        ));
        Ok(())
    }

    #[test]
    fn name_lookup_rejects_undecryptable_cipher_names() -> TestResult {
        let user_key = SymmetricKey::from_base64(KEY_B64)?;
        let mut broken = serde_json::from_str::<EncryptedCipher>(LOGIN_CIPHER_JSON)?;
        broken.id = "broken-cipher".to_string();
        broken.name = Some("2.invalid".to_string());
        let valid = serde_json::from_str::<EncryptedCipher>(LOGIN_CIPHER_JSON)?;
        let sync = SyncResponse {
            ciphers: vec![broken, valid],
        };

        // An unreadable item could share the requested name. Do not select
        // a convenient match or report absence from an incomplete scan.
        assert!(matches!(
            BitwardenApiClient::resolve_synced_cipher(&sync, &user_key, "name:app/database"),
            Err(BitwardenClientError::Cipher(_))
        ));
        // An exact ID remains usable when unrelated names are corrupt.
        let selected =
            BitwardenApiClient::resolve_synced_cipher(&sync, &user_key, "id:cipher-login")?;
        assert_eq!(selected.id, "cipher-login");
        Ok(())
    }

    #[test]
    fn cached_vault_freshness_respects_ttl_and_token_expiry() -> TestResult {
        let now = Instant::now();
        let sync = SyncResponse { ciphers: vec![] };

        let fresh = CachedVault::new(fake_session(Some(3600))?, sync, now);
        assert!(fresh.is_fresh_at(Duration::from_secs(60), now));

        let Some(stale_fetched_at) = now.checked_sub(Duration::from_secs(61)) else {
            unreachable!("test instant should support a short subtraction");
        };
        let expired_ttl = CachedVault::new(
            fake_session(Some(3600))?,
            SyncResponse { ciphers: vec![] },
            stale_fetched_at,
        );
        assert!(!expired_ttl.is_fresh_at(Duration::from_secs(60), now));

        let expiring_token = CachedVault::new(
            fake_session(Some(20))?,
            SyncResponse { ciphers: vec![] },
            now,
        );
        assert!(!expiring_token.is_fresh_at(Duration::from_secs(60), now));
        Ok(())
    }

    #[test]
    fn cached_vault_is_stale_at_token_refresh_deadline() -> TestResult {
        let now = Instant::now();
        let vault = CachedVault::new(
            fake_session(Some(TOKEN_EXPIRY_REFRESH_SKEW.as_secs()))?,
            SyncResponse { ciphers: vec![] },
            now,
        );

        assert!(!vault.is_fresh_at(Duration::from_secs(60), now));
        Ok(())
    }

    #[test]
    fn cached_vault_stale_window_is_bounded_beyond_ttl() -> TestResult {
        let now = Instant::now();
        let config = BitwardenCacheConfig::new(Duration::from_secs(60))
            .with_stale_if_error(Duration::from_secs(120));
        let vault = CachedVault::new(
            fake_session(Some(3600))?,
            SyncResponse { ciphers: vec![] },
            now,
        );

        let within_window = now
            .checked_add(Duration::from_secs(179))
            .ok_or("test instant should support a short addition")?;
        let outside_window = now
            .checked_add(Duration::from_secs(180))
            .ok_or("test instant should support a short addition")?;

        assert!(vault.is_within_stale_if_error_at(config, within_window));
        assert!(!vault.is_within_stale_if_error_at(config, outside_window));
        assert!(!vault.is_within_stale_if_error_at(
            BitwardenCacheConfig::new(Duration::from_secs(60)),
            within_window
        ));
        Ok(())
    }

    #[test]
    fn stale_cache_only_accepts_transient_upstream_statuses() {
        for status in [408, 429, 500, 503, 599] {
            assert!(BitwardenApiError::HttpStatus {
                endpoint: "test",
                status,
            }
            .permits_stale_cache());
        }
        for status in [400, 401, 403, 404, 409] {
            assert!(!BitwardenApiError::HttpStatus {
                endpoint: "test",
                status,
            }
            .permits_stale_cache());
        }
    }

    #[tokio::test]
    async fn reuses_sync_cache_within_ttl() -> TestResult {
        let (client, counters) =
            fake_client_with_cache(BitwardenCacheConfig::new(Duration::from_secs(60))).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        client.resolve(selector.clone()).await?;
        client.resolve(selector).await?;

        assert_eq!(counters.token_requests(), 1);
        assert_eq!(counters.sync_requests(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn cache_metrics_track_refreshes_hits_and_last_success() -> TestResult {
        let (client, counters) =
            fake_client_with_cache(BitwardenCacheConfig::new(Duration::from_secs(60))).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        let initial = client
            .cache_metrics()
            .ok_or("Bitwarden API client should expose cache metrics")?;
        assert_eq!(initial.cache_hits, 0);
        assert_eq!(initial.refresh_successes, 0);
        assert_eq!(initial.refresh_failures, 0);
        assert_eq!(initial.stale_serves, 0);
        assert_eq!(initial.last_success_unix_seconds, None);
        assert_eq!(initial.last_success_age_seconds, None);

        client.resolve(selector.clone()).await?;
        let after_refresh = client
            .cache_metrics()
            .ok_or("Bitwarden API client should expose cache metrics")?;
        let refresh_timestamp = after_refresh
            .last_success_unix_seconds
            .ok_or("successful refresh should record a timestamp")?;
        assert!(refresh_timestamp > 1_600_000_000);
        assert_eq!(after_refresh.cache_hits, 0);
        assert_eq!(after_refresh.refresh_successes, 1);
        assert_eq!(after_refresh.refresh_failures, 0);
        assert_eq!(after_refresh.stale_serves, 0);
        assert!(after_refresh.last_success_age_seconds.is_some());

        client.resolve(selector).await?;
        let after_hit = client
            .cache_metrics()
            .ok_or("Bitwarden API client should expose cache metrics")?;
        assert_eq!(after_hit.cache_hits, 1);
        assert_eq!(after_hit.refresh_successes, 1);
        assert_eq!(after_hit.refresh_failures, 0);
        assert_eq!(after_hit.stale_serves, 0);
        assert_eq!(after_hit.last_success_unix_seconds, Some(refresh_timestamp));
        assert!(after_hit.last_success_age_seconds.is_some());
        assert_eq!(counters.token_requests(), 1);
        assert_eq!(counters.sync_requests(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn disabled_cache_refreshes_every_resolve() -> TestResult {
        let (client, counters) = fake_client_with_cache(BitwardenCacheConfig::disabled()).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        client.resolve(selector.clone()).await?;
        client.resolve(selector).await?;

        assert_eq!(counters.token_requests(), 2);
        assert_eq!(counters.sync_requests(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn refreshes_after_cache_ttl() -> TestResult {
        let (client, counters) =
            fake_client_with_cache(BitwardenCacheConfig::new(Duration::from_millis(10))).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        client.resolve(selector.clone()).await?;
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.resolve(selector).await?;

        assert_eq!(counters.token_requests(), 2);
        assert_eq!(counters.sync_requests(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn serves_bounded_stale_cache_and_throttles_refresh_retries() -> TestResult {
        let cache_config = BitwardenCacheConfig::new(Duration::from_millis(10))
            .with_stale_if_error(Duration::from_secs(1))
            .with_refresh_retry_interval(Duration::from_millis(100));
        let (client, counters) = fake_client_with_cache(cache_config).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        client.resolve(selector.clone()).await?;
        counters.set_token_status(StatusCode::SERVICE_UNAVAILABLE);
        tokio::time::sleep(Duration::from_millis(20)).await;

        client.resolve(selector.clone()).await?;
        client.resolve(selector).await?;

        let metrics = client
            .cache_metrics()
            .ok_or("Bitwarden API client should expose cache metrics")?;
        assert_eq!(metrics.cache_hits, 0);
        assert_eq!(metrics.refresh_successes, 1);
        assert_eq!(metrics.refresh_failures, 1);
        assert_eq!(metrics.stale_serves, 2);
        assert_eq!(counters.token_requests(), 2);
        assert_eq!(counters.sync_requests(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn retries_refresh_after_stale_retry_interval() -> TestResult {
        let cache_config = BitwardenCacheConfig::new(Duration::from_millis(10))
            .with_stale_if_error(Duration::from_secs(1))
            .with_refresh_retry_interval(Duration::from_millis(20));
        let (client, counters) = fake_client_with_cache(cache_config).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        client.resolve(selector.clone()).await?;
        counters.set_token_status(StatusCode::SERVICE_UNAVAILABLE);
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.resolve(selector.clone()).await?;

        counters.set_token_status(StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(30)).await;
        client.resolve(selector).await?;

        let metrics = client
            .cache_metrics()
            .ok_or("Bitwarden API client should expose cache metrics")?;
        assert_eq!(metrics.refresh_successes, 2);
        assert_eq!(metrics.refresh_failures, 1);
        assert_eq!(metrics.stale_serves, 1);
        assert_eq!(counters.token_requests(), 3);
        assert_eq!(counters.sync_requests(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn stale_cache_fails_closed_for_authentication_errors() -> TestResult {
        let cache_config = BitwardenCacheConfig::new(Duration::from_millis(10))
            .with_stale_if_error(Duration::from_secs(1));
        let (client, counters) = fake_client_with_cache(cache_config).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        client.resolve(selector.clone()).await?;
        counters.set_token_status(StatusCode::UNAUTHORIZED);
        tokio::time::sleep(Duration::from_millis(20)).await;

        let Err(error) = client.resolve(selector).await else {
            unreachable!("authentication errors must not use stale cache");
        };
        assert!(matches!(
            error,
            BitwardenClientError::Api(BitwardenApiError::HttpStatus { status: 401, .. })
        ));
        let metrics = client
            .cache_metrics()
            .ok_or("Bitwarden API client should expose cache metrics")?;
        assert_eq!(metrics.refresh_failures, 1);
        assert_eq!(metrics.stale_serves, 0);
        Ok(())
    }

    #[tokio::test]
    async fn stale_cache_fails_closed_after_its_age_limit() -> TestResult {
        let cache_config = BitwardenCacheConfig::new(Duration::from_millis(5))
            .with_stale_if_error(Duration::from_millis(10));
        let (client, counters) = fake_client_with_cache(cache_config).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        client.resolve(selector.clone()).await?;
        counters.set_token_status(StatusCode::SERVICE_UNAVAILABLE);
        tokio::time::sleep(Duration::from_millis(30)).await;

        let Err(error) = client.resolve(selector).await else {
            unreachable!("expired stale cache must not be served");
        };
        assert!(matches!(
            error,
            BitwardenClientError::Api(BitwardenApiError::HttpStatus { status: 503, .. })
        ));
        let metrics = client
            .cache_metrics()
            .ok_or("Bitwarden API client should expose cache metrics")?;
        assert_eq!(metrics.refresh_failures, 1);
        assert_eq!(metrics.stale_serves, 0);
        Ok(())
    }

    #[tokio::test]
    async fn stale_cache_requires_a_previous_successful_refresh() -> TestResult {
        let cache_config = BitwardenCacheConfig::new(Duration::from_secs(60))
            .with_stale_if_error(Duration::from_secs(300));
        let (client, counters) = fake_client_with_cache(cache_config).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;
        counters.set_token_status(StatusCode::SERVICE_UNAVAILABLE);

        let Err(error) = client.resolve(selector).await else {
            unreachable!("an empty cache cannot satisfy a failed refresh");
        };
        assert!(matches!(
            error,
            BitwardenClientError::Api(BitwardenApiError::HttpStatus { status: 503, .. })
        ));
        let metrics = client
            .cache_metrics()
            .ok_or("Bitwarden API client should expose cache metrics")?;
        assert_eq!(metrics.refresh_successes, 0);
        assert_eq!(metrics.refresh_failures, 1);
        assert_eq!(metrics.stale_serves, 0);
        Ok(())
    }

    #[tokio::test]
    async fn coalesces_concurrent_stale_resolves() -> TestResult {
        let (client, counters) =
            fake_client_with_cache(BitwardenCacheConfig::new(Duration::from_secs(60))).await?;
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "name:app/database".to_string(),
            property: Some("DATABASE_URL".to_string()),
            version: None,
        })?;

        let (first, second) = tokio::join!(
            client.resolve(selector.clone()),
            client.resolve(selector.clone())
        );

        assert_eq!(
            first?.data.get("DATABASE_URL"),
            Some(&"postgres://app:secret@db:5432/app".to_string())
        );
        assert_eq!(
            second?.data.get("DATABASE_URL"),
            Some(&"postgres://app:secret@db:5432/app".to_string())
        );
        assert_eq!(counters.token_requests(), 1);
        assert_eq!(counters.sync_requests(), 1);
        Ok(())
    }

    async fn fake_client() -> Result<BitwardenApiClient, Box<dyn std::error::Error>> {
        let (client, _) = fake_client_with_cache(BitwardenCacheConfig::default()).await?;
        Ok(client)
    }

    async fn fake_client_with_cache(
        cache_config: BitwardenCacheConfig,
    ) -> Result<(BitwardenApiClient, FakeCounters), Box<dyn std::error::Error>> {
        let cipher = serde_json::from_str::<serde_json::Value>(LOGIN_CIPHER_JSON)?;
        fake_client_with_cipher(cipher, cache_config).await
    }

    async fn fake_client_with_cipher(
        cipher: serde_json::Value,
        cache_config: BitwardenCacheConfig,
    ) -> Result<(BitwardenApiClient, FakeCounters), Box<dyn std::error::Error>> {
        let (base_url, counters) = spawn_fake_server_with_cipher(cipher).await?;
        let endpoint = BitwardenEndpoint::parse(&base_url)?;
        let auth = BitwardenAuth {
            client_id: "user.fixture".to_string(),
            client_secret: "api-secret".into(),
            master_password: PASSWORD.into(),
        };

        let client = BitwardenApiClient::with_options(
            BitwardenApiClientOptions::single_origin(endpoint, auth)
                .with_cache_config(cache_config),
        )?;

        Ok((client, counters))
    }

    async fn fake_split_client_with_cache(
        cache_config: BitwardenCacheConfig,
    ) -> Result<(BitwardenApiClient, FakeCounters), Box<dyn std::error::Error>> {
        let (identity_url, api_url, counters) = spawn_fake_split_servers().await?;
        let endpoints = BitwardenEndpoints::parse_split(&identity_url, &api_url)?;
        let auth = BitwardenAuth {
            client_id: "user.fixture".to_string(),
            client_secret: "api-secret".into(),
            master_password: PASSWORD.into(),
        };

        let client = BitwardenApiClient::with_options(
            BitwardenApiClientOptions::split(endpoints, auth).with_cache_config(cache_config),
        )?;

        Ok((client, counters))
    }

    async fn spawn_fake_server_with_cipher(
        cipher: serde_json::Value,
    ) -> Result<(String, FakeCounters), Box<dyn std::error::Error>> {
        let counters = FakeCounters::default();
        let state = FakeState {
            cipher,
            counters: counters.clone(),
        };
        let app = Router::new()
            .route("/identity/accounts/prelogin/password", post(fake_prelogin))
            .route("/identity/connect/token", post(fake_token))
            .route("/api/sync", get(fake_sync))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, app).await {
                eprintln!("fake Vaultwarden server failed: {error}");
            }
        });

        Ok((format!("http://{}", socket_addr(address)), counters))
    }

    async fn spawn_fake_split_servers(
    ) -> Result<(String, String, FakeCounters), Box<dyn std::error::Error>> {
        let cipher = serde_json::from_str::<serde_json::Value>(LOGIN_CIPHER_JSON)?;
        let counters = FakeCounters::default();
        let state = FakeState {
            cipher,
            counters: counters.clone(),
        };
        let identity_app = Router::new()
            .route("/accounts/prelogin/password", post(fake_prelogin))
            .route("/connect/token", post(fake_token))
            .with_state(state.clone());
        let api_app = Router::new()
            .route("/sync", get(fake_sync))
            .with_state(state);

        let identity_listener = TcpListener::bind("127.0.0.1:0").await?;
        let identity_address = identity_listener.local_addr()?;
        tokio::spawn(async move {
            if let Err(error) = axum::serve(identity_listener, identity_app).await {
                eprintln!("fake Bitwarden identity server failed: {error}");
            }
        });

        let api_listener = TcpListener::bind("127.0.0.1:0").await?;
        let api_address = api_listener.local_addr()?;
        tokio::spawn(async move {
            if let Err(error) = axum::serve(api_listener, api_app).await {
                eprintln!("fake Bitwarden API server failed: {error}");
            }
        });

        Ok((
            format!("http://{}", socket_addr(identity_address)),
            format!("http://{}", socket_addr(api_address)),
            counters,
        ))
    }

    async fn fake_prelogin(Json(request): Json<FakePreloginRequest>) -> impl IntoResponse {
        if request.email.trim().is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "email is required" })),
            )
                .into_response();
        }

        Json(json!({
            "kdf": 0,
            "kdfIterations": 5_000,
            "kdfMemory": null,
            "kdfParallelism": null
        }))
        .into_response()
    }

    async fn fake_token(
        State(state): State<FakeState>,
        Form(form): Form<FakeTokenForm>,
    ) -> impl IntoResponse {
        state.counters.token_requests.fetch_add(1, Ordering::SeqCst);

        let forced_status = state.counters.token_status.load(Ordering::SeqCst);
        if forced_status != 0 {
            let status =
                StatusCode::from_u16(forced_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            if !status.is_success() {
                return (status, Json(json!({ "error": "forced test failure" }))).into_response();
            }
        }

        let valid = form.grant_type == "client_credentials"
            && form.scope == "api"
            && form.client_id == "user.fixture"
            && form.client_secret == "api-secret"
            && form.device_identifier == "vaultwarden-eso-provider"
            && form.device_name == "Vaultwarden ESO Provider"
            && form.device_type == DEFAULT_DEVICE_TYPE_SERVER;
        if !valid {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid token form" })),
            )
                .into_response();
        }

        Json(json!({
            "access_token": "fake-access-token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "UserDecryptionOptions": {
                "HasMasterPassword": true,
                "MasterPasswordUnlock": {
                    "Kdf": {
                        "KdfType": 0,
                        "Iterations": 5_000,
                        "Memory": null,
                        "Parallelism": null
                    },
                    "MasterKeyWrappedUserKey": WRAPPED_CIPHER_TEST_KEY,
                    "MasterKeyEncryptedUserKey": WRAPPED_CIPHER_TEST_KEY,
                    "Salt": " User@Example.COM "
                }
            }
        }))
        .into_response()
    }

    async fn fake_sync(State(state): State<FakeState>, headers: HeaderMap) -> impl IntoResponse {
        state.counters.sync_requests.fetch_add(1, Ordering::SeqCst);

        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        if auth != Some("Bearer fake-access-token") {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "missing bearer token" })),
            )
                .into_response();
        }

        Json(json!({
            "profile": {},
            "ciphers": [state.cipher],
            "folders": [],
            "collections": [],
            "domains": null,
            "sends": [],
            "userDecryption": {
                "masterPasswordUnlock": null
            },
            "object": "sync"
        }))
        .into_response()
    }

    fn socket_addr(address: SocketAddr) -> String {
        address.to_string()
    }

    fn fake_session(
        expires_in: Option<u64>,
    ) -> Result<BitwardenSession, Box<dyn std::error::Error>> {
        Ok(BitwardenSession {
            access_token: "fake-access-token".to_string().into(),
            expires_in,
            token_type: "Bearer".to_string(),
            user_key: SymmetricKey::from_base64(KEY_B64)?,
        })
    }
    #[test]
    fn missing_ciphers_is_invalid_not_an_empty_vault() {
        assert!(serde_json::from_str::<SyncResponse>("{}").is_err());
        assert!(serde_json::from_str::<SyncResponse>(r#"{"ciphers":null}"#).is_err());
        assert!(serde_json::from_str::<SyncResponse>(r#"{"ciphers":[]}"#).is_ok());
    }

    /// Vaultwarden 1.38 sends `fields: null` for items without custom fields.
    /// One such item must not make the whole vault unreadable.
    #[test]
    fn null_custom_fields_do_not_break_the_sync() -> TestResult {
        let mut without_fields: serde_json::Value = serde_json::from_str(LOGIN_CIPHER_JSON)?;
        without_fields["id"] = json!("without-fields");
        without_fields["fields"] = serde_json::Value::Null;
        let with_fields: serde_json::Value = serde_json::from_str(LOGIN_CIPHER_JSON)?;
        let sync: SyncResponse =
            serde_json::from_value(json!({"ciphers": [without_fields, with_fields]}))?;
        let key = SymmetricKey::from_base64(KEY_B64)?;

        let plain = BitwardenApiClient::resolve_synced_cipher(&sync, &key, "id:without-fields")?;
        assert_eq!(plain.extract_property("username")?, "app");
        assert!(plain.fields.is_empty());

        let custom = BitwardenApiClient::resolve_synced_cipher(&sync, &key, "id:cipher-login")?;
        assert_eq!(
            custom.extract_property("DATABASE_URL")?,
            "postgres://app:secret@db:5432/app"
        );
        Ok(())
    }

    #[test]
    fn deleted_items_are_not_resolved() -> TestResult {
        let mut item: serde_json::Value = serde_json::from_str(LOGIN_CIPHER_JSON)?;
        item["deletedDate"] = json!("2026-10-13T00:00:00Z");
        let sync: SyncResponse = serde_json::from_value(json!({"ciphers": [item]}))?;
        assert!(matches!(
            BitwardenApiClient::find_cipher_by_id(&sync, "cipher-login"),
            Err(BitwardenApiError::CipherNotFound)
        ));
        let key = SymmetricKey::from_base64(KEY_B64)?;
        assert!(matches!(
            BitwardenApiClient::resolve_synced_cipher_by_name(&sync, &key, "app/database"),
            Err(BitwardenClientError::Api(BitwardenApiError::CipherNotFound))
        ));
        Ok(())
    }

    #[test]
    fn corrupt_name_lookup_is_not_a_deletion_signal() -> TestResult {
        let mut item: serde_json::Value = serde_json::from_str(LOGIN_CIPHER_JSON)?;
        item["name"] = json!("corrupted-encrypted-name");
        let sync: SyncResponse = serde_json::from_value(json!({"ciphers": [item]}))?;
        let key = SymmetricKey::from_base64(KEY_B64)?;
        assert!(matches!(
            BitwardenApiClient::resolve_synced_cipher_by_name(&sync, &key, "app/database"),
            Err(BitwardenClientError::Cipher(_))
        ));
        Ok(())
    }

    #[test]
    fn unlock_rejects_account_memory_above_operator_budget_before_decryption() -> TestResult {
        let response: TokenResponse = serde_json::from_value(json!({
            "access_token":"fixture-token",
            "userDecryptionOptions":{"masterPasswordUnlock":{
                "salt":"fixture@example.test",
                "kdf":{"kdfType":1,"iterations":2,"memory":128,"parallelism":1},
                "masterKeyWrappedUserKey":"intentionally-invalid-not-decrypted"
            }}
        }))?;
        assert!(matches!(
            BitwardenApiClient::unlock_session(response, PASSWORD, 64),
            Err(BitwardenClientError::KeyDerivation(
                crate::KeyDerivationError::KdfTooExpensive {
                    actual: 128,
                    maximum: 64,
                    ..
                }
            ))
        ));
        Ok(())
    }
    #[tokio::test]
    async fn failed_refresh_bursts_share_cooldown_without_serving_stale() -> TestResult {
        for status in [StatusCode::UNAUTHORIZED, StatusCode::SERVICE_UNAVAILABLE] {
            let config = BitwardenCacheConfig::default()
                .with_refresh_retry_interval(Duration::from_secs(60));
            let (client, counters) = fake_client_with_cache(config).await?;
            counters.set_token_status(status);
            let selector = BitwardenSelector::try_from(RemoteRef {
                key: "id:cipher-login".to_string(),
                property: Some("username".to_string()),
                version: None,
            })?;
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..16 {
                let client = client.clone();
                let selector = selector.clone();
                tasks.spawn(async move { client.resolve(selector).await });
            }
            while let Some(result) = tasks.join_next().await {
                assert!(result?.is_err());
            }
            assert_eq!(counters.token_requests(), 1);
            assert_eq!(counters.sync_requests(), 0);
            assert_eq!(client.metrics.snapshot().stale_serves, 0);
            counters.set_token_status(StatusCode::OK);
            assert!(matches!(
                client.resolve(selector.clone()).await,
                Err(BitwardenClientError::Api(
                    BitwardenApiError::RefreshThrottled
                ))
            ));
            // Expire the internal deadline deterministically, without a long
            // sleep or a scheduler-sensitive sub-millisecond time window.
            *client.refresh_lock.lock().await = Some(Instant::now());
            assert!(client.resolve(selector).await.is_ok());
            assert_eq!(counters.token_requests(), 2);
            assert_eq!(counters.sync_requests(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn zero_retry_cooldown_preserves_per_request_retry() -> TestResult {
        let config = BitwardenCacheConfig::default().with_refresh_retry_interval(Duration::ZERO);
        let (client, counters) = fake_client_with_cache(config).await?;
        counters.set_token_status(StatusCode::SERVICE_UNAVAILABLE);
        let selector = BitwardenSelector::try_from(RemoteRef {
            key: "id:cipher-login".to_string(),
            property: None,
            version: None,
        })?;
        assert!(client.resolve(selector.clone()).await.is_err());
        assert!(client.resolve(selector).await.is_err());
        assert_eq!(counters.token_requests(), 2);
        assert_eq!(client.metrics.snapshot().stale_serves, 0);
        Ok(())
    }
}
