use std::collections::HashMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

use crate::error::AppError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    pub forge: String,
    pub repository: String,
    pub branch: String,
    pub commit_rev: String,
}

#[async_trait]
pub trait TokenVerifier: Send + Sync {
    async fn verify_token(&self, token: &str) -> Result<VerifiedIdentity, AppError>;
}

#[derive(Debug, Deserialize)]
struct RawClaims {
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    forge: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(rename = "ref", default)]
    git_ref: Option<String>,
    #[serde(default)]
    sha: Option<String>,
}

#[derive(Default)]
struct JwksCache {
    keys: HashMap<String, DecodingKey>,
    fetched_at: Option<Instant>,
    last_forced_refresh: Option<Instant>,
}

pub struct JwksAuthVerifier {
    http: reqwest::Client,
    allowed_issuers: Vec<String>,
    audience: String,
    jwks_url: String,
    ttl: Duration,
    refresh_cooldown: Duration,
    cache: RwLock<JwksCache>,
    refresh_lock: Mutex<()>,
}

impl JwksAuthVerifier {
    pub fn new(issuer: String, audience: String, jwks_url: String) -> Result<Self, AppError> {
        Self::with_timings(
            issuer,
            audience,
            jwks_url,
            Duration::from_secs(600),
            Duration::from_secs(30),
        )
    }

    pub fn with_timings(
        issuer: String,
        audience: String,
        jwks_url: String,
        ttl: Duration,
        refresh_cooldown: Duration,
    ) -> Result<Self, AppError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| AppError::Internal(format!("failed to build HTTP client: {e}")))?;

        let raw_issuer = issuer.trim().to_owned();
        let normalized_issuer = raw_issuer.trim_end_matches('/').to_owned();
        let with_slash = format!("{normalized_issuer}/");
        let mut allowed_issuers = vec![normalized_issuer, with_slash];
        if !allowed_issuers.contains(&raw_issuer) {
            allowed_issuers.push(raw_issuer);
        }

        Ok(Self {
            http,
            allowed_issuers,
            audience,
            jwks_url,
            ttl,
            refresh_cooldown,
            cache: RwLock::new(JwksCache::default()),
            refresh_lock: Mutex::new(()),
        })
    }

    async fn fetch_jwks(&self) -> Result<HashMap<String, DecodingKey>, AppError> {
        let resp = self
            .http
            .get(&self.jwks_url)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("failed to fetch JWKS: {e}")))?;

        if !resp.status().is_success() {
            return Err(AppError::Internal(format!(
                "JWKS endpoint {} returned HTTP {}",
                self.jwks_url,
                resp.status()
            )));
        }

        let jwk_set: JwkSet = resp
            .json()
            .await
            .map_err(|e| AppError::Internal(format!("failed to parse JWKS JSON: {e}")))?;

        let mut keys = HashMap::new();
        for jwk in jwk_set.keys {
            let Some(kid) = jwk.common.key_id.clone() else {
                continue;
            };
            if kid.is_empty() {
                continue;
            }
            match DecodingKey::from_jwk(&jwk) {
                Ok(key) => {
                    keys.insert(kid, key);
                }
                Err(e) => {
                    tracing::warn!(kid = %kid, error = %e, "skipping unsupported JWK");
                }
            }
        }

        Ok(keys)
    }

    async fn resolve_key(&self, kid: &str) -> Result<DecodingKey, AppError> {
        {
            let cache = self.cache.read().await;
            if let Some(fetched_at) = cache.fetched_at {
                if fetched_at.elapsed() < self.ttl {
                    if let Some(key) = cache.keys.get(kid) {
                        return Ok(key.clone());
                    }
                }
            }
        }

        let _refresh_guard = self.refresh_lock.lock().await;

        let need_ttl_refresh;
        {
            let cache = self.cache.read().await;
            match cache.fetched_at {
                Some(fetched_at) if fetched_at.elapsed() < self.ttl => {
                    if let Some(key) = cache.keys.get(kid) {
                        return Ok(key.clone());
                    }
                    need_ttl_refresh = false;
                }
                _ => {
                    need_ttl_refresh = true;
                }
            }
        }

        if !need_ttl_refresh {
            let cache = self.cache.read().await;
            if let Some(last) = cache.last_forced_refresh {
                if last.elapsed() < self.refresh_cooldown {
                    return Err(AppError::Unauthorized(format!(
                        "unknown JWT key id '{kid}'"
                    )));
                }
            }
        }

        let fetched_keys = self.fetch_jwks().await?;
        let now = Instant::now();
        let mut cache = self.cache.write().await;
        cache.keys = fetched_keys;
        cache.fetched_at = Some(now);
        if !need_ttl_refresh {
            cache.last_forced_refresh = Some(now);
        }

        cache
            .keys
            .get(kid)
            .cloned()
            .ok_or_else(|| AppError::Unauthorized(format!("unknown JWT key id '{kid}'")))
    }
}

#[async_trait]
impl TokenVerifier for JwksAuthVerifier {
    async fn verify_token(&self, token: &str) -> Result<VerifiedIdentity, AppError> {
        let header = decode_header(token)
            .map_err(|e| AppError::Unauthorized(format!("invalid JWT header: {e}")))?;

        if header.alg != Algorithm::RS256 {
            return Err(AppError::Unauthorized(format!(
                "unsupported JWT algorithm {:?}: expected RS256",
                header.alg
            )));
        }

        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| AppError::Unauthorized("JWT header missing kid".into()))?;

        let decoding_key = self.resolve_key(kid).await?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&self.allowed_issuers);
        validation.set_audience(&[&self.audience]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 5;

        let token_data = decode::<RawClaims>(token, &decoding_key, &validation)
            .map_err(|e| AppError::Unauthorized(format!("JWT verification failed: {e}")))?;
        let raw = token_data.claims;

        if raw.event.as_deref() != Some("push") {
            return Err(AppError::Forbidden(format!(
                "unsupported event {:?}: only 'push' events are allowed",
                raw.event
            )));
        }

        let branch = raw
            .git_ref
            .as_deref()
            .and_then(|r| r.strip_prefix("refs/heads/"))
            .filter(|b| !b.is_empty())
            .ok_or_else(|| {
                AppError::Forbidden(format!(
                    "unsupported ref {:?}: only branch refs under refs/heads/ are allowed",
                    raw.git_ref
                ))
            })?;

        let forge = raw
            .forge
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::Unauthorized("JWT missing forge claim".into()))?;
        let repository = raw
            .repository
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::Unauthorized("JWT missing repository claim".into()))?;
        let commit_rev = raw
            .sha
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::Unauthorized("JWT missing sha claim".into()))?;

        Ok(VerifiedIdentity {
            forge,
            repository,
            branch: branch.to_owned(),
            commit_rev,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::extract::State;
    use axum::routing::get;
    use axum::{Json, Router};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    use rsa::{RsaPrivateKey, RsaPublicKey};
    use serde::Serialize;
    use serde_json::json;
    use tokio::sync::RwLock as TokioRwLock;

    use super::*;

    struct TestRsaKey {
        kid: String,
        encoding: EncodingKey,
        n_b64: String,
        e_b64: String,
    }

    impl TestRsaKey {
        fn generate(kid: &str) -> Self {
            let mut rng = rand::thread_rng();
            let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
            let pub_key = RsaPublicKey::from(&priv_key);
            let der = priv_key.to_pkcs1_der().unwrap();
            let encoding = EncodingKey::from_rsa_der(der.as_bytes());
            let n_b64 = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
            let e_b64 = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());
            Self {
                kid: kid.to_owned(),
                encoding,
                n_b64,
                e_b64,
            }
        }

        fn jwk_json(&self) -> serde_json::Value {
            json!({
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": self.kid,
                "n": self.n_b64,
                "e": self.e_b64,
            })
        }
    }

    #[derive(Clone)]
    struct JwksMockState {
        keys: Arc<TokioRwLock<Vec<serde_json::Value>>>,
        fetches: Arc<AtomicUsize>,
    }

    async fn jwks_handler(State(state): State<JwksMockState>) -> Json<serde_json::Value> {
        state.fetches.fetch_add(1, Ordering::SeqCst);
        let keys = state.keys.read().await.clone();
        Json(json!({ "keys": keys }))
    }

    async fn spawn_jwks_server(
        initial_keys: Vec<serde_json::Value>,
    ) -> (String, JwksMockState, tokio::task::JoinHandle<()>) {
        let state = JwksMockState {
            keys: Arc::new(TokioRwLock::new(initial_keys)),
            fetches: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route("/.well-known/jwks.json", get(jwks_handler))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (
            format!("http://{addr}/.well-known/jwks.json"),
            state,
            handle,
        )
    }

    #[derive(Serialize)]
    struct TestClaims {
        iss: String,
        aud: String,
        nbf: u64,
        exp: u64,
        event: String,
        forge: String,
        repository: String,
        #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
        git_ref: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sha: Option<String>,
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn sign_token(key: &TestRsaKey, claims: &TestClaims) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(key.kid.clone());
        encode(&header, claims, &key.encoding).unwrap()
    }

    fn base_claims() -> TestClaims {
        let now = now_secs();
        TestClaims {
            iss: "https://nixbot.example.com".into(),
            aud: "https://cd.example.com".into(),
            nbf: now - 60,
            exp: now + 300,
            event: "push".into(),
            forge: "github".into(),
            repository: "owner/hello-app".into(),
            git_ref: Some("refs/heads/main".into()),
            sha: Some("deadbeef".into()),
        }
    }

    #[tokio::test]
    async fn verifies_valid_push_token_and_caches_jwks() {
        let key1 = TestRsaKey::generate("kid-1");
        let (jwks_url, state, _srv) = spawn_jwks_server(vec![key1.jwk_json()]).await;
        let verifier = JwksAuthVerifier::new(
            "https://nixbot.example.com/".into(),
            "https://cd.example.com".into(),
            jwks_url,
        )
        .unwrap();

        let token = sign_token(&key1, &base_claims());
        let id = verifier.verify_token(&token).await.unwrap();
        assert_eq!(
            id,
            VerifiedIdentity {
                forge: "github".into(),
                repository: "owner/hello-app".into(),
                branch: "main".into(),
                commit_rev: "deadbeef".into(),
            }
        );

        // Second call uses cached key without fetching JWKS again.
        verifier.verify_token(&token).await.unwrap();
        assert_eq!(state.fetches.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rejects_expired_future_wrong_iss_aud_bad_sig_and_non_rs256() {
        let key1 = TestRsaKey::generate("kid-1");
        let wrong_key = TestRsaKey::generate("kid-1");
        let (jwks_url, _state, _srv) = spawn_jwks_server(vec![key1.jwk_json()]).await;
        let verifier = JwksAuthVerifier::new(
            "https://nixbot.example.com".into(),
            "https://cd.example.com".into(),
            jwks_url,
        )
        .unwrap();

        let now = now_secs();

        // Expired by 10s (must fail despite leeway = 5)
        let mut expired = base_claims();
        expired.exp = now - 10;
        let err = verifier
            .verify_token(&sign_token(&key1, &expired))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);

        // Future nbf (+120s)
        let mut future = base_claims();
        future.nbf = now + 120;
        let err = verifier
            .verify_token(&sign_token(&key1, &future))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);

        // Wrong issuer
        let mut wrong_iss = base_claims();
        wrong_iss.iss = "https://other.example.com".into();
        let err = verifier
            .verify_token(&sign_token(&key1, &wrong_iss))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);

        // Wrong audience
        let mut wrong_aud = base_claims();
        wrong_aud.aud = "https://wrong.example.com".into();
        let err = verifier
            .verify_token(&sign_token(&key1, &wrong_aud))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);

        // Wrong RSA signature under same kid
        let err = verifier
            .verify_token(&sign_token(&wrong_key, &base_claims()))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);

        // Non-RS256 algorithm (HS256)
        let mut hs_header = Header::new(Algorithm::HS256);
        hs_header.kid = Some("kid-1".into());
        let hs_token = encode(
            &hs_header,
            &base_claims(),
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap();
        let err = verifier.verify_token(&hs_token).await.unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn handles_key_rotation_and_refresh_cooldown() {
        let key1 = TestRsaKey::generate("kid-1");
        let key2 = TestRsaKey::generate("kid-2");
        let key3 = TestRsaKey::generate("kid-unknown");
        let (jwks_url, state, _srv) = spawn_jwks_server(vec![key1.jwk_json()]).await;

        let verifier = JwksAuthVerifier::with_timings(
            "https://nixbot.example.com".into(),
            "https://cd.example.com".into(),
            jwks_url,
            Duration::from_secs(600),
            Duration::from_secs(30),
        )
        .unwrap();

        // Populate cache with key1.
        let tok1 = sign_token(&key1, &base_claims());
        verifier.verify_token(&tok1).await.unwrap();
        assert_eq!(state.fetches.load(Ordering::SeqCst), 1);

        // Rotate JWKS to include key2; verifying tok2 triggers 1 forced refresh and succeeds.
        {
            let mut keys = state.keys.write().await;
            keys.push(key2.jwk_json());
        }
        let tok2 = sign_token(&key2, &base_claims());
        verifier.verify_token(&tok2).await.unwrap();
        assert_eq!(state.fetches.load(Ordering::SeqCst), 2);

        // Unknown kid within cooldown does NOT trigger a 3rd HTTP fetch and returns 401.
        let tok3 = sign_token(&key3, &base_claims());
        let err = verifier.verify_token(&tok3).await.unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(state.fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn rejects_pull_request_and_tag_with_403_and_unreachable_jwks_with_500() {
        let key1 = TestRsaKey::generate("kid-1");
        let (jwks_url, _state, _srv) = spawn_jwks_server(vec![key1.jwk_json()]).await;
        let verifier = JwksAuthVerifier::new(
            "https://nixbot.example.com".into(),
            "https://cd.example.com".into(),
            jwks_url,
        )
        .unwrap();

        // PR token has no `ref` claim at all -> must return 403 Forbidden (not 401)
        let mut pr = base_claims();
        pr.event = "pull_request".into();
        pr.git_ref = None;
        let err = verifier
            .verify_token(&sign_token(&key1, &pr))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::FORBIDDEN);

        // Tag token -> 403 Forbidden
        let mut tag = base_claims();
        tag.event = "push".into();
        tag.git_ref = Some("refs/tags/v1.0.0".into());
        let err = verifier
            .verify_token(&sign_token(&key1, &tag))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::FORBIDDEN);

        // Unreachable JWKS -> 500 Internal Server Error
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let dead_verifier = JwksAuthVerifier::new(
            "https://nixbot.example.com".into(),
            "https://cd.example.com".into(),
            format!("http://127.0.0.1:{closed_port}/.well-known/jwks.json"),
        )
        .unwrap();
        let err = dead_verifier
            .verify_token(&sign_token(&key1, &base_claims()))
            .await
            .unwrap_err();
        assert_eq!(
            err.status_code(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn coalesces_concurrent_jwks_fetches_on_cold_cache() {
        let key1 = TestRsaKey::generate("kid-1");
        let (jwks_url, state, _srv) = spawn_jwks_server(vec![key1.jwk_json()]).await;
        let verifier = Arc::new(
            JwksAuthVerifier::new(
                "https://nixbot.example.com".into(),
                "https://cd.example.com".into(),
                jwks_url,
            )
            .unwrap(),
        );
        let token = sign_token(&key1, &base_claims());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let v = verifier.clone();
            let t = token.clone();
            handles.push(tokio::spawn(async move { v.verify_token(&t).await }));
        }
        for h in handles {
            h.await.unwrap().unwrap();
        }
        assert_eq!(state.fetches.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn accepts_both_trailing_and_non_trailing_slash_iss_when_configured_with_trailing_slash()
    {
        let key1 = TestRsaKey::generate("kid-1");
        let (jwks_url, _state, _srv) = spawn_jwks_server(vec![key1.jwk_json()]).await;
        let verifier = JwksAuthVerifier::new(
            "https://nixbot.example.com/".into(),
            "https://cd.example.com".into(),
            jwks_url,
        )
        .unwrap();

        let mut with_slash = base_claims();
        with_slash.iss = "https://nixbot.example.com/".into();
        let id_slash = verifier
            .verify_token(&sign_token(&key1, &with_slash))
            .await
            .unwrap();
        assert_eq!(id_slash.branch, "main");

        let mut without_slash = base_claims();
        without_slash.iss = "https://nixbot.example.com".into();
        let id_no_slash = verifier
            .verify_token(&sign_token(&key1, &without_slash))
            .await
            .unwrap();
        assert_eq!(id_no_slash.branch, "main");

        let mut unrelated = base_claims();
        unrelated.iss = "https://other.example.com/".into();
        let err = verifier
            .verify_token(&sign_token(&key1, &unrelated))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn accepts_both_trailing_and_non_trailing_slash_iss_when_configured_without_trailing_slash()
    {
        let key1 = TestRsaKey::generate("kid-1");
        let (jwks_url, _state, _srv) = spawn_jwks_server(vec![key1.jwk_json()]).await;

        for configured_issuer in [
            "https://nixbot.example.com",
            "https://nixbot.example.com//",
        ] {
            let verifier = JwksAuthVerifier::new(
                configured_issuer.into(),
                "https://cd.example.com".into(),
                jwks_url.clone(),
            )
            .unwrap();

            for ok_iss in ["https://nixbot.example.com", "https://nixbot.example.com/"] {
                let mut claims = base_claims();
                claims.iss = ok_iss.into();
                let id = verifier
                    .verify_token(&sign_token(&key1, &claims))
                    .await
                    .unwrap();
                assert_eq!(id.branch, "main");
            }

            for bad_iss in [
                "https://nixbot.example.com/sub",
                "https://other.example.com/",
            ] {
                let mut claims = base_claims();
                claims.iss = bad_iss.into();
                let err = verifier
                    .verify_token(&sign_token(&key1, &claims))
                    .await
                    .unwrap_err();
                assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);
            }
        }
    }

    #[tokio::test]
    async fn rejects_missing_or_empty_kid_missing_or_empty_claims_and_empty_branch_ref() {
        let key1 = TestRsaKey::generate("kid-1");
        let (jwks_url, _state, _srv) = spawn_jwks_server(vec![key1.jwk_json()]).await;
        let verifier = JwksAuthVerifier::new(
            "https://nixbot.example.com".into(),
            "https://cd.example.com".into(),
            jwks_url,
        )
        .unwrap();

        let now = now_secs();
        let base_json = || {
            json!({
                "iss": "https://nixbot.example.com",
                "aud": "https://cd.example.com",
                "nbf": now - 60,
                "exp": now + 300,
                "event": "push",
                "forge": "github",
                "repository": "owner/hello-app",
                "ref": "refs/heads/main",
                "sha": "deadbeef"
            })
        };

        // Missing kid in header -> 401
        let no_kid_hdr = Header::new(Algorithm::RS256);
        let no_kid_tok = encode(&no_kid_hdr, &base_json(), &key1.encoding).unwrap();
        let err = verifier.verify_token(&no_kid_tok).await.unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);

        // Empty kid in header -> 401
        let mut empty_kid_hdr = Header::new(Algorithm::RS256);
        empty_kid_hdr.kid = Some(String::new());
        let empty_kid_tok = encode(&empty_kid_hdr, &base_json(), &key1.encoding).unwrap();
        let err = verifier.verify_token(&empty_kid_tok).await.unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::UNAUTHORIZED);

        // Missing or empty forge / repository / sha -> 401
        let mut hdr = Header::new(Algorithm::RS256);
        hdr.kid = Some("kid-1".into());
        for field in ["forge", "repository", "sha"] {
            let mut missing = base_json();
            missing.as_object_mut().unwrap().remove(field);
            let tok = encode(&hdr, &missing, &key1.encoding).unwrap();
            let err = verifier.verify_token(&tok).await.unwrap_err();
            assert_eq!(
                err.status_code(),
                axum::http::StatusCode::UNAUTHORIZED,
                "missing {field} must return 401"
            );

            let mut empty = base_json();
            empty[field] = json!("");
            let tok = encode(&hdr, &empty, &key1.encoding).unwrap();
            let err = verifier.verify_token(&tok).await.unwrap_err();
            assert_eq!(
                err.status_code(),
                axum::http::StatusCode::UNAUTHORIZED,
                "empty {field} must return 401"
            );
        }

        // event = "push" with ref = "refs/heads/" (empty branch) -> 403
        let mut empty_branch = base_json();
        empty_branch["ref"] = json!("refs/heads/");
        let tok = encode(&hdr, &empty_branch, &key1.encoding).unwrap();
        let err = verifier.verify_token(&tok).await.unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn accepts_omitted_nbf_and_array_aud_and_skips_unsupported_jwk() {
        let key1 = TestRsaKey::generate("kid-1");
        let unsupported_jwk = json!({
            "kty": "EC",
            "use": "sig",
            "kid": "ec-unsupported",
            "crv": "P-256",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"
        });
        let (jwks_url, _state, _srv) =
            spawn_jwks_server(vec![unsupported_jwk, key1.jwk_json()]).await;
        let verifier = JwksAuthVerifier::new(
            "https://nixbot.example.com".into(),
            "https://cd.example.com".into(),
            jwks_url,
        )
        .unwrap();

        let now = now_secs();
        let mut hdr = Header::new(Algorithm::RS256);
        hdr.kid = Some("kid-1".into());
        let claims = json!({
            "iss": "https://nixbot.example.com",
            "aud": ["https://other.example.com", "https://cd.example.com"],
            "exp": now + 300,
            "event": "push",
            "forge": "github",
            "repository": "owner/hello-app",
            "ref": "refs/heads/main",
            "sha": "deadbeef"
        });
        let tok = encode(&hdr, &claims, &key1.encoding).unwrap();
        let id = verifier.verify_token(&tok).await.unwrap();
        assert_eq!(id.branch, "main");
        assert_eq!(id.commit_rev, "deadbeef");
    }

    #[tokio::test]
    async fn handles_jwks_http_500_malformed_json_and_ttl_expiry_refetch() {
        use axum::http::StatusCode;

        // 1. JWKS HTTP 500 -> 500
        let app_500 = Router::new().route(
            "/.well-known/jwks.json",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        );
        let l500 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a500 = l500.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l500, app_500).await.unwrap() });

        let key1 = TestRsaKey::generate("kid-1");
        let v500 = JwksAuthVerifier::new(
            "https://nixbot.example.com".into(),
            "https://cd.example.com".into(),
            format!("http://{a500}/.well-known/jwks.json"),
        )
        .unwrap();
        let err = v500
            .verify_token(&sign_token(&key1, &base_claims()))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);

        // 2. JWKS malformed JSON -> 500
        let app_bad_json = Router::new().route(
            "/.well-known/jwks.json",
            get(|| async { (StatusCode::OK, "{not-valid-json") }),
        );
        let lbad = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let abad = lbad.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(lbad, app_bad_json).await.unwrap() });

        let vbad = JwksAuthVerifier::new(
            "https://nixbot.example.com".into(),
            "https://cd.example.com".into(),
            format!("http://{abad}/.well-known/jwks.json"),
        )
        .unwrap();
        let err = vbad
            .verify_token(&sign_token(&key1, &base_claims()))
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);

        // 3. TTL expiry triggers automatic re-fetch on subsequent request
        let (jwks_url, state, _srv) = spawn_jwks_server(vec![key1.jwk_json()]).await;
        let vttl = JwksAuthVerifier::with_timings(
            "https://nixbot.example.com".into(),
            "https://cd.example.com".into(),
            jwks_url,
            Duration::from_millis(25),
            Duration::from_secs(30),
        )
        .unwrap();

        let tok = sign_token(&key1, &base_claims());
        vttl.verify_token(&tok).await.unwrap();
        assert_eq!(state.fetches.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(45)).await;
        vttl.verify_token(&tok).await.unwrap();
        assert_eq!(state.fetches.load(Ordering::SeqCst), 2);
    }
}
