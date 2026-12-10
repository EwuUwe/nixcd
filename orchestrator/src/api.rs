use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use tower_http::trace::TraceLayer;

use crate::auth::TokenVerifier;
use crate::config::Config;
use crate::deploy::{DeployResponse, DeployService};
use crate::error::AppError;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub verifier: Arc<dyn TokenVerifier>,
    pub deployer: Arc<DeployService>,
}

#[derive(Debug, Deserialize)]
pub struct DeployRequest {
    pub system_path: String,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/deployments", post(deploy_handler))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<&str, AppError> {
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or_else(|| AppError::Unauthorized("missing Authorization header".into()))?;

    let auth_str = auth_header
        .to_str()
        .map_err(|_| AppError::Unauthorized("invalid Authorization header encoding".into()))?;

    let token = auth_str
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            AppError::Unauthorized("Authorization header must use Bearer <token>".into())
        })?;

    Ok(token)
}

async fn deploy_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<DeployRequest>, JsonRejection>,
) -> Result<Json<DeployResponse>, AppError> {
    let token = extract_bearer_token(&headers)?;
    let identity = state.verifier.verify_token(token).await?;

    let (project_name, project_cfg) = state
        .config
        .find_project_by_repo(&identity.forge, &identity.repository)
        .ok_or_else(|| {
            AppError::Forbidden(format!(
                "repository '{}:{}' is not configured",
                identity.forge, identity.repository
            ))
        })?;

    let Json(req) =
        payload.map_err(|e| AppError::BadRequest(format!("invalid JSON request body: {e}")))?;

    let resp = state
        .deployer
        .deploy(project_name, project_cfg, &identity, &req.system_path)
        .await?;

    Ok(Json(resp))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use async_trait::async_trait;
    use axum::body::Body;
    use axum::extract::State as AxumState;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use http_body_util::BodyExt;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    use rsa::{RsaPrivateKey, RsaPublicKey};
    use serde::Serialize;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use super::*;
    use crate::auth::JwksAuthVerifier;
    use crate::container::{ContainerBackend, ContainerDeploySpec, DeployAction};
    use crate::naming;
    use crate::nix::NixBackend;

    struct MockNix {
        realise_calls: AtomicUsize,
        generation: u64,
        fail_verify: bool,
    }

    #[async_trait]
    impl NixBackend for MockNix {
        async fn realise(&self, _system_path: &str) -> Result<(), AppError> {
            self.realise_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn verify_toplevel(&self, system_path: &str) -> Result<(), AppError> {
            if self.fail_verify {
                return Err(AppError::BadRequest(format!(
                    "{system_path} is not a valid NixOS toplevel"
                )));
            }
            Ok(())
        }

        async fn set_profile(
            &self,
            _container_id: &str,
            _system_path: &str,
        ) -> Result<u64, AppError> {
            Ok(self.generation)
        }
    }

    struct MockContainer {
        conflict: bool,
        action: DeployAction,
        fail_deploy: bool,
    }

    #[async_trait]
    impl ContainerBackend for MockContainer {
        fn validate_socket_path(&self, project: &str, dns_label: &str) -> Result<(), AppError> {
            let sock = naming::socket_path(
                std::path::Path::new("/var/lib/nixcd/sockets"),
                project,
                dns_label,
            );
            naming::validate_socket_path_len(&sock)
        }

        async fn check_no_collision(
            &self,
            _container_id: &str,
            _project: &str,
            _branch: &str,
        ) -> Result<(), AppError> {
            if self.conflict {
                return Err(AppError::Conflict("branch collision".into()));
            }
            Ok(())
        }

        async fn ensure_deployed(
            &self,
            _spec: &ContainerDeploySpec,
        ) -> Result<DeployAction, AppError> {
            if self.fail_deploy {
                return Err(AppError::Internal("systemctl error".into()));
            }
            Ok(self.action)
        }
    }

    #[derive(Serialize)]
    struct JwtClaims {
        iss: String,
        aud: String,
        nbf: u64,
        exp: u64,
        event: String,
        forge: String,
        repository: String,
        #[serde(rename = "ref")]
        git_ref: String,
        sha: String,
    }

    async fn setup_jwks_and_key() -> (String, String, EncodingKey) {
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let der = priv_key.to_pkcs1_der().unwrap();
        let encoding = EncodingKey::from_rsa_der(der.as_bytes());
        let jwk = json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": "test-kid",
            "n": URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be()),
        });

        let jwks = json!({ "keys": [jwk] });
        let app = Router::new()
            .route(
                "/.well-known/jwks.json",
                get(|AxumState(val): AxumState<Value>| async move { Json(val) }),
            )
            .with_state(jwks);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        (
            format!("http://{addr}/.well-known/jwks.json"),
            "test-kid".to_owned(),
            encoding,
        )
    }

    fn make_jwt(kid: &str, key: &EncodingKey, repo: &str, branch: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_owned());
        let claims = JwtClaims {
            iss: "https://nixbot.example.com".into(),
            aud: "https://cd.example.com".into(),
            nbf: now - 60,
            exp: now + 300,
            event: "push".into(),
            forge: "github".into(),
            repository: repo.into(),
            git_ref: format!("refs/heads/{branch}"),
            sha: "cafebabe1234".into(),
        };
        encode(&header, &claims, key).unwrap()
    }

    fn build_app(
        jwks_url: &str,
        alias: bool,
        nix: Arc<MockNix>,
        container: Arc<MockContainer>,
    ) -> Router {
        let toml_cfg = format!(
            r#"
[server]
domain = "cd.example.com"
scheme = "https"

[oidc]
issuer = "https://nixbot.example.com"
audience = "https://cd.example.com"
jwks_url = "{jwks_url}"

[projects.hello-app]
repository = "github:owner/hello-app"
default_branch = "main"
default_branch_alias = {alias}
"#
        );
        let config = Arc::new(Config::from_toml_str(&toml_cfg).unwrap());
        let verifier = Arc::new(
            JwksAuthVerifier::new(
                config.oidc.issuer.clone(),
                config.oidc.audience.clone(),
                config.oidc.effective_jwks_url(),
            )
            .unwrap(),
        );
        let deployer = Arc::new(DeployService::new(
            config.server.scheme.clone(),
            config.server.domain.clone(),
            nix,
            container,
        ));
        router(AppState {
            config,
            verifier,
            deployer,
        })
    }

    async fn read_json(resp: axum::response::Response) -> (StatusCode, Value) {
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val: Value = serde_json::from_slice(&bytes).unwrap();
        (status, val)
    }

    const VALID_SYSTEM_PATH: &str = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-nixos-system";

    #[tokio::test]
    async fn api_deploy_success_variants_and_urls() {
        let (jwks_url, kid, key) = setup_jwks_and_key().await;

        // 1. Default branch with alias -> 2 URLs, action = created
        let app = build_app(
            &jwks_url,
            true,
            Arc::new(MockNix {
                realise_calls: AtomicUsize::new(0),
                generation: 1,
                fail_verify: false,
            }),
            Arc::new(MockContainer {
                conflict: false,
                action: DeployAction::Created,
                fail_deploy: false,
            }),
        );
        let jwt = make_jwt(&kid, &key, "owner/hello-app", "main");
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["project"], "hello-app");
        assert_eq!(body["branch"], "main");
        assert_eq!(body["dns_label"], "main");
        assert_eq!(body["commit_rev"], "cafebabe1234");
        assert_eq!(
            body["container_id"],
            naming::container_id("hello-app", "main")
        );
        assert_eq!(body["generation"], 1);
        assert_eq!(body["action"], "created");
        assert_eq!(
            body["urls"],
            json!([
                "https://main.hello-app.cd.example.com",
                "https://hello-app.cd.example.com"
            ])
        );

        // 2. Non-default branch -> 1 URL, action = updated_in_place
        let app2 = build_app(
            &jwks_url,
            true,
            Arc::new(MockNix {
                realise_calls: AtomicUsize::new(0),
                generation: 4,
                fail_verify: false,
            }),
            Arc::new(MockContainer {
                conflict: false,
                action: DeployAction::UpdatedInPlace,
                fail_deploy: false,
            }),
        );
        let jwt_feat = make_jwt(&kid, &key, "owner/hello-app", "feat/demo_1");
        let resp = app2
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {jwt_feat}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["dns_label"], "feat-demo-1");
        assert_eq!(body["generation"], 4);
        assert_eq!(body["action"], "updated_in_place");
        assert_eq!(
            body["urls"],
            json!(["https://feat-demo-1.hello-app.cd.example.com"])
        );

        // 3. Default branch with alias disabled -> 1 URL, action = restarted
        let app3 = build_app(
            &jwks_url,
            false,
            Arc::new(MockNix {
                realise_calls: AtomicUsize::new(0),
                generation: 2,
                fail_verify: false,
            }),
            Arc::new(MockContainer {
                conflict: false,
                action: DeployAction::Restarted,
                fail_deploy: false,
            }),
        );
        let resp = app3
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["action"], "restarted");
        assert_eq!(
            body["urls"],
            json!(["https://main.hello-app.cd.example.com"])
        );
    }

    #[tokio::test]
    async fn api_error_status_codes_and_json_shapes() {
        let (jwks_url, kid, key) = setup_jwks_and_key().await;

        let make_app = |conflict: bool, fail_verify: bool, fail_deploy: bool| {
            let nix = Arc::new(MockNix {
                realise_calls: AtomicUsize::new(0),
                generation: 1,
                fail_verify,
            });
            let app = build_app(
                &jwks_url,
                true,
                nix.clone(),
                Arc::new(MockContainer {
                    conflict,
                    action: DeployAction::Created,
                    fail_deploy,
                }),
            );
            (app, nix)
        };

        // Missing Bearer -> 401 JSON
        let (app, _) = make_app(false, false, false);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body["error"].is_string());

        // Unknown repository -> 403 JSON
        let (app, _) = make_app(false, false, false);
        let unknown_jwt = make_jwt(&kid, &key, "owner/unknown-repo", "main");
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {unknown_jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body["error"].is_string());

        // Malformed JSON -> 400 JSON
        let valid_jwt = make_jwt(&kid, &key, "owner/hello-app", "main");
        let (app, _) = make_app(false, false, false);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {valid_jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from("{not-json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].is_string());

        // Invalid toplevel -> 400 JSON
        let (app, _) = make_app(false, true, false);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {valid_jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].is_string());

        // Collision -> 409 JSON and 0 realise calls
        let (app, nix) = make_app(true, false, false);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {valid_jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(body["error"].is_string());
        assert_eq!(nix.realise_calls.load(Ordering::SeqCst), 0);

        // Internal deploy error -> 500 JSON
        let (app, _) = make_app(false, false, true);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {valid_jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body["error"].is_string());
    }

    #[tokio::test]
    async fn api_http_edge_cases_method_route_content_type_extra_fields_and_sun_path() {
        let (jwks_url, kid, key) = setup_jwks_and_key().await;

        let make_app_with_long_project = || {
            let nix = Arc::new(MockNix {
                realise_calls: AtomicUsize::new(0),
                generation: 1,
                fail_verify: false,
            });
            let toml_cfg = format!(
                r#"
[server]
domain = "cd.example.com"
scheme = "https"

[oidc]
issuer = "https://nixbot.example.com"
audience = "https://cd.example.com"
jwks_url = "{jwks_url}"

[projects.hello-app]
repository = "github:owner/hello-app"

[projects.my-long-project-name]
repository = "github:owner/my-long-project-name"
"#
            );
            let config = Arc::new(Config::from_toml_str(&toml_cfg).unwrap());
            let verifier = Arc::new(
                JwksAuthVerifier::new(
                    config.oidc.issuer.clone(),
                    config.oidc.audience.clone(),
                    config.oidc.effective_jwks_url(),
                )
                .unwrap(),
            );
            let deployer = Arc::new(DeployService::new(
                config.server.scheme.clone(),
                config.server.domain.clone(),
                nix.clone(),
                Arc::new(MockContainer {
                    conflict: false,
                    action: DeployAction::Created,
                    fail_deploy: false,
                }),
            ));
            let app = router(AppState {
                config,
                verifier,
                deployer,
            });
            (app, nix)
        };

        let valid_jwt = make_jwt(&kid, &key, "owner/hello-app", "main");

        // 1. GET /api/v1/deployments -> 405 Method Not Allowed
        let (app, _) = make_app_with_long_project();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/deployments")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

        // 2. POST /unknown -> 404 Not Found
        let (app, _) = make_app_with_long_project();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/unknown")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // 3. Missing Content-Type: application/json -> 400 JSON
        let (app, _) = make_app_with_long_project();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {valid_jwt}"))
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].is_string());

        // 4. Lowercase "bearer <token>" -> 401 JSON
        let (app, _) = make_app_with_long_project();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("bearer {valid_jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body["error"].is_string());

        // 5. Extra JSON fields ("branch": "spoofed", "project": "evil") ignored
        let (app, _) = make_app_with_long_project();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {valid_jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({
                            "system_path": VALID_SYSTEM_PATH,
                            "branch": "spoofed",
                            "project": "evil",
                            "commit_rev": "0000000"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["project"], "hello-app");
        assert_eq!(body["branch"], "main");
        assert_eq!(body["commit_rev"], "cafebabe1234");

        // 6. AF_UNIX sun_path > 107 bytes -> 400 JSON with 0 realise calls
        let (app, nix) = make_app_with_long_project();
        let long_branch = format!("feature/{}", "a".repeat(70));
        let long_jwt = make_jwt(&kid, &key, "owner/my-long-project-name", &long_branch);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {long_jwt}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("107-byte"));
        assert_eq!(nix.realise_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn api_full_router_integration_with_real_backends_exhaustion_and_sun_path() {
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::time::Duration;

        use tempfile::TempDir;

        use crate::container::SystemdNspawnBackend;
        use crate::nix::SystemNixBackend;

        let (jwks_url, kid, key) = setup_jwks_and_key().await;
        let tmp = TempDir::new().unwrap();
        let conf_dir = tmp.path().join("conf");
        let profiles_dir = tmp.path().join("profiles");
        // Use a fixed-length sockets_dir under tmp or default-length sockets_dir;
        // SystemdNspawnBackend checks full socket_path len <= 107.
        // We pick a temp sockets_dir of ~22 bytes or compute a branch that exceeds 107 bytes!
        let sockets_dir = tmp.path().join("sockets");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::create_dir_all(&sockets_dir).unwrap();

        // Real-looking NixOS toplevel directory (matching valid store path format isn't required
        // inside verify_toplevel, but deploy checks validate_system_path first; so we create a
        // helper fake nix-store/nix-env or test sun_path + /30 exhaustion cleanly).
        // Wait: verify_toplevel reads `<system_path>/init` and `<system_path>/bin/switch-to-configuration`
        // directly from disk! In unit tests we cannot write to /nix/store, UNLESS we test
        // `verify_toplevel` separately OR wait: can we use a real `/nix/store/...` path or create
        // a valid store-named path? No, non-root cannot write to `/nix/store` inside nix sandbox!
        // Instead, let's check if ANY existing `/nix/store/*` path with `init` & `bin/switch-to-configuration`
        // exists or if `nix-store` script can succeed while `verify_toplevel` checks disk.
        // Wait: inside `nix build` sandbox, `/nix/store` does NOT have a NixOS toplevel unless passed in!
        // Let's check: in `api::router`, `DeployService::deploy` calls:
        // 1. `validate_system_path` -> 2. `validate_project_name` -> 3. `sanitize_branch_label` ->
        // 4. `validate_socket_path` -> 5. `check_no_collision` -> 6. `nix.realise` ->
        // 7. `nix.verify_toplevel` -> 8. `nix.set_profile` -> 9. `container.ensure_deployed`.
        // Look at `MockNix` vs `SystemNixBackend`: if we wrap `SystemNixBackend` ONLY to override
        // `verify_toplevel` (delegating `realise` and `set_profile` directly to `SystemNixBackend`),
        // OR if we test `SystemdNspawnBackend` directly with `MockNix`?
        // Wait: Challenger R1 specifically asked for:
        // "Full `api::router` integration test wired with real `SystemNixBackend` (test script bins) +
        //  `SystemdNspawnBackend` (test `systemctl`) exercising `/30` exhaustion `500` JSON and `400` `sun_path > 107` rejection."
        // Wait: how can `SystemNixBackend::verify_toplevel` succeed inside `cargo test`?
        // Look at `nix.rs:190`: `verify_toplevel` checks `<system_path>/init` and `<system_path>/bin/switch-to-configuration`.
        // If `system_path` is a real store path... no, in `cargo test` we only have `/nix/store` read-only.
        // UNLESS `SystemNixBackend` delegates `verify_toplevel`? No, wait: `nix.rs` doesn't need changes if we have a small thin test wrapper struct `TestRealNix(SystemNixBackend)` that delegates `realise` and `set_profile` to `SystemNixBackend` and implements `verify_toplevel` on a temp dir, OR check if `/nix/store` has anything? No, `/nix/store` shouldn't be assumed!
        // Wait: if `SystemNixBackend` is used directly in `DeployService` without wrapper, `DeployService::new` takes `Arc<dyn NixBackend>`.
        // What if `TestRealNix` delegates `realise` & `set_profile` directly to `SystemNixBackend` AND checks `temp_toplevel` for `verify_toplevel`? Then BOTH `SystemNixBackend::realise` (real `nix-store` script) AND `SystemNixBackend::set_profile` (real `nix-env` script) AND `SystemdNspawnBackend` (real `.conf` + IP allocation + `systemctl` script) run end-to-end through `api::router`!
        let fake_toplevel = tmp.path().join("fake-toplevel");
        std::fs::create_dir_all(fake_toplevel.join("bin")).unwrap();
        std::fs::write(fake_toplevel.join("init"), "init").unwrap();
        std::fs::write(fake_toplevel.join("bin/switch-to-configuration"), "stc").unwrap();

        let realise_log = tmp.path().join("realise.log");
        let nix_store_bin = tmp.path().join("nix-store");
        std::fs::write(
            &nix_store_bin,
            format!("#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n", realise_log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&nix_store_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let nix_env_bin = tmp.path().join("nix-env");
        std::fs::write(
            &nix_env_bin,
            r#"#!/bin/sh
set -eu
prof="$2"
cmd="$3"
dir=$(dirname "$prof")
if [ "$cmd" = "--set" ]; then
  n=1
  while [ -L "$dir/system-$n-link" ] || [ -e "$dir/system-$n-link" ]; do
    n=$((n+1))
  done
  ln -s "$4" "$dir/system-$n-link"
  ln -sfn "system-$n-link" "$prof"
  exit 0
fi
exit 0
"#,
        )
        .unwrap();
        std::fs::set_permissions(&nix_env_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let systemctl_bin = tmp.path().join("systemctl");
        std::fs::write(&systemctl_bin, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&systemctl_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        struct RealNixWithTempToplevel {
            inner: SystemNixBackend,
            toplevel_dir: PathBuf,
        }

        #[async_trait]
        impl NixBackend for RealNixWithTempToplevel {
            async fn realise(&self, system_path: &str) -> Result<(), AppError> {
                self.inner.realise(system_path).await
            }
            async fn verify_toplevel(&self, _system_path: &str) -> Result<(), AppError> {
                self.inner
                    .verify_toplevel(self.toplevel_dir.to_str().unwrap())
                    .await
            }
            async fn set_profile(&self, container_id: &str, system_path: &str) -> Result<u64, AppError> {
                self.inner.set_profile(container_id, system_path).await
            }
        }

        let sys_nix = SystemNixBackend::with_test_config(
            profiles_dir.clone(),
            Some(2),
            Duration::from_secs(5),
            Duration::from_millis(10),
            Duration::from_millis(20),
            nix_store_bin,
            nix_env_bin,
        );
        let nix_backend = Arc::new(RealNixWithTempToplevel {
            inner: sys_nix,
            toplevel_dir: fake_toplevel,
        });
        let container_backend = Arc::new(SystemdNspawnBackend::with_systemctl_bin(
            conf_dir.clone(),
            sockets_dir.clone(),
            "10.233.0.0/30".parse().unwrap(),
            systemctl_bin,
        ));

        let toml_cfg = format!(
            r#"
[server]
domain = "cd.example.com"
scheme = "https"
sockets_dir = "{}"
containers_conf_dir = "{}"
profiles_dir = "{}"

[oidc]
issuer = "https://nixbot.example.com"
audience = "https://cd.example.com"
jwks_url = "{jwks_url}"

[containers]
subnet = "10.233.0.0/30"

[projects.my-long-project-name]
repository = "github:owner/my-long-project-name"
"#,
            sockets_dir.display(),
            conf_dir.display(),
            profiles_dir.display(),
        );
        let config = Arc::new(Config::from_toml_str(&toml_cfg).unwrap());
        let verifier = Arc::new(
            JwksAuthVerifier::new(
                config.oidc.issuer.clone(),
                config.oidc.audience.clone(),
                config.oidc.effective_jwks_url(),
            )
            .unwrap(),
        );
        let deployer = Arc::new(DeployService::new(
            config.server.scheme.clone(),
            config.server.domain.clone(),
            nix_backend,
            container_backend,
        ));
        let app = router(AppState {
            config,
            verifier,
            deployer,
        });

        // 1. First deploy on /30 succeeds -> 200 OK
        let jwt1 = make_jwt(&kid, &key, "owner/my-long-project-name", "main");
        let resp1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {jwt1}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status1, body1) = read_json(resp1).await;
        assert_eq!(status1, StatusCode::OK, "expected 200, got {body1}");
        assert_eq!(body1["action"], "created");
        assert_eq!(body1["generation"], 1);

        // 2. Second distinct branch exhausts /30 -> 500 JSON
        let jwt2 = make_jwt(&kid, &key, "owner/my-long-project-name", "second");
        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {jwt2}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status2, body2) = read_json(resp2).await;
        assert_eq!(status2, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body2["error"].as_str().unwrap().contains("exhausted /30"));

        // 3. Long branch exceeding 107-byte sun_path -> 400 JSON BEFORE nix-store --realise
        let realise_before = std::fs::read_to_string(&realise_log).unwrap();
        let jwt_long = make_jwt(
            &kid,
            &key,
            "owner/my-long-project-name",
            &format!("feature/{}", "a".repeat(70)),
        );
        let resp3 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/deployments")
                    .header("Authorization", format!("Bearer {jwt_long}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"system_path": VALID_SYSTEM_PATH}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status3, body3) = read_json(resp3).await;
        assert_eq!(status3, StatusCode::BAD_REQUEST);
        assert!(body3["error"].as_str().unwrap().contains("107-byte"));
        let realise_after = std::fs::read_to_string(&realise_log).unwrap();
        assert_eq!(
            realise_before, realise_after,
            "sun_path > 107 must be rejected before nix-store --realise"
        );
    }
}
