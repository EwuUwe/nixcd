use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, Weak};

use serde::Serialize;
use tokio::sync::Mutex as AsyncMutex;

use crate::auth::VerifiedIdentity;
use crate::config::ProjectConfig;
use crate::container::{ContainerBackend, ContainerDeploySpec, DeployAction};
use crate::error::AppError;
use crate::naming;
use crate::nix::NixBackend;

#[derive(Default)]
pub struct ContainerLocks {
    map: StdMutex<HashMap<String, Weak<AsyncMutex<()>>>>,
}

impl ContainerLocks {
    pub fn get_lock(&self, container_id: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self.map.lock().expect("container lock map poisoned");
        if let Some(existing) = map.get(container_id).and_then(Weak::upgrade) {
            return existing;
        }
        if map.len() > 1024 {
            map.retain(|_, weak| weak.strong_count() > 0);
        }
        let lock = Arc::new(AsyncMutex::new(()));
        map.insert(container_id.to_owned(), Arc::downgrade(&lock));
        lock
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeployResponse {
    pub project: String,
    pub branch: String,
    pub dns_label: String,
    pub commit_rev: String,
    pub container_id: String,
    pub generation: u64,
    pub urls: Vec<String>,
    pub action: DeployAction,
}

pub struct DeployService {
    scheme: String,
    domain: String,
    nix: Arc<dyn NixBackend>,
    container: Arc<dyn ContainerBackend>,
    locks: ContainerLocks,
}

impl DeployService {
    pub fn new(
        scheme: String,
        domain: String,
        nix: Arc<dyn NixBackend>,
        container: Arc<dyn ContainerBackend>,
    ) -> Self {
        Self {
            scheme,
            domain,
            nix,
            container,
            locks: ContainerLocks::default(),
        }
    }

    pub async fn deploy(
        &self,
        project: &str,
        project_cfg: &ProjectConfig,
        identity: &VerifiedIdentity,
        system_path: &str,
    ) -> Result<DeployResponse, AppError> {
        naming::validate_system_path(system_path)?;
        naming::validate_project_name(project)?;
        let dns_label = naming::sanitize_branch_label(&identity.branch)?;
        self.container.validate_socket_path(project, &dns_label)?;
        let container_id = naming::container_id(project, &dns_label);

        let lock = self.locks.get_lock(&container_id);
        let _guard = lock.lock().await;

        // Early collision check BEFORE any Nix store realisation or profile mutation.
        self.container
            .check_no_collision(&container_id, project, &identity.branch)
            .await?;

        self.nix.realise(system_path).await?;
        self.nix.verify_toplevel(system_path).await?;
        let generation = self.nix.set_profile(&container_id, system_path).await?;

        let action = self
            .container
            .ensure_deployed(&ContainerDeploySpec {
                container_id: container_id.clone(),
                project: project.to_owned(),
                branch: identity.branch.clone(),
                dns_label: dns_label.clone(),
                secrets: project_cfg.secrets.clone(),
            })
            .await?;

        let urls = naming::build_urls(
            &self.scheme,
            &self.domain,
            project,
            &dns_label,
            &identity.branch,
            project_cfg,
        );

        Ok(DeployResponse {
            project: project.to_owned(),
            branch: identity.branch.clone(),
            dns_label,
            commit_rev: identity.commit_rev.clone(),
            container_id,
            generation,
            urls,
            action,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;

    use super::*;

    struct MockNix {
        realise_calls: AtomicUsize,
        set_profile_calls: AtomicUsize,
        generation: u64,
    }

    #[async_trait]
    impl NixBackend for MockNix {
        async fn realise(&self, _system_path: &str) -> Result<(), AppError> {
            self.realise_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn verify_toplevel(&self, _system_path: &str) -> Result<(), AppError> {
            Ok(())
        }
        async fn set_profile(
            &self,
            _container_id: &str,
            _system_path: &str,
        ) -> Result<u64, AppError> {
            self.set_profile_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.generation)
        }
    }

    struct MockContainer {
        fail_collision: bool,
        active: AtomicUsize,
        max_active: AtomicUsize,
        delay: Duration,
        action: DeployAction,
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
            if self.fail_collision {
                return Err(AppError::Conflict("label collision".into()));
            }
            Ok(())
        }

        async fn ensure_deployed(
            &self,
            _spec: &ContainerDeploySpec,
        ) -> Result<DeployAction, AppError> {
            let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(cur, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(self.action)
        }
    }

    fn valid_store_path() -> &'static str {
        "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-nixos-system"
    }

    #[tokio::test]
    async fn early_409_check_runs_before_realise_and_set_profile() {
        let nix = Arc::new(MockNix {
            realise_calls: AtomicUsize::new(0),
            set_profile_calls: AtomicUsize::new(0),
            generation: 1,
        });
        let container = Arc::new(MockContainer {
            fail_collision: true,
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            delay: Duration::ZERO,
            action: DeployAction::Created,
        });

        let svc = DeployService::new(
            "https".into(),
            "cd.example.com".into(),
            nix.clone(),
            container,
        );
        let proj = ProjectConfig {
            repository: "github:owner/hello-app".into(),
            default_branch: "main".into(),
            default_branch_alias: true,
            secrets: Default::default(),
        };
        let id = VerifiedIdentity {
            forge: "github".into(),
            repository: "owner/hello-app".into(),
            branch: "feature-foo".into(),
            commit_rev: "abc".into(),
        };

        let err = svc
            .deploy("hello-app", &proj, &id, valid_store_path())
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::CONFLICT);
        assert_eq!(nix.realise_calls.load(Ordering::SeqCst), 0);
        assert_eq!(nix.set_profile_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn serializes_same_container_and_runs_distinct_containers_concurrently() {
        let nix = Arc::new(MockNix {
            realise_calls: AtomicUsize::new(0),
            set_profile_calls: AtomicUsize::new(0),
            generation: 1,
        });
        let container = Arc::new(MockContainer {
            fail_collision: false,
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            delay: Duration::from_millis(60),
            action: DeployAction::UpdatedInPlace,
        });

        let svc = Arc::new(DeployService::new(
            "https".into(),
            "cd.example.com".into(),
            nix,
            container.clone(),
        ));
        let proj = ProjectConfig {
            repository: "github:owner/hello-app".into(),
            default_branch: "main".into(),
            default_branch_alias: true,
            secrets: Default::default(),
        };

        // Same container_id -> max_active must remain 1
        let mut same = Vec::new();
        for _ in 0..3 {
            let s = svc.clone();
            let p = proj.clone();
            same.push(tokio::spawn(async move {
                let id = VerifiedIdentity {
                    forge: "github".into(),
                    repository: "owner/hello-app".into(),
                    branch: "main".into(),
                    commit_rev: "abc".into(),
                };
                s.deploy("hello-app", &p, &id, valid_store_path()).await
            }));
        }
        for h in same {
            h.await.unwrap().unwrap();
        }
        assert_eq!(container.max_active.load(Ordering::SeqCst), 1);

        // Distinct container_ids -> max_active reaches > 1
        container.max_active.store(0, Ordering::SeqCst);
        let mut distinct = Vec::new();
        for b in ["branch-a", "branch-b", "branch-c"] {
            let s = svc.clone();
            let p = proj.clone();
            distinct.push(tokio::spawn(async move {
                let id = VerifiedIdentity {
                    forge: "github".into(),
                    repository: "owner/hello-app".into(),
                    branch: b.into(),
                    commit_rev: "abc".into(),
                };
                s.deploy("hello-app", &p, &id, valid_store_path()).await
            }));
        }
        for h in distinct {
            h.await.unwrap().unwrap();
        }
        assert!(container.max_active.load(Ordering::SeqCst) > 1);
    }

    #[tokio::test]
    async fn rejects_socket_path_exceeding_107_bytes_before_realise_and_set_profile() {
        let nix = Arc::new(MockNix {
            realise_calls: AtomicUsize::new(0),
            set_profile_calls: AtomicUsize::new(0),
            generation: 1,
        });
        let container = Arc::new(MockContainer {
            fail_collision: false,
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            delay: Duration::ZERO,
            action: DeployAction::Created,
        });

        let svc = DeployService::new(
            "https".into(),
            "cd.example.com".into(),
            nix.clone(),
            container,
        );
        let proj = ProjectConfig {
            repository: "github:owner/my-long-project-name".into(),
            default_branch: "main".into(),
            default_branch_alias: true,
            secrets: Default::default(),
        };

        // 107 bytes succeeds: 22 + 1 + 11 + 1 + 62 + 10 = 107
        let id_ok = VerifiedIdentity {
            forge: "github".into(),
            repository: "owner/my-long-project-name".into(),
            branch: "b".repeat(62),
            commit_rev: "abc".into(),
        };
        assert!(svc
            .deploy(&"p".repeat(11), &proj, &id_ok, valid_store_path())
            .await
            .is_ok());
        assert_eq!(nix.realise_calls.load(Ordering::SeqCst), 1);
        assert_eq!(nix.set_profile_calls.load(Ordering::SeqCst), 1);

        // 117 bytes -> 400 Bad Request, 0 additional realise/set_profile calls
        let id_too_long = VerifiedIdentity {
            forge: "github".into(),
            repository: "owner/my-long-project-name".into(),
            branch: format!("feature/{}", "a".repeat(70)),
            commit_rev: "abc".into(),
        };
        let err = svc
            .deploy("my-long-project-name", &proj, &id_too_long, valid_store_path())
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(nix.realise_calls.load(Ordering::SeqCst), 1);
        assert_eq!(nix.set_profile_calls.load(Ordering::SeqCst), 1);
    }
}
