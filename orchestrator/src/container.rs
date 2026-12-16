use std::collections::{BTreeMap, HashSet};
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ipnet::Ipv4Net;
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::error::AppError;
use crate::naming;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerDeploySpec {
    pub container_id: String,
    pub project: String,
    pub branch: String,
    pub dns_label: String,
    pub secrets: BTreeMap<String, PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployAction {
    Created,
    UpdatedInPlace,
    Restarted,
}

#[async_trait]
pub trait ContainerBackend: Send + Sync {
    fn validate_socket_path(&self, project: &str, dns_label: &str) -> Result<(), AppError>;

    async fn check_no_collision(
        &self,
        container_id: &str,
        project: &str,
        branch: &str,
    ) -> Result<(), AppError>;

    async fn ensure_deployed(&self, spec: &ContainerDeploySpec) -> Result<DeployAction, AppError>;
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParsedConf {
    pub nixcd_project: Option<String>,
    pub nixcd_branch: Option<String>,
    pub host_address: Option<Ipv4Addr>,
    pub local_address: Option<Ipv4Addr>,
}

fn quote_conf_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for c in raw.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unquote_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    if next == '"' || next == '\\' {
                        out.push(next);
                    } else {
                        out.push('\\');
                        out.push(next);
                    }
                } else {
                    out.push('\\');
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].to_owned();
    }
    trimmed.to_owned()
}

pub fn parse_conf(content: &str) -> ParsedConf {
    let mut parsed = ParsedConf::default();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = unquote_value(val);

        match key {
            "NIXCD_PROJECT" => parsed.nixcd_project = Some(val),
            "NIXCD_BRANCH" => parsed.nixcd_branch = Some(val),
            "HOST_ADDRESS" => {
                let ip_part = val.split('/').next().unwrap_or("").trim();
                match ip_part.parse::<Ipv4Addr>() {
                    Ok(ip) => parsed.host_address = Some(ip),
                    Err(e) => {
                        tracing::warn!(value = %val, error = %e, "ignoring invalid HOST_ADDRESS in .conf")
                    }
                }
            }
            "LOCAL_ADDRESS" => {
                let ip_part = val.split('/').next().unwrap_or("").trim();
                match ip_part.parse::<Ipv4Addr>() {
                    Ok(ip) => parsed.local_address = Some(ip),
                    Err(e) => {
                        tracing::warn!(value = %val, error = %e, "ignoring invalid LOCAL_ADDRESS in .conf")
                    }
                }
            }
            _ => {}
        }
    }

    parsed
}

pub struct SystemdNspawnBackend {
    containers_conf_dir: PathBuf,
    sockets_dir: PathBuf,
    subnet: Ipv4Net,
    systemctl_bin: PathBuf,
    ip_alloc_lock: Mutex<()>,
}

impl SystemdNspawnBackend {
    pub fn new(containers_conf_dir: PathBuf, sockets_dir: PathBuf, subnet: Ipv4Net) -> Self {
        Self {
            containers_conf_dir,
            sockets_dir,
            subnet,
            systemctl_bin: PathBuf::from("systemctl"),
            ip_alloc_lock: Mutex::new(()),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_systemctl_bin(
        containers_conf_dir: PathBuf,
        sockets_dir: PathBuf,
        subnet: Ipv4Net,
        systemctl_bin: PathBuf,
    ) -> Self {
        Self {
            containers_conf_dir,
            sockets_dir,
            subnet,
            systemctl_bin,
            ip_alloc_lock: Mutex::new(()),
        }
    }

    fn verify_conf_ownership(
        conf: &ParsedConf,
        container_id: &str,
        project: &str,
        branch: &str,
    ) -> Result<(), AppError> {
        if conf.nixcd_project.as_deref() == Some(project)
            && conf.nixcd_branch.as_deref() == Some(branch)
        {
            Ok(())
        } else {
            Err(AppError::Conflict(format!(
                "container {container_id} already belongs to project={:?} branch={:?}",
                conf.nixcd_project, conf.nixcd_branch
            )))
        }
    }

    async fn collect_used_ips(&self) -> Result<HashSet<Ipv4Addr>, AppError> {
        let mut used = HashSet::new();
        let mut entries = tokio::fs::read_dir(&self.containers_conf_dir)
            .await
            .map_err(|e| {
                AppError::Internal(format!(
                    "failed to read containers_conf_dir {}: {e}",
                    self.containers_conf_dir.display()
                ))
            })?;

        while let Some(entry) = entries.next_entry().await.map_err(|e| {
            AppError::Internal(format!(
                "failed to iterate {}: {e}",
                self.containers_conf_dir.display()
            ))
        })? {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".conf") {
                continue;
            }
            let Ok(meta) = entry.metadata().await else {
                continue;
            };
            if meta.is_dir() {
                continue;
            }
            match tokio::fs::read_to_string(&path).await {
                Ok(content) => {
                    let parsed = parse_conf(&content);
                    if let Some(ip) = parsed.host_address {
                        used.insert(ip);
                    }
                    if let Some(ip) = parsed.local_address {
                        used.insert(ip);
                    }
                }
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "skipping unreadable .conf during IP scan");
                }
            }
        }

        Ok(used)
    }

    fn allocate_pair(&self, used: &HashSet<Ipv4Addr>) -> Result<(Ipv4Addr, Ipv4Addr), AppError> {
        let subnets = self.subnet.subnets(30).map_err(|e| {
            AppError::Internal(format!(
                "failed to enumerate /30 subnets in {}: {e}",
                self.subnet
            ))
        })?;

        for sub in subnets {
            let mut hosts = sub.hosts();
            if let (Some(host_ip), Some(local_ip)) = (hosts.next(), hosts.next()) {
                if !used.contains(&host_ip) && !used.contains(&local_ip) {
                    return Ok((host_ip, local_ip));
                }
            }
        }

        Err(AppError::Internal(format!(
            "exhausted /30 IP pairs in container subnet {}",
            self.subnet
        )))
    }

    async fn write_conf_atomic(
        &self,
        conf_path: &Path,
        container_id: &str,
        content: &str,
    ) -> Result<(), AppError> {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .containers_conf_dir
            .join(format!(".nixcd-tmp-{container_id}-{seq}.conf"));

        let write_result: Result<(), std::io::Error> = async {
            let mut file = tokio::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o644)
                .open(&tmp_path)
                .await?;
            file.write_all(content.as_bytes()).await?;
            file.sync_all().await?;
            tokio::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o644)).await?;
            tokio::fs::rename(&tmp_path, conf_path).await?;
            Ok(())
        }
        .await;

        if let Err(e) = write_result {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(AppError::Internal(format!(
                "failed to write container config {}: {e}",
                conf_path.display()
            )));
        }

        Ok(())
    }

    async fn run_systemctl(&self, args: &[&str]) -> Result<std::process::ExitStatus, AppError> {
        Command::new(&self.systemctl_bin)
            .args(args)
            .output()
            .await
            .map(|o| o.status)
            .map_err(|e| {
                AppError::Internal(format!(
                    "failed to execute {} {}: {e}",
                    self.systemctl_bin.display(),
                    args.join(" ")
                ))
            })
    }

    async fn run_systemctl_checked(&self, args: &[&str]) -> Result<(), AppError> {
        let output = Command::new(&self.systemctl_bin)
            .args(args)
            .output()
            .await
            .map_err(|e| {
                AppError::Internal(format!(
                    "failed to execute {} {}: {e}",
                    self.systemctl_bin.display(),
                    args.join(" ")
                ))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::Internal(format!(
                "systemctl {} failed: {}",
                args.join(" "),
                stderr.trim()
            )));
        }

        Ok(())
    }
}

#[async_trait]
impl ContainerBackend for SystemdNspawnBackend {
    fn validate_socket_path(&self, project: &str, dns_label: &str) -> Result<(), AppError> {
        let sock_path = naming::socket_path(&self.sockets_dir, project, dns_label);
        naming::validate_socket_path_len(&sock_path)
    }

    async fn check_no_collision(
        &self,
        container_id: &str,
        project: &str,
        branch: &str,
    ) -> Result<(), AppError> {
        let conf_path = naming::conf_path(&self.containers_conf_dir, container_id);
        match tokio::fs::read_to_string(&conf_path).await {
            Ok(content) => {
                let parsed = parse_conf(&content);
                Self::verify_conf_ownership(&parsed, container_id, project, branch)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(AppError::Internal(format!(
                "failed to read {}: {e}",
                conf_path.display()
            ))),
        }
    }

    async fn ensure_deployed(&self, spec: &ContainerDeploySpec) -> Result<DeployAction, AppError> {
        self.validate_socket_path(&spec.project, &spec.dns_label)?;

        tokio::fs::create_dir_all(&self.containers_conf_dir)
            .await
            .map_err(|e| {
                AppError::Internal(format!(
                    "failed to create containers_conf_dir {}: {e}",
                    self.containers_conf_dir.display()
                ))
            })?;

        let conf_path = naming::conf_path(&self.containers_conf_dir, &spec.container_id);
        let project_sockets_dir = self.sockets_dir.join(&spec.project);
        let branch_sockets_dir =
            naming::socket_dir(&self.sockets_dir, &spec.project, &spec.dns_label);

        let existed;
        {
            let _ip_guard = self.ip_alloc_lock.lock().await;

            existed = conf_path.try_exists().map_err(|e| {
                AppError::Internal(format!("failed to stat {}: {e}", conf_path.display()))
            })?;

            let mut existing_ips = None;
            if existed {
                let content = tokio::fs::read_to_string(&conf_path).await.map_err(|e| {
                    AppError::Internal(format!("failed to read {}: {e}", conf_path.display()))
                })?;
                let parsed = parse_conf(&content);
                Self::verify_conf_ownership(
                    &parsed,
                    &spec.container_id,
                    &spec.project,
                    &spec.branch,
                )?;
                if let (Some(h), Some(l)) = (parsed.host_address, parsed.local_address) {
                    existing_ips = Some((h, l));
                }
            }

            let (host_ip, local_ip) = match existing_ips {
                Some(pair) => pair,
                None => {
                    let used = self.collect_used_ips().await?;
                    self.allocate_pair(&used)?
                }
            };

            tokio::fs::create_dir_all(&branch_sockets_dir)
                .await
                .map_err(|e| {
                    AppError::Internal(format!(
                        "failed to create socket dir {}: {e}",
                        branch_sockets_dir.display()
                    ))
                })?;
            tokio::fs::set_permissions(
                &project_sockets_dir,
                std::fs::Permissions::from_mode(0o755),
            )
            .await
            .map_err(|e| {
                AppError::Internal(format!(
                    "failed to chmod project socket dir {}: {e}",
                    project_sockets_dir.display()
                ))
            })?;
            tokio::fs::set_permissions(&branch_sockets_dir, std::fs::Permissions::from_mode(0o755))
                .await
                .map_err(|e| {
                    AppError::Internal(format!(
                        "failed to chmod branch socket dir {}: {e}",
                        branch_sockets_dir.display()
                    ))
                })?;

            let quoted_branch = quote_conf_value(&spec.branch);
            let mut nspawn_flags = format!(
                "--private-users-ownership=auto --bind={}:/run/nixcd-sockets:rootidmap",
                branch_sockets_dir.display()
            );
            for (name, host_path) in &spec.secrets {
                nspawn_flags.push_str(&format!(
                    " --load-credential={name}:{}",
                    host_path.display()
                ));
            }
            let conf_content = format!(
                "PRIVATE_NETWORK=1\n\
                 HOST_ADDRESS={host_ip}\n\
                 LOCAL_ADDRESS={local_ip}\n\
                 PRIVATE_USERS=pick\n\
                 EXTRA_NSPAWN_FLAGS=\"{nspawn_flags}\"\n\
                 NIXCD_PROJECT={}\n\
                 NIXCD_BRANCH={quoted_branch}\n",
                spec.project,
            );

            self.write_conf_atomic(&conf_path, &spec.container_id, &conf_content)
                .await?;
        }

        let unit = format!("container@{}", spec.container_id);
        if !existed {
            self.run_systemctl_checked(&["start", &unit]).await?;
            return Ok(DeployAction::Created);
        }

        let active_status = self.run_systemctl(&["is-active", "--quiet", &unit]).await?;
        if active_status.success() {
            self.run_systemctl_checked(&["reload", &unit]).await?;
            Ok(DeployAction::UpdatedInPlace)
        } else {
            self.run_systemctl_checked(&["start", &unit]).await?;
            Ok(DeployAction::Restarted)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tempfile::TempDir;

    use super::*;

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn parses_conf_defensively() {
        let raw = r#"
# Comment
; Semicolon comment
MALFORMED_LINE_WITHOUT_EQUALS
PRIVATE_NETWORK=1
HOST_ADDRESS="10.233.0.1/30"
LOCAL_ADDRESS='10.233.0.2'
EXTRA_NSPAWN_FLAGS="--private-users-ownership=auto --bind=\"/tmp/a\":/run/nixcd-sockets:rootidmap"
NIXCD_PROJECT=hello-app
NIXCD_BRANCH="feat/my-branch"
"#;
        let parsed = parse_conf(raw);
        assert_eq!(parsed.nixcd_project.as_deref(), Some("hello-app"));
        assert_eq!(parsed.nixcd_branch.as_deref(), Some("feat/my-branch"));
        assert_eq!(parsed.host_address, Some(Ipv4Addr::new(10, 233, 0, 1)));
        assert_eq!(parsed.local_address, Some(Ipv4Addr::new(10, 233, 0, 2)));

        let foreign = "PRIVATE_NETWORK=1\nHOST_ADDRESS=not-an-ip\n";
        let parsed_foreign = parse_conf(foreign);
        assert_eq!(parsed_foreign.nixcd_project, None);
        assert_eq!(parsed_foreign.host_address, None);
    }

    #[tokio::test]
    async fn collision_check_detects_mismatches_and_foreign_confs() {
        let tmp = TempDir::new().unwrap();
        let conf_dir = tmp.path().join("conf");
        std::fs::create_dir_all(&conf_dir).unwrap();
        let backend = SystemdNspawnBackend::new(
            conf_dir.clone(),
            tmp.path().join("sockets"),
            "10.233.0.0/24".parse().unwrap(),
        );

        backend
            .check_no_collision("nc-aaaaaaaa", "hello-app", "main")
            .await
            .unwrap();

        std::fs::write(
            conf_dir.join("nc-aaaaaaaa.conf"),
            "NIXCD_PROJECT=hello-app\nNIXCD_BRANCH=feature/foo\n",
        )
        .unwrap();

        // Same project and branch -> ok
        backend
            .check_no_collision("nc-aaaaaaaa", "hello-app", "feature/foo")
            .await
            .unwrap();

        // Different raw branch -> 409
        let err = backend
            .check_no_collision("nc-aaaaaaaa", "hello-app", "feature-foo")
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::CONFLICT);

        // Different project -> 409
        let err = backend
            .check_no_collision("nc-aaaaaaaa", "other-app", "feature/foo")
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::CONFLICT);

        // Foreign .conf without NIXCD_* -> 409
        std::fs::write(conf_dir.join("nc-bbbbbbbb.conf"), "PRIVATE_NETWORK=1\n").unwrap();
        let err = backend
            .check_no_collision("nc-bbbbbbbb", "hello-app", "main")
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn allocates_preserves_ips_creates_socket_dir_and_dispatches_systemctl() {
        let tmp = TempDir::new().unwrap();
        let conf_dir = tmp.path().join("conf");
        let sockets_dir = tmp.path().join("sockets");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::create_dir_all(&sockets_dir).unwrap();
        std::fs::set_permissions(&sockets_dir, std::fs::Permissions::from_mode(0o750)).unwrap();

        // Pre-existing foreign .conf occupies first /30 (10.233.0.1 / 10.233.0.2)
        std::fs::write(
            conf_dir.join("legacy.conf"),
            "HOST_ADDRESS=10.233.0.1\nLOCAL_ADDRESS=10.233.0.2\nBAD_LINE\n",
        )
        .unwrap();

        let state_file = tmp.path().join("active");
        let log_file = tmp.path().join("systemctl.log");
        let fake_systemctl = write_script(
            tmp.path(),
            "systemctl",
            &format!(
                r#"echo "$@" >> "{log}"
case "$1" in
  is-active)
    [ -f "{state}" ] && exit 0 || exit 3
    ;;
  start)
    touch "{state}"
    exit 0
    ;;
  reload)
    exit 0
    ;;
esac
exit 1
"#,
                log = log_file.display(),
                state = state_file.display(),
            ),
        );

        let backend = SystemdNspawnBackend::with_systemctl_bin(
            conf_dir.clone(),
            sockets_dir.clone(),
            "10.233.0.0/24".parse().unwrap(),
            fake_systemctl,
        );

        let spec = ContainerDeploySpec {
            container_id: "nc-11223344".into(),
            project: "hello-app".into(),
            branch: "feat/demo".into(),
            dns_label: "feat-demo".into(),
            secrets: Default::default(),
        };

        // 1. Created
        let action1 = backend.ensure_deployed(&spec).await.unwrap();
        assert_eq!(action1, DeployAction::Created);

        // Verify .conf content and no leftover temp files
        let conf_text = std::fs::read_to_string(conf_dir.join("nc-11223344.conf")).unwrap();
        assert!(conf_text.contains("PRIVATE_NETWORK=1\n"));
        assert!(conf_text.contains("HOST_ADDRESS=10.233.0.5\n"));
        assert!(conf_text.contains("LOCAL_ADDRESS=10.233.0.6\n"));
        assert!(conf_text.contains("PRIVATE_USERS=pick\n"));
        assert!(conf_text.contains("NIXCD_PROJECT=hello-app\n"));
        assert!(conf_text.contains("NIXCD_BRANCH=\"feat/demo\"\n"));
        let expected_bind = format!(
            "EXTRA_NSPAWN_FLAGS=\"--private-users-ownership=auto --bind={}:/run/nixcd-sockets:rootidmap\"",
            sockets_dir.join("hello-app/feat-demo").display()
        );
        assert!(conf_text.contains(&expected_bind));

        let leftover_tmp = std::fs::read_dir(&conf_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with('.'));
        assert!(!leftover_tmp);

        // Verify socket dirs are 0755 and parent sockets_dir remained 0750
        assert_eq!(
            std::fs::metadata(&sockets_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        assert_eq!(
            std::fs::metadata(sockets_dir.join("hello-app"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(sockets_dir.join("hello-app/feat-demo"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        // 2. Active -> UpdatedInPlace, preserves IPs 10.233.0.5 / 10.233.0.6
        let action2 = backend.ensure_deployed(&spec).await.unwrap();
        assert_eq!(action2, DeployAction::UpdatedInPlace);
        let conf_text2 = std::fs::read_to_string(conf_dir.join("nc-11223344.conf")).unwrap();
        assert!(conf_text2.contains("HOST_ADDRESS=10.233.0.5\n"));
        assert!(conf_text2.contains("LOCAL_ADDRESS=10.233.0.6\n"));

        // 3. Inactive -> Restarted
        std::fs::remove_file(&state_file).unwrap();
        let action3 = backend.ensure_deployed(&spec).await.unwrap();
        assert_eq!(action3, DeployAction::Restarted);

        let log = std::fs::read_to_string(&log_file).unwrap();
        assert!(log.contains("start container@nc-11223344"));
        assert!(log.contains("reload container@nc-11223344"));
    }

    #[tokio::test]
    async fn concurrent_allocations_produce_unique_ips_and_exhaustion_returns_500() {
        let tmp = TempDir::new().unwrap();
        let conf_dir = tmp.path().join("conf");
        let sockets_dir = tmp.path().join("sockets");
        let ok_systemctl = write_script(tmp.path(), "systemctl", "exit 0\n");

        // /29 has 2 /30 blocks; /28 has 4; /27 has 8; use /27 (8 blocks) for 8 concurrent tasks
        let backend = Arc::new(SystemdNspawnBackend::with_systemctl_bin(
            conf_dir.clone(),
            sockets_dir.clone(),
            "10.233.0.0/27".parse().unwrap(),
            ok_systemctl.clone(),
        ));

        let mut handles = Vec::new();
        for i in 0..8 {
            let b = backend.clone();
            handles.push(tokio::spawn(async move {
                b.ensure_deployed(&ContainerDeploySpec {
                    container_id: format!("nc-0000000{i}"),
                    project: "proj".into(),
                    branch: format!("b{i}"),
                    dns_label: format!("b{i}"),
                    secrets: Default::default(),
                })
                .await
            }));
        }

        for h in handles {
            assert_eq!(h.await.unwrap().unwrap(), DeployAction::Created);
        }

        let mut ips = HashSet::new();
        for i in 0..8 {
            let content =
                std::fs::read_to_string(conf_dir.join(format!("nc-0000000{i}.conf"))).unwrap();
            let parsed = parse_conf(&content);
            assert!(ips.insert(parsed.host_address.unwrap()));
            assert!(ips.insert(parsed.local_address.unwrap()));
        }
        assert_eq!(ips.len(), 16);

        // 9th allocation in /27 must fail with 500
        let err = backend
            .ensure_deployed(&ContainerDeploySpec {
                container_id: "nc-overflow".into(),
                project: "proj".into(),
                branch: "overflow".into(),
                dns_label: "overflow".into(),
                secrets: Default::default(),
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.status_code(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );

        // Systemctl failure -> 500
        let fail_systemctl = write_script(tmp.path(), "systemctl-fail", "echo boom >&2\nexit 1\n");
        let fail_backend = SystemdNspawnBackend::with_systemctl_bin(
            tmp.path().join("conf2"),
            tmp.path().join("sock2"),
            "10.233.0.0/30".parse().unwrap(),
            fail_systemctl,
        );
        let err = fail_backend
            .ensure_deployed(&ContainerDeploySpec {
                container_id: "nc-fail".into(),
                project: "proj".into(),
                branch: "main".into(),
                dns_label: "main".into(),
                secrets: Default::default(),
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.status_code(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn nixcd_branch_quoting_round_trips_through_conf_collision_and_redeploy() {
        let tmp = TempDir::new().unwrap();
        let conf_dir = tmp.path().join("conf");
        let sockets_dir = tmp.path().join("sockets");
        let state_dir = tmp.path().join("active");
        std::fs::create_dir_all(&state_dir).unwrap();

        let fake_systemctl = write_script(
            tmp.path(),
            "systemctl",
            &format!(
                r#"case "$1" in
  is-active)
    [ -f "{state}/$3" ] && exit 0 || exit 3
    ;;
  start)
    touch "{state}/$2"
    exit 0
    ;;
  reload)
    exit 0
    ;;
esac
exit 1
"#,
                state = state_dir.display(),
            ),
        );

        let backend = SystemdNspawnBackend::with_systemctl_bin(
            conf_dir.clone(),
            sockets_dir,
            "10.233.0.0/24".parse().unwrap(),
            fake_systemctl,
        );

        let branches = [
            "\"quoted\"",
            "'single'",
            r#"feat\"slash\\back"#,
            "feat/a;id",
            "feat/$HOME",
        ];

        for (idx, raw_branch) in branches.iter().enumerate() {
            let cid = format!("nc-q000000{idx}");
            let label = naming::sanitize_branch_label(raw_branch).unwrap();
            let spec = ContainerDeploySpec {
                container_id: cid.clone(),
                project: "hello-app".into(),
                branch: (*raw_branch).to_owned(),
                dns_label: label,
                secrets: Default::default(),
            };

            // 1. Initial deploy creates .conf with quoted/escaped NIXCD_BRANCH
            let action1 = backend.ensure_deployed(&spec).await.unwrap();
            assert_eq!(action1, DeployAction::Created);

            let conf_text = std::fs::read_to_string(conf_dir.join(format!("{cid}.conf"))).unwrap();
            let parsed = parse_conf(&conf_text);
            assert_eq!(parsed.nixcd_branch.as_deref(), Some(*raw_branch));
            assert_eq!(unquote_value(&quote_conf_value(raw_branch)), *raw_branch);

            // 2. Collision check with same branch succeeds; different branch returns 409
            backend
                .check_no_collision(&cid, "hello-app", raw_branch)
                .await
                .unwrap();
            let err = backend
                .check_no_collision(&cid, "hello-app", "other-branch")
                .await
                .unwrap_err();
            assert_eq!(err.status_code(), axum::http::StatusCode::CONFLICT);

            // 3. Redeploy of same branch succeeds in-place (must not 409)
            let action2 = backend.ensure_deployed(&spec).await.unwrap();
            assert_eq!(action2, DeployAction::UpdatedInPlace);
        }
    }

    #[tokio::test]
    async fn corrupted_conf_missing_ips_recovers_and_broken_symlink_is_skipped() {
        let tmp = TempDir::new().unwrap();
        let conf_dir = tmp.path().join("conf");
        let sockets_dir = tmp.path().join("sockets");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::create_dir_all(&sockets_dir).unwrap();

        // Broken symlink in containers_conf_dir must be skipped by collect_used_ips
        std::os::unix::fs::symlink(
            tmp.path().join("does-not-exist.conf"),
            conf_dir.join("broken.conf"),
        )
        .unwrap();

        // Corrupted .conf matching NIXCD_PROJECT/NIXCD_BRANCH but missing HOST_ADDRESS/LOCAL_ADDRESS
        let cid = naming::container_id("hello-app", "main");
        std::fs::write(
            conf_dir.join(format!("{cid}.conf")),
            "PRIVATE_NETWORK=1\nNIXCD_PROJECT=hello-app\nNIXCD_BRANCH=\"main\"\n",
        )
        .unwrap();

        let state_file = tmp.path().join("active");
        let fake_systemctl = write_script(
            tmp.path(),
            "systemctl",
            &format!(
                r#"case "$1" in
  is-active)
    [ -f "{state}" ] && exit 0 || exit 3
    ;;
  start)
    touch "{state}"
    exit 0
    ;;
  reload)
    exit 0
    ;;
esac
exit 1
"#,
                state = state_file.display(),
            ),
        );

        let backend = SystemdNspawnBackend::with_systemctl_bin(
            conf_dir.clone(),
            sockets_dir,
            "10.233.0.0/29".parse().unwrap(),
            fake_systemctl,
        );

        let action = backend
            .ensure_deployed(&ContainerDeploySpec {
                container_id: cid.clone(),
                project: "hello-app".into(),
                branch: "main".into(),
                dns_label: "main".into(),
                secrets: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(action, DeployAction::Restarted);

        let repaired = std::fs::read_to_string(conf_dir.join(format!("{cid}.conf"))).unwrap();
        let parsed = parse_conf(&repaired);
        assert_eq!(parsed.host_address, Some(Ipv4Addr::new(10, 233, 0, 1)));
        assert_eq!(parsed.local_address, Some(Ipv4Addr::new(10, 233, 0, 2)));
    }

    #[tokio::test]
    async fn host_bits_cidr_allocates_valid_pairs_and_exhausts_with_500() {
        let tmp = TempDir::new().unwrap();
        let conf_dir = tmp.path().join("conf");
        let sockets_dir = tmp.path().join("sockets");
        let ok_systemctl = write_script(tmp.path(), "systemctl", "exit 0\n");

        // 10.233.0.5/29 has host bits set; ipnet::Ipv4Net::subnets(30) yields 2 /30s:
        // 10.233.0.0/30 (.1/.2) and 10.233.0.4/30 (.5/.6).
        let backend = SystemdNspawnBackend::with_systemctl_bin(
            conf_dir.clone(),
            sockets_dir,
            "10.233.0.5/29".parse().unwrap(),
            ok_systemctl,
        );

        let a1 = backend
            .ensure_deployed(&ContainerDeploySpec {
                container_id: "nc-00000001".into(),
                project: "proj".into(),
                branch: "b1".into(),
                dns_label: "b1".into(),
                secrets: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(a1, DeployAction::Created);
        let p1 = parse_conf(&std::fs::read_to_string(conf_dir.join("nc-00000001.conf")).unwrap());
        assert_eq!(p1.host_address, Some(Ipv4Addr::new(10, 233, 0, 1)));
        assert_eq!(p1.local_address, Some(Ipv4Addr::new(10, 233, 0, 2)));

        let a2 = backend
            .ensure_deployed(&ContainerDeploySpec {
                container_id: "nc-00000002".into(),
                project: "proj".into(),
                branch: "b2".into(),
                dns_label: "b2".into(),
                secrets: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(a2, DeployAction::Created);
        let p2 = parse_conf(&std::fs::read_to_string(conf_dir.join("nc-00000002.conf")).unwrap());
        assert_eq!(p2.host_address, Some(Ipv4Addr::new(10, 233, 0, 5)));
        assert_eq!(p2.local_address, Some(Ipv4Addr::new(10, 233, 0, 6)));

        let err = backend
            .ensure_deployed(&ContainerDeploySpec {
                container_id: "nc-00000003".into(),
                project: "proj".into(),
                branch: "b3".into(),
                dns_label: "b3".into(),
                secrets: Default::default(),
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.status_code(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn ensure_deployed_rejects_sun_path_over_107_bytes_with_400() {
        let tmp = TempDir::new().unwrap();
        let ok_systemctl = write_script(tmp.path(), "systemctl", "exit 0\n");
        let backend = SystemdNspawnBackend::with_systemctl_bin(
            tmp.path().join("conf"),
            PathBuf::from("/var/lib/nixcd/sockets"),
            "10.233.0.0/30".parse().unwrap(),
            ok_systemctl,
        );

        let err = backend
            .ensure_deployed(&ContainerDeploySpec {
                container_id: "nc-12345678".into(),
                project: "my-long-project-name".into(),
                branch: "a".repeat(63),
                dns_label: "a".repeat(63),
                secrets: Default::default(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);
    }
}
