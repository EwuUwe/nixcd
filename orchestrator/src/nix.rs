use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::process::Command;

use crate::error::AppError;
use crate::naming;

#[async_trait]
pub trait NixBackend: Send + Sync {
    async fn realise(&self, system_path: &str) -> Result<(), AppError>;
    async fn verify_toplevel(&self, system_path: &str) -> Result<(), AppError>;
    async fn set_profile(&self, container_id: &str, system_path: &str) -> Result<u64, AppError>;
}

#[derive(Debug, Clone)]
pub struct SystemNixBackend {
    profiles_dir: PathBuf,
    max_generations: Option<usize>,
    realise_timeout: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
    nix_store_bin: PathBuf,
    nix_env_bin: PathBuf,
}

impl SystemNixBackend {
    pub fn new(
        profiles_dir: PathBuf,
        max_generations: Option<usize>,
        realise_timeout_secs: u64,
    ) -> Self {
        Self {
            profiles_dir,
            max_generations,
            realise_timeout: Duration::from_secs(realise_timeout_secs),
            initial_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(30),
            nix_store_bin: PathBuf::from("nix-store"),
            nix_env_bin: PathBuf::from("nix-env"),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_config(
        profiles_dir: PathBuf,
        max_generations: Option<usize>,
        realise_timeout: Duration,
        initial_backoff: Duration,
        max_backoff: Duration,
        nix_store_bin: PathBuf,
        nix_env_bin: PathBuf,
    ) -> Self {
        Self {
            profiles_dir,
            max_generations,
            realise_timeout,
            initial_backoff,
            max_backoff,
            nix_store_bin,
            nix_env_bin,
        }
    }

    async fn read_generation(&self, profile_link: &Path) -> Result<u64, AppError> {
        if let Ok(target) = tokio::fs::read_link(profile_link).await {
            if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
                if let Some(gen_str) = name
                    .strip_prefix("system-")
                    .and_then(|s| s.strip_suffix("-link"))
                {
                    if let Ok(gen_num) = gen_str.parse::<u64>() {
                        return Ok(gen_num);
                    }
                }
            }
        }

        let output = Command::new(&self.nix_env_bin)
            .arg("-p")
            .arg(profile_link)
            .arg("--list-generations")
            .output()
            .await
            .map_err(|e| {
                AppError::Internal(format!("failed to run nix-env --list-generations: {e}"))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::Internal(format!(
                "nix-env --list-generations failed: {}",
                stderr.trim()
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if line.contains("(current)") {
                if let Some(tok) = line.split_whitespace().next() {
                    if let Ok(gen_num) = tok.parse::<u64>() {
                        return Ok(gen_num);
                    }
                }
            }
        }

        Err(AppError::Internal(format!(
            "unable to determine current generation for {}",
            profile_link.display()
        )))
    }
}

#[async_trait]
impl NixBackend for SystemNixBackend {
    async fn realise(&self, system_path: &str) -> Result<(), AppError> {
        let deadline = Instant::now() + self.realise_timeout;
        let mut delay = self.initial_backoff;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(AppError::Internal(format!(
                    "nix-store --realise timed out after {}s for {system_path}",
                    self.realise_timeout.as_secs()
                )));
            }

            let mut cmd = Command::new(&self.nix_store_bin);
            cmd.args(["--realise", system_path]).kill_on_drop(true);

            match tokio::time::timeout(remaining, cmd.output()).await {
                Err(_) => {
                    return Err(AppError::Internal(format!(
                        "nix-store --realise timed out after {}s for {system_path}",
                        self.realise_timeout.as_secs()
                    )));
                }
                Ok(Err(io_err)) => {
                    return Err(AppError::Internal(format!(
                        "failed to execute {}: {io_err}",
                        self.nix_store_bin.display()
                    )));
                }
                Ok(Ok(output)) if output.status.success() => {
                    return Ok(());
                }
                Ok(Ok(output)) => {
                    let code = output.status.code();
                    let stderr = String::from_utf8_lossy(&output.stderr);

                    if matches!(code, Some(100..=125)) {
                        return Err(AppError::Internal(format!(
                            "nix-store --realise failed permanently (exit {}): {}",
                            code.unwrap_or(-1),
                            stderr.trim()
                        )));
                    }

                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining <= Duration::from_millis(20) {
                        return Err(AppError::Internal(format!(
                            "failed to realise {system_path} within {}s: {}",
                            self.realise_timeout.as_secs(),
                            stderr.trim()
                        )));
                    }

                    let sleep_dur = if delay < remaining {
                        delay
                    } else {
                        (remaining / 2).max(Duration::from_millis(10))
                    };
                    tracing::warn!(
                        system_path = %system_path,
                        exit_code = ?code,
                        retry_in_ms = sleep_dur.as_millis() as u64,
                        "nix-store --realise failed, retrying"
                    );
                    tokio::time::sleep(sleep_dur).await;
                    delay = (delay * 2).min(self.max_backoff);
                }
            }
        }
    }

    async fn verify_toplevel(&self, system_path: &str) -> Result<(), AppError> {
        let base = Path::new(system_path);
        for rel in ["init", "bin/switch-to-configuration"] {
            let candidate = base.join(rel);
            match tokio::fs::metadata(&candidate).await {
                Ok(meta) if meta.is_file() => {}
                _ => {
                    return Err(AppError::BadRequest(format!(
                        "{system_path} is not a valid NixOS toplevel: missing {rel}"
                    )));
                }
            }
        }
        Ok(())
    }

    async fn set_profile(&self, container_id: &str, system_path: &str) -> Result<u64, AppError> {
        let profiles_existed = self.profiles_dir.try_exists().map_err(|e| {
            AppError::Internal(format!(
                "failed to stat profiles_dir {}: {e}",
                self.profiles_dir.display()
            ))
        })?;
        if !profiles_existed {
            tokio::fs::create_dir_all(&self.profiles_dir)
                .await
                .map_err(|e| {
                    AppError::Internal(format!(
                        "failed to create profiles_dir {}: {e}",
                        self.profiles_dir.display()
                    ))
                })?;
            tokio::fs::set_permissions(&self.profiles_dir, std::fs::Permissions::from_mode(0o700))
                .await
                .map_err(|e| {
                    AppError::Internal(format!(
                        "failed to chmod profiles_dir {}: {e}",
                        self.profiles_dir.display()
                    ))
                })?;
        }

        let container_dir = naming::profile_dir(&self.profiles_dir, container_id);
        tokio::fs::create_dir_all(&container_dir)
            .await
            .map_err(|e| {
                AppError::Internal(format!(
                    "failed to create profile dir {}: {e}",
                    container_dir.display()
                ))
            })?;
        tokio::fs::set_permissions(&container_dir, std::fs::Permissions::from_mode(0o755))
            .await
            .map_err(|e| {
                AppError::Internal(format!(
                    "failed to chmod profile dir {}: {e}",
                    container_dir.display()
                ))
            })?;

        let profile_link = naming::profile_system_link(&self.profiles_dir, container_id);
        let output = Command::new(&self.nix_env_bin)
            .arg("-p")
            .arg(&profile_link)
            .arg("--set")
            .arg(system_path)
            .output()
            .await
            .map_err(|e| {
                AppError::Internal(format!(
                    "failed to execute {}: {e}",
                    self.nix_env_bin.display()
                ))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::Internal(format!(
                "nix-env --set failed: {}",
                stderr.trim()
            )));
        }

        let generation = self.read_generation(&profile_link).await?;

        if let Some(max_gen) = self.max_generations {
            if max_gen >= 1 {
                let keep_arg = format!("+{max_gen}");
                match Command::new(&self.nix_env_bin)
                    .arg("-p")
                    .arg(&profile_link)
                    .arg("--delete-generations")
                    .arg(&keep_arg)
                    .output()
                    .await
                {
                    Ok(prune_out) if prune_out.status.success() => {}
                    Ok(prune_out) => {
                        let stderr = String::from_utf8_lossy(&prune_out.stderr);
                        tracing::warn!(
                            container_id = %container_id,
                            keep = %keep_arg,
                            stderr = %stderr.trim(),
                            "failed to prune old profile generations (non-fatal)"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            container_id = %container_id,
                            keep = %keep_arg,
                            error = %e,
                            "failed to spawn nix-env --delete-generations (non-fatal)"
                        );
                    }
                }
            }
        }

        Ok(generation)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[tokio::test]
    async fn verify_toplevel_checks_files_and_symlinks() {
        let tmp = TempDir::new().unwrap();
        let backend = SystemNixBackend::new(tmp.path().join("profiles"), None, 10);

        let sys_ok = tmp.path().join("sys-ok");
        std::fs::create_dir_all(sys_ok.join("bin")).unwrap();
        std::fs::write(sys_ok.join("init"), "init").unwrap();
        std::fs::write(sys_ok.join("bin/switch-to-configuration"), "stc").unwrap();
        backend
            .verify_toplevel(sys_ok.to_str().unwrap())
            .await
            .unwrap();

        // Symlinked file also valid
        let sys_sym = tmp.path().join("sys-sym");
        std::fs::create_dir_all(sys_sym.join("bin")).unwrap();
        symlink(sys_ok.join("init"), sys_sym.join("init")).unwrap();
        symlink(
            sys_ok.join("bin/switch-to-configuration"),
            sys_sym.join("bin/switch-to-configuration"),
        )
        .unwrap();
        backend
            .verify_toplevel(sys_sym.to_str().unwrap())
            .await
            .unwrap();

        // Missing init -> 400
        let missing_init = tmp.path().join("missing-init");
        std::fs::create_dir_all(missing_init.join("bin")).unwrap();
        std::fs::write(missing_init.join("bin/switch-to-configuration"), "stc").unwrap();
        let err = backend
            .verify_toplevel(missing_init.to_str().unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);

        // Missing switch-to-configuration -> 400
        let missing_stc = tmp.path().join("missing-stc");
        std::fs::create_dir_all(missing_stc.join("bin")).unwrap();
        std::fs::write(missing_stc.join("init"), "init").unwrap();
        let err = backend
            .verify_toplevel(missing_stc.to_str().unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);

        // Directory instead of file -> 400
        let dir_init = tmp.path().join("dir-init");
        std::fs::create_dir_all(dir_init.join("init")).unwrap();
        std::fs::create_dir_all(dir_init.join("bin")).unwrap();
        std::fs::write(dir_init.join("bin/switch-to-configuration"), "stc").unwrap();
        let err = backend
            .verify_toplevel(dir_init.to_str().unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn realise_retries_with_backoff_and_fails_fast_on_terminal_errors() {
        let tmp = TempDir::new().unwrap();
        let count_file = tmp.path().join("attempts");

        // Succeeds on 3rd attempt
        let nix_store_retry = write_script(
            tmp.path(),
            "nix-store-retry",
            &format!(
                "n=0\n[ -f \"{cf}\" ] && n=$(cat \"{cf}\")\nn=$((n+1))\necho \"$n\" > \"{cf}\"\nif [ \"$n\" -lt 3 ]; then\n  echo \"not in cache\" >&2\n  exit 1\nfi\nexit 0\n",
                cf = count_file.display()
            ),
        );
        let backend = SystemNixBackend::with_test_config(
            tmp.path().join("profiles"),
            None,
            Duration::from_secs(2),
            Duration::from_millis(15),
            Duration::from_millis(60),
            nix_store_retry,
            PathBuf::from("true"),
        );
        backend
            .realise("/nix/store/00000000000000000000000000000000-sys")
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&count_file).unwrap().trim(), "3");

        // Exit 102 (hash mismatch) fails immediately without retrying
        let term_count = tmp.path().join("term-attempts");
        let nix_store_102 = write_script(
            tmp.path(),
            "nix-store-102",
            &format!(
                "n=0\n[ -f \"{cf}\" ] && n=$(cat \"{cf}\")\nn=$((n+1))\necho \"$n\" > \"{cf}\"\necho \"hash mismatch\" >&2\nexit 102\n",
                cf = term_count.display()
            ),
        );
        let backend_102 = SystemNixBackend::with_test_config(
            tmp.path().join("profiles"),
            None,
            Duration::from_secs(2),
            Duration::from_millis(10),
            Duration::from_millis(50),
            nix_store_102,
            PathBuf::from("true"),
        );
        let err = backend_102
            .realise("/nix/store/00000000000000000000000000000000-sys")
            .await
            .unwrap_err();
        assert_eq!(
            err.status_code(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(std::fs::read_to_string(&term_count).unwrap().trim(), "1");

        // ENOENT fails immediately without retrying
        let backend_enoent = SystemNixBackend::with_test_config(
            tmp.path().join("profiles"),
            None,
            Duration::from_secs(2),
            Duration::from_millis(10),
            Duration::from_millis(50),
            tmp.path().join("does-not-exist"),
            PathBuf::from("true"),
        );
        let start = Instant::now();
        let err = backend_enoent
            .realise("/nix/store/00000000000000000000000000000000-sys")
            .await
            .unwrap_err();
        assert_eq!(
            err.status_code(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(start.elapsed() < Duration::from_millis(500));

        // Timeout exhaustion & hung process killed on timeout
        let nix_store_hang = write_script(tmp.path(), "nix-store-hang", "sleep 5\n");
        let backend_hang = SystemNixBackend::with_test_config(
            tmp.path().join("profiles"),
            None,
            Duration::from_millis(80),
            Duration::from_millis(10),
            Duration::from_millis(20),
            nix_store_hang,
            PathBuf::from("true"),
        );
        let err = backend_hang
            .realise("/nix/store/00000000000000000000000000000000-sys")
            .await
            .unwrap_err();
        assert_eq!(
            err.status_code(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn set_profile_creates_permissions_generations_and_prunes() {
        let tmp = TempDir::new().unwrap();
        let profiles_dir = tmp.path().join("per-container");
        let log_file = tmp.path().join("nix-env.log");

        // Fake nix-env handling --set and --delete-generations
        let fake_nix_env = write_script(
            tmp.path(),
            "nix-env",
            &format!(
                r#"set -eu
echo "$@" >> "{log}"
prof="$2"
cmd="$3"
dir=$(dirname "$prof")
if [ "$cmd" = "--set" ]; then
  target="$4"
  cur=$(readlink "$prof" 2>/dev/null || true)
  if [ -n "$cur" ] && [ "$(readlink "$dir/$cur" 2>/dev/null || true)" = "$target" ]; then
    exit 0
  fi
  n=1
  while [ -L "$dir/system-$n-link" ] || [ -e "$dir/system-$n-link" ]; do
    n=$((n+1))
  done
  ln -s "$target" "$dir/system-$n-link"
  ln -sfn "system-$n-link" "$prof"
  exit 0
fi
if [ "$cmd" = "--delete-generations" ]; then
  if [ -n "${{FAIL_DELETE:-}}" ]; then
    echo "delete error" >&2
    exit 1
  fi
  exit 0
fi
exit 1
"#,
                log = log_file.display()
            ),
        );

        let backend = SystemNixBackend::with_test_config(
            profiles_dir.clone(),
            Some(2),
            Duration::from_secs(5),
            Duration::from_millis(10),
            Duration::from_millis(50),
            PathBuf::from("true"),
            fake_nix_env.clone(),
        );

        let g1 = backend
            .set_profile(
                "nc-12345678",
                "/nix/store/00000000000000000000000000000000-v1",
            )
            .await
            .unwrap();
        assert_eq!(g1, 1);

        let base_mode = std::fs::metadata(&profiles_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(base_mode, 0o700);
        let c_mode = std::fs::metadata(profiles_dir.join("nc-12345678"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(c_mode, 0o755);

        // Idempotent re-set stays at generation 1
        let g1_again = backend
            .set_profile(
                "nc-12345678",
                "/nix/store/00000000000000000000000000000000-v1",
            )
            .await
            .unwrap();
        assert_eq!(g1_again, 1);

        // New path bumps to gen 2 and gen 3 and invokes --delete-generations +2
        let g2 = backend
            .set_profile(
                "nc-12345678",
                "/nix/store/00000000000000000000000000000000-v2",
            )
            .await
            .unwrap();
        assert_eq!(g2, 2);

        let g3 = backend
            .set_profile(
                "nc-12345678",
                "/nix/store/00000000000000000000000000000000-v3",
            )
            .await
            .unwrap();
        assert_eq!(g3, 3);

        let log = std::fs::read_to_string(&log_file).unwrap();
        assert!(log.contains("--delete-generations +2"));

        // Non-fatal pruning when --delete-generations fails
        let fail_nix_env = write_script(
            tmp.path(),
            "nix-env-fail-prune",
            &format!("FAIL_DELETE=1 exec \"{}\" \"$@\"\n", fake_nix_env.display()),
        );
        let backend_fail_prune = SystemNixBackend::with_test_config(
            profiles_dir,
            Some(1),
            Duration::from_secs(5),
            Duration::from_millis(10),
            Duration::from_millis(50),
            PathBuf::from("true"),
            fail_nix_env,
        );
        let g4 = backend_fail_prune
            .set_profile(
                "nc-12345678",
                "/nix/store/00000000000000000000000000000000-v4",
            )
            .await
            .unwrap();
        assert_eq!(g4, 4);
        let log_after_g4 = std::fs::read_to_string(&log_file).unwrap();
        assert!(log_after_g4.contains("--delete-generations +1"));

        // Fallback to --list-generations when symlink name is non-standard
        let fallback_nix_env = write_script(
            tmp.path(),
            "nix-env-fallback",
            r#"set -eu
prof="$2"
cmd="$3"
if [ "$cmd" = "--set" ]; then
  ln -sfn "$4" "$prof"
  exit 0
fi
if [ "$cmd" = "--list-generations" ]; then
  printf "   1   2026-12-10 08:00:00\n   7   2026-12-10 08:44:50   (current)\n"
  exit 0
fi
exit 1
"#,
        );
        let backend_fallback = SystemNixBackend::with_test_config(
            tmp.path().join("profiles-fb"),
            None,
            Duration::from_secs(5),
            Duration::from_millis(10),
            Duration::from_millis(50),
            PathBuf::from("true"),
            fallback_nix_env,
        );
        let g_fb = backend_fallback
            .set_profile(
                "nc-fallback",
                "/nix/store/00000000000000000000000000000000-vfb",
            )
            .await
            .unwrap();
        assert_eq!(g_fb, 7);
    }

    #[tokio::test]
    async fn realise_exhausts_timeout_through_backoff_loop_remaining_le_20ms() {
        let tmp = TempDir::new().unwrap();

        // Use `false` (fast coreutils binary, no shell startup jitter) so retries
        // repeatedly halve the remaining budget until remaining <= 20ms (line 164).
        let backend = SystemNixBackend::with_test_config(
            tmp.path().join("profiles"),
            None,
            Duration::from_millis(250),
            Duration::from_millis(100),
            Duration::from_millis(100),
            PathBuf::from("false"),
            PathBuf::from("true"),
        );

        let err = backend
            .realise("/nix/store/00000000000000000000000000000000-sys")
            .await
            .unwrap_err();
        assert_eq!(
            err.status_code(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(
            err.to_string().contains("failed to realise"),
            "expected backoff exhaustion error, got: {err}"
        );
    }
}
