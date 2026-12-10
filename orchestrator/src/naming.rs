use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::config::ProjectConfig;
use crate::error::AppError;

pub const MAX_UNIX_SOCKET_PATH_LEN: usize = 107;

pub fn validate_project_name(name: &str) -> Result<(), AppError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$")
            .expect("project name regex must compile")
    });

    if re.is_match(name) {
        Ok(())
    } else {
        Err(AppError::BadRequest(format!(
            "invalid project name '{name}': must match ^[a-z0-9]([a-z0-9-]{{0,40}}[a-z0-9])?$"
        )))
    }
}

pub fn sanitize_branch_label(branch: &str) -> Result<String, AppError> {
    if branch.chars().any(|c| c.is_ascii_control()) {
        return Err(AppError::BadRequest(
            "branch name contains disallowed ASCII control characters".into(),
        ));
    }

    let mut collapsed = String::with_capacity(branch.len());
    let mut prev_hyphen = false;

    for c in branch.chars() {
        let mapped = if c.is_ascii_alphanumeric() {
            prev_hyphen = false;
            c.to_ascii_lowercase()
        } else {
            if prev_hyphen {
                continue;
            }
            prev_hyphen = true;
            '-'
        };
        collapsed.push(mapped);
    }

    let trimmed = collapsed.trim_matches('-');
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(format!(
            "branch '{branch}' sanitizes to an empty DNS label"
        )));
    }

    if trimmed.len() <= 63 {
        return Ok(trimmed.to_owned());
    }

    let hash = hex::encode(Sha256::digest(branch.as_bytes()));
    let prefix = trimmed[..56].trim_end_matches('-');
    Ok(format!("{prefix}-{}", &hash[..6]))
}

pub fn container_id(project: &str, dns_label: &str) -> String {
    let hash = hex::encode(Sha256::digest(format!("{project}/{dns_label}").as_bytes()));
    format!("nc-{}", &hash[..8])
}

pub fn validate_system_path(path: &str) -> Result<(), AppError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^/nix/store/[0123456789abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9+._?=-]+$")
            .expect("system_path regex must compile")
    });

    if !re.is_match(path) {
        return Err(AppError::BadRequest(format!("invalid system_path: {path}")));
    }

    // Store name starts after "/nix/store/" (11) + 32-char hash + "-" (1) = byte index 44.
    let name = &path[44..];
    if name == "." || name == ".." || path.ends_with(".drv") {
        return Err(AppError::BadRequest(format!("invalid system_path: {path}")));
    }

    Ok(())
}

pub fn socket_dir(sockets_dir: &Path, project: &str, dns_label: &str) -> PathBuf {
    sockets_dir.join(project).join(dns_label)
}

pub fn socket_path(sockets_dir: &Path, project: &str, dns_label: &str) -> PathBuf {
    socket_dir(sockets_dir, project, dns_label).join("http.sock")
}

pub fn validate_socket_path_len(path: &Path) -> Result<(), AppError> {
    let len = path.as_os_str().as_bytes().len();
    if len > MAX_UNIX_SOCKET_PATH_LEN {
        return Err(AppError::BadRequest(format!(
            "socket path '{}' is {len} bytes, exceeding the {MAX_UNIX_SOCKET_PATH_LEN}-byte AF_UNIX sun_path limit",
            path.display()
        )));
    }
    Ok(())
}

pub fn conf_path(containers_conf_dir: &Path, container_id: &str) -> PathBuf {
    containers_conf_dir.join(format!("{container_id}.conf"))
}

pub fn profile_dir(profiles_dir: &Path, container_id: &str) -> PathBuf {
    profiles_dir.join(container_id)
}

pub fn profile_system_link(profiles_dir: &Path, container_id: &str) -> PathBuf {
    profile_dir(profiles_dir, container_id).join("system")
}

pub fn build_urls(
    scheme: &str,
    domain: &str,
    project: &str,
    dns_label: &str,
    raw_branch: &str,
    project_cfg: &ProjectConfig,
) -> Vec<String> {
    let mut urls = vec![format!("{scheme}://{dns_label}.{project}.{domain}")];
    if raw_branch == project_cfg.default_branch && project_cfg.default_branch_alias {
        urls.push(format!("{scheme}://{project}.{domain}"));
    }
    urls
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_name_boundaries() {
        assert!(validate_project_name("a").is_ok());
        assert!(validate_project_name("ab").is_ok());
        assert!(validate_project_name("hello-app-1").is_ok());
        let max_len = "a".repeat(42);
        assert!(validate_project_name(&max_len).is_ok());

        assert!(validate_project_name("").is_err());
        assert!(validate_project_name("A").is_err());
        assert!(validate_project_name("hello_app").is_err());
        assert!(validate_project_name("-hello").is_err());
        assert!(validate_project_name("hello-").is_err());
        let too_long = "a".repeat(43);
        assert!(validate_project_name(&too_long).is_err());
    }

    #[test]
    fn branch_label_sanitization() {
        assert_eq!(sanitize_branch_label("main").unwrap(), "main");
        assert_eq!(
            sanitize_branch_label("Feat/Demo_Branch.v1").unwrap(),
            "feat-demo-branch-v1"
        );
        assert_eq!(sanitize_branch_label("--main--").unwrap(), "main");

        assert!(sanitize_branch_label("---").is_err());
        assert!(sanitize_branch_label("").is_err());
        assert!(sanitize_branch_label("main\nPRIVATE_USERS=no").is_err());
        assert!(sanitize_branch_label("main\rfoo").is_err());
        assert!(sanitize_branch_label("main\0foo").is_err());
    }

    #[test]
    fn branch_label_long_truncation_is_deterministic_and_unique() {
        let b1 = format!("feature/{}-alpha", "a".repeat(70));
        let b2 = format!("feature/{}-beta", "a".repeat(70));
        let l1 = sanitize_branch_label(&b1).unwrap();
        let l2 = sanitize_branch_label(&b2).unwrap();

        assert!(l1.len() <= 63);
        assert!(l2.len() <= 63);
        assert_ne!(l1, l2);
        assert_eq!(l1, sanitize_branch_label(&b1).unwrap());
        assert!(!l1.starts_with('-'));
        assert!(!l1.ends_with('-'));
    }

    #[test]
    fn container_id_is_deterministic_and_short() {
        let id1 = container_id("hello-app", "main");
        let id2 = container_id("hello-app", "main");
        let id3 = container_id("hello-app", "feat-1");

        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
        assert_eq!(id1.len(), 11);
        assert!(id1.starts_with("nc-"));
        assert!(id1[3..].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn system_path_validation() {
        let valid_hash = "0123456789abcdfghijklmnpqrsvwxyz";
        assert!(validate_system_path(&format!("/nix/store/{valid_hash}-nixos-system")).is_ok());
        assert!(
            validate_system_path(&format!("/nix/store/{valid_hash}-foo_bar+1.2-3?a=b")).is_ok()
        );

        // Wrong lengths
        assert!(validate_system_path(&format!("/nix/store/{}-sys", &valid_hash[..31])).is_err());
        assert!(validate_system_path(&format!("/nix/store/{valid_hash}0-sys")).is_err());

        // Forbidden nix32 chars: e, o, t, u
        for bad in ['e', 'o', 't', 'u'] {
            let mut bad_hash = String::from(valid_hash);
            bad_hash.replace_range(0..1, &bad.to_string());
            assert!(
                validate_system_path(&format!("/nix/store/{bad_hash}-nixos-system")).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        // Subpaths, traversal, .drv, missing name
        assert!(validate_system_path(&format!("/nix/store/{valid_hash}-sys/bin/sh")).is_err());
        assert!(validate_system_path(&format!("/nix/store/{valid_hash}-.")).is_err());
        assert!(validate_system_path(&format!("/nix/store/{valid_hash}-..")).is_err());
        assert!(validate_system_path(&format!("/nix/store/{valid_hash}-nixos.drv")).is_err());
        assert!(validate_system_path(&format!("/nix/store/{valid_hash}-")).is_err());
        assert!(validate_system_path("/tmp/not-nix-store").is_err());
    }

    #[test]
    fn url_helpers() {
        let proj = ProjectConfig {
            repository: "github:owner/hello-app".into(),
            default_branch: "main".into(),
            default_branch_alias: true,
        };
        assert_eq!(
            build_urls(
                "https",
                "cd.example.com",
                "hello-app",
                "main",
                "main",
                &proj
            ),
            vec![
                "https://main.hello-app.cd.example.com",
                "https://hello-app.cd.example.com"
            ]
        );
        assert_eq!(
            build_urls(
                "http",
                "cd.example.com",
                "hello-app",
                "feat-1",
                "feat/1",
                &proj
            ),
            vec!["http://feat-1.hello-app.cd.example.com"]
        );

        let no_alias = ProjectConfig {
            default_branch_alias: false,
            ..proj
        };
        assert_eq!(
            build_urls(
                "https",
                "cd.example.com",
                "hello-app",
                "main",
                "main",
                &no_alias
            ),
            vec!["https://main.hello-app.cd.example.com"]
        );
    }

    #[test]
    fn socket_path_sun_path_107_byte_bva() {
        // Default "/var/lib/nixcd/sockets" is 22 bytes; "/http.sock" is 10 bytes.
        // 22 + 1 + 11 + 1 + 62 + 10 = 107 bytes (exact boundary).
        let base = Path::new("/var/lib/nixcd/sockets");
        let p_107 = socket_path(base, &"p".repeat(11), &"b".repeat(62));
        assert_eq!(p_107.as_os_str().as_bytes().len(), 107);
        assert!(validate_socket_path_len(&p_107).is_ok());

        // 108 bytes -> 400 Bad Request
        let p_108 = socket_path(base, &"p".repeat(11), &"b".repeat(63));
        assert_eq!(p_108.as_os_str().as_bytes().len(), 108);
        let err = validate_socket_path_len(&p_108).unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);

        // Long project + 63-char sanitized branch (117 bytes) -> 400 Bad Request
        let p_117 = socket_path(base, "my-long-project-name", &"a".repeat(63));
        assert_eq!(p_117.as_os_str().as_bytes().len(), 117);
        let err = validate_socket_path_len(&p_117).unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);
    }
}
