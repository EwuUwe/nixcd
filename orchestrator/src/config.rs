use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ipnet::Ipv4Net;
use serde::Deserialize;

use crate::error::AppError;
use crate::naming;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub oidc: OidcConfig,
    #[serde(default)]
    pub containers: ContainersConfig,
    #[serde(default)]
    pub profiles: ProfilesConfig,
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen_address")]
    pub listen_address: SocketAddr,
    pub domain: String,
    #[serde(default = "default_scheme")]
    pub scheme: String,
    #[serde(default = "default_realise_timeout_secs")]
    pub realise_timeout_secs: u64,
    #[serde(default = "default_sockets_dir")]
    pub sockets_dir: PathBuf,
    #[serde(default = "default_containers_conf_dir")]
    pub containers_conf_dir: PathBuf,
    #[serde(default = "default_profiles_dir")]
    pub profiles_dir: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: String,
    #[serde(default)]
    pub jwks_url: Option<String>,
}

impl OidcConfig {
    pub fn normalized_issuer(&self) -> &str {
        self.issuer.trim_end_matches('/')
    }

    pub fn effective_jwks_url(&self) -> String {
        self.jwks_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}/.well-known/jwks.json", self.normalized_issuer()))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ContainersConfig {
    #[serde(default = "default_subnet")]
    pub subnet: Ipv4Net,
}

impl Default for ContainersConfig {
    fn default() -> Self {
        Self {
            subnet: default_subnet(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProfilesConfig {
    #[serde(default)]
    pub max_generations: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectConfig {
    pub repository: String,
    #[serde(default = "default_branch")]
    pub default_branch: String,
    #[serde(default = "default_true")]
    pub default_branch_alias: bool,
    #[serde(default)]
    pub secrets: BTreeMap<String, PathBuf>,
}

fn default_listen_address() -> SocketAddr {
    "127.0.0.1:8080".parse().expect("valid socket address")
}

fn default_scheme() -> String {
    "https".to_owned()
}

fn default_realise_timeout_secs() -> u64 {
    600
}

fn default_sockets_dir() -> PathBuf {
    PathBuf::from("/var/lib/nixcd/sockets")
}

fn default_containers_conf_dir() -> PathBuf {
    PathBuf::from("/etc/nixos-containers")
}

fn default_profiles_dir() -> PathBuf {
    PathBuf::from("/nix/var/nix/profiles/per-container")
}

fn default_subnet() -> Ipv4Net {
    "10.233.0.0/16".parse().expect("valid default subnet")
}

fn default_branch() -> String {
    "main".to_owned()
}

fn default_true() -> bool {
    true
}

impl Config {
    pub fn from_file(path: &Path) -> Result<Self, AppError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            AppError::Internal(format!(
                "failed to read config file {}: {e}",
                path.display()
            ))
        })?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(content: &str) -> Result<Self, AppError> {
        let cfg: Self = toml::from_str(content)
            .map_err(|e| AppError::BadRequest(format!("invalid TOML config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), AppError> {
        if self.server.domain.is_empty()
            || self.server.domain.bytes().any(|b| b.is_ascii_uppercase())
            || self.server.domain.chars().any(char::is_whitespace)
            || self.server.domain.contains('/')
            || self.server.domain.contains("://")
        {
            return Err(AppError::BadRequest(format!(
                "invalid server.domain '{}': must be non-empty lowercase without whitespace, '/', or '://'",
                self.server.domain
            )));
        }

        if self.server.scheme != "http" && self.server.scheme != "https" {
            return Err(AppError::BadRequest(format!(
                "invalid server.scheme '{}': must be 'http' or 'https'",
                self.server.scheme
            )));
        }

        if self.server.realise_timeout_secs == 0 {
            return Err(AppError::BadRequest(
                "server.realise_timeout_secs must be >= 1".into(),
            ));
        }

        if !self.oidc.issuer.starts_with("http://") && !self.oidc.issuer.starts_with("https://") {
            return Err(AppError::BadRequest(format!(
                "invalid oidc.issuer '{}': must start with http:// or https://",
                self.oidc.issuer
            )));
        }

        if self.oidc.audience.trim().is_empty() {
            return Err(AppError::BadRequest(
                "oidc.audience must not be empty".into(),
            ));
        }

        if let Some(jwks_url) = &self.oidc.jwks_url {
            let trimmed = jwks_url.trim();
            if trimmed.is_empty()
                || (!trimmed.starts_with("http://") && !trimmed.starts_with("https://"))
            {
                return Err(AppError::BadRequest(format!(
                    "invalid oidc.jwks_url '{jwks_url}': must be non-empty and start with http:// or https://"
                )));
            }
        }

        if self.containers.subnet.prefix_len() > 30 {
            return Err(AppError::BadRequest(format!(
                "invalid containers.subnet '{}': prefix length must be <= 30",
                self.containers.subnet
            )));
        }

        if self.profiles.max_generations == Some(0) {
            return Err(AppError::BadRequest(
                "profiles.max_generations must be >= 1 when set".into(),
            ));
        }

        let mut seen_repos = HashSet::new();
        for (name, project) in &self.projects {
            naming::validate_project_name(name)?;

            if project.repository.is_empty() || project.repository.chars().any(char::is_whitespace)
            {
                return Err(AppError::BadRequest(format!(
                    "project '{name}' has invalid repository '{}'",
                    project.repository
                )));
            }

            let Some((forge, repo)) = project.repository.split_once(':') else {
                return Err(AppError::BadRequest(format!(
                    "project '{name}' repository '{}' must be formatted as '<forge>:<owner/repo>'",
                    project.repository
                )));
            };
            if forge.is_empty() || repo.is_empty() {
                return Err(AppError::BadRequest(format!(
                    "project '{name}' repository '{}' must have non-empty forge and repo",
                    project.repository
                )));
            }

            if !seen_repos.insert(&project.repository) {
                return Err(AppError::BadRequest(format!(
                    "duplicate repository '{}' across projects",
                    project.repository
                )));
            }

            if project.default_branch.is_empty() {
                return Err(AppError::BadRequest(format!(
                    "project '{name}' default_branch must not be empty"
                )));
            }
            naming::sanitize_branch_label(&project.default_branch)?;
        }

        Ok(())
    }

    pub fn find_project_by_repo(
        &self,
        forge: &str,
        repository: &str,
    ) -> Option<(&str, &ProjectConfig)> {
        let full_repo = format!("{forge}:{repository}");
        self.projects
            .iter()
            .find(|(_, cfg)| cfg.repository == full_repo)
            .map(|(name, cfg)| (name.as_str(), cfg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    const MINIMAL_VALID_TOML: &str = r#"
[server]
domain = "cd.example.com"

[oidc]
issuer = "https://nixbot.example.com/"
audience = "https://cd.example.com"

[projects.hello-app]
repository = "github:owner/hello-app"
"#;

    #[test]
    fn parses_valid_toml_and_defaults() {
        let cfg = Config::from_toml_str(MINIMAL_VALID_TOML).unwrap();
        assert_eq!(cfg.server.listen_address, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(cfg.server.domain, "cd.example.com");
        assert_eq!(cfg.server.scheme, "https");
        assert_eq!(cfg.server.realise_timeout_secs, 600);
        assert_eq!(
            cfg.server.sockets_dir,
            PathBuf::from("/var/lib/nixcd/sockets")
        );
        assert_eq!(
            cfg.server.containers_conf_dir,
            PathBuf::from("/etc/nixos-containers")
        );
        assert_eq!(
            cfg.server.profiles_dir,
            PathBuf::from("/nix/var/nix/profiles/per-container")
        );
        assert_eq!(cfg.oidc.normalized_issuer(), "https://nixbot.example.com");
        assert_eq!(
            cfg.oidc.effective_jwks_url(),
            "https://nixbot.example.com/.well-known/jwks.json"
        );
        assert_eq!(cfg.containers.subnet, "10.233.0.0/16".parse().unwrap());
        assert_eq!(cfg.profiles.max_generations, None);

        let (name, proj) = cfg
            .find_project_by_repo("github", "owner/hello-app")
            .unwrap();
        assert_eq!(name, "hello-app");
        assert_eq!(proj.default_branch, "main");
        assert!(proj.default_branch_alias);
        assert!(cfg
            .find_project_by_repo("gitlab", "owner/hello-app")
            .is_none());
    }

    #[test]
    fn loads_from_file_and_uses_explicit_jwks_url() {
        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut file,
            br#"
[server]
listen_address = "0.0.0.0:9090"
domain = "apps.example.org"
scheme = "http"
realise_timeout_secs = 120

[oidc]
issuer = "https://nixbot.example.com"
audience = "nixcd"
jwks_url = "http://127.0.0.1:9999/keys"

[containers]
subnet = "10.99.0.0/30"

[profiles]
max_generations = 3

[projects.my-app]
repository = "forgejo:alice/my-app"
default_branch = "trunk"
default_branch_alias = false
"#,
        )
        .unwrap();

        let cfg = Config::from_file(file.path()).unwrap();
        assert_eq!(cfg.server.scheme, "http");
        assert_eq!(cfg.oidc.effective_jwks_url(), "http://127.0.0.1:9999/keys");
        assert_eq!(cfg.profiles.max_generations, Some(3));
        assert_eq!(cfg.containers.subnet.prefix_len(), 30);
    }

    #[test]
    fn rejects_invalid_configurations() {
        let bad_project = r#"
[server]
domain = "cd.example.com"
[oidc]
issuer = "https://nixbot.example.com"
audience = "aud"
[projects.Bad_Project]
repository = "github:owner/repo"
"#;
        assert!(Config::from_toml_str(bad_project).is_err());

        let dup_repo = r#"
[server]
domain = "cd.example.com"
[oidc]
issuer = "https://nixbot.example.com"
audience = "aud"
[projects.app-one]
repository = "github:owner/repo"
[projects.app-two]
repository = "github:owner/repo"
"#;
        assert!(Config::from_toml_str(dup_repo).is_err());

        let bad_scheme = r#"
[server]
domain = "cd.example.com"
scheme = "ftp"
[oidc]
issuer = "https://nixbot.example.com"
audience = "aud"
"#;
        assert!(Config::from_toml_str(bad_scheme).is_err());

        let zero_timeout = r#"
[server]
domain = "cd.example.com"
realise_timeout_secs = 0
[oidc]
issuer = "https://nixbot.example.com"
audience = "aud"
"#;
        assert!(Config::from_toml_str(zero_timeout).is_err());

        for bad_cidr in ["10.233.0.0/31", "10.233.0.0/32"] {
            let toml_str = format!(
                r#"
[server]
domain = "cd.example.com"
[oidc]
issuer = "https://nixbot.example.com"
audience = "aud"
[containers]
subnet = "{bad_cidr}"
"#
            );
            assert!(Config::from_toml_str(&toml_str).is_err());
        }

        let zero_gen = r#"
[server]
domain = "cd.example.com"
[oidc]
issuer = "https://nixbot.example.com"
audience = "aud"
[profiles]
max_generations = 0
"#;
        assert!(Config::from_toml_str(zero_gen).is_err());

        let bad_issuer = r#"
[server]
domain = "cd.example.com"
[oidc]
issuer = "ftp://nixbot.example.com"
audience = "aud"
"#;
        assert!(Config::from_toml_str(bad_issuer).is_err());

        let empty_aud = r#"
[server]
domain = "cd.example.com"
[oidc]
issuer = "https://nixbot.example.com"
audience = "   "
"#;
        assert!(Config::from_toml_str(empty_aud).is_err());

        let bad_jwks = r#"
[server]
domain = "cd.example.com"
[oidc]
issuer = "https://nixbot.example.com"
audience = "aud"
jwks_url = "   "
"#;
        assert!(Config::from_toml_str(bad_jwks).is_err());

        let bad_repo = r#"
[server]
domain = "cd.example.com"
[oidc]
issuer = "https://nixbot.example.com"
audience = "aud"
[projects.hello-app]
repository = "owner/repo"
"#;
        assert!(Config::from_toml_str(bad_repo).is_err());

        for bad_domain in ["Apps.Example.Com", "CD.example.com", "api.Example.com", ""] {
            let toml_str = format!(
                r#"
[server]
domain = "{bad_domain}"
[oidc]
issuer = "https://nixbot.example.com"
audience = "aud"
"#
            );
            assert!(
                Config::from_toml_str(&toml_str).is_err(),
                "expected domain '{bad_domain}' to be rejected"
            );
        }
    }
}
