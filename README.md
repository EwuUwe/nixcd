# nixcd

A minimal, stateless, secretless, Nix-native Continuous Deployment platform built for [`nixbot`](https://github.com/Mic92/nixbot) and Caddy.

Each branch push builds a self-contained NixOS `systemd-nspawn` container toplevel (`checks.<system>.nixcd`), authenticates via `nixbot` OIDC Workload Identity (`nixbot-id-token`), and deploys or updates the container in place with zero Caddy configuration reloads.

---

## 1. Overview & Architecture

```
Git push (branch)
  │
  ▼
nixbot
  ├─ evaluates & builds checks.<system>.nixcd (NixOS system.build.toplevel)
  ├─ asynchronously uploads closure to binary cache
  └─ runs herculesCI.onPush.default.outputs.effects.deploy
       ├─ lock = "nixcd-${branch}"
       ├─ when.changed = { system = "${system}"; inherit branch; }
       └─ POST https://<server.domain>/api/v1/deployments
            Authorization: Bearer $(nixbot-id-token "<audience>")
            {"system_path": "/nix/store/..."}
  │
  ▼
Caddy (static reverse proxy, never reloaded on deploy)
  ├─ <server.domain> ──────────────────────▶ nixcd-orchestrator (127.0.0.1:8080)
  ├─ <dns_label>.<project>.<domain> ───────▶ unix//var/lib/nixcd/sockets/<project>/<dns_label>/http.sock
  ├─ <project>.<domain> (defaultBranch) ───▶ unix//var/lib/nixcd/sockets/<project>/<default_label>/http.sock
  │                                           (<default_label>.<project>.<domain> ──▶ 308 redirect to apex)
                                              (502 / missing socket ──▶ HTTP 404)
  │
  ▼
nixcd orchestrator (Rust daemon)
  1. Verifies RS256 OIDC JWT against JWKS (600s cache + auto-refresh on unknown kid)
  2. Derives forge, repository, branch (refs/heads/*), and commit_rev (sha) from signed claims
  3. Checks /etc/nixos-containers/<id>.conf before mutating profiles (409 on label collision)
  4. Retries `nix-store --realise` with exponential backoff (accommodating async cache upload)
  5. Installs toplevel into /nix/var/nix/profiles/per-container/<id>/system (+ generation pruning)
  6. Allocates/preserves a /30 IPv4 pair, writes /etc/nixos-containers/<id>.conf
     (PRIVATE_USERS=pick, --private-users-ownership=auto, :rootidmap socket bind mount)
  7. Runs `systemctl start` or `systemctl reload` on container@<id>.service
  │
  ▼
systemd-nspawn container (nc-<8hex>)
  ├─ /run/nixcd-sockets/http.sock (0666, systemd.sockets.nixcd-http)
  └─ systemd-socket-proxyd ──▶ 127.0.0.1:<nixcd.port> (your app)
```

Key properties:

- **Secretless CI authentication:** No static deploy tokens on the server or in `nixbot`. `nixcd` verifies short-lived RS256 OIDC JWTs against `<oidc.jwksUrl>` (auto-refreshing on unknown `kid` with a 30s cooldown to survive `nixbot`'s key rotation) and extracts `forge`, `repository`, `branch`, and `sha` directly from the signed claims.
- **Zero-reload Caddy routing:** `services.nixcd` generates one fixed Caddy virtual host per project matching `*.<project>.<domain>` (and `<project>.<domain>` when `defaultBranchAlias = true`) to `/var/lib/nixcd/sockets/<project>/<dns_label>/http.sock`. Deploying or tearing down branches never edits or reloads Caddy.
- **Native NixOS container profiles & in-place updates:** Each container uses `/nix/var/nix/profiles/per-container/<id>/system`, giving atomic generations, GC roots, `systemctl reload container@<id>` in-place switching, and `nixcd-autostart.service` on host reboot.
- **User-namespaced isolation:** Containers run with `PRIVATE_USERS=pick` and `--private-users-ownership=auto`, bind-mounting `/var/lib/nixcd/sockets/<project>/<dns_label>` to `/run/nixcd-sockets:rootidmap`.

---

## 2. Server Setup (NixOS)

Add `nixcd` to your server flake inputs and import `nixcd.nixosModules.default` (an alias for `nixcd.nixosModules.orchestrator`).

### Wildcard TLS with Caddy DNS-01

Because each project serves arbitrary branch subdomains (`*.<project>.<domain>`), HTTPS requires an ACME DNS-01 challenge. Stock `pkgs.caddy` does not bundle external DNS provider plugins, so you must:

1. Build Caddy with your DNS plugin via `pkgs.caddy.withPlugins` (pinning an explicit `@<version>` tag and `hash`).
2. Provide provider API credentials through `services.caddy.environmentFile` (never embed secrets directly in the Nix store).
3. Pass the Caddy `tls` directive through `services.nixcd.caddy.tlsExtraConfig` referencing `{$ENV_VAR}`.

```nix
# flake.nix (on your NixOS deployment server)
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixcd = {
      url = "github:<owner>/nixcd";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, nixcd, ... }: {
    nixosConfigurations.cd-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        nixcd.nixosModules.default
        ({ pkgs, ... }: {
          networking.firewall.allowedTCPPorts = [ 80 443 ];

          # 1. Enable Caddy with your DNS-01 provider plugin (example: cloudflare).
          services.caddy.package = pkgs.caddy.withPlugins {
            plugins = [ "github.com/caddy-dns/cloudflare@v0.2.1" ];
            hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; # replace with real hash
          };

          # 2. Supply provider credentials outside the Nix store, e.g.:
          #    CLOUDFLARE_API_TOKEN=...
          services.caddy.environmentFile = "/run/secrets/caddy.env";

          # 3. Configure nixcd.
          services.nixcd = {
            enable = true;
            domain = "apps.example.com";

            server = {
              domain = "cd.example.com";
              listenAddress = "127.0.0.1:8080";
              realiseTimeoutSeconds = 600;
            };

            oidc = {
              issuer = "https://nixbot.example.com";
              audience = "https://cd.example.com";
              # jwksUrl defaults to "<issuer>/.well-known/jwks.json" when null.
            };

            caddy = {
              enable = true;
              scheme = "https";
              tlsExtraConfig = "dns cloudflare {$CLOUDFLARE_API_TOKEN}";
            };

            binaryCaches = {
              substituters = [ "https://cache.example.com" ];
              trustedPublicKeys = [ "cache.example.com-1:..." ];
            };

            projects.hello-app = {
              repository = "github:owner/hello-app";
              defaultBranch = "main";
              defaultBranchAlias = true;
            };
          };
        })
      ];
    };
  };
}
```

### Local / HTTP-Only Testing Mode

For local testing or deployments behind an external TLS terminator, set:

```nix
services.nixcd.caddy = {
  enable = true;
  scheme = "http";
};
```

In `"http"` mode, Caddy prefixes site addresses with `http://` (disabling Automatic HTTPS), adds an `"http://"` fallback returning `404` for unknown hosts, ignores `tlsExtraConfig` (emitting a Nix evaluation warning if non-empty), and `nixcd` returns `http://...` URLs in API responses.

---

## 3. DNS Setup

Create `A` / `AAAA` records pointing to your `nixcd` host IP:

| Record | Purpose | Example |
|---|---|---|
| `<server.domain>` | Orchestrator HTTP API (`POST /api/v1/deployments`) | `cd.example.com` |
| `*.<project>.<domain>` | Per-branch container deployments | `*.hello-app.apps.example.com` |
| `<project>.<domain>` | Apex alias for `defaultBranch` (required when `defaultBranchAlias = true`) | `hello-app.apps.example.com` |

Note that `services.nixcd.server.domain` must not collide with `<project>.<domain>` when `defaultBranchAlias = true` (enforced by a NixOS assertion).

### Branch Label Sanitization

Branch names from `refs/heads/<branch>` are deterministically sanitized into valid RFC 1123 DNS labels (`<= 63` characters):

1. Lowercase ASCII characters.
2. Replace any non-`[a-z0-9-]` character (such as `/`, `_`, `.`) with `-`, collapsing consecutive `-` into a single `-`.
3. Trim leading and trailing `-` (branches containing ASCII control characters or sanitizing to an empty string are rejected with `400`).
4. If the resulting label exceeds `63` characters, take the first `56` characters (trimming any trailing `-`) and append `"-"` plus the first `6` hex characters of `sha256(raw_branch)`.

Examples:
- `main` -> `main` (`https://main.hello-app.apps.example.com` and `https://hello-app.apps.example.com`)
- `Feat/Demo_Branch.v1` -> `feat-demo-branch-v1` (`https://feat-demo-branch-v1.hello-app.apps.example.com`)

---

## 4. Project Onboarding

See [`examples/hello-app/`](examples/hello-app/) for a complete stateful Python HTTP application:

- [`examples/hello-app/flake.nix`](examples/hello-app/flake.nix) — NixOS container with `nixcd.port = 8080`, `system.stateVersion = "25.11"`, a dedicated `hello-app` system user/group, and a `ThreadingHTTPServer` persisting a request counter in `/var/lib/hello-app/counter`.
- [`examples/hello-app/nixbot.toml`](examples/hello-app/nixbot.toml) — Enables builds and effects for all pushed branches.
- [`examples/hello-app/flake.lock`](examples/hello-app/flake.lock) — Offline lockfile pointing to `path:../..` inside this repository.

> **Standalone repositories:** When copying `examples/hello-app/` into its own repository, replace `nixcd.url = "path:../.."` with `nixcd.url = "github:<owner>/nixcd"` and re-run `nix flake lock`.

### Minimal Project `flake.nix`

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixcd = {
      url = "github:<owner>/nixcd";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, nixcd, ... }:
    nixcd.lib.mkOutputs {
      inherit nixpkgs;
      system = "x86_64-linux"; # optional, defaults to "x86_64-linux"
      orchestratorUrl = "https://cd.example.com";
      modules = [
        ({ pkgs, ... }: {
          nixcd.port = 8080;
          system.stateVersion = "25.11";
          # Define your application systemd service listening on 127.0.0.1:8080
        })
      ];
    };
}
```

### `nixbot.toml`

Add `nixbot.toml` to the repository's **default branch** (`nixbot` reads `build_branches` and `effects_branches` from the default branch so pull requests cannot grant themselves builds or effects):

```toml
build_branches = ["*"]
effects_branches = ["*"]
```

Pull requests still cannot deploy: `nixcd` rejects any OIDC token whose `event` is not `"push"` or whose `ref` does not start with `"refs/heads/"` with `403 Forbidden`.

### Register the Project on the Server

Add the repository under `services.nixcd.projects.<name>` using `<forge>:<owner/repo>` matching the OIDC JWT `forge` and `repository` claims (for example `github:owner/hello-app`, `forgejo:alice/my-app`, etc.):

```nix
services.nixcd.projects.hello-app = {
  repository = "github:owner/hello-app";
  defaultBranch = "main";
  defaultBranchAlias = true;
};
```

### Client Nix Library (`nixcd.lib`)

- **`nixcd.lib.mkLib { nixpkgs, system ? "x86_64-linux", pkgs ? nixpkgs.legacyPackages.${system} }`**
  Binds `nixpkgs`/`system`/`pkgs` once and returns `{ sanitizeBranch, mkContainer, mkDeployEffect, mkHerculesCI, mkOutputs }` so downstream flakes don't pass `nixpkgs`/`pkgs`/`system` repeatedly.
- **`nixcd.lib.sanitizeBranch branch`**
  Sanitizes a branch name into the same RFC 1123 DNS label computed by the orchestrator.
- **`nixcd.lib.mkOutputs { nixpkgs, system ? "x86_64-linux", orchestratorUrl, audience ? orchestratorUrl, modules, specialArgs ? {} }`**
  Produces:
  - `nixosConfigurations.nixcd` — container `nixosSystem`
  - `checks.${system}.nixcd` — `system.build.toplevel` built by `nixbot`
  - `herculesCI` — `{ primaryRepo, ... }:` returning `{}` for tag pushes (`primaryRepo.branch or null == null`) and `{ onPush.default.outputs.effects.deploy = ...; }` for branches
- **`nixcd.lib.mkContainer { nixpkgs, system ? "x86_64-linux", modules, specialArgs ? {} }`**
  Prepends `nixcd.nixosModules.container` to `modules` and calls `nixpkgs.lib.nixosSystem`.
- **`nixcd.lib.mkHerculesCI { nixpkgs, system ? "x86_64-linux", systemDerivation, orchestratorUrl, audience ? orchestratorUrl }`**
  Wraps `mkDeployEffect` for `onPush.default.outputs.effects.deploy`, returning `{}` when `primaryRepo.branch or null == null`. `systemDerivation` may be either a derivation or a `branch: derivation` function (which also exports `onPush.default.outputs.nixcd`).
- **`nixcd.lib.mkDeployEffect { pkgs, system, orchestratorUrl, branch, audience ? orchestratorUrl, name ? "nixcd-deploy" }`**
  Creates a `nixbot` effect with `lock = "nixcd-${branch}"`, `when.changed = { system = "${system}"; inherit branch; }`, `idTokenAudiences = [ audience ]`, fetching a token via `nixbot-id-token` and POSTing `{"system_path": "${system}"}` to `${lib.removeSuffix "/" orchestratorUrl}/api/v1/deployments`.

---

## 5. Configuration Reference

### Host Module (`services.nixcd.*`)

| Option | Type | Default | Description |
|---|---|---|---|
| `services.nixcd.enable` | `bool` | `false` | Enable the `nixcd` orchestrator, containers, tmpfiles, autostart, and optional Caddy vhosts. |
| `services.nixcd.package` | `package` | `pkgs.nixcd` (flake module sets flake package via `mkDefault`) | The `nixcd` package to run. |
| `services.nixcd.domain` | `str` | *(required)* | Base domain for deployed project applications (`*.<project>.<domain>`). |
| `services.nixcd.server.listenAddress` | `str` | `"127.0.0.1:8080"` | Socket address (`IP:PORT`) the orchestrator HTTP API listens on. |
| `services.nixcd.server.domain` | `str` | *(required)* | Domain name for the orchestrator API Caddy virtual host. |
| `services.nixcd.server.realiseTimeoutSeconds` | `ints.positive` | `600` | Maximum seconds to retry `nix-store --realise` for async cache uploads. |
| `services.nixcd.oidc.issuer` | `str` | *(required)* | Expected OIDC `iss` URL (must start with `http://` or `https://`). |
| `services.nixcd.oidc.audience` | `str` | *(required)* | Expected OIDC `aud` claim (must be non-empty). |
| `services.nixcd.oidc.jwksUrl` | `nullOr str` | `null` | Optional explicit JWKS URL; defaults to `<issuer trimmed>/.well-known/jwks.json`. |
| `services.nixcd.projects` | `attrsOf submodule` | `{ }` | Map of DNS-safe project name (`^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$`) to project config. |
| `services.nixcd.projects.<name>.repository` | `str` | *(required)* | Authorized repository in `<forge>:<owner/repo>` format (unique across projects). |
| `services.nixcd.projects.<name>.defaultBranch` | `str` | `"main"` | Default branch eligible for apex domain aliasing. |
| `services.nixcd.projects.<name>.defaultBranchAlias` | `bool` | `true` | Serve the default branch at `<project>.<domain>` in addition to `<label>.<project>.<domain>`. |
| `services.nixcd.containers.subnet` | `str` | `"10.233.0.0/16"` | IPv4 CIDR (prefix length `<= 30`) from which `/30` container point-to-point pairs are allocated. |
| `services.nixcd.containers.enableNat` | `bool` | `true` | Enable `networking.nat` masquerading for container `ve-+` interfaces. |
| `services.nixcd.containers.externalInterface` | `nullOr str` | `null` | Optional external interface passed to `networking.nat.externalInterface`. |
| `services.nixcd.profiles.maxGenerations` | `nullOr ints.positive` | `5` | Max Nix profile generations retained per container (`null` disables pruning). |
| `services.nixcd.binaryCaches.substituters` | `listOf str` | `[ ]` | Appended to `nix.settings.substituters` when non-empty. |
| `services.nixcd.binaryCaches.trustedPublicKeys` | `listOf str` | `[ ]` | Appended to `nix.settings.trusted-public-keys` when non-empty. |
| `services.nixcd.caddy.enable` | `bool` | `true` | Configure `services.caddy` static virtual hosts and `ReadWritePaths = [ "/var/lib/nixcd/sockets" ]`. |
| `services.nixcd.caddy.scheme` | `enum [ "https" "http" ]` | `"https"` | Scheme used for Caddy vhosts and returned deployment `urls`. |
| `services.nixcd.caddy.tlsExtraConfig` | `str` | `""` | Directives inserted inside Caddy's `tls { ... }` block when `caddy.scheme == "https"`. |

### Container Module (`nixcd.nixosModules.container`)

| Option | Type | Default | Description |
|---|---|---|---|
| `nixcd.port` | `port` | *(required)* | Local TCP port (`127.0.0.1:<port>`) inside the container to proxy HTTP traffic to. |

When imported (automatically via `nixcd.lib.mkContainer` / `nixcd.lib.mkOutputs`, deduplicated via `key = "nixcd-container-module"`), the container module also configures:

- `boot.isNspawnContainer = true` (preserves the `/run/nixcd-sockets` nspawn bind mount)
- `networking.useDHCP = lib.mkDefault false`, `networking.useHostResolvConf = lib.mkOverride 900 false`, `services.resolved.enable = lib.mkDefault true`, `documentation.enable = lib.mkDefault false`
- `systemd.sockets.nixcd-http` listening on `/run/nixcd-sockets/http.sock` (`SocketMode = "0666"`, `DirectoryMode = "0755"`, `RemoveOnStop = true`)
- `systemd.services.nixcd-http` running `systemd-socket-proxyd 127.0.0.1:${toString config.nixcd.port}`

### Orchestrator CLI & `/etc/nixcd/config.toml`

The Rust binary accepts `--config <PATH>` (`nixcd --help` and `nixcd --version` are also available) and uses `RUST_LOG` for log filtering (default `info`). On NixOS, `services.nixcd` generates `/etc/nixcd/config.toml` with:

```toml
[server]
listen_address = "127.0.0.1:8080"
domain = "apps.example.com"          # from services.nixcd.domain
scheme = "https"                     # from services.nixcd.caddy.scheme
realise_timeout_secs = 600           # from services.nixcd.server.realiseTimeoutSeconds
sockets_dir = "/var/lib/nixcd/sockets"
containers_conf_dir = "/etc/nixos-containers"
profiles_dir = "/nix/var/nix/profiles/per-container"

[oidc]
issuer = "https://nixbot.example.com"
audience = "https://cd.example.com"
# jwks_url = "https://nixbot.example.com/.well-known/jwks.json" # optional

[containers]
subnet = "10.233.0.0/16"

[profiles]
max_generations = 5                  # optional; omitted when null (unlimited)

[projects.hello-app]
repository = "github:owner/hello-app"
default_branch = "main"
default_branch_alias = true
```

---

## 6. HTTP API Reference (`POST /api/v1/deployments`)

### Request

- **Method & Path:** `POST /api/v1/deployments`
- **Headers:**
  - `Authorization: Bearer <jwt>`
  - `Content-Type: application/json`
- **Body:**

```json
{
  "system_path": "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-nixos-system-..."
}
```

### Verified JWT Claims

The JWT must use header `alg = "RS256"` and a non-empty `kid`, verified against `<oidc.jwksUrl>` (with `5`s leeway on `exp`/`nbf`):

| Claim | Requirement |
|---|---|
| `iss` | Matches `oidc.issuer` (with or without trailing `/`) |
| `aud` | Matches `oidc.audience` |
| `exp`, `nbf` | Valid at request time (`5`s leeway) |
| `event` | Must equal `"push"` |
| `ref` | Must start with `"refs/heads/"` with non-empty branch name |
| `forge` | Non-empty forge name (e.g. `"github"`) |
| `repository` | Non-empty repository slug (e.g. `"owner/hello-app"`), `<forge>:<repository>` must match a configured project |
| `sha` | Non-empty commit revision |

### Response (`200 OK`)

```json
{
  "project": "hello-app",
  "branch": "main",
  "dns_label": "main",
  "commit_rev": "cafebabe1234",
  "container_id": "nc-a1b2c3d4",
  "generation": 1,
  "urls": [
    "https://hello-app.apps.example.com"
  ],
  "action": "created"
}
```

- `action` is one of `"created"`, `"updated_in_place"`, or `"restarted"`.
- `urls` contains `<project>.<domain>` when `branch == default_branch` and `default_branch_alias = true` (with `<default_label>.<project>.<domain>` redirecting `308` to the apex), or `<dns_label>.<project>.<domain>` otherwise.

### Error Responses

All errors return JSON `{"error": "<message>"}`:

| Status | Cause |
|---|---|
| `400 Bad Request` | Malformed JSON body, invalid `system_path` syntax (or `.drv` path), missing `<system_path>/init` or `<system_path>/bin/switch-to-configuration`, invalid branch name (control chars / empty sanitized label), or socket path exceeding Linux's 107-byte `AF_UNIX` `sun_path` limit. |
| `401 Unauthorized` | Missing/malformed `Authorization: Bearer` header, non-`RS256` or missing `kid`, invalid signature, expired/`nbf` token, wrong `iss`/`aud`, unknown `kid` after JWKS refresh, or missing `forge`/`repository`/`sha` claim. |
| `403 Forbidden` | Non-push event (e.g. `pull_request`), non-branch `ref` (e.g. `refs/tags/*`), or `<forge>:<repository>` not configured in `projects`. |
| `409 Conflict` | Existing `/etc/nixos-containers/<id>.conf` belongs to a different `NIXCD_PROJECT` or raw `NIXCD_BRANCH` (label collision), or lacks `NIXCD_*` ownership markers. |
| `500 Internal Server Error` | JWKS fetch/parse failure, `nix-store --realise` failure/timeout, `nix-env` error, `/30` subnet IP exhaustion, `systemctl` error, or filesystem I/O failure. |

---

## 7. Operations: Inspection, Manual Rollback & Teardown

### Finding and Inspecting Containers

Container IDs are deterministic:

```
nc-<first 8 hex chars of sha256("<project>/<dns_label>")>
```

The total ID length is always 11 characters, fitting within Linux's `ve-<id>` network interface name limit.

Useful inspection commands on the host:

```bash
# List all NixOS containers
sudo nixos-container list

# Inspect container metadata and assigned IPs
cat /etc/nixos-containers/nc-*.conf

# Check orchestrator and container unit status / logs
systemctl status nixcd-orchestrator
systemctl status container@<container_id>
journalctl -u nixcd-orchestrator -u container@<container_id> -n 100
```

Each managed `.conf` file contains `PRIVATE_NETWORK=1`, `HOST_ADDRESS`, `LOCAL_ADDRESS`, `PRIVATE_USERS=pick`, `EXTRA_NSPAWN_FLAGS`, `NIXCD_PROJECT`, and `NIXCD_BRANCH`.

### Manual Rollback

Each container has its own NixOS profile at `/nix/var/nix/profiles/per-container/<container_id>/system`. You can list, roll back, or switch generations directly and apply the change in place:

```bash
# 1. List available generations
sudo nix-env -p /nix/var/nix/profiles/per-container/<container_id>/system --list-generations

# 2. Roll back to the previous generation (or use --switch-generation <N>)
sudo nix-env -p /nix/var/nix/profiles/per-container/<container_id>/system --rollback
# sudo nix-env -p /nix/var/nix/profiles/per-container/<container_id>/system --switch-generation <N>

# 3. Switch the running container in place (use `start` instead of `reload` if stopped)
sudo systemctl reload container@<container_id>.service
```

Note that a subsequent CI push to the same branch will create a new generation on top of the active profile.

### Container Teardown

When retiring a branch deployment permanently, destroy the container and remove its socket directory:

```bash
sudo nixos-container destroy <container_id>
sudo rm -rf /var/lib/nixcd/sockets/<project>/<dns_label>
```

- `nixos-container destroy <container_id>` stops the container and removes `/nix/var/nix/profiles/per-container/<id>`, `/nix/var/nix/gcroots/per-container/<id>`, `/var/lib/nixos-containers/<id>`, and `/etc/nixos-containers/<id>.conf` (which also stops `nixcd-autostart.service` from starting it on reboot and frees its `/30` IP pair).
- Removing `/var/lib/nixcd/sockets/<project>/<dns_label>` ensures no stale socket directory remains and Caddy returns `404` for that hostname.

---

## 8. Troubleshooting & Caveats

- **`409 Conflict` (branch label collisions):** Different raw branches can sanitize to the same DNS label (for example `feature/foo` and `feature-foo` both become `feature-foo` and map to the same `nc-<8hex>` container ID). `nixcd` detects this in `/etc/nixos-containers/<id>.conf` before touching Nix profiles and rejects the second branch with `409`. Tear down the old container if you want to reuse the label for the new branch.
- **`403 Forbidden` on PRs or tags:** `nixcd` v1 intentionally only deploys branch pushes (`event == "push"` and `ref` starting with `"refs/heads/"`). Also check that `services.nixcd.projects.<name>.repository` matches `<forge>:<owner/repo>` from the token claims.
- **`401 Unauthorized`:** Check `services.nixcd.oidc.issuer`, `services.nixcd.oidc.audience`, and `orchestratorUrl`/`audience` passed to `nixcd.lib.mkOutputs`. Token `exp`/`nbf` validation uses a `5`s clock-skew leeway. If the JWKS endpoint itself is unreachable, `nixcd` returns `500`.
- **`500` on `nix-store --realise` timeout:** Verify `services.nixcd.binaryCaches.substituters` and `trustedPublicKeys`, or increase `services.nixcd.server.realiseTimeoutSeconds` (default `600`) if large closures take longer to upload.
- **`AF_UNIX` `sun_path` 107-byte limit:** Linux `sockaddr_un.sun_path` is limited to 107 bytes. Because Caddy connects to `/var/lib/nixcd/sockets/<project>/<dns_label>/http.sock` (33 fixed bytes with the default `sockets_dir`), `nixcd` rejects deployments whose resulting socket path exceeds 107 bytes with `400 Bad Request` before realising or mutating profiles (keep `len(project) + len(dns_label) <= 74` under `/var/lib/nixcd/sockets`).
- **`networking.nat` with `nftables`:** `services.nixcd.containers.enableNat` configures `networking.nat.internalInterfaces = [ "ve-+" ]` (which works with NixOS's default `iptables` NAT). Hosts enabling `networking.nftables.enable = true` may need explicit NAT/firewall rules compatible with nftables.
- **Git-tracked flake files:** Nix flakes only see files tracked or staged in Git. Remember to `git add` new files (including `flake.nix`, `flake.lock`, and `nixbot.toml` in `examples/hello-app/` or your own repo) before running `nix` commands.

---

## 9. Development

Enter the development shell (provides `rustc`, `cargo`, `clippy`, `rustfmt`, `caddy`, and `nixfmt`):

```bash
nix develop
```

Common commands:

```bash
# Build the orchestrator binary
nix build .#nixcd

# Run flake checks (cargo-test and cargo-clippy)
nix flake check

# Run Rust unit & API tests directly
(cd orchestrator && cargo test)

# Run Clippy with warnings denied
(cd orchestrator && cargo clippy --all-targets -- -D warnings)

# Check Nix formatting
nix run nixpkgs#nixfmt -- --check flake.nix lib/default.nix lib/effect.nix nixosModules/container.nix nixosModules/orchestrator.nix examples/hello-app/flake.nix
```
