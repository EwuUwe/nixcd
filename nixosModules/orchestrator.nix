{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixcd;

  tomlFormat = pkgs.formats.toml { };

  sanitizeBranchLabel =
    branch:
    let
      lower = lib.toLower branch;
      parts = builtins.filter (x: builtins.isString x && x != "") (builtins.split "[^a-z0-9]+" lower);
      trimmed = lib.concatStringsSep "-" parts;
      hash = builtins.substring 0 6 (builtins.hashString "sha256" branch);
      prefix = lib.removeSuffix "-" (builtins.substring 0 56 trimmed);
    in
    if trimmed == "" then
      ""
    else if builtins.stringLength trimmed <= 63 then
      trimmed
    else
      "${prefix}-${hash}";

  hasWhitespace = s: builtins.match ".*[[:space:]].*" s != null;
  hasControlChars = s: builtins.match ".*[[:cntrl:]].*" s != null;
  isValidDomain =
    s:
    s != ""
    && s == lib.toLower s
    && !(hasWhitespace s)
    && !(lib.hasInfix "/" s)
    && !(lib.hasInfix "://" s);
  isHttpUrl = s: (lib.hasPrefix "http://" s || lib.hasPrefix "https://" s) && !(hasWhitespace s);
  isValidOctet = o: builtins.match "^(0|[1-9][0-9]{0,2})$" o != null && (lib.toInt o) <= 255;
  isValidIpv4 =
    s:
    let
      m = builtins.match "^([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3})$" s;
    in
    m != null && builtins.all isValidOctet m;
  isValidSubnet =
    s:
    let
      m = builtins.match "^([^/]+)/([0-9]{1,2})$" s;
    in
    if m == null then
      false
    else
      let
        ip = builtins.elemAt m 0;
        prefixStr = builtins.elemAt m 1;
        prefixValid = builtins.match "^(0|[1-9][0-9]?)$" prefixStr != null;
      in
      isValidIpv4 ip && prefixValid && (lib.toInt prefixStr) <= 30;
  isHexGroup = g: builtins.match "^[0-9a-fA-F]{1,4}$" g != null;
  isValidIpv6 =
    s:
    let
      parts = lib.splitString "::" s;
    in
    if builtins.length parts == 1 then
      let
        groups = lib.splitString ":" s;
      in
      (builtins.length groups == 8 && builtins.all isHexGroup groups)
      || (
        builtins.length groups == 7
        && builtins.all isHexGroup (lib.take 6 groups)
        && isValidIpv4 (builtins.elemAt groups 6)
      )
    else if builtins.length parts == 2 then
      let
        leftStr = builtins.elemAt parts 0;
        rightStr = builtins.elemAt parts 1;
        left = if leftStr == "" then [ ] else lib.splitString ":" leftStr;
        right = if rightStr == "" then [ ] else lib.splitString ":" rightStr;
        hasTrailingIpv4 = right != [ ] && lib.hasInfix "." (lib.last right);
      in
      if hasTrailingIpv4 then
        builtins.all isHexGroup left
        && builtins.all isHexGroup (lib.init right)
        && isValidIpv4 (lib.last right)
        && (builtins.length left + builtins.length (lib.init right) + 2) <= 7
      else
        builtins.all isHexGroup left
        && builtins.all isHexGroup right
        && (builtins.length left + builtins.length right) <= 7
    else
      false;
  isValidPort = p: builtins.match "^[1-9][0-9]{0,4}$" p != null && (lib.toInt p) <= 65535;
  isValidListenAddress =
    s:
    if lib.hasPrefix "[" s then
      let
        parts = lib.splitString "]:" (lib.removePrefix "[" s);
      in
      builtins.length parts == 2
      && isValidIpv6 (builtins.elemAt parts 0)
      && isValidPort (builtins.elemAt parts 1)
    else
      let
        v4 = builtins.match "^([^:]+):([0-9]+)$" s;
      in
      v4 != null && isValidIpv4 (builtins.elemAt v4 0) && isValidPort (builtins.elemAt v4 1);

  configFile = tomlFormat.generate "nixcd-config.toml" {
    server = {
      listen_address = cfg.server.listenAddress;
      domain = cfg.domain;
      scheme = cfg.caddy.scheme;
      realise_timeout_secs = cfg.server.realiseTimeoutSeconds;
      sockets_dir = "/var/lib/nixcd/sockets";
      containers_conf_dir = "/etc/nixos-containers";
      profiles_dir = "/nix/var/nix/profiles/per-container";
    };

    oidc = {
      issuer = cfg.oidc.issuer;
      audience = cfg.oidc.audience;
    }
    // lib.optionalAttrs (cfg.oidc.jwksUrl != null) {
      jwks_url = cfg.oidc.jwksUrl;
    };

    containers = {
      subnet = cfg.containers.subnet;
    };

    profiles = lib.optionalAttrs (cfg.profiles.maxGenerations != null) {
      max_generations = cfg.profiles.maxGenerations;
    };

    projects = lib.mapAttrs (_: proj: {
      repository = proj.repository;
      default_branch = proj.defaultBranch;
      default_branch_alias = proj.defaultBranchAlias;
    }) cfg.projects;
  };
in
{
  key = "nixcd-orchestrator-module";

  options.services.nixcd = {
    enable = lib.mkEnableOption "nixcd continuous deployment orchestrator";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.nixcd;
      defaultText = lib.literalExpression "pkgs.nixcd";
      description = "The nixcd orchestrator package to run.";
    };

    domain = lib.mkOption {
      type = lib.types.str;
      description = "Base domain for deployed project applications (*.<project>.<domain>).";
    };

    server = {
      listenAddress = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:8080";
        description = "Socket address (IP:PORT) on which the orchestrator HTTP API listens.";
      };

      domain = lib.mkOption {
        type = lib.types.str;
        description = "Domain name for the orchestrator API Caddy virtual host.";
      };

      realiseTimeoutSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 600;
        description = "Maximum seconds to retry nix-store --realise for async cache uploads.";
      };
    };

    oidc = {
      issuer = lib.mkOption {
        type = lib.types.str;
        description = "Expected OIDC issuer URL (iss claim and JWKS discovery base).";
      };

      audience = lib.mkOption {
        type = lib.types.str;
        description = "Expected OIDC audience (aud claim).";
      };

      jwksUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional explicit JWKS endpoint URL; defaults to <issuer>/.well-known/jwks.json.";
      };
    };

    projects = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            repository = lib.mkOption {
              type = lib.types.str;
              description = "Authorized forge repository in '<forge>:<owner/repo>' format.";
            };

            defaultBranch = lib.mkOption {
              type = lib.types.str;
              default = "main";
              description = "Default branch eligible for apex domain aliasing.";
            };

            defaultBranchAlias = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Whether the default branch is also served at <project>.<domain>.";
            };
          };
        }
      );
      default = { };
      description = "Authorized projects managed by nixcd, keyed by DNS-safe project name.";
    };

    containers = {
      subnet = lib.mkOption {
        type = lib.types.str;
        default = "10.233.0.0/16";
        description = "IPv4 CIDR subnet from which /30 container point-to-point pairs are allocated.";
      };

      enableNat = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether to enable host NAT masquerading for container ve-+ interfaces.";
      };

      externalInterface = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional external interface name passed to networking.nat.externalInterface.";
      };
    };

    profiles = {
      maxGenerations = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = 5;
        description = "Maximum Nix profile generations retained per container (null disables pruning).";
      };
    };

    binaryCaches = {
      substituters = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Additional Nix binary cache substituter URLs appended to nix.settings.substituters.";
      };

      trustedPublicKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Additional Nix public keys appended to nix.settings.trusted-public-keys.";
      };
    };

    caddy = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether to configure Caddy virtual hosts for the orchestrator API and deployed projects.";
      };

      scheme = lib.mkOption {
        type = lib.types.enum [
          "https"
          "http"
        ];
        default = "https";
        description = "URL scheme used for returned deployment URLs and Caddy virtual host configuration.";
      };

      tlsExtraConfig = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "Extra directives placed inside Caddy's tls { ... } block when caddy.scheme == \"https\".";
      };
    };
  };

  config = lib.mkIf cfg.enable (
    let
      repositories = map (p: p.repository) (lib.attrValues cfg.projects);
      projectNames = builtins.attrNames cfg.projects;
      projectAssertions = lib.flatten (
        lib.mapAttrsToList (name: proj: [
          {
            assertion = builtins.match "^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$" name != null;
            message = "services.nixcd.projects.${name}: project name must match ^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$";
          }
          {
            assertion = builtins.match "^[^[:space:]:]+:[^[:space:]]+/[^[:space:]]+$" proj.repository != null;
            message = "services.nixcd.projects.${name}.repository ('${proj.repository}') must be formatted as '<forge>:<owner/repo>' without whitespace.";
          }
          {
            assertion =
              proj.defaultBranch != ""
              && !(hasControlChars proj.defaultBranch)
              && sanitizeBranchLabel proj.defaultBranch != "";
            message = "services.nixcd.projects.${name}.defaultBranch ('${proj.defaultBranch}') must be non-empty, contain no control characters, and sanitize to a non-empty DNS label.";
          }
          {
            assertion =
              !(proj.defaultBranchAlias && lib.toLower cfg.server.domain == lib.toLower "${name}.${cfg.domain}");
            message = "services.nixcd.server.domain ('${cfg.server.domain}') collides with project apex alias '${name}.${cfg.domain}'.";
          }
        ]) cfg.projects
      );
    in
    lib.mkMerge [
      {
        assertions = [
          {
            assertion = isValidDomain cfg.domain;
            message = "services.nixcd.domain ('${cfg.domain}') must be a non-empty lowercase domain without whitespace, '/', or '://'.";
          }
          {
            assertion = isValidDomain cfg.server.domain;
            message = "services.nixcd.server.domain ('${cfg.server.domain}') must be a non-empty lowercase domain without whitespace, '/', or '://'.";
          }
          {
            assertion = isValidListenAddress cfg.server.listenAddress;
            message = "services.nixcd.server.listenAddress ('${cfg.server.listenAddress}') must be a valid <ipv4>:<port> or [<ipv6>]:<port> socket address with port 1..=65535.";
          }
          {
            assertion = isHttpUrl cfg.oidc.issuer;
            message = "services.nixcd.oidc.issuer ('${cfg.oidc.issuer}') must start with http:// or https:// and contain no whitespace.";
          }
          {
            assertion = lib.strings.trim cfg.oidc.audience != "";
            message = "services.nixcd.oidc.audience must not be empty.";
          }
          {
            assertion =
              cfg.oidc.jwksUrl == null
              || (
                let
                  trimmed = lib.strings.trim cfg.oidc.jwksUrl;
                in
                trimmed != "" && isHttpUrl trimmed
              );
            message = "services.nixcd.oidc.jwksUrl must be null or a valid http:// / https:// URL.";
          }
          {
            assertion = isValidSubnet cfg.containers.subnet;
            message = "services.nixcd.containers.subnet ('${cfg.containers.subnet}') must be a valid IPv4 CIDR with octets 0..=255 and prefix length 0..=30.";
          }
          {
            assertion = builtins.length repositories == builtins.length (lib.unique repositories);
            message = "services.nixcd.projects: repository values must be unique across all configured projects (${lib.concatStringsSep ", " projectNames}).";
          }
        ]
        ++ projectAssertions;

        warnings = lib.optional (
          cfg.caddy.enable && cfg.caddy.scheme == "http" && lib.strings.trim cfg.caddy.tlsExtraConfig != ""
        ) "services.nixcd.caddy.tlsExtraConfig is ignored when services.nixcd.caddy.scheme is \"http\".";

        boot.enableContainers = true;

        nix.settings = {
          substituters = lib.mkIf (cfg.binaryCaches.substituters != [ ]) cfg.binaryCaches.substituters;
          trusted-public-keys = lib.mkIf (
            cfg.binaryCaches.trustedPublicKeys != [ ]
          ) cfg.binaryCaches.trustedPublicKeys;
        };

        networking.nat = lib.mkIf cfg.containers.enableNat {
          enable = true;
          internalInterfaces = [ "ve-+" ];
          externalInterface = lib.mkIf (
            cfg.containers.externalInterface != null
          ) cfg.containers.externalInterface;
        };

        environment.etc."nixcd/config.toml".source = configFile;

        systemd.tmpfiles.rules = [
          "d /var/lib/nixcd 0755 root root -"
          "d /var/lib/nixcd/sockets 0750 root ${
            if cfg.caddy.enable then config.services.caddy.group else "root"
          } -"
        ];

        systemd.services.nixcd-autostart = {
          description = "Autostart nixcd-managed NixOS containers";
          wantedBy = [ "multi-user.target" ];
          after = [
            "network.target"
            "systemd-tmpfiles-setup.service"
            "nix-daemon.socket"
          ];
          path = [
            config.systemd.package
            pkgs.gnugrep
            pkgs.coreutils
          ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          script = ''
            shopt -s nullglob
            rc=0
            for conf in /etc/nixos-containers/*.conf; do
              if grep -q '^NIXCD_PROJECT=' "$conf"; then
                id="$(basename "$conf" .conf)"
                if ! systemctl start "container@$id.service"; then
                  echo "nixcd-autostart: failed to start container@$id.service" >&2
                  rc=1
                fi
              fi
            done
            exit "$rc"
          '';
        };

        systemd.services.nixcd-orchestrator = {
          description = "nixcd Continuous Deployment Orchestrator";
          wantedBy = [ "multi-user.target" ];
          after = [
            "network.target"
            "nix-daemon.socket"
            "systemd-tmpfiles-setup.service"
          ];
          restartTriggers = [ configFile ];
          path = [
            config.nix.package
            config.systemd.package
            pkgs.coreutils
          ];
          serviceConfig = {
            ExecStart = "${cfg.package}/bin/nixcd --config /etc/nixcd/config.toml";
            Restart = "on-failure";
            RestartSec = "5s";
          };
        };
      }
      (lib.mkIf cfg.caddy.enable {
        services.caddy = {
          enable = true;
          virtualHosts =
            let
              schemePrefix = if cfg.caddy.scheme == "http" then "http://" else "";
              tlsBlock = lib.optionalString (
                cfg.caddy.scheme == "https" && lib.strings.trim cfg.caddy.tlsExtraConfig != ""
              ) "tls {\n${cfg.caddy.tlsExtraConfig}\n}";
              proxyTarget =
                if lib.hasPrefix "0.0.0.0:" cfg.server.listenAddress then
                  "127.0.0.1:${lib.removePrefix "0.0.0.0:" cfg.server.listenAddress}"
                else if lib.hasPrefix "[::]:" cfg.server.listenAddress then
                  "[::1]:${lib.removePrefix "[::]:" cfg.server.listenAddress}"
                else
                  cfg.server.listenAddress;
              escapedDomain = lib.escapeRegex cfg.domain;
              projectVhosts = lib.mapAttrs' (
                projName: proj:
                let
                  escapedProj = lib.escapeRegex projName;
                  defaultLabel = sanitizeBranchLabel proj.defaultBranch;
                in
                lib.nameValuePair "${schemePrefix}*.${projName}.${cfg.domain}" {
                  serverAliases = lib.optional proj.defaultBranchAlias "${schemePrefix}${projName}.${cfg.domain}";
                  extraConfig = ''
                    @branch vars_regexp b {host} ^([a-z0-9-]{1,63})\.${escapedProj}\.${escapedDomain}$
                    handle @branch {
                      reverse_proxy unix//var/lib/nixcd/sockets/${projName}/{re.b.1}/http.sock
                    }
                    ${lib.optionalString proj.defaultBranchAlias ''
                      @apex host ${projName}.${cfg.domain}
                      handle @apex {
                        reverse_proxy unix//var/lib/nixcd/sockets/${projName}/${defaultLabel}/http.sock
                      }
                    ''}
                    handle {
                      respond "no deployment for {host}" 404
                    }
                    handle_errors 502 {
                      respond "no deployment for {host}" 404
                    }
                    ${tlsBlock}
                  '';
                }
              ) cfg.projects;
            in
            projectVhosts
            // {
              "${schemePrefix}${cfg.server.domain}" = {
                extraConfig = ''
                  reverse_proxy ${proxyTarget}
                  ${tlsBlock}
                '';
              };
            }
            // lib.optionalAttrs (cfg.caddy.scheme == "http") {
              "http://" = {
                extraConfig = ''
                  respond "no deployment for {host}" 404
                '';
              };
            };
        };

        systemd.services.caddy.serviceConfig.ReadWritePaths = [ "/var/lib/nixcd/sockets" ];
      })
    ]
  );
}
