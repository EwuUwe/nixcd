{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixcd;

  tomlFormat = pkgs.formats.toml { };

  sanitizeBranch = import ../lib/naming.nix lib;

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
      secrets = proj.secrets;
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

            secrets = lib.mkOption {
              type = lib.types.attrsOf lib.types.path;
              default = { };
              description = "Host secret files passed into the project's containers via systemd-nspawn --load-credential (available at /run/host/credentials/<name>).";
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
          # "http" # may be added in the future
        ];
        default = "https";
        description = "URL scheme used for returned deployment URLs and Caddy virtual host configuration.";
      };

      tlsExtraConfig = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "Extra directives placed inside Caddy's tls { ... } block.";
      };
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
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
              tlsBlock = lib.optionalString (
                lib.strings.trim cfg.caddy.tlsExtraConfig != ""
              ) "tls {\n${cfg.caddy.tlsExtraConfig}\n}";
              escapedDomain = lib.escapeRegex cfg.domain;
              projectVhosts = lib.mapAttrs' (
                projName: proj:
                let
                  escapedProj = lib.escapeRegex projName;
                  defaultLabel = sanitizeBranch proj.defaultBranch;
                in
                lib.nameValuePair "*.${projName}.${cfg.domain}" {
                  serverAliases = lib.optional proj.defaultBranchAlias "${projName}.${cfg.domain}";
                  extraConfig = ''
                    ${lib.optionalString proj.defaultBranchAlias ''
                      @defaultBranch host ${defaultLabel}.${projName}.${cfg.domain}
                      handle @defaultBranch {
                        redir https://${projName}.${cfg.domain}{uri} 308
                      }
                      @apex host ${projName}.${cfg.domain}
                      handle @apex {
                        reverse_proxy unix//var/lib/nixcd/sockets/${projName}/${defaultLabel}/http.sock
                      }
                    ''}
                    @branch vars_regexp b {host} ^([a-z0-9-]{1,63})\.${escapedProj}\.${escapedDomain}$
                    handle @branch {
                      reverse_proxy unix//var/lib/nixcd/sockets/${projName}/{re.b.1}/http.sock
                    }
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
              "${cfg.server.domain}" = {
                extraConfig = ''
                  reverse_proxy ${cfg.server.listenAddress}
                  ${tlsBlock}
                '';
              };
            };
        };

        systemd.services.caddy.serviceConfig.ReadWritePaths = [ "/var/lib/nixcd/sockets" ];
      })
    ]
  );
}
