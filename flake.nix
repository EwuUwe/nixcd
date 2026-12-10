{
  description = "nixcd — minimal, stateless, secretless Nix-native CD platform";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixbot = {
      url = "github:Mic92/nixbot";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      nixbot,
    }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs supportedSystems (
          system:
          f {
            inherit system;
            pkgs = nixpkgs.legacyPackages.${system};
          }
        );
      mkNixcd =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "nixcd";
          version = "0.1.0";

          src = nixpkgs.lib.fileset.toSource {
            root = ./orchestrator;
            fileset = nixpkgs.lib.fileset.unions [
              ./orchestrator/Cargo.toml
              ./orchestrator/Cargo.lock
              ./orchestrator/src
            ];
          };

          cargoLock.lockFile = ./orchestrator/Cargo.lock;

          meta = {
            description = "Stateless Nix-native continuous deployment orchestrator";
            mainProgram = "nixcd";
            license = nixpkgs.lib.licenses.mit;
            platforms = supportedSystems;
          };
        };
    in
    {
      packages = forAllSystems (
        { pkgs, ... }:
        let
          nixcd = mkNixcd pkgs;
        in
        {
          inherit nixcd;
          default = nixcd;
        }
      );

      nixosModules = {
        container = ./nixosModules/container.nix;
        orchestrator =
          { pkgs, lib, ... }:
          {
            key = "nixcd-orchestrator-flake-wrapper";
            imports = [ ./nixosModules/orchestrator.nix ];
            services.nixcd.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.nixcd;
          };
        default = self.nixosModules.orchestrator;
      };

      lib = import ./lib { inherit nixbot; };

      devShells = forAllSystems (
        { pkgs, ... }:
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.rustc
              pkgs.cargo
              pkgs.clippy
              pkgs.rustfmt
              pkgs.caddy
              pkgs.nixfmt
            ];
          };
        }
      );

      checks = forAllSystems (
        { pkgs, system }:
        {
          cargo-test = self.packages.${system}.nixcd;
          cargo-clippy = self.packages.${system}.nixcd.overrideAttrs (old: {
            pname = "${old.pname}-clippy";
            nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.clippy ];
            dontBuild = true;
            dontCargoBuild = true;
            dontCargoInstall = true;
            doCheck = true;
            checkPhase = ''
              runHook preCheck
              cargo clippy --offline --all-targets -- -D warnings
              runHook postCheck
            '';
            installPhase = ''
              touch $out
            '';
          });
          module-assertions =
            let
              evalFailed =
                nixcdOverrides:
                let
                  baseCfg = {
                    enable = true;
                    domain = "apps.example.com";
                    server = {
                      domain = "cd.example.com";
                      listenAddress = "127.0.0.1:8080";
                    };
                    oidc = {
                      issuer = "https://nixbot.example.com";
                      audience = "https://cd.example.com";
                    };
                  };
                  eval = nixpkgs.lib.nixosSystem {
                    inherit system;
                    modules = [
                      self.nixosModules.orchestrator
                      {
                        system.stateVersion = "25.11";
                        fileSystems."/" = {
                          device = "nodev";
                          fsType = "tmpfs";
                        };
                        boot.loader.grub.enable = false;
                        services.nixcd = nixpkgs.lib.recursiveUpdate baseCfg nixcdOverrides;
                      }
                    ];
                  };
                in
                map (a: a.message) (builtins.filter (a: !a.assertion) eval.config.assertions);
            in
            assert (evalFailed { }) == [ ];
            assert
              (evalFailed {
                server.listenAddress = "[::1]:8080";
                containers.subnet = "10.233.0.0/30";
              }) == [ ];
            assert (evalFailed { domain = "Apps.Example.Com"; }) != [ ];
            assert (evalFailed { server.domain = "CD.Example.Com"; }) != [ ];
            assert (evalFailed { containers.subnet = "999.999.999.999/24"; }) != [ ];
            assert (evalFailed { containers.subnet = "10.0.0.0/31"; }) != [ ];
            assert (evalFailed { server.listenAddress = "not-an-ip"; }) != [ ];
            assert (evalFailed { server.listenAddress = "127.0.0.1:99999"; }) != [ ];
            assert (evalFailed { server.listenAddress = "127.0.0.1:0"; }) != [ ];
            assert (evalFailed { server.listenAddress = "[::1]:99999"; }) != [ ];
            pkgs.runCommand "nixcd-module-assertions" { } ''
              echo "module-assertions passed" > "$out"
            '';
          lib-checks =
            let
              hci = self.lib.mkHerculesCI {
                inherit nixpkgs system;
                systemDerivation = "/nix/store/00000000000000000000000000000000-sys";
                orchestratorUrl = "https://cd.example.com";
              };
              resNull = hci {
                primaryRepo = {
                  branch = null;
                };
              };
              resMissing = hci { primaryRepo = { }; };
              resEmpty = hci {
                primaryRepo = {
                  branch = "";
                };
              };
              resMain = hci {
                primaryRepo = {
                  branch = "main";
                };
              };
            in
            assert resNull == { };
            assert resMissing == { };
            assert resEmpty == { };
            assert builtins.hasAttr "deploy" resMain.onPush.default.outputs.effects;
            pkgs.runCommand "nixcd-lib-checks" { } ''
              echo "lib-checks passed" > "$out"
            '';
          vm-test = import ./tests/vm-test.nix {
            inherit pkgs nixpkgs system;
            nixcdPackage = self.packages.${system}.nixcd;
            containerModule = self.nixosModules.container;
            orchestratorModule = self.nixosModules.orchestrator;
            nixcdLib = self.lib;
          };
        }
      );
    };
}
