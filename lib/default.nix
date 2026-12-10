{ nixbot, nixpkgs }:
let
  effectLib = import ./effect.nix { inherit nixbot; };
  sanitizeBranch = import ./naming.nix nixpkgs.lib;

  mkLib =
    {
      nixpkgs,
      system ? "x86_64-linux",
      pkgs ? nixpkgs.legacyPackages.${system},
    }:
    let
      inherit (nixpkgs) lib;

      mkContainer =
        {
          modules,
          specialArgs ? { },
        }:
        lib.nixosSystem {
          inherit system specialArgs;
          modules = [ ../nixosModules/container.nix ] ++ modules;
        };

      mkDeployEffect =
        args:
        effectLib.mkDeployEffect (
          {
            inherit pkgs;
          }
          // args
        );

      # `systemDerivation` may be either a NixOS toplevel derivation or a
      # `branch -> toplevel` function (in which case the branch-specific
      # toplevel is also exposed as `onPush.default.outputs.nixcd`).
      mkHerculesCI =
        {
          systemDerivation,
          orchestratorUrl,
          audience ? orchestratorUrl,
        }:
        { primaryRepo, ... }:
        if (primaryRepo.branch or null) == null || primaryRepo.branch == "" then
          { }
        else
          let
            isBranchFn = builtins.isFunction systemDerivation;
            toplevel = if isBranchFn then systemDerivation primaryRepo.branch else systemDerivation;
          in
          {
            onPush.default.outputs =
              lib.optionalAttrs isBranchFn {
                nixcd = toplevel;
              }
              // {
                effects.deploy = mkDeployEffect {
                  inherit orchestratorUrl audience;
                  system = toplevel;
                  branch = primaryRepo.branch;
                };
              };
          };

      mkOutputs =
        {
          orchestratorUrl,
          audience ? orchestratorUrl,
          modules,
          specialArgs ? { },
        }:
        let
          nixosCfg = mkContainer { inherit modules specialArgs; };
          toplevel = nixosCfg.config.system.build.toplevel;
        in
        {
          nixosConfigurations.nixcd = nixosCfg;
          checks.${system}.nixcd = toplevel;
          herculesCI = mkHerculesCI {
            inherit orchestratorUrl audience;
            systemDerivation = toplevel;
          };
        };
    in
    {
      inherit
        sanitizeBranch
        mkContainer
        mkDeployEffect
        mkHerculesCI
        mkOutputs
        ;
    };
in
{
  inherit mkLib sanitizeBranch;
  inherit (effectLib) mkDeployEffect;

  mkContainer =
    {
      nixpkgs,
      system ? "x86_64-linux",
      modules,
      specialArgs ? { },
    }:
    (mkLib { inherit nixpkgs system; }).mkContainer { inherit modules specialArgs; };

  mkHerculesCI =
    {
      nixpkgs,
      system ? "x86_64-linux",
      systemDerivation,
      orchestratorUrl,
      audience ? orchestratorUrl,
    }:
    (mkLib { inherit nixpkgs system; }).mkHerculesCI {
      inherit systemDerivation orchestratorUrl audience;
    };

  mkOutputs =
    {
      nixpkgs,
      system ? "x86_64-linux",
      orchestratorUrl,
      audience ? orchestratorUrl,
      modules,
      specialArgs ? { },
    }:
    (mkLib { inherit nixpkgs system; }).mkOutputs {
      inherit
        orchestratorUrl
        audience
        modules
        specialArgs
        ;
    };
}
