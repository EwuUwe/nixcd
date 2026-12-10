{ nixbot }:
let
  effectLib = import ./effect.nix { inherit nixbot; };

  mkContainer =
    {
      nixpkgs,
      system ? "x86_64-linux",
      modules,
      specialArgs ? { },
    }:
    nixpkgs.lib.nixosSystem {
      inherit system specialArgs;
      modules = [ ../nixosModules/container.nix ] ++ modules;
    };

  mkHerculesCI =
    {
      nixpkgs,
      system ? "x86_64-linux",
      systemDerivation,
      orchestratorUrl,
      audience ? orchestratorUrl,
    }:
    { primaryRepo, ... }:
    if (primaryRepo.branch or null) == null || primaryRepo.branch == "" then
      { }
    else
      {
        onPush.default.outputs.effects.deploy = effectLib.mkDeployEffect {
          pkgs = nixpkgs.legacyPackages.${system};
          system = systemDerivation;
          inherit orchestratorUrl audience;
          branch = primaryRepo.branch;
        };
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
    let
      nixosCfg = mkContainer {
        inherit
          nixpkgs
          system
          modules
          specialArgs
          ;
      };
      toplevel = nixosCfg.config.system.build.toplevel;
    in
    {
      nixosConfigurations.nixcd = nixosCfg;
      checks.${system}.nixcd = toplevel;
      herculesCI = mkHerculesCI {
        inherit
          nixpkgs
          system
          orchestratorUrl
          audience
          ;
        systemDerivation = toplevel;
      };
    };
in
{
  inherit mkContainer mkHerculesCI mkOutputs;
  inherit (effectLib) mkDeployEffect;
}
