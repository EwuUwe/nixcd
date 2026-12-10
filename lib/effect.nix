{ nixbot }:
{
  # `system` is the NixOS system.build.toplevel derivation to deploy.
  mkDeployEffect =
    {
      pkgs,
      system,
      orchestratorUrl,
      branch,
      audience ? orchestratorUrl,
      name ? "nixcd-deploy",
    }:
    let
      inherit (pkgs) lib;
      inherit (nixbot.lib.effects { inherit pkgs; }) mkEffect;
      endpoint = "${lib.removeSuffix "/" orchestratorUrl}/api/v1/deployments";
    in
    mkEffect {
      inherit name;
      lock = "nixcd-${branch}";
      when.changed = {
        system = "${system}";
        inherit branch;
      };
      idTokenAudiences = [ audience ];
      inputs = [ pkgs.curl ];
      effectScript = ''
        (
          set -euo pipefail
          TOKEN="$(nixbot-id-token ${lib.escapeShellArg audience})"
          BODY="$(${lib.getExe pkgs.jq} -n --arg system_path ${lib.escapeShellArg "${system}"} '{system_path: $system_path}')"
          curl --fail-with-body -sS -m 900 \
            -X POST \
            -H "Authorization: Bearer ''${TOKEN}" \
            -H "Content-Type: application/json" \
            -d "''${BODY}" \
            ${lib.escapeShellArg endpoint}
        )
      '';
    };
}
