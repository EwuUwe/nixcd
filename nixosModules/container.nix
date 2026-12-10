{ config, lib, ... }:
let
  cfg = config.nixcd;
in
{
  key = "nixcd-container-module";

  options.nixcd.port = lib.mkOption {
    type = lib.types.port;
    description = "Local TCP port inside the container to proxy HTTP traffic to.";
  };

  config = {
    boot.isNspawnContainer = true;
    networking.useDHCP = lib.mkDefault false;
    networking.useHostResolvConf = lib.mkOverride 900 false;
    services.resolved.enable = lib.mkDefault true;
    documentation.enable = lib.mkDefault false;

    systemd.sockets.nixcd-http = {
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/nixcd-sockets/http.sock";
        SocketMode = "0666";
        DirectoryMode = "0755";
        RemoveOnStop = true;
      };
    };

    systemd.services.nixcd-http = {
      requires = [ "nixcd-http.socket" ];
      after = [
        "nixcd-http.socket"
        "network.target"
      ];
      serviceConfig = {
        Type = "notify";
        ExecStart = "${config.systemd.package}/lib/systemd/systemd-socket-proxyd 127.0.0.1:${toString cfg.port}";
      };
    };
  };
}
