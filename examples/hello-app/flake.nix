{
  description = "Example stateful Python web application deployed with nixcd";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixcd = {
      # In a standalone repository, replace "path:../.." with "github:<owner>/nixcd".
      url = "path:../..";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    { nixpkgs, nixcd, ... }:
    let
      version = "0.1.0";
      port = 8080;
    in
    nixcd.lib.mkOutputs {
      inherit nixpkgs;
      # Defaults to "x86_64-linux"; set to "aarch64-linux" if targeting ARM64.
      system = "x86_64-linux";
      orchestratorUrl = "https://cd.example.com";
      modules = [
        (
          { pkgs, ... }:
          let
            serverScript = pkgs.writeText "hello-app.py" ''
              import json
              import os
              import threading
              from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
              from pathlib import Path

              STATE_FILE = Path(os.environ.get("STATE_FILE", "/var/lib/hello-app/counter"))
              VERSION = os.environ.get("APP_VERSION", "${version}")
              LOCK = threading.Lock()


              def next_counter() -> int:
                  with LOCK:
                      current = int(STATE_FILE.read_text().strip()) if STATE_FILE.exists() else 0
                      nxt = current + 1
                      STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
                      tmp = STATE_FILE.with_suffix(".tmp")
                      tmp.write_text(f"{nxt}\n")
                      tmp.replace(STATE_FILE)
                      return nxt


              class Handler(BaseHTTPRequestHandler):
                  def do_GET(self) -> None:
                      if self.path.split("?", 1)[0] == "/favicon.ico":
                          self.send_response(404)
                          self.end_headers()
                          return
                      payload = json.dumps({"version": VERSION, "counter": next_counter()}).encode()
                      self.send_response(200)
                      self.send_header("Content-Type", "application/json")
                      self.send_header("Content-Length", str(len(payload)))
                      self.end_headers()
                      self.wfile.write(payload)


              ThreadingHTTPServer(("127.0.0.1", ${toString port}), Handler).serve_forever()
            '';
          in
          {
            nixcd.port = port;
            system.stateVersion = "25.11";

            users.users.hello-app = {
              isSystemUser = true;
              group = "hello-app";
            };
            users.groups.hello-app = { };

            systemd.services.hello-app = {
              description = "Example hello-app HTTP server";
              wantedBy = [ "multi-user.target" ];
              after = [ "network.target" ];
              serviceConfig = {
                Type = "simple";
                User = "hello-app";
                Group = "hello-app";
                StateDirectory = "hello-app";
                StateDirectoryMode = "0750";
                Environment = [
                  "APP_VERSION=${version}"
                  "STATE_FILE=/var/lib/hello-app/counter"
                ];
                ExecStart = "${pkgs.python3}/bin/python3 ${serverScript}";
                Restart = "on-failure";
              };
            };
          }
        )
      ];
    };
}
