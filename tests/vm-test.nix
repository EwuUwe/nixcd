{
  pkgs,
  nixcdPackage,
  containerModule,
  orchestratorModule,
  nixcdLib,
  nixpkgs,
  system ? pkgs.stdenv.hostPlatform.system,
}:
let
  mkTestApp =
    version:
    { pkgs, lib, ... }:
    let
      waitPortReady = pkgs.writeText "wait-hello-app-port.py" ''
        import socket
        import sys
        import time

        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", 8080), timeout=0.2):
                    sys.exit(0)
            except OSError:
                time.sleep(0.05)

        sys.stderr.write("Timed out waiting for hello-app on 127.0.0.1:8080\n")
        sys.exit(1)
      '';
    in
    {
      nixcd.port = 8080;
      nix.enable = false;
      system.stateVersion = lib.trivial.release;

      systemd.services.hello-app = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig = {
          Type = "simple";
          User = "root";
          StateDirectory = "hello-app";
          StateDirectoryMode = "0755";
          ExecStart = "${pkgs.python3}/bin/python3 ${./test-app.py} --port 8080 --version ${version} --state-file /var/lib/hello-app/counter";
          ExecStartPost = "${pkgs.python3}/bin/python3 ${waitPortReady}";
          Restart = "on-failure";
        };
      };
    };

  v1Toplevel =
    (nixcdLib.mkContainer {
      inherit nixpkgs system;
      modules = [ (mkTestApp "v1") ];
    }).config.system.build.toplevel;

  v2Toplevel =
    (nixpkgs.lib.nixosSystem {
      inherit system;
      modules = [
        containerModule
        (mkTestApp "v2")
      ];
    }).config.system.build.toplevel;

  nonToplevel = pkgs.writeText "not-a-toplevel" "not a nixos system toplevel";
  partialToplevel = pkgs.runCommand "partial-toplevel" { } ''
    mkdir -p "$out"
    touch "$out/init"
  '';
in
pkgs.testers.runNixOSTest {
  name = "nixcd-vm-test";

  nodes.machine =
    { lib, pkgs, ... }:
    {
      imports = [ orchestratorModule ];

      nix.enable = true;
      nix.settings.substituters = lib.mkForce [ ];

      environment.systemPackages = [ pkgs.curl ];
      environment.etc."test-secret.env" = {
        text = "SECRET_VALUE=hello-from-host\n";
        mode = "0400";
      };

      virtualisation.memorySize = 2048;
      virtualisation.diskSize = 4096;
      virtualisation.useBootLoader = true;
      virtualisation.useEFIBoot = pkgs.stdenv.hostPlatform.isAarch;
      virtualisation.fileSystems."/".autoResize = true;
      boot.loader.systemd-boot.enable = pkgs.stdenv.hostPlatform.isAarch;
      boot.loader.efi.canTouchEfiVariables = pkgs.stdenv.hostPlatform.isAarch;
      boot.loader.timeout = 0;
      boot.growPartition = true;
      virtualisation.additionalPaths = [
        v1Toplevel
        v2Toplevel
        nonToplevel
        partialToplevel
      ];

      networking.hosts."127.0.0.1" = [
        "api.nixcd.test"
        "demo-app.nixcd.test"
        "main.demo-app.nixcd.test"
        "feat-demo-branch.demo-app.nixcd.test"
        "nonexistent.demo-app.nixcd.test"
        "noalias-app.nixcd.test"
        "main.noalias-app.nixcd.test"
      ];

      systemd.services.mock-oidc = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig = {
          Type = "simple";
          StateDirectory = "mock-oidc";
          StateDirectoryMode = "0755";
          ExecStart = "${
            pkgs.python3.withPackages (ps: [ ps.cryptography ])
          }/bin/python3 ${./mock-oidc.py} --port 9999 --state-dir /var/lib/mock-oidc";
          Restart = "on-failure";
        };
      };

      services.nixcd = {
        enable = true;
        package = nixcdPackage;
        domain = "nixcd.test";
        server = {
          listenAddress = "127.0.0.1:8080";
          domain = "api.nixcd.test";
          realiseTimeoutSeconds = 5;
        };
        oidc = {
          issuer = "http://127.0.0.1:9999";
          audience = "http://api.nixcd.test";
          jwksUrl = null;
        };
        profiles.maxGenerations = 2;
        caddy = {
          enable = true;
          tlsExtraConfig = "issuer internal";
        };
        projects = {
          demo-app = {
            repository = "github:acme/demo-app";
            defaultBranch = "main";
            defaultBranchAlias = true;
            secrets."app.env" = "/etc/test-secret.env";
          };
          noalias-app = {
            repository = "github:acme/noalias-app";
            defaultBranch = "main";
            defaultBranchAlias = false;
          };
          long-project-name = {
            repository = "github:acme/long-project-name";
            defaultBranch = "main";
            defaultBranchAlias = false;
          };
        };
      };
    };

  testScript = ''
    import hashlib
    import json
    import re
    import shlex
    import time
    from typing import Any

    V1_TOPLEVEL = "${v1Toplevel}"
    V2_TOPLEVEL = "${v2Toplevel}"
    NON_TOPLEVEL = "${nonToplevel}"
    PARTIAL_TOPLEVEL = "${partialToplevel}"


    def http_req(
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: str | None = None,
        resolve_host: str | None = None,
    ) -> tuple[int, str]:
        parts = ["curl", "-ksS", "-X", method, "-w", "\\n%{http_code}"]
        if resolve_host is not None:
            parts.extend(["--resolve", f"{resolve_host}:443:127.0.0.1"])
        if headers:
            for key, val in headers.items():
                parts.extend(["-H", f"{key}: {val}"])
        if body is not None:
            parts.extend(["--data-raw", body])
        parts.append(url)
        out = machine.succeed(" ".join(shlex.quote(p) for p in parts))
        resp_body, code_str = out.rsplit("\n", 1)
        return int(code_str.strip()), resp_body


    def mint_token(**kwargs: Any) -> str:
        code, resp = http_req(
            "http://127.0.0.1:9999/_test/mint",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps(kwargs),
        )
        assert code == 200, f"mint failed: {code} {resp}"
        return str(json.loads(resp)["token"])


    def rotate_oidc(mode: str = "keep_old") -> dict[str, Any]:
        code, resp = http_req(
            "http://127.0.0.1:9999/_test/rotate",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"mode": mode}),
        )
        assert code == 200, f"rotate failed: {code} {resp}"
        return dict(json.loads(resp))


    def oidc_stats() -> dict[str, Any]:
        code, resp = http_req("http://127.0.0.1:9999/_test/stats")
        assert code == 200, f"stats failed: {code} {resp}"
        return dict(json.loads(resp))


    def deploy_raw(
        token: str | None,
        payload: str,
        url: str = "https://api.nixcd.test/api/v1/deployments",
        auth_header: str | None = None,
    ) -> tuple[int, str]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if auth_header is not None:
            headers["Authorization"] = auth_header
        elif token is not None:
            headers["Authorization"] = f"Bearer {token}"
        return http_req(url, method="POST", headers=headers, body=payload)


    def deploy(
        token: str,
        system_path: str,
        url: str = "https://api.nixcd.test/api/v1/deployments",
    ) -> tuple[int, dict[str, Any]]:
        code, resp = deploy_raw(
            token,
            json.dumps({"system_path": system_path}),
            url=url,
        )
        return code, dict(json.loads(resp))


    def expected_container_id(project: str, dns_label: str) -> str:
        digest = hashlib.sha256(f"{project}/{dns_label}".encode("utf-8")).hexdigest()[:8]
        return f"nc-{digest}"


    def read_conf_ips(cid: str) -> tuple[str, str]:
        conf = machine.succeed(f"cat /etc/nixos-containers/{shlex.quote(cid)}.conf")
        host_m = re.search(r"^HOST_ADDRESS=(.+)$", conf, re.MULTILINE)
        local_m = re.search(r"^LOCAL_ADDRESS=(.+)$", conf, re.MULTILINE)
        assert host_m and local_m, f"Missing IP addresses in {cid}.conf:\n{conf}"
        return host_m.group(1).strip(), local_m.group(1).strip()


    def systemd_show(unit: str, *properties: str) -> dict[str, str]:
        prop_args = " ".join(f"-p {shlex.quote(p)}" for p in properties)
        out = machine.succeed(f"systemctl show {shlex.quote(unit)} {prop_args}")
        props: dict[str, str] = {}
        for line in out.strip().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k] = v
        return props


    def systemd_snapshot(unit: str) -> dict[str, str]:
        return systemd_show(unit, "MainPID", "InvocationID", "NRestarts")


    def wait_oneshot_success(unit: str, timeout: float = 30.0) -> dict[str, str]:
        deadline = time.monotonic() + timeout
        props = systemd_show(unit, "ActiveState", "SubState", "Result")
        while props.get("ActiveState") == "activating" and time.monotonic() < deadline:
            time.sleep(0.25)
            props = systemd_show(unit, "ActiveState", "SubState", "Result")
        assert props.get("Result") == "success", (
            f"Expected {unit} Result=success, got {props}"
        )
        assert props.get("ActiveState") in ("active", "inactive"), (
            f"Expected {unit} ActiveState in ('active', 'inactive'), got {props}"
        )
        return props


    def app_get(host: str, resolve: bool = False) -> tuple[int, str]:
        return http_req(f"https://{host}/", resolve_host=host if resolve else None)


    def wait_app_get(
        host: str,
        resolve: bool = False,
        timeout: float = 5.0,
    ) -> tuple[int, str]:
        deadline = time.monotonic() + timeout
        code, body = app_get(host, resolve=resolve)
        while code in (404, 502) and time.monotonic() < deadline:
            time.sleep(0.2)
            code, body = app_get(host, resolve=resolve)
        return code, body


    def app_increment(host: str, resolve: bool = False) -> dict[str, Any]:
        code, resp = http_req(
            f"https://{host}/increment",
            method="POST",
            resolve_host=host if resolve else None,
        )
        assert code == 200, f"increment on {host} failed: {code} {resp}"
        return dict(json.loads(resp))


    def wait_boot_services() -> None:
        machine.wait_for_unit("multi-user.target")
        machine.wait_for_unit("mock-oidc.service")
        machine.wait_for_unit("nixcd-orchestrator.service")
        machine.wait_for_unit("caddy.service")
        machine.wait_for_open_port(9999)
        machine.wait_for_open_port(8080)
        machine.wait_for_open_port(443)


    machine.start()
    wait_boot_services()

    with subtest("Verify mock OIDC discovery & initial JWKS"):
        code, disc_raw = http_req("http://127.0.0.1:9999/.well-known/openid-configuration")
        assert code == 200
        disc = json.loads(disc_raw)
        assert disc["issuer"] == "http://127.0.0.1:9999"
        assert disc["jwks_uri"] == "http://127.0.0.1:9999/.well-known/jwks.json"
        assert "RS256" in disc["id_token_signing_alg_values_supported"]

        code, jwks_raw = http_req("http://127.0.0.1:9999/.well-known/jwks.json")
        assert code == 200
        jwks = json.loads(jwks_raw)
        assert len(jwks["keys"]) == 1
        assert jwks["keys"][0]["kid"] == "kid1"
        assert jwks["keys"][0]["alg"] == "RS256"
        assert jwks["keys"][0]["kty"] == "RSA"

    caddy_snap = systemd_snapshot("caddy.service")
    main_id = expected_container_id("demo-app", "main")
    feat_id = expected_container_id("demo-app", "feat-demo-branch")
    noalias_main_id = expected_container_id("noalias-app", "main")

    with subtest("T1.1: Deploy main v1 via Caddy API vhost"):
        sha_v1 = "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111"
        tok = mint_token(branch="main", sha=sha_v1)
        code, res = deploy(tok, V1_TOPLEVEL)
        assert code == 200, f"T1.1 expected 200, got {code}: {res}"
        assert res["project"] == "demo-app"
        assert res["branch"] == "main"
        assert res["dns_label"] == "main"
        assert res["commit_rev"] == sha_v1
        assert res["container_id"] == main_id
        assert res["generation"] == 1
        assert res["urls"] == ["https://demo-app.nixcd.test"]
        assert res["action"] == "created"

    with subtest("T1.2: Container active, .conf contract, and userns uid_map"):
        active = machine.succeed(f"systemctl is-active container@{shlex.quote(main_id)}.service").strip()
        assert active == "active"

        conf = machine.succeed(f"cat /etc/nixos-containers/{shlex.quote(main_id)}.conf")
        assert "PRIVATE_USERS=pick" in conf
        assert "PRIVATE_NETWORK=1" in conf
        assert "NIXCD_PROJECT=demo-app" in conf
        assert 'NIXCD_BRANCH="main"' in conf
        assert ":rootidmap" in conf
        secret_out = machine.succeed(
            f"nixos-container run {shlex.quote(main_id)} -- cat /run/host/credentials/app.env"
        ).strip()
        assert secret_out == "SECRET_VALUE=hello-from-host", f"Unexpected secret content: {secret_out!r}"

        leader_line = machine.succeed(f"machinectl show {shlex.quote(main_id)} -p Leader").strip()
        leader_pid = int(leader_line.split("=", 1)[1])
        assert leader_pid > 0
        uid_map = machine.succeed(f"cat /proc/{leader_pid}/uid_map").strip()
        root_mapped = False
        for line in uid_map.splitlines():
            cols = line.split()
            if len(cols) >= 3 and int(cols[0]) == 0:
                assert int(cols[1]) > 0, f"Expected non-zero host UID for container root: {uid_map}"
                assert int(cols[2]) > 0
                root_mapped = True
        assert root_mapped, f"Container UID 0 mapping missing in uid_map: {uid_map}"

    with subtest("T1.3: Socket permissions, caddy connectivity, and Nix profile generation 1"):
        perms = machine.succeed("stat -c '%a %U:%G' /var/lib/nixcd/sockets").strip()
        assert perms == "750 root:caddy", f"Unexpected /var/lib/nixcd/sockets perms: {perms}"
        machine.succeed("test -S /var/lib/nixcd/sockets/demo-app/main/http.sock")
        sock_raw = machine.succeed(
            "runuser -u caddy -- curl -sf --unix-socket /var/lib/nixcd/sockets/demo-app/main/http.sock http://localhost/"
        )
        assert json.loads(sock_raw) == {"version": "v1", "counter": 0}

        profile_target = machine.succeed(
            f"readlink -f /nix/var/nix/profiles/per-container/{shlex.quote(main_id)}/system"
        ).strip()
        assert profile_target == V1_TOPLEVEL
        gens = machine.succeed(
            f"nix-env -p /nix/var/nix/profiles/per-container/{shlex.quote(main_id)}/system --list-generations"
        ).strip().splitlines()
        assert len(gens) == 1, f"Expected 1 generation, got {gens}"

    with subtest("T1.4: Zero-reload Caddy routing on apex and 308 redirect from default branch subdomain"):
        code, body = wait_app_get("demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 0}
        redir_out = machine.succeed(
            "curl -ksS -o /dev/null -w '%{http_code} %{redirect_url}' https://main.demo-app.nixcd.test/some/path?x=1"
        ).strip()
        assert redir_out == "308 https://demo-app.nixcd.test/some/path?x=1", (
            f"Expected 308 redirect to apex, got: {redir_out!r}"
        )

        inc = app_increment("demo-app.nixcd.test")
        assert inc == {"version": "v1", "counter": 1}

        code, body = app_get("demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 1}
        assert systemd_snapshot("caddy.service") == caddy_snap

    with subtest("T1.5: Second project noalias-app with defaultBranchAlias = false"):
        tok = mint_token(repository="acme/noalias-app", branch="main")
        code, res = deploy(tok, V1_TOPLEVEL)
        assert code == 200, f"T1.5 expected 200, got {code}: {res}"
        assert res["project"] == "noalias-app"
        assert res["container_id"] == noalias_main_id
        assert res["urls"] == ["https://main.noalias-app.nixcd.test"]
        assert res["action"] == "created"

        code, body = wait_app_get("main.noalias-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 0}
        machine.fail("curl -ksS https://noalias-app.nixcd.test/")
        assert systemd_snapshot("caddy.service") == caddy_snap

    with subtest("T3.1 & T4.1: Parallel feature branch feat/demo_branch with isolated state"):
        tok = mint_token(branch="feat/demo_branch")
        code, res = deploy(tok, V1_TOPLEVEL)
        assert code == 200, f"T3.1 expected 200, got {code}: {res}"
        assert res["branch"] == "feat/demo_branch"
        assert res["dns_label"] == "feat-demo-branch"
        assert res["container_id"] == feat_id
        assert res["urls"] == ["https://feat-demo-branch.demo-app.nixcd.test"]
        assert res["action"] == "created"

        code, body = wait_app_get("feat-demo-branch.demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 0}

        assert app_increment("demo-app.nixcd.test") == {"version": "v1", "counter": 2}
        assert app_increment("demo-app.nixcd.test") == {"version": "v1", "counter": 3}
        assert app_increment("feat-demo-branch.demo-app.nixcd.test") == {"version": "v1", "counter": 1}

        code, body = app_get("demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 3}
        code, body = app_get("feat-demo-branch.demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 1}
        assert systemd_snapshot("caddy.service") == caddy_snap

    rotate_id = expected_container_id("demo-app", "rotate-test")
    with subtest("T3.2 & T4.4: JWKS key rotation kid1 -> kid2 (BEFORE T2.4h unknown-kid)"):
        stats_before = oidc_stats()
        reqs_before = int(stats_before["jwks_requests"])

        rot = rotate_oidc("keep_old")
        assert rot["active_kid"] == "kid2"
        assert rot["kids"] == ["kid2", "kid1"]

        tok_k2 = mint_token(branch="rotate-test", kid="kid2")
        code, res = deploy(tok_k2, V1_TOPLEVEL)
        assert code == 200, f"T3.2 kid2 deploy failed: {code} {res}"
        assert res["container_id"] == rotate_id
        assert res["action"] == "created"

        stats_after = oidc_stats()
        assert int(stats_after["jwks_requests"]) > reqs_before, (
            f"Expected JWKS refresh on new kid2: before={reqs_before}, after={stats_after}"
        )

        tok_k1 = mint_token(branch="rotate-test", kid="kid1")
        code, res = deploy(tok_k1, V1_TOPLEVEL)
        assert code == 200, f"T3.2 keep_old kid1 deploy failed: {code} {res}"

        rot_drop = rotate_oidc("drop_old")
        assert rot_drop["active_kid"] == "kid2"
        assert rot_drop["kids"] == ["kid2"]

        tok_k2_only = mint_token(branch="rotate-test", kid="kid2")
        code, res = deploy(tok_k2_only, V1_TOPLEVEL)
        assert code == 200, f"T3.2 drop_old kid2 deploy failed: {code} {res}"

    with subtest("T3.3 & T4.2: In-place v2 upgrade on main preserving counter, IPs, and container PID"):
        main_unit = f"container@{main_id}.service"
        main_snap_before = systemd_snapshot(main_unit)
        main_ips_before = read_conf_ips(main_id)
        sha_v2 = "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222"

        tok = mint_token(branch="main", sha=sha_v2)
        code, res = deploy(tok, V2_TOPLEVEL)
        assert code == 200, f"T3.3 expected 200, got {code}: {res}"
        assert res["action"] == "updated_in_place"
        assert res["generation"] == 2
        assert res["commit_rev"] == sha_v2
        assert read_conf_ips(main_id) == main_ips_before, "IPs changed across updated_in_place"

        profile_target = machine.succeed(
            f"readlink -f /nix/var/nix/profiles/per-container/{shlex.quote(main_id)}/system"
        ).strip()
        assert profile_target == V2_TOPLEVEL

        main_snap_after = systemd_snapshot(main_unit)
        assert main_snap_after["MainPID"] == main_snap_before["MainPID"], (
            f"Expected in-place reload, got MainPID change: {main_snap_before} -> {main_snap_after}"
        )
        assert main_snap_after["InvocationID"] == main_snap_before["InvocationID"], (
            f"Expected in-place reload, got InvocationID change: {main_snap_before} -> {main_snap_after}"
        )
        assert systemd_snapshot("caddy.service") == caddy_snap

        code, body = wait_app_get("demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v2", "counter": 3}

    restart_id = expected_container_id("demo-app", "restart-test")
    with subtest("T3.4: Re-deploying stopped container returns action=restarted and preserves IPs"):
        tok = mint_token(branch="restart-test")
        code, res = deploy(tok, V1_TOPLEVEL)
        assert code == 200 and res["action"] == "created"
        assert res["container_id"] == restart_id
        restart_ips_before = read_conf_ips(restart_id)

        machine.succeed(f"systemctl stop container@{shlex.quote(restart_id)}.service")
        code, _ = app_get("restart-test.demo-app.nixcd.test", resolve=True)
        assert code == 404

        tok2 = mint_token(branch="restart-test")
        code, res = deploy(tok2, V2_TOPLEVEL)
        assert code == 200, f"T3.4 expected 200, got {code}: {res}"
        assert res["action"] == "restarted"
        assert res["generation"] == 2
        assert read_conf_ips(restart_id) == restart_ips_before, "IPs changed across restarted"

        active = machine.succeed(f"systemctl is-active container@{shlex.quote(restart_id)}.service").strip()
        assert active == "active"
        code, body = wait_app_get("restart-test.demo-app.nixcd.test", resolve=True)
        assert code == 200 and json.loads(body) == {"version": "v2", "counter": 0}

    with subtest("T2.1a-b: Caddy 404 on undeployed and invalid subdomain labels"):
        code, _ = app_get("nonexistent.demo-app.nixcd.test")
        assert code == 404
        code, _ = app_get("INVALID_CAPS.demo-app.nixcd.test", resolve=True)
        assert code == 404
        machine.fail("curl -ksS --resolve a.b.demo-app.nixcd.test:443:127.0.0.1 https://a.b.demo-app.nixcd.test/")

    collision_id = expected_container_id("demo-app", "feature-foo")
    with subtest("T2.2: 409 Conflict on sanitized label collision without mutating existing deploy"):
        tok1 = mint_token(branch="feature/foo")
        code, res = deploy(tok1, V1_TOPLEVEL)
        assert code == 200
        assert res["dns_label"] == "feature-foo"
        assert res["container_id"] == collision_id
        assert res["action"] == "created"

        code, body = wait_app_get("feature-foo.demo-app.nixcd.test", resolve=True)
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 0}

        for colliding_branch in ("feature-foo", "feature_foo"):
            tok_bad = mint_token(branch=colliding_branch)
            code, err = deploy(tok_bad, V2_TOPLEVEL)
            assert code == 409, f"Expected 409 for {colliding_branch}, got {code}: {err}"
            assert "error" in err

        code, body = app_get("feature-foo.demo-app.nixcd.test", resolve=True)
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 0}
        gens = machine.succeed(
            f"nix-env -p /nix/var/nix/profiles/per-container/{shlex.quote(collision_id)}/system --list-generations"
        ).strip().splitlines()
        assert len(gens) == 1
        conf = machine.succeed(f"cat /etc/nixos-containers/{shlex.quote(collision_id)}.conf")
        assert 'NIXCD_BRANCH="feature/foo"' in conf

    with subtest("T2.3a-f: 403 Forbidden on non-push events, non-branch refs, and unauthorized repos"):
        forbidden_cases = [
            {"event": "pull_request", "pr_number": 42, "base_ref": "refs/heads/main"},
            {"event": "tag", "tag": "v1.0.0"},
            {"event": "push", "ref": "refs/tags/v1.0.0"},
            {"event": "push", "ref": "refs/heads/"},
            {"event": "push", "omit_ref": True},
            {"event": "schedule", "schedule": "nightly"},
            {"event": "push", "forge": "github", "repository": "evil/unknown", "branch": "main"},
            {"event": "push", "forge": "gitlab", "repository": "acme/demo-app", "branch": "main"},
        ]
        for case in forbidden_cases:
            tok = mint_token(**case)
            code, err = deploy(tok, V1_TOPLEVEL)
            assert code == 403, f"Expected 403 for {case}, got {code}: {err}"
            assert "error" in err

    with subtest("T2.4a-h: 401 Unauthorized on missing, malformed, tampered, expired, and invalid OIDC tokens"):
        valid_body = json.dumps({"system_path": V1_TOPLEVEL})

        # T2.4a: missing Authorization header
        code, resp = deploy_raw(None, valid_body)
        assert code == 401, f"T2.4a expected 401, got {code}: {resp}"
        assert "error" in json.loads(resp)

        # T2.4b: malformed Authorization headers
        for bad_hdr in ("Basic abc", "Bearer", "Bearer not.a.jwt"):
            code, resp = deploy_raw(None, valid_body, auth_header=bad_hdr)
            assert code == 401, f"T2.4b ({bad_hdr}) expected 401, got {code}: {resp}"
            assert "error" in json.loads(resp)

        # T2.4c: invalid RS256 signatures (tampered payload, rogue key)
        tok_tampered = mint_token(branch="main", tamper_payload=True)
        code, err = deploy(tok_tampered, V1_TOPLEVEL)
        assert code == 401 and "error" in err

        tok_rogue = mint_token(branch="main", kid="rogue", header_kid="kid2")
        code, err = deploy(tok_rogue, V1_TOPLEVEL)
        assert code == 401 and "error" in err

        # T2.4d: expired (exp = now - 300)
        tok_exp = mint_token(branch="main", exp_offset=-300, iat_offset=-600, nbf_offset=-660)
        code, err = deploy(tok_exp, V1_TOPLEVEL)
        assert code == 401 and "error" in err

        # T2.4e: not yet valid (nbf = now + 300)
        tok_nbf = mint_token(branch="main", nbf_offset=300, iat_offset=0, exp_offset=600)
        code, err = deploy(tok_nbf, V1_TOPLEVEL)
        assert code == 401 and "error" in err

        # T2.4f: wrong audience
        tok_aud = mint_token(branch="main", aud="http://wrong-audience.test")
        code, err = deploy(tok_aud, V1_TOPLEVEL)
        assert code == 401 and "error" in err

        # T2.4g: wrong issuer (including /extra suffix)
        for bad_iss in ("http://wrong-issuer.test", "http://127.0.0.1:9999/extra"):
            tok_iss = mint_token(branch="main", iss=bad_iss)
            code, err = deploy(tok_iss, V1_TOPLEVEL)
            assert code == 401 and "error" in err, f"Expected 401 for iss={bad_iss}, got {code}: {err}"

        # T2.4h: unknown kid (executed AFTER T3.2 JWKS rotation)
        tok_unknown_kid = mint_token(branch="main", header_kid="unknown-kid-999")
        code, err = deploy(tok_unknown_kid, V1_TOPLEVEL)
        assert code == 401 and "error" in err

        # T2.4i: missing kid, empty kid, and empty sha -> 401
        for bad_tok in (
            mint_token(branch="main", omit_header_kid=True),
            mint_token(branch="main", header_kid=""),
            mint_token(branch="main", sha=""),
        ):
            code, err = deploy(bad_tok, V1_TOPLEVEL)
            assert code == 401 and "error" in err, f"Expected 401, got {code}: {err}"

    with subtest("T2.5a-d: 400 Bad Request on malformed JSON, invalid store path, non-toplevel, and empty branch"):
        tok = mint_token(branch="main")

        # T2.5a: malformed / incomplete JSON
        for bad_json in ("{bad-json", "{}", ""):
            code, resp = deploy_raw(tok, bad_json)
            assert code == 400, f"T2.5a ({bad_json!r}) expected 400, got {code}: {resp}"
            assert "error" in json.loads(resp)

        # T2.5b: invalid system_path syntax
        for bad_path in (
            "/tmp/evil",
            "not-a-store-path",
            "/nix/store/tooshort-foo",
            "/nix/store/" + "!" * 32 + "-foo",
        ):
            code, err = deploy(tok, bad_path)
            assert code == 400, f"T2.5b ({bad_path}) expected 400, got {code}: {err}"
            assert "error" in err

        # T2.5c: valid Nix store paths lacking NixOS toplevel structure
        for bad_toplevel in (NON_TOPLEVEL, PARTIAL_TOPLEVEL):
            code, err = deploy(tok, bad_toplevel)
            assert code == 400, f"T2.5c ({bad_toplevel}) expected 400, got {code}: {err}"
            assert "error" in err

        # T2.5d: branches sanitizing to empty label
        for empty_branch in ("---", "///"):
            tok_empty = mint_token(branch=empty_branch)
            code, err = deploy(tok_empty, V1_TOPLEVEL)
            assert code == 400, f"T2.5d ({empty_branch}) expected 400, got {code}: {err}"
            assert "error" in err

        # T2.5e: AF_UNIX sun_path > 107 bytes rejected with 400 without .conf or profile mutation
        too_long_branch = "feature/" + "a" * 70
        long_label_hash = hashlib.sha256(too_long_branch.encode("utf-8")).hexdigest()[:6]
        long_label = f"feature-{'a' * 48}-{long_label_hash}"
        long_cid = expected_container_id("long-project-name", long_label)
        tok_sun_too_long = mint_token(repository="acme/long-project-name", branch=too_long_branch)
        code, err = deploy(tok_sun_too_long, V1_TOPLEVEL)
        assert code == 400, f"T2.5e expected 400, got {code}: {err}"
        assert "107-byte" in err["error"], f"Unexpected T2.5e error: {err}"
        machine.fail(f"test -e /etc/nixos-containers/{shlex.quote(long_cid)}.conf")
        machine.fail(f"test -e /nix/var/nix/profiles/per-container/{shlex.quote(long_cid)}")

    prune_id = expected_container_id("demo-app", "prune-test")
    with subtest("T2.6: maxGenerations = 2 pruning on prune-test branch"):
        for idx, path in enumerate((V1_TOPLEVEL, V2_TOPLEVEL, V1_TOPLEVEL), start=1):
            tok = mint_token(branch="prune-test")
            code, res = deploy(tok, path)
            assert code == 200, f"T2.6 deploy {idx} failed: {code} {res}"
            assert res["generation"] == idx

        gens = machine.succeed(
            f"nix-env -p /nix/var/nix/profiles/per-container/{shlex.quote(prune_id)}/system --list-generations"
        ).strip().splitlines()
        assert len(gens) == 2, f"Expected 2 generations after pruning, got {gens}"
        gen_numbers = [int(line.strip().split()[0]) for line in gens]
        assert gen_numbers == [2, 3], f"Expected generations [2, 3], got {gen_numbers}"

    with subtest("T2.7: Branch length boundary value analysis (63 vs >63 chars)"):
        exact_63 = "b" * 63
        tok63 = mint_token(branch=exact_63)
        code, res63 = deploy(tok63, V1_TOPLEVEL)
        assert code == 200, f"T2.7 63-char failed: {code} {res63}"
        assert res63["dns_label"] == exact_63
        assert len(res63["container_id"]) == 11
        code, _ = wait_app_get(f"{exact_63}.demo-app.nixcd.test", resolve=True)
        assert code == 200

        long_branch = "feature/" + "a" * 70
        expected_hash = hashlib.sha256(long_branch.encode("utf-8")).hexdigest()[:6]
        expected_trunc = f"feature-{'a' * 48}-{expected_hash}"
        assert len(expected_trunc) == 63

        tok_long = mint_token(branch=long_branch)
        code, res_long = deploy(tok_long, V1_TOPLEVEL)
        assert code == 200, f"T2.7 >63-char failed: {code} {res_long}"
        assert res_long["dns_label"] == expected_trunc
        assert len(res_long["dns_label"]) <= 63
        assert re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", res_long["dns_label"])
        assert len(res_long["container_id"]) == 11
        code, _ = wait_app_get(f"{expected_trunc}.demo-app.nixcd.test", resolve=True)
        assert code == 200

    iss_slash_id = expected_container_id("demo-app", "iss-slash-test")
    with subtest("T5.1: Trailing-slash iss accepted against issuer configured without trailing slash"):
        tok_slash_iss = mint_token(branch="iss-slash-test", iss="http://127.0.0.1:9999/")
        code, res = deploy(tok_slash_iss, V1_TOPLEVEL)
        assert code == 200, f"T5.1 expected 200, got {code}: {res}"
        assert res["container_id"] == iss_slash_id
        assert res["action"] == "created"

    metachar_id = expected_container_id("demo-app", "feat-home")
    with subtest("T5.2: Shell-metacharacter branch feat/$HOME deploys, reloads, and routes via Caddy"):
        tok_meta = mint_token(branch="feat/$HOME")
        code, res = deploy(tok_meta, V1_TOPLEVEL)
        assert code == 200, f"T5.2 v1 expected 200, got {code}: {res}"
        assert res["branch"] == "feat/$HOME"
        assert res["dns_label"] == "feat-home"
        assert res["container_id"] == metachar_id
        assert res["action"] == "created"

        conf_meta = machine.succeed(f"cat /etc/nixos-containers/{shlex.quote(metachar_id)}.conf")
        assert 'NIXCD_BRANCH="feat/$HOME"' in conf_meta
        assert machine.succeed(f"systemctl is-active container@{shlex.quote(metachar_id)}.service").strip() == "active"

        code, body = wait_app_get("feat-home.demo-app.nixcd.test", resolve=True)
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 0}

        tok_meta_v2 = mint_token(branch="feat/$HOME")
        code, res_v2 = deploy(tok_meta_v2, V2_TOPLEVEL)
        assert code == 200, f"T5.2 v2 expected 200, got {code}: {res_v2}"
        assert res_v2["action"] == "updated_in_place"
        code, body = wait_app_get("feat-home.demo-app.nixcd.test", resolve=True)
        assert code == 200 and json.loads(body) == {"version": "v2", "counter": 0}

    with subtest("T5.3: nixcd-autostart.service continues past failing container unit"):
        assert noalias_main_id != "nc-00000000"
        machine.succeed(
            "printf 'NIXCD_PROJECT=broken\\nNIXCD_BRANCH=\"broken\"\\n' > /etc/nixos-containers/nc-00000000.conf"
        )
        try:
            machine.succeed(f"systemctl stop container@{shlex.quote(noalias_main_id)}.service")
            rc, _ = machine.execute("systemctl restart nixcd-autostart.service")
            assert rc != 0, "Expected nixcd-autostart.service to fail when nc-00000000 fails"
            active = machine.succeed(
                f"systemctl is-active container@{shlex.quote(noalias_main_id)}.service"
            ).strip()
            assert active == "active", f"Healthy container {noalias_main_id} was not restarted: {active}"
        finally:
            machine.succeed("rm -f /etc/nixos-containers/nc-00000000.conf")
        machine.succeed("systemctl restart nixcd-autostart.service")

    with subtest("T4.3: Existing main and feat/demo_branch remain unaffected after negative tests"):
        code, body = app_get("demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v2", "counter": 3}
        code, body = app_get("feat-demo-branch.demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 1}

    with subtest("T4.5: Reboot persistence via nixcd-autostart.service and OIDC state preservation"):
        machine.shutdown()
        machine.start()
        wait_boot_services()
        wait_oneshot_success("nixcd-autostart.service")

        for cid in (
            main_id,
            feat_id,
            noalias_main_id,
            rotate_id,
            restart_id,
            collision_id,
            prune_id,
            iss_slash_id,
            metachar_id,
        ):
            active = machine.succeed(f"systemctl is-active container@{shlex.quote(cid)}.service").strip()
            assert active == "active", f"Container {cid} not active post-reboot: {active}"

        code, body = wait_app_get("feat-home.demo-app.nixcd.test", resolve=True)
        assert code == 200 and json.loads(body) == {"version": "v2", "counter": 0}

        code, body = wait_app_get("demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v2", "counter": 3}
        code, _ = app_get("main.demo-app.nixcd.test")
        assert code == 308
        code, body = wait_app_get("feat-demo-branch.demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 1}
        code, body = wait_app_get("main.noalias-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v1", "counter": 0}
        machine.fail("curl -ksS https://noalias-app.nixcd.test/")
        code, _ = app_get("nonexistent.demo-app.nixcd.test")
        assert code == 404

        assert app_increment("demo-app.nixcd.test") == {"version": "v2", "counter": 4}
        code, body = app_get("demo-app.nixcd.test")
        assert code == 200 and json.loads(body) == {"version": "v2", "counter": 4}

        post_stats = oidc_stats()
        assert post_stats["active_kid"] == "kid2"
        assert post_stats["kids"] == ["kid2"]

        tok_dropped = mint_token(branch="main", kid="kid1")
        code, err = deploy(tok_dropped, V2_TOPLEVEL)
        assert code == 401 and "error" in err, f"Expected 401 for dropped kid1 post-reboot, got {code}: {err}"

        tok_active = mint_token(branch="post-reboot-check", kid="kid2")
        code, res = deploy(tok_active, V1_TOPLEVEL)
        assert code == 200 and res["action"] == "created"
  '';
}
