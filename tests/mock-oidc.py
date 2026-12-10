#!/usr/bin/env python3
"""Minimal offline mock OIDC / JWKS / RS256 JWT minting server for nixcd E2E tests.

Uses only the Python standard library and `cryptography`.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def int_to_b64url(value: int) -> str:
    if value == 0:
        return b64url_encode(b"\x00")
    length = (value.bit_length() + 7) // 8
    return b64url_encode(value.to_bytes(length, "big"))


def generate_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem.decode("ascii")


def load_private_key(pem_str: str) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(pem_str.encode("ascii"), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("Expected RSAPrivateKey")
    return key


def public_jwk(kid: str, private_key: rsa.RSAPrivateKey) -> dict[str, str]:
    numbers = private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": int_to_b64url(numbers.n),
        "e": int_to_b64url(numbers.e),
    }


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class OidcState:
    def __init__(self, state_dir: Path, issuer: str) -> None:
        self.state_dir = state_dir
        self.keys_file = state_dir / "keys.json"
        self.issuer = issuer.rstrip("/")
        self.lock = threading.Lock()
        self.jwks_requests = 0
        self.pems: dict[str, str] = {}
        self.keys: dict[str, rsa.RSAPrivateKey] = {}
        self.active_kid = "kid1"
        self.published_kids: list[str] = ["kid1"]
        self._load_or_init()

    def _load_or_init(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if self.keys_file.exists():
            data = json.loads(self.keys_file.read_text(encoding="utf-8"))
            self.pems = dict(data["pems"])
            self.active_kid = str(data["active_kid"])
            self.published_kids = [str(k) for k in data["published_kids"]]
        else:
            self.pems = {
                "kid1": generate_rsa_pem(),
                "kid2": generate_rsa_pem(),
                "rogue": generate_rsa_pem(),
            }
            self.active_kid = "kid1"
            self.published_kids = ["kid1"]
            self._save_locked()

        self.keys = {kid: load_private_key(pem) for kid, pem in self.pems.items()}

    def _save_locked(self) -> None:
        atomic_write_json(
            self.keys_file,
            {
                "pems": self.pems,
                "active_kid": self.active_kid,
                "published_kids": self.published_kids,
            },
        )

    def discovery(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "jwks_uri": f"{self.issuer}/.well-known/jwks.json",
            "id_token_signing_alg_values_supported": ["RS256"],
            "response_types_supported": ["id_token"],
            "subject_types_supported": ["public"],
            "claims_supported": [
                "sub",
                "aud",
                "exp",
                "iat",
                "iss",
                "jti",
                "nbf",
                "event",
                "forge",
                "repository",
                "repository_owner",
                "ref",
                "base_ref",
                "sha",
                "pr_number",
                "schedule",
                "effect",
                "build_id",
            ],
        }

    def jwks(self) -> dict[str, Any]:
        with self.lock:
            self.jwks_requests += 1
            return {
                "keys": [
                    public_jwk(kid, self.keys[kid]) for kid in self.published_kids
                ]
            }

    def stats(self) -> dict[str, Any]:
        with self.lock:
            return {
                "jwks_requests": self.jwks_requests,
                "active_kid": self.active_kid,
                "kids": list(self.published_kids),
            }

    def rotate(self, mode: str = "keep_old", regenerate: bool = False) -> dict[str, Any]:
        if mode not in ("keep_old", "drop_old"):
            raise ValueError(f"Unsupported rotation mode: {mode}")
        with self.lock:
            if regenerate or "kid2" not in self.keys:
                pem = generate_rsa_pem()
                self.pems["kid2"] = pem
                self.keys["kid2"] = load_private_key(pem)
            self.active_kid = "kid2"
            if mode == "keep_old":
                self.published_kids = ["kid2", "kid1"]
            else:
                self.published_kids = ["kid2"]
            self._save_locked()
            return {
                "active_kid": self.active_kid,
                "kids": list(self.published_kids),
            }

    def mint(self, body: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            signing_kid = str(body.get("kid", self.active_kid))
            if signing_kid not in self.keys:
                raise KeyError(f"Unknown signing key id: {signing_kid}")
            private_key = self.keys[signing_kid]
            header_kid = str(body.get("header_kid", signing_kid))

        now = int(time.time())
        iss = str(body.get("iss", self.issuer))
        aud = str(body.get("aud", "http://api.nixcd.test"))
        event = str(body.get("event", "push"))
        forge = str(body.get("forge", "github"))
        repository = str(body.get("repository", "acme/demo-app"))
        default_owner = repository.split("/", 1)[0] if "/" in repository else repository
        repository_owner = str(body.get("repository_owner", default_owner))
        omit_ref = bool(body.get("omit_ref", False))

        iat = int(body["iat"]) if "iat" in body else now + int(body.get("iat_offset", 0))
        nbf = (
            int(body["nbf"])
            if "nbf" in body
            else now + int(body.get("nbf_offset", -60))
        )
        exp = (
            int(body["exp"])
            if "exp" in body
            else now + int(body.get("exp_offset", 300))
        )

        claims: dict[str, Any] = {
            "iss": iss,
            "aud": aud,
            "iat": iat,
            "nbf": nbf,
            "exp": exp,
            "jti": str(body.get("jti", secrets.token_urlsafe(16))),
            "event": event,
            "forge": forge,
            "repository": repository,
            "repository_owner": repository_owner,
            "effect": str(body.get("effect", "default.deploy")),
            "build_id": int(body.get("build_id", 1)),
            "sha": str(body.get("sha", "0123456789abcdef0123456789abcdef01234567")),
        }

        if event == "push":
            branch = str(body.get("branch", "main"))
            ref_val = str(body.get("ref", f"refs/heads/{branch}"))
            claims["sub"] = str(
                body.get("sub", f"repo:{forge}:{repository}:ref:{ref_val}")
            )
            if not omit_ref:
                claims["ref"] = ref_val
        elif event == "pull_request":
            claims["sub"] = str(
                body.get("sub", f"repo:{forge}:{repository}:pull_request")
            )
            claims["pr_number"] = int(body.get("pr_number", 42))
            claims["base_ref"] = str(body.get("base_ref", "refs/heads/main"))
        elif event == "tag":
            tag = str(body.get("tag", "v1.0.0"))
            ref_val = str(body.get("ref", f"refs/tags/{tag}"))
            claims["sub"] = str(
                body.get("sub", f"repo:{forge}:{repository}:ref:{ref_val}")
            )
            if not omit_ref:
                claims["ref"] = ref_val
        elif event == "schedule":
            schedule_name = str(body.get("schedule", "nightly"))
            claims["sub"] = str(
                body.get("sub", f"repo:{forge}:{repository}:schedule:{schedule_name}")
            )
            claims["schedule"] = schedule_name
        else:
            claims["sub"] = str(body.get("sub", f"repo:{forge}:{repository}:{event}"))
            if "ref" in body and not omit_ref:
                claims["ref"] = str(body["ref"])

        header: dict[str, Any] = {"alg": "RS256", "typ": "JWT"}
        if not bool(body.get("omit_header_kid", False)):
            header["kid"] = header_kid
        header_b64 = b64url_encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        payload_b64 = b64url_encode(
            json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = private_key.sign(
            signing_input, padding.PKCS1v15(), hashes.SHA256()
        )
        sig_b64 = b64url_encode(signature)

        if bool(body.get("tamper_payload", False)):
            tampered_claims = dict(claims)
            tampered_claims["sha"] = "ffffffffffffffffffffffffffffffffffffffff"
            tampered_claims["_tampered"] = True
            payload_b64 = b64url_encode(
                json.dumps(
                    tampered_claims, separators=(",", ":"), sort_keys=True
                ).encode("utf-8")
            )

        token = f"{header_b64}.{payload_b64}.{sig_b64}"
        return {"token": token, "kid": header_kid, "claims": claims}


def make_handler(state: OidcState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            content_len = int(self.headers.get("Content-Length", "0"))
            if content_len <= 0:
                return {}
            raw = self.rfile.read(content_len)
            if not raw.strip():
                return {}
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/.well-known/openid-configuration":
                self._send_json(200, state.discovery())
            elif path == "/.well-known/jwks.json":
                self._send_json(200, state.jwks())
            elif path == "/_test/stats":
                self._send_json(200, state.stats())
            else:
                self._send_json(404, {"error": f"not found: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(400, {"error": f"invalid request json: {exc}"})
                return

            if path == "/_test/rotate":
                try:
                    res = state.rotate(
                        mode=str(body.get("mode", "keep_old")),
                        regenerate=bool(body.get("regenerate", False)),
                    )
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
            elif path == "/_test/mint":
                try:
                    res = state.mint(body)
                    self._send_json(200, res)
                except (KeyError, ValueError) as exc:
                    self._send_json(400, {"error": str(exc)})
            else:
                self._send_json(404, {"error": f"not found: {path}"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def main() -> None:
    parser = argparse.ArgumentParser(description="Mock OIDC/JWKS server for nixcd")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--state-dir", default="/var/lib/mock-oidc")
    parser.add_argument("--issuer", default=None)
    args = parser.parse_args()

    issuer = args.issuer or f"http://{args.host}:{args.port}"
    state = OidcState(Path(args.state_dir), issuer=issuer)
    server = ReusableThreadingHTTPServer((args.host, args.port), make_handler(state))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
