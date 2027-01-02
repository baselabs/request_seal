"""Reproduce public peer vectors or check both directions with exact tool pins.

npm jose 6.2.17 and Erlang jose 1.11.13 are tooling only, pinned by version and
by content: scripts/jose_libraries/package-lock.json carries the npm tarball's
integrity and scripts/jose_libraries/mix.lock the Hex checksums, so a changed
artifact fails to install. Installations and build state live in a
TemporaryDirectory and are removed on every exit.
Use --generate once to replace the checked-in independent fixture set; the
normal gate checks those fixtures and fresh RequestSeal output with both peers.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
from processes import install_signal_handlers, run, temporary_directory

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "corpus/sources/cross-jose/vectors.json"
RFC7515 = ROOT / "corpus/sources/rfc7515/rfc7515.json"


def check_jwt(temp, node, erlang, env):
    key = json.loads(RFC7515.read_text())["A.2"]["key"]
    now = 1_700_000_000
    generic = {
        "profile": "jwt",
        "key": key,
        "now": now,
        "header": {"alg": "RS256", "typ": "example+jwt", "kid": "rfc7515-rs256"},
        "claims": {
            "iss": "https://issuer.example.test",
            "aud": "https://recipient.example.test",
            "sub": "partner-17",
            "iat": now,
            "exp": now + 60,
        },
    }
    exchange_jwt(temp, node, erlang, env, generic)
    for case in ("client-authentication", "authorization-grant", "id-jag-06"):
        vector = json.loads((ROOT / f"corpus/cases/jwt/{case}-verify.json").read_bytes())
        compact = vector["inputs"]["compact"]

        def decode(part):
            tag = compact[part]["b64"]
            return base64.urlsafe_b64decode(tag + "=" * (-len(tag) % 4))

        header, claims = (json.loads(decode(part)) for part in ("protected", "payload"))
        exchange_jwt(temp, node, erlang, env, {
            "profile": vector["policy"]["profile"],
            "key": key,
            "now": claims["iat"],
            "header": header,
            "claims": claims,
        })


def exchange_jwt(temp, node, erlang, env, vector):
    fixture = temp / "jwt-input.json"
    fixture.write_text(json.dumps(vector))
    npm_signed, erl_signed = temp / "jwt-npm.json", temp / "jwt-erlang.json"
    run(node + ["jwt-make", fixture, npm_signed], env=env, timeout=60)
    run(erlang + ["jwt-make", fixture, erl_signed], env=env, cwd=temp, timeout=60)
    combined = temp / "jwt-peers.json"
    combined.write_text(json.dumps([
        json.loads(npm_signed.read_text()), json.loads(erl_signed.read_text()),
    ]))
    elixir_signed, typescript_signed = temp / "jwt-elixir.json", temp / "jwt-typescript.json"
    run(["mix", "run", "--no-start", ROOT / "scripts/jose_libraries/request_seal_jwt.exs",
         fixture, combined, elixir_signed], env=env, timeout=60)
    run(["node", "--experimental-strip-types", "--no-warnings",
         ROOT / "scripts/jose_libraries/request_seal_jwt.ts",
         fixture, combined, typescript_signed], env=env, timeout=60)
    combined.write_text(json.dumps([
        json.loads(elixir_signed.read_text()), json.loads(typescript_signed.read_text()),
    ]))
    run(node + ["jwt-verify", fixture, combined], env=env, timeout=60)
    run(erlang + ["jwt-verify", fixture, combined], env=env, cwd=temp, timeout=60)
    print(f"PASS {vector['profile']} signed JWT wire exchange with both JOSE peers", flush=True)


def check_jws_json(temp, node, env, ed25519=False):
    vectors = json.loads(RFC7515.read_bytes())
    first = {"key": vectors["A.2"]["key"], "algorithm": "RS256"}
    if ed25519:
        key = json.loads((ROOT / "corpus/sources/rfc8037/rfc8037.json").read_bytes())
        first = {"key": key, "algorithm": "Ed25519"}
    fixture = temp / "jws-json-input.json"
    fixture.write_text(json.dumps({
        "payload": base64.urlsafe_b64encode(b"peer JWS JSON\x00\xff").decode().rstrip("="),
        "peer_count": 1 if ed25519 else 2,
        "signers": [
            first,
            {"key": vectors["A.3"]["key"], "algorithm": "ES256"},
        ],
    }))
    erlang = ["mix", "run", ROOT / "scripts/jose_libraries/erlang_jws_json.exs"]
    npm_signed, erl_signed = temp / "jws-json-npm.json", temp / "jws-json-erlang.json"
    run(node + ["jws-json-make", fixture, npm_signed], env=env, timeout=60)
    peer_rows = json.loads(npm_signed.read_bytes())
    if not ed25519:
        run(erlang + ["jws-json-make", fixture, erl_signed], env=env, cwd=temp, timeout=60)
        peer_rows += json.loads(erl_signed.read_bytes())
    combined = temp / "jws-json-peers.json"
    combined.write_text(json.dumps(peer_rows))
    elixir_signed, typescript_signed = temp / "jws-json-elixir.json", temp / "jws-json-typescript.json"
    run(["mix", "run", "--no-start", ROOT / "scripts/jose_libraries/request_seal_jws_json.exs",
         fixture, combined, elixir_signed], env=env, timeout=60)
    run(["node", "--experimental-strip-types", "--no-warnings",
         ROOT / "scripts/jose_libraries/request_seal_jws_json.ts",
         fixture, combined, typescript_signed], env=env, timeout=60)
    combined.write_text(json.dumps(json.loads(elixir_signed.read_bytes()) + json.loads(typescript_signed.read_bytes())))
    run(node + ["jws-json-verify", fixture, combined], env=env, timeout=60)
    if ed25519:
        print("PASS flattened and General Ed25519 JWS JSON exchange with pinned npm jose", flush=True)
    else:
        run(erlang + ["jws-json-verify", fixture, combined], env=env, cwd=temp, timeout=60)
        print("PASS flattened and General JWS JSON exchange with both pinned JOSE peers", flush=True)


def check_jwe_json(temp, node, env):
    rsa = json.loads((ROOT / "corpus/sources/rfc7516/rfc7516.json").read_bytes())["key"]
    ec = json.loads(RFC7515.read_bytes())["A.3"]["key"]

    def encoded(data):
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    fixture = temp / "jwe-json-input.json"
    fixture.write_text(json.dumps({
        "payload": encoded(b"JWE JSON peer exchange\0\xff"),
        "aad": encoded(b"RFC 7516 additional authenticated data\0"),
        "recipients": [
            {"algorithm": "A256KW", "key": {"kty": "oct", "k": encoded(secrets.token_bytes(32))}},
            {"algorithm": "RSA-OAEP-256", "key": {k: v for k, v in rsa.items() if k != "alg"}},
            {"algorithm": "ECDH-ES+A256KW", "key": {k: v for k, v in ec.items() if k not in ("alg", "use", "key_ops")}},
            {"algorithm": "A256KW", "key": {"kty": "oct", "k": encoded(secrets.token_bytes(32))}},
        ],
    }))
    npm, erl = temp / "jwe-json-npm.json", temp / "jwe-json-erlang.json"
    erlang = ["mix", "run", ROOT / "scripts/jose_libraries/erlang_jwe_json.exs"]
    run(node + ["jwe-json-make", fixture, npm], env=env, timeout=60)
    run(erlang + ["jwe-json-make", fixture, erl], env=env, cwd=temp, timeout=60)
    combined = temp / "jwe-json-peers.json"
    combined.write_text(json.dumps(json.loads(npm.read_bytes()) + json.loads(erl.read_bytes())))
    elixir, typescript = temp / "jwe-json-elixir.json", temp / "jwe-json-typescript.json"
    run(["mix", "run", "--no-start", ROOT / "scripts/jose_libraries/request_seal_jwe_json.exs",
         fixture, combined, elixir], env=env, timeout=60)
    run(["node", "--experimental-strip-types", "--no-warnings",
         ROOT / "scripts/jose_libraries/request_seal_jwe_json.ts",
         fixture, combined, typescript], env=env, timeout=60)
    combined.write_text(json.dumps(json.loads(elixir.read_bytes()) + json.loads(typescript.read_bytes())))
    run(node + ["jwe-json-open", fixture, combined], env=env, timeout=60)
    run(erlang + ["jwe-json-open", fixture, combined], env=env, cwd=temp, timeout=60)
    print("PASS JWE JSON peer exchange for each configured recipient", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    options = parser.parse_args()
    with temporary_directory(prefix="requestseal-jose-peers-") as temp:
        temp = Path(temp)
        env = os.environ.copy()
        for name in ("package.json", "package-lock.json", "mix.exs", "mix.lock"):
            shutil.copy(ROOT / "scripts/jose_libraries" / name, temp / name)
        run(["npm", "ci", "--prefix", temp, "--ignore-scripts", "--no-audit", "--no-fund"], env=env, timeout=300)
        env["REQUESTSEAL_NPM_JOSE"] = str(temp / "node_modules/jose/dist/webapi/index.js")
        node = ["node", ROOT / "scripts/jose_libraries/npm.mjs"]
        # A real isolated Mix project fetches its committed lock and audits both feeds.
        for command in (["mix", "deps.get", "--check-locked"], ["mix", "hex.audit"], ["mix", "deps.audit"]):
            run(command, env=env, cwd=temp, check=True, timeout=300)
        # Start JOSE and its crypto application, as Mix.install did for the old runner.
        erlang = ["mix", "run", ROOT / "scripts/jose_libraries/erlang.exs"]
        if options.generate:
            npm, erl = temp / "npm.json", temp / "erlang.json"
            run(node + ["make", "-", npm], env=env, timeout=300)
            run(erlang + ["make", "-", erl], env=env, cwd=temp, timeout=300)
            SOURCE.parent.mkdir(parents=True, exist_ok=True)
            SOURCE.write_text(json.dumps(json.loads(npm.read_text()) + json.loads(erl.read_text()), indent=2) + "\n")
        produced = temp / "request-seal.json"
        run(["mix", "run", "--no-start", ROOT / "scripts/jose_libraries/request_seal.exs", SOURCE, produced], env=env, timeout=300)
        run(node + ["verify", produced, "-"], env=env, timeout=300)
        run(erlang + ["verify", produced, "-"], env=env, cwd=temp, timeout=300)
        check_jwt(temp, node, erlang, env)
        check_jws_json(temp, node, env)
        check_jws_json(temp, node, env, ed25519=True)
        check_jwe_json(temp, node, env)
        print("PASS both directions: npm jose 6.2.17 and Erlang jose 1.11.13; isolated tools removed", flush=True)


if __name__ == "__main__":
    install_signal_handlers()
    main()
