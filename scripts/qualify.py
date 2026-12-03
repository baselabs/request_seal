#!/usr/bin/env python3
"""Decide a kci/<sha> candidate's qualification from its run's own job conclusions.

The `qualified` job runs this last. It reads every job of the workflow run from the Actions
API (the latest execution of each job) and requires exactly the proof inventory below, one
execution each, completed with conclusion `success`. The aggregate `needs` result is not
enough on its own: it names only direct dependencies, and the matrix job has several
executions. Both direct results and every actual lane conclusion must succeed."""
import argparse
import json
import os
import sys
from urllib.request import Request, urlopen

VERDICT = "qualified"
# Every non-matrix proof job in .github/workflows/ci.yml.
JOBS = ("process-ownership-macos", "gate", "mutations", "release-gate-self-check", "release-gate-evidence", "hex-package",
        "hex-evidence", "ts-browsers", "ts-reciprocal")
MATRIX_JOBS = ("verify", "ts-node", "ts-native", "ts-os-trust-denied")
MIX_ENVIRONMENTS = {"floor": ("test", "dev"), "mid": ("test",), "latest": ("test", "dev", "prod")}


def verification_matrix(outputs):
    """Label this repository's compatibility proofs from the shared reader's outputs."""
    lanes = json.loads(outputs["beam_lanes"])
    if not isinstance(lanes, list) or len(lanes) != 2:
        raise ValueError("Qualification requires two compatibility lanes and the default")
    default = {"elixir": outputs["elixir"], "otp": outputs["otp"]}
    if len({lane["elixir"].split("-otp-", 1)[0] for lane in [*lanes, default]}) != 3:
        raise ValueError("Qualification requires three distinct Elixir releases")
    lanes.sort(key=lambda lane: tuple(map(int, lane["elixir"].split("-otp-", 1)[0].split("."))))
    return {"include": [dict(lane=name, **pair) for name, pair in zip(("floor", "mid"), lanes)] + [
        dict(lane="latest", **default),
    ]}


def sdk_matrices(outputs):
    deno_os_trust = json.loads(outputs["deno_lanes"])
    if not isinstance(deno_os_trust, list) or not deno_os_trust:
        raise ValueError("Qualification requires a Deno denied OS roots lane")
    return {
        "nodes": [outputs["nodejs"], *json.loads(outputs["nodejs_lanes"])],
        "native": [{"runtime": runtime, "version": outputs[runtime]} for runtime in ("deno", "bun")],
        "deno_os_trust": deno_os_trust,
    }


def expected_jobs(outputs, matrix, ts_nodes, ts_native, ts_deno_os_trust):
    """Bind the run's proof names and matrix runtimes to the original reader outputs."""
    required = {
        (lane["lane"], lane["proof"]): (lane["elixir"], lane["otp"])
        for lane in qualification_matrix(verification_matrix(outputs))["include"]
    }
    decoded = json.loads(matrix)
    lanes = decoded.get("include") if isinstance(decoded, dict) else None
    inventory_error = "Qualification requires floor, mid, latest tests, and latest analysis"
    if not isinstance(lanes, list) or any(
        not isinstance(lane, dict)
        or not isinstance(lane.get("lane"), str) or not isinstance(lane.get("proof"), str)
        for lane in lanes
    ):
        raise ValueError(inventory_error)
    shards = [(lane["lane"], lane["proof"]) for lane in lanes]
    if len(shards) != len(required) or set(shards) != required.keys():
        raise ValueError(inventory_error)
    for lane, shard in zip(lanes, shards):
        if (lane.get("elixir"), lane.get("otp")) != required[shard]:
            raise ValueError(f"Qualification requires the declared Elixir and OTP pins for {' '.join(shard)}")

    nodes, native, denos = map(json.loads, (ts_nodes, ts_native, ts_deno_os_trust))
    sdk = sdk_matrices(outputs)
    for label, actual, pins in (
        ("Node", nodes, sdk["nodes"]),
        ("Deno and Bun", native, sdk["native"]),
        ("Deno denied OS roots", denos, sdk["deno_os_trust"]),
    ):
        if (not isinstance(actual, list) or len(actual) != len(pins)
                or any(pin not in actual for pin in pins)):
            raise ValueError(f"TypeScript qualification requires the declared {label} lanes and pins")
    names = [*JOBS, *(f"verify ({lane}{' analysis' if proof == 'analysis' else ''})" for lane, proof in shards),
             *(f"TS Node {version}" for version in nodes),
             *(f"TS {lane['runtime']}" for lane in native),
             *(f"TS Deno {version} denied OS roots" for version in denos)]
    return set(names)


def cache_matrix(matrix):
    """Warm the root Mix environments used by each qualification lane."""
    return {"include": [dict(lane, mix_env=mix_env) for lane in matrix["include"]
                        for mix_env in MIX_ENVIRONMENTS[lane["lane"]]]}


def qualification_matrix(matrix):
    latest = next(lane for lane in matrix["include"] if lane["lane"] == "latest")
    return {"include": [
        *(dict(lane, proof="tests") for lane in matrix["include"]),
        dict(latest, proof="analysis"),
    ]}


def refusals(proofs_result, jobs, expected):
    """Every reason the run does not qualify; empty only when each proof ran and succeeded."""
    direct = {*JOBS, *MATRIX_JOBS}
    refused = []
    if not isinstance(proofs_result, dict) or set(proofs_result) != direct:
        refused.append("needs: missing or unexpected direct dependency")
    else:
        for name, body in sorted(proofs_result.items()):
            result = body.get("result") if isinstance(body, dict) else None
            if result != "success":
                refused.append(f"{name}: aggregate result {result or 'absent'}")
    seen = {}
    for job in jobs:
        if job.get("name") != VERDICT:
            seen.setdefault(job.get("name"), []).append(job)
    refused += [f"{name}: missing" for name in sorted(expected - seen.keys())]
    refused += [f"{name}: not a qualification job" for name in sorted(map(str, seen.keys() - expected))]
    for name in sorted(expected & seen.keys()):
        executions = seen[name]
        if len(executions) != 1:
            refused.append(f"{name}: {len(executions)} executions")
        elif (executions[0].get("status"), executions[0].get("conclusion")) != ("completed", "success"):
            refused.append(f"{name}: {executions[0].get('status')}/{executions[0].get('conclusion')}")
    return refused


def run_jobs(api, repository, run_id, token):
    """All jobs of the run, latest execution of each, across every page."""
    jobs = []
    for page in range(1, 11):
        request = Request(
            f"{api}/repos/{repository}/actions/runs/{run_id}/jobs?filter=latest&per_page=100&page={page}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "User-Agent": "RequestSeal-qualify",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urlopen(request, timeout=30) as response:
            body = json.load(response)
        jobs += body["jobs"]
        if not body["jobs"] or len(jobs) >= body["total_count"]:
            return jobs
    raise ValueError("Run lists more jobs than a qualification run can hold")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", action="store_true", help="Label the shared reader's runtime lanes")
    expansion = parser.add_mutually_exclusive_group()
    expansion.add_argument("--cache-environments", action="store_true",
                           help="Expand --matrix to the Mix environments used by each runtime lane")
    expansion.add_argument("--qualification", action="store_true",
                           help="Expand --matrix to the verification proof shards")
    args = parser.parse_args()
    if args.cache_environments and not args.matrix:
        parser.error("--cache-environments requires --matrix")
    if args.qualification and not args.matrix:
        parser.error("--qualification requires --matrix")
    environment = os.environ
    if args.matrix:
        outputs = json.loads(environment["TOOLCHAIN_OUTPUTS"])
        matrix = verification_matrix(outputs)
        if args.cache_environments:
            matrix = cache_matrix(matrix)
        if args.qualification:
            matrix = qualification_matrix(matrix)
        print("matrix=" + json.dumps(matrix, separators=(",", ":")))
        if args.qualification:
            for name, lanes in sdk_matrices(outputs).items():
                print(name + "=" + json.dumps(lanes, separators=(",", ":")))
        return 0
    try:
        expected = expected_jobs(json.loads(environment["TOOLCHAIN_OUTPUTS"]),
                                 environment["VERIFY_MATRIX"], environment["TS_NODES"],
                                 environment["TS_NATIVE"], environment["TS_DENO_OS_TRUST"])
    except (KeyError, TypeError, ValueError) as error:
        print(f"Qualification refused: {error}")
        return 1
    jobs = run_jobs(environment["GITHUB_API_URL"], environment["GITHUB_REPOSITORY"],
                    environment["GITHUB_RUN_ID"], environment["GH_TOKEN"])
    refused = refusals(json.loads(environment.get("PROOFS_RESULTS", "null")), jobs, expected)
    if refused:
        print("Qualification refused:\n  " + "\n  ".join(refused))
        return 1
    print("Qualified: " + ", ".join(sorted(expected)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
