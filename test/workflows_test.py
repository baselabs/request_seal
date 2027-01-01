"""Hold the qualification contract: one run per kci/<sha> candidate, judged by `qualified`."""
import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import qualify  # noqa: E402
from check import ci_action_errors, hex_declaration_differences  # noqa: E402
from check_docs import first_party_link_errors, public_paths, source_configuration  # noqa: E402
from workflow_yaml import load as load_workflow  # noqa: E402
from jwe_release_gates import ROUNDS  # noqa: E402

WORKFLOWS = ROOT / ".github/workflows"
PROOFS = {"process-ownership-macos", "gate", "verify", "mutations",
          "release-gate-self-check", "release-gate-evidence", "hex-package", "hex-evidence",
          "ts-node", "ts-native", "ts-os-trust-denied", "ts-browsers", "ts-reciprocal"}
TOOLCHAIN_OUTPUTS = {
    "elixir": "9.3.1-otp-93", "otp": "93.2.1",
    "beam_lanes": json.dumps([
        {"elixir": "9.2.1-otp-92", "otp": "92.2.1"},
        {"elixir": "9.1.1-otp-91", "otp": "91.2.1"},
    ]),
    "nodejs": "22.0.1", "nodejs_lanes": '["24.0.1","26.0.1"]',
    "deno": "2.0.1", "deno_lanes": '["2.0.2"]', "bun": "1.0.1",
}
VERIFY_MATRIX = json.dumps(qualify.qualification_matrix(qualify.verification_matrix(TOOLCHAIN_OUTPUTS)))
TS_MATRICES = ('["22.0.1","24.0.1","26.0.1"]',
               '[{"runtime":"deno","version":"2.0.1"},{"runtime":"bun","version":"1.0.1"}]',
               '["2.0.2"]')


def text(name):
    return (WORKFLOWS / name).read_text()


def workflows():
    return sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])


def triggers(source):
    return load_workflow(source)["on"]


def jobs(source):
    return load_workflow(source)["jobs"]


def gate_installer():
    installer, = [step for step in jobs(text("ci.yml"))["gate"]["steps"] if step.get("id") == "hex"]
    return installer


def fields(value):
    """Walk structural fields without interpreting block scalar contents as YAML."""
    if isinstance(value, dict):
        for key, child in value.items():
            yield key, child
            yield from fields(child)
    elif isinstance(value, list):
        for child in value:
            yield from fields(child)


def step_identity(step):
    return step["uses"].split("@", 1)[0] if "uses" in step else step.get("name", step["run"])


def proof_condition_errors(source, ci_source):
    proofs = {name: body for name, body in jobs(source).items() if name != "qualified"}
    conditions = {}
    errors = []
    for job, body in proofs.items():
        if "if" in body:
            errors.append(f"{job}: job condition is forbidden")
        for step in body["steps"]:
            if "if" in step:
                identity = (job, step_identity(step))
                conditions.setdefault(identity, []).append(step["if"])
    conditions = {identity: sorted(bound) for identity, bound in conditions.items()}
    expected = {
        ("verify", "actions/cache/restore"): [
            "matrix.lane != 'mid'", "matrix.lane == 'latest' && matrix.proof == 'tests'",
            "matrix.proof == 'analysis'", "matrix.proof == 'tests'",
        ],
        ("verify", "mix deps.get --check-locked"): ["matrix.proof == 'tests'"],
        ("verify", "mix test --warnings-as-errors"): ["matrix.lane != 'latest'"],
        ("verify", "python3 scripts/check_optional_clients.py"): ["matrix.lane == 'floor'"],
        ("verify", "python3 -B scripts/check.py --proofs tests"): ["matrix.lane == 'latest' && matrix.proof == 'tests'"],
        ("verify", "python3 -B scripts/check.py --proofs analysis"): ["matrix.proof == 'analysis'"],
        ("verify", "./.github/actions/postgres"): ["always() && matrix.proof == 'tests'", "matrix.proof == 'tests'"],
        ("ts-node", "./.github/actions/postgres"): ["always()"],
        ("ts-native", "./.github/actions/postgres"): ["always()"],
        ("ts-native", "denoland/setup-deno"): ["matrix.runtime == 'deno'"],
        ("ts-native", "oven-sh/setup-bun"): ["matrix.runtime == 'bun'"],
        ("ts-native", "Prove Deno rejects a failure"): ["matrix.runtime == 'deno'"],
        ("ts-native", "Prove Bun rejects a failure"): ["matrix.runtime == 'bun'"],
        ("ts-native", "Deno core tests and conformance"): ["matrix.runtime == 'deno'"],
        ("ts-native", "Bun core tests and conformance"): ["matrix.runtime == 'bun'"],
        ("ts-reciprocal", "actions/upload-artifact"): ["always()"],
        ("ts-reciprocal", "./.github/actions/postgres"): ["always()"],
        ("release-gate-self-check", "actions/upload-artifact"): ["always()"],
        ("hex-evidence", "Remove qualification scratch"): ["always()"],
    }
    if conditions != expected:
        errors.append("proof conditions must bind exactly to the declared job and step")
    for workflow in (load_workflow(source), load_workflow(ci_source)):
        if any(key == "continue-on-error" for key, _ in fields(workflow)):
            errors.append("continue-on-error is forbidden")
    return errors


def proof_jobs(conclusion="success", **changes):
    """A run's job listing as the Actions API reports it, every proof succeeding by default."""
    names = sorted(qualify.expected_jobs(TOOLCHAIN_OUTPUTS, VERIFY_MATRIX, *TS_MATRICES))
    listing = [{"name": name, "status": "completed", "conclusion": conclusion} for name in names]
    listing.append({"name": "qualified", "status": "in_progress", "conclusion": None})
    for name, job in changes.items():
        listing = [entry for entry in listing if entry["name"] != name]
        listing += job
    return listing


def direct_results(result="success"):
    return {name: {"result": result} for name in PROOFS}


class QualificationTest(unittest.TestCase):
    def test_workflows_use_one_extension_and_every_scan_covers_both(self):
        self.assertEqual([], [path.name for path in WORKFLOWS.iterdir() if path.suffix != ".yml"])
        check = (ROOT / "scripts/check.py").read_text()
        self.assertIn('workflows.glob("*.yml"), *workflows.glob("*.yaml")', check)

    def test_only_candidate_pushes_start_the_qualification_run(self):
        self.assertEqual({"push": {"branches": ["kci/**"]}}, triggers(text("ci.yml")))

    def test_proofs_are_defined_once_in_the_candidate_run(self):
        ci = jobs(text("ci.yml"))
        self.assertEqual(PROOFS | {"qualified"}, set(ci))
        self.assertEqual(PROOFS, {*qualify.JOBS, *qualify.MATRIX_JOBS})
        self.assertEqual("verify (${{ matrix.lane }}${{ matrix.proof == 'analysis' && ' analysis' || '' }})", ci["verify"]["name"])
        self.assertEqual({"ci.yml", "cache-warmer.yml", "publish.yml", "pages.yml"}, {p.name for p in workflows()})
        self.assertFalse(any("uses" in body for body in ci.values()))

    def test_every_job_installs_and_checks_the_readers_exact_python_pin(self):
        pins = (ROOT / ".tool-versions").read_text()
        self.assertRegex(pins, r"(?m)^python \d+\.\d+\.\d+$")
        action = "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"
        pin = re.search(r"(?m)^python (\d+\.\d+\.\d+)$", pins)[1]
        probe = 'scripts/toolchain.sh --installed "python=$EXPECTED_PYTHON"'
        for path in workflows():
            source = path.read_text()
            self.assertIn(action + " # v5.6.0", source)
            self.assertNotIn("version-file", source, path.name)
            for job, body in jobs(source).items():
                with self.subTest(workflow=path.name, job=job):
                    steps = body["steps"]
                    readers = [step for step in steps if step.get("id") == "pins"]
                    control = "gate" if path.name == "ci.yml" else "toolchain"
                    output = "steps.pins" if readers else f"needs.{control}"
                    expected = "${{ " + output + ".outputs.python }}"
                    setups = [step for step in steps if step.get("uses", "").startswith("actions/setup-python@")]
                    if (path.name, job) in {("ci.yml", "ts-browsers"), ("ci.yml", "ts-os-trust-denied"),
                                             ("publish.yml", "npm-stage"), ("publish.yml", "npm-stage-plan"),
                                             ("pages.yml", "deploy")}:
                        self.assertEqual([], setups)
                        self.assertFalse(any("python3" in step.get("run", "") or
                                             step.get("uses") == "./.github/actions/postgres" for step in steps))
                        continue
                    self.assertEqual(1, len(setups))
                    setup = setups[0]
                    self.assertEqual(action, setup["uses"])
                    self.assertEqual({"python-version": expected}, setup["with"])
                    self.assertNotIn("if", setup)
                    refusal = steps[steps.index(setup) + 1]
                    self.assertEqual("Refuse a differing installed Python", refusal["name"])
                    self.assertNotIn("if", refusal)
                    self.assertEqual({"EXPECTED_PYTHON": expected}, refusal["env"])
                    self.assertEqual(probe, refusal["run"])
                    early_python = [step for step in steps[:steps.index(setup)]
                                    if "python3" in step.get("run", "")]
                    if (path.name, job) == ("ci.yml", "gate"):
                        self.assertEqual("ubuntu-24.04", body["runs-on"])
                        self.assertEqual("edit-computable", body["env"]["GATE_CLASS"])
                        parity, = early_python
                        self.assertEqual("python3 scripts/covering_parity.py check", parity["run"])
                        self.assertNotIn("if", parity)
                    else:
                        self.assertEqual([], early_python)
                    if readers:
                        self.assertLess(steps.index(readers[0]), steps.index(setup))
                    else:
                        needs = body["needs"]
                        self.assertIn(control, [needs] if isinstance(needs, str) else needs)
        for expected, status in ((pin, 0), ("0.0.0", 1)):
            result = subprocess.run(["scripts/toolchain.sh", "--installed", f"python={expected}"],
                                    cwd=ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual(status, result.returncode, result.stderr)
        ci = jobs(text("ci.yml"))
        self.assertEqual("${{ steps.pins.outputs.python }}", ci["gate"]["outputs"]["python"])

    def test_no_pull_request_or_tag_executes_a_workflow(self):
        for path in workflows():
            events = triggers(path.read_text())
            self.assertNotIn("pull_request", events)
            self.assertNotIn("pull_request_target", events)
            if "push" in events:
                self.assertNotIn("tags", events["push"])
                self.assertIn("branches", events["push"])
        ci = load_workflow(text("ci.yml"))
        self.assertEqual({"contents": "read"}, ci["permissions"])
        self.assertNotIn("secrets.", text("ci.yml"))

    def test_qualified_reads_every_job_conclusion_of_its_own_run(self):
        ci = jobs(text("ci.yml"))
        verdict = ci["qualified"]
        self.assertEqual("qualified", list(ci)[-1])
        self.assertNotIn("name", verdict)
        self.assertEqual("always()", verdict["if"])
        self.assertEqual(set(ci) - {"qualified"}, set(verdict["needs"]))
        self.assertEqual({"actions": "read", "contents": "read"}, verdict["permissions"])
        outputs = ci["gate"]["outputs"]
        self.assertEqual("${{ toJSON(steps.pins.outputs) }}", outputs["toolchain"])
        for key, output in (("matrix", "matrix"), ("sdk-nodes", "nodes"),
                            ("sdk-native", "native"), ("sdk-deno-os-trust", "deno_os_trust")):
            self.assertEqual("${{ steps.matrix.outputs." + output + " }}", outputs[key])
        self.assertEqual({"GH_TOKEN": "${{ github.token }}", "PROOFS_RESULTS": "${{ toJSON(needs) }}",
                          "TOOLCHAIN_OUTPUTS": "${{ needs.gate.outputs.toolchain }}",
                          "VERIFY_MATRIX": "${{ needs.gate.outputs.matrix }}",
                          "TS_NODES": "${{ needs.gate.outputs.sdk-nodes }}",
                          "TS_NATIVE": "${{ needs.gate.outputs.sdk-native }}",
                          "TS_DENO_OS_TRUST": "${{ needs.gate.outputs.sdk-deno-os-trust }}"},
                         verdict["steps"][-1]["env"])
        self.assertEqual("python3 scripts/qualify.py", verdict["steps"][-1]["run"])
        for path in workflows():
            if path.name != "ci.yml":
                self.assertNotIn("qualified", jobs(path.read_text()))

    def test_inventory_is_every_proof_and_one_verify_leg_per_lane(self):
        self.assertEqual(
            {"process-ownership-macos", "gate", "mutations",
             "release-gate-self-check", "release-gate-evidence", "hex-package", "hex-evidence", "verify (floor)", "verify (mid)", "verify (latest)", "verify (latest analysis)",
             "ts-browsers", "ts-reciprocal", "TS Node 22.0.1", "TS Node 24.0.1", "TS Node 26.0.1",
             "TS deno", "TS bun", "TS Deno 2.0.2 denied OS roots"},
            qualify.expected_jobs(TOOLCHAIN_OUTPUTS, VERIFY_MATRIX, *TS_MATRICES),
        )

    def test_inventory_refuses_missing_duplicated_or_unrecognized_lanes(self):
        lanes = json.loads(VERIFY_MATRIX)["include"]
        for broken in ([], lanes[:-1], [*lanes, lanes[0]],
                       [{**lanes[0], "lane": "extra"}, *lanes[1:]],
                       [{**lanes[0], "proof": "extra"}, *lanes[1:]],
                       [{"lane": "floor"}, *lanes[1:]]):
            with self.subTest(lanes=broken), self.assertRaisesRegex(ValueError, "Qualification requires floor"):
                qualify.expected_jobs(TOOLCHAIN_OUTPUTS, json.dumps({"include": broken}), *TS_MATRICES)
        source = (ROOT / "scripts/qualify.py").read_text()
        self.assertNotIn(".tool-versions", source)
        self.assertNotIn("import toolchain", source)

    def test_inventory_refuses_wrong_or_missing_elixir_and_otp_pins(self):
        *lanes, analysis = json.loads(VERIFY_MATRIX)["include"]
        floor = lanes[0]
        for broken in (
            {**analysis, "elixir": floor["elixir"], "otp": floor["otp"]},
            {**analysis, "elixir": floor["elixir"]},
            {**analysis, "otp": floor["otp"]},
            {key: value for key, value in analysis.items() if key != "elixir"},
            {key: value for key, value in analysis.items() if key != "otp"},
        ):
            with self.subTest(shard=broken), self.assertRaisesRegex(ValueError, "pins for latest analysis"):
                matrix = json.dumps({"include": [*lanes, broken]})
                qualify.expected_jobs(TOOLCHAIN_OUTPUTS, matrix, *TS_MATRICES)

    def test_inventory_refuses_wrong_missing_or_duplicated_sdk_pins(self):
        for index, label, alternatives in (
            (0, "Node", ('["22.0.1","24.0.1","26.0.2"]', '["22.0.1","24.0.1"]',
                         '["22.0.1","24.0.1","24.0.1"]')),
            (1, "Deno and Bun", (
                '[{"runtime":"deno","version":"2.0.2"},{"runtime":"bun","version":"1.0.1"}]',
                '[{"runtime":"deno","version":"2.0.1"},{"runtime":"bun","version":"1.0.2"}]',
                '[{"runtime":"deno","version":"2.0.1"},{"runtime":"bun"}]',
            )),
            (2, "Deno denied OS roots", ('["2.0.1"]', "[]")),
        ):
            for broken in alternatives:
                with self.subTest(matrix=label, value=broken), self.assertRaisesRegex(ValueError, label):
                    matrices = list(TS_MATRICES)
                    matrices[index] = broken
                    qualify.expected_jobs(TOOLCHAIN_OUTPUTS, VERIFY_MATRIX, *matrices)

    def test_gate_exports_every_matrix_from_the_declared_toolchain(self):
        result = subprocess.run(
            [sys.executable, "-I", "-B", "scripts/qualify.py", "--matrix", "--qualification"],
            cwd=ROOT, env={"TOOLCHAIN_OUTPUTS": json.dumps(TOOLCHAIN_OUTPUTS)},
            check=True, capture_output=True, text=True, timeout=30,
        )
        outputs = dict(line.split("=", 1) for line in result.stdout.splitlines())
        self.assertEqual(
            dict(zip(("matrix", "nodes", "native", "deno_os_trust"), map(json.loads, (VERIFY_MATRIX, *TS_MATRICES)))),
            {name: json.loads(matrix) for name, matrix in outputs.items()},
        )

    def test_verdict_refuses_every_outcome_but_each_proof_succeeding_once(self):
        expected = qualify.expected_jobs(TOOLCHAIN_OUTPUTS, VERIFY_MATRIX, *TS_MATRICES)
        leg = "TS Node 22.0.1"
        self.assertEqual([], qualify.refusals(direct_results(), proof_jobs(), expected))
        for label, proofs_result, listing, reason in (
            ("aggregate failure", direct_results("failure"), proof_jobs(), "gate: aggregate result failure"),
            ("aggregate absent", None, proof_jobs(), "needs: missing or unexpected direct dependency"),
            ("leg cancelled before a runner", direct_results(),
             proof_jobs(**{leg: [{"name": leg, "status": "completed", "conclusion": "cancelled"}]}),
             f"{leg}: completed/cancelled"),
            ("inner job skipped", direct_results(),
             proof_jobs(mutations=[{"name": "mutations", "status": "completed",
                                    "conclusion": "skipped"}]),
             "mutations: completed/skipped"),
            ("leg missing", direct_results(), proof_jobs(**{leg: []}), f"{leg}: missing"),
            ("leg still running", direct_results(),
             proof_jobs(**{leg: [{"name": leg, "status": "in_progress", "conclusion": None}]}),
             f"{leg}: in_progress/None"),
            ("leg twice", direct_results(),
             proof_jobs(**{leg: [{"name": leg, "status": "completed", "conclusion": "success"}] * 2}),
             f"{leg}: 2 executions"),
            ("unknown job", direct_results(),
             proof_jobs(**{"extra": [{"name": "extra", "status": "completed",
                                               "conclusion": "success"}]}),
             "extra: not a qualification job"),
            ("neutral", direct_results(), proof_jobs("neutral"), "gate: completed/neutral"),
        ):
            with self.subTest(label):
                self.assertIn(reason, qualify.refusals(proofs_result, listing, expected))

    def test_every_direct_dependency_must_exist_and_succeed(self):
        expected = qualify.expected_jobs(TOOLCHAIN_OUTPUTS, VERIFY_MATRIX, *TS_MATRICES)
        for name in PROOFS:
            for result in ("failure", "cancelled", "skipped", "neutral", None):
                changed = direct_results()
                changed[name] = {"result": result}
                self.assertTrue(qualify.refusals(changed, proof_jobs(), expected))
            changed = direct_results()
            del changed[name]
            self.assertTrue(qualify.refusals(changed, proof_jobs(), expected))
        for changed in ({}, [], "success", {**direct_results(), "extra": {"result": "success"}}):
            self.assertTrue(qualify.refusals(changed, proof_jobs(), expected))

    def test_every_job_is_bounded(self):
        for workflow in workflows():
            for job, body in jobs(workflow.read_text()).items():
                with self.subTest(workflow=workflow.name, job=job):
                    value = body["timeout-minutes"]
                    limits = [int(value)] if value.isdigit() else list(map(int, re.findall(r"\b\d+\b", value)))
                    self.assertTrue(limits)
                    self.assertTrue(all(5 <= limit <= 90 for limit in limits))
                    self.assertRegex(workflow.read_text(), r"(?i)timeout-minutes:.*(?:#.*(?:run|green)|\$\{\{)")

    def test_cold_measurements_replace_the_restored_estimate(self):
        ci = text("ci.yml")
        self.assertIn("run 46091034026, 15m42s plus 13m18s", ci)
        self.assertIn("run 45224811554, 11m11s plus 11m49s", ci)
        self.assertIn("run 46801729357: cold 157s plus 203s", ci)
        self.assertIn("run 46760558816: cold 138s plus 162s", ci)
        self.assertIn("Run 46807110997: cold 15s plus 285s", ci)
        self.assertIn("Run 46807110997: 69s plus 231s", ci)
        self.assertIn("run 44299761657: cold 4m54s", text("cache-warmer.yml"))
        self.assertIn("run 44295770186: cold 22m51s", text("publish.yml"))

    def test_gate_and_split_jobs_declare_their_measured_limits(self):
        ci = text("ci.yml")
        ci_jobs = jobs(ci)
        for job, limit, measurement in (
            ("gate", "6", "Run 47003798363: 169s with npm cache. Allow 9s"),
            ("release-gate-self-check", "5", "run 47003798363: cold 46s"),
            ("release-gate-evidence", "5", "run 47003798363: cold 15s"),
        ):
            with self.subTest(job=job):
                body = re.search(rf"(?m)^  {job}:\n((?:    .*\n)+)", ci)[1]
                self.assertIn(measurement, body)
                self.assertEqual(limit, ci_jobs[job]["timeout-minutes"])
        self.assertIn("Run 47003798363: cold latest tests 1010s and cold latest analysis 560s", ci)
        self.assertEqual(
            "${{ matrix.lane == 'latest' && (matrix.proof == 'analysis' && 19 || 34) "
            "|| matrix.lane == 'floor' && 29 || 23 }}",
            ci_jobs["verify"]["timeout-minutes"],
        )

    def test_only_packed_archive_consumers_resolve_fresh_and_all_projects_audit_both_feeds(self):
        fresh = set()
        audits = {}
        for path in (ROOT / "scripts").glob("*.py"):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if not isinstance(node, ast.List):
                    continue
                command = [part.value if isinstance(part, ast.Constant) else None for part in node.elts]
                if command[:2] == ["mix", "deps.get"] and "--check-locked" not in command:
                    owner = next((function.name for function in tree.body
                                  if isinstance(function, ast.FunctionDef) and node in ast.walk(function)), None)
                    fresh.add((path.name, owner))
            audits[path.name] = tree
        self.assertEqual({("check_optional_clients.py", "check"),
                          ("check_optional_clients.py", "check_client_floors")}, fresh)
        for name, owner in (("check.py", "notebooks"), ("check.py", "analysis_proofs"),
                            ("check_jose_libraries.py", "main")):
            tree = audits[name]
            scope = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == owner)
            commands = [ast.literal_eval(node) for node in ast.walk(scope)
                        if isinstance(node, ast.List) and all(isinstance(part, ast.Constant) for part in node.elts)]
            for audit in ("hex.audit", "deps.audit"):
                self.assertIn(["mix", audit], commands, (name, owner))
        notebook = (ROOT / "tools/notebooks/check.exs").read_text()
        self.assertIn('System.fetch_env!("REQUESTSEAL_PACKED_SOURCE")', notebook)
        self.assertIn('not File.exists?(Path.join(packed_source, "mix.lock"))', notebook)
        self.assertIn('local_source!(source, root, nil, packed_source)', notebook)
        self.assertIn('inspect({:request_seal, [path: packed_source || root]})', notebook)
        manifest = json.loads((ROOT / "scripts/jose_libraries/package.json").read_text())
        self.assertRegex(manifest["packageManager"], r"^npm@\d+\.\d+\.\d+$")
        self.assertIn('["npm", "ci",', (ROOT / "scripts/check_jose_libraries.py").read_text())
        consumer = (ROOT / "test/ash_consumer_test.exs").read_text()
        self.assertEqual(2, consumer.count('["deps.get", "--check-locked"]'))

    def test_proof_steps_run_unconditionally_except_the_declared_lane_and_evidence_steps(self):
        self.assertEqual([], proof_condition_errors(text("ci.yml"), text("ci.yml")))
        process = jobs(text("ci.yml"))["process-ownership-macos"]
        self.assertEqual("gate", process["needs"])
        tests = [step for step in process["steps"] if "run" in step
                 and step.get("name") != "Refuse a differing installed Python"]
        self.assertEqual([{"run": "python3 -B -m unittest discover -v -s test -p processes_test.py"}], tests)

    def test_condition_bindings_reject_relocation_and_extra_conditions(self):
        original, ci = text("ci.yml"), text("ci.yml")
        relocated = original.replace("      - name: Restore Dialyzer PLT\n        if: matrix.proof == 'analysis'\n",
                                     "      - name: Restore Dialyzer PLT\n", 1).replace(
            "        run: python3 scripts/mutations.py",
            "        if: matrix.lane == 'latest'\n        run: python3 scripts/mutations.py", 1)
        for changed in (
            relocated,
            original.replace("  mutations:\n", "  mutations:\n    if: false\n"),
            original.replace("  verify:\n", "  verify:\n    continue-on-error: true\n"),
            original.replace("        run: python3 scripts/mutations.py",
                             "        continue-on-error: true\n        run: python3 scripts/mutations.py"),
            original.replace("      - run: python3 -B -m unittest discover -v -s test -p processes_test.py",
                             "      - if: false\n        run: python3 -B -m unittest discover -v -s test -p processes_test.py"),
            original.replace("        run: python3 scripts/mutations.py",
                             "        if: false\n        run: python3 scripts/mutations.py"),
            original.replace("        run: |\n          python3 scripts/jwe_release_gates.py round",
                             "        if: false\n        run: |\n          python3 scripts/jwe_release_gates.py round"),
        ):
            with self.subTest(changed=changed):
                self.assertNotEqual(original, changed)
                self.assertTrue(proof_condition_errors(changed, ci))
        self.assertTrue(proof_condition_errors(original, ci.replace(
            "  qualified:\n", "  qualified:\n    continue-on-error: true\n")))

    def test_mutations_are_a_candidate_proof_and_teardown_is_a_publication_gate(self):
        proofs = jobs(text("ci.yml"))
        pub = jobs(text("publish.yml"))
        self.assertNotIn("teardown", proofs)
        self.assertEqual({"release-preflight", "release-gate-verdict", "teardown"}, set(pub["upload"]["needs"]))
        self.assertNotIn("environment", pub["teardown"])
        self.assertEqual("inputs.package == 'request_seal' && " + pub["upload"]["if"], pub["teardown"]["if"])
        self.assertEqual("${{ inputs.release_commit }}", pub["teardown"]["steps"][1]["with"]["ref"])
        self.assertEqual("gate", proofs["mutations"]["needs"])
        for job, command in (
            (proofs["mutations"], "python3 scripts/mutations.py"),
            (pub["teardown"], 'python3 scripts/jwe_teardown_gate.py --output "$RUNNER_TEMP/jwe-teardown.json"'),
        ):
            steps = job["steps"]
            commands = [step["run"] for step in steps if "run" in step]
            self.assertEqual(1, commands.count(command))
            step = next(step for step in steps if step.get("run") == command)
            self.assertNotIn("if", step)
            self.assertNotIn("continue-on-error", step)
            self.assertNotIn("continue-on-error", job)
            self.assertEqual("test", job["env"]["MIX_ENV"])
            self.assertIn("mix deps.get --check-locked", commands[:commands.index(command)])
            self.assertNotIn("services", job)
        uploads = [step for step in pub["teardown"]["steps"] if step_identity(step) == "actions/upload-artifact"]
        self.assertEqual(1, len(uploads))
        self.assertEqual({"uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
                          "if": "always()", "with": {"name": "jwe-teardown", "if-no-files-found": "error",
                                                       "retention-days": "7",
                                                       "path": "${{ runner.temp }}/jwe-teardown.json"}}, uploads[0])
        for workflow in workflows():
            for name, job in jobs(workflow.read_text()).items():
                for step in job["steps"]:
                    command = step.get("run", "")
                    if "scripts/mutations.py" in command:
                        self.assertEqual(("ci.yml", "mutations"), (workflow.name, name))
                    if "scripts/jwe_teardown_gate.py" in command:
                        self.assertEqual(("publish.yml", "teardown"), (workflow.name, name))

    def test_only_publication_requires_all_full_performance_rounds(self):
        ci = jobs(text("ci.yml"))
        pub = jobs(text("publish.yml"))
        self.assertNotIn("release-gate-round", ci)
        self.assertNotIn("release-gate-verdict", ci)
        self_check = next(step["run"] for step in ci["release-gate-self-check"]["steps"]
                          if step.get("name") == "Run both versions and retain the samples")
        evidence = ci["release-gate-evidence"]
        collect = next(step["run"] for step in evidence["steps"]
                       if step.get("name") == "Validate the retained benchmark evidence")
        self.assertIn("jwe_release_gates.py round --id 1 --self-check", self_check)
        self.assertEqual("release-gate-self-check", evidence["needs"])
        self.assertIn("jwe_release_gates.py collect --self-check", collect)
        rounds, verdict = pub["release-gate-round"], pub["release-gate-verdict"]
        self.assertEqual([str(i) for i in range(1, ROUNDS + 1)], rounds["strategy"]["matrix"]["round"])
        self.assertEqual("false", rounds["strategy"]["fail-fast"])
        self.assertEqual(["release-preflight", "release-gate-round"], verdict["needs"])
        self.assertIn("release-gate-verdict", pub["upload"]["needs"])
        self.assertNotIn("--build-directory", str(rounds["steps"]))
        for job in (rounds, verdict):
            self.assertEqual("ubuntu-24.04", job["runs-on"])
            self.assertNotIn("environment", job)
            self.assertIn("github.actor", job["if"])
            self.assertIn("github.triggering_actor", job["if"])
            self.assertIn('test "$GITHUB_REF" = "refs/heads/$DEFAULT_BRANCH"', job["steps"][0]["run"])
            self.assertNotIn("--self-check", str(job["steps"]))

    def test_shared_hex_calls_use_one_full_mirror_pin(self):
        action = "baselabs/.github/.github/actions/hex-publish"
        for name, operations in (("ci.yml", {"qualify"}), ("publish.yml", {"upload", "read-back"})):
            source = text(name)
            workflow = load_workflow(source)
            pin = gate_installer()["env"]["HEX_PUBLISH_MIRROR_SHA"] if name == "ci.yml" \
                else workflow["env"]["HEX_PUBLISH_MIRROR_SHA"]
            self.assertRegex(pin, r"^[0-9a-f]{40}$")
            self.assertEqual([], ci_action_errors(source, {action}))
            calls = [step for job in workflow["jobs"].values() for step in job["steps"]
                     if step.get("uses", "").startswith(action + "@")]
            self.assertEqual(operations, {step["with"]["operation"] for step in calls})
            self.assertEqual(len(operations), len(calls))
            self.assertTrue(all(step["uses"] == action + "@" + pin for step in calls))
        ci = jobs(text("ci.yml"))
        publish_pin = load_workflow(text("publish.yml"))["env"]["HEX_PUBLISH_MIRROR_SHA"]
        self.assertEqual({"GATE_CLASS": "edit-computable"}, ci["gate"]["env"])
        self.assertEqual({"HEX_PUBLISH_MIRROR_SHA": publish_pin, "MIX_OS_CONCURRENCY_LOCK": "0"},
                         gate_installer()["env"])
        warmer, = [step for step in jobs(text("cache-warmer.yml"))["toolchain"]["steps"]
                   if step.get("id") == "hex"]
        self.assertEqual({"HEX_PUBLISH_MIRROR_SHA": publish_pin}, warmer["env"])

    def test_every_hex_install_uses_the_version_its_root_job_resolved(self):
        roots = {"ci.yml": "gate", "publish.yml": "release-preflight", "cache-warmer.yml": "toolchain"}
        for name, root in roots.items():
            workflow_jobs = jobs(text(name))
            resolver, = [step for step in workflow_jobs[root]["steps"] if step.get("id") == "hex"]
            self.assertIn('echo "version=$hex_version" >> "$GITHUB_OUTPUT"', resolver["run"])
            self.assertEqual("${{ steps.hex.outputs.version }}", workflow_jobs[root]["outputs"]["hex"])
            installs = 0
            for job_name, job in workflow_jobs.items():
                for step in job["steps"]:
                    lines = [line.strip() for line in step.get("run", "").splitlines()
                             if line.strip().startswith("mix local.hex")]
                    if not lines or step is resolver:
                        continue
                    installs += len(lines)
                    with self.subTest(workflow=name, job=job_name):
                        self.assertTrue(all(line.startswith('mix local.hex "$HEX_VERSION" --force')
                                            for line in lines), lines)
                        self.assertEqual("${{ needs.%s.outputs.hex }}" % root, step["env"]["HEX_VERSION"])
                        needs = job["needs"]
                        self.assertIn(root, [needs] if isinstance(needs, str) else needs)
            self.assertGreater(installs, 0)
            for job_name, job in workflow_jobs.items():
                for step in job["steps"]:
                    if step.get("uses", "").startswith("erlef/setup-beam@"):
                        with self.subTest(workflow=name, job=job_name):
                            self.assertEqual("false", step["with"]["install-hex"])

    def test_hex_declaration_files_match_the_public_package(self):
        declaration = json.loads((ROOT / ".github/hex-packages.json").read_text())
        self.assertEqual({"request_seal"}, set(declaration))
        package = declaration["request_seal"]
        self.assertEqual(".", package["directory"])
        self.assertEqual("request_seal", package["app"])
        self.assertEqual(sorted(source_configuration(ROOT)["files"]), package["files"])

    def test_hex_declaration_reports_changed_fields_and_file_members(self):
        source = (ROOT / ".github/hex-packages.json").read_text()
        declared = json.loads(source)
        prepared = json.loads(source)
        package = prepared["request_seal"]
        package["files"].reverse()
        self.assertEqual([], list(hex_declaration_differences(declared, prepared)))
        package["files"].remove("README.md")
        package["requirements"]["ash"]["optional"] = False
        package["requirements"]["ex_doc"] = "nil"
        self.assertEqual([
            "request_seal.files['README.md']: declared count 1, Hex count 0",
            "request_seal.requirements.ash.optional: declared True, Hex produced False",
            "request_seal.requirements.ex_doc: declared <missing>, Hex produced 'nil'",
        ], list(hex_declaration_differences(declared, prepared)))

    def test_publication_preflight_requires_a_qualified_untagged_release(self):
        publication = jobs(text("publish.yml"))
        self.assertEqual("release-preflight", next(iter(publication)))
        preflight = publication["release-preflight"]
        self.assertNotIn("needs", preflight)
        self.assertNotIn("environment", preflight)
        self.assertEqual({"contents": "read", "checks": "read"}, preflight["permissions"])
        self.assertEqual(preflight["if"], publication["upload"]["if"])
        for job in ("teardown", "release-gate-round"):
            self.assertEqual("release-preflight", publication[job]["needs"])
            self.assertEqual("inputs.package == 'request_seal' && " + preflight["if"], publication[job]["if"])
        self.assertIn("needs.release-preflight.result == 'success'", publication["release-gate-verdict"]["if"])
        qualification, npm_candidate, candidate = preflight["steps"][-3:]
        self.assertNotIn("if", qualification)
        self.assertEqual({"GH_TOKEN": "${{ github.token }}",
                          "RELEASE_COMMIT": "${{ inputs.release_commit }}"}, qualification["env"])
        for part in ("commits/$RELEASE_COMMIT/check-runs?check_name=qualified&status=completed",
                     'jq -e --arg sha "$RELEASE_COMMIT"', '.name == "qualified"', '.head_sha == $sha',
                     '.status == "completed"', '.conclusion == "success"', '.app.slug == "github-actions"',
                     'exit 1'):
            self.assertIn(part, qualification["run"])
        self.assertEqual("inputs.package == 'request_seal'", candidate["if"])
        self.assertEqual("inputs.package == '@request-seal/core'", npm_candidate["if"])
        self.assertIn('sdks/typescript/package.json', npm_candidate["run"])
        self.assertEqual("python3 scripts/release.py --check-candidate", candidate["run"])

    def test_publication_uses_the_qualified_commit_and_limits_the_registry_identity(self):
        source = text("publish.yml")
        workflow = load_workflow(source)
        self.assertEqual({"contents": "read"}, workflow["permissions"])
        self.assertEqual({"upload", "npm-stage"}, {name for name, job in workflow["jobs"].items() if "environment" in job})
        actors = 'contains(fromJSON(\'["corepay","palermo-git"]\'), github.actor) && contains(fromJSON(\'["corepay","palermo-git"]\'), github.triggering_actor)'
        for name, job in workflow["jobs"].items():
            with self.subTest(job=name):
                first = job["steps"][0]
                self.assertIn(actors, job["if"])
                self.assertIn('test "$GITHUB_REF" = "refs/heads/$DEFAULT_BRANCH"', first["run"])
                self.assertIn('[[ "$RELEASE_COMMIT" =~ ^[0-9a-f]{40}$ ]]', first["run"])
                self.assertEqual("${{ inputs.release_commit }}", first["env"]["RELEASE_COMMIT"])
                if "environment" in job:
                    self.assertEqual(actors, job["if"])
                if name in ("npm-stage", "npm-stage-plan"):
                    continue
                checkout, ancestry = job["steps"][1:3]
                self.assertEqual({"ref": "${{ inputs.release_commit }}", "fetch-depth": "0",
                                  "persist-credentials": "false"}, checkout["with"])
                self.assertIn('git merge-base --is-ancestor "$RELEASE_COMMIT"', ancestry["run"])
        upload = workflow["jobs"]["upload"]
        self.assertEqual("publish", upload["environment"])
        self.assertEqual({"contents": "read", "actions": "read", "id-token": "write"}, upload["permissions"])
        self.assertEqual({"version": "${{ steps.hex.outputs.version }}",
                          "qualification-run": "${{ steps.hex.outputs.qualification-run }}",
                          "qualification-sha256": "${{ steps.hex.outputs.qualification-sha256 }}"}, upload["outputs"])
        shared = next(step for step in upload["steps"] if step.get("id") == "hex")
        self.assertEqual({"operation": "upload", "package": "request_seal", "package-directory": ".",
                          "release-commit": "${{ inputs.release_commit }}",
                          "qualification-run": "${{ inputs.qualification_run }}",
                          "organization-read-key": "${{ secrets.HEX_ORG_KEY_PUBLISH_API_READ }}"}, shared["with"])
        self.assertEqual(1, source.count("secrets."))
        commands = "\n".join(step.get("run", "") for step in upload["steps"])
        self.assertIn('git show "$GITHUB_WORKFLOW_SHA:scripts/toolchain.sh"', commands)
        self.assertIn("git show HEAD:.tool-versions", commands)
        self.assertEqual(['mix local.hex "$HEX_VERSION" --force'],
                         [line.strip() for line in commands.splitlines() if line.strip().startswith("mix ")])
        for absent in ("actions/cache", "contents: write", "gh release", "git tag", "git push", "github.sha"):
            self.assertNotIn(absent, source)

    def test_release_evidence_is_attested_in_qualification_and_verified_before_handoff(self):
        ci = jobs(text("ci.yml"))
        package = ci["hex-package"]
        evidence_job = ci["hex-evidence"]
        self.assertIn("hex-package", ci["qualified"]["needs"])
        self.assertIn("hex-evidence", ci["qualified"]["needs"])
        self.assertNotIn("environment", package)
        self.assertNotIn("environment", evidence_job)
        self.assertEqual({"contents": "read"}, package["permissions"])
        shared = next(step for step in package["steps"] if step.get("with", {}).get("operation") == "qualify")
        self.assertEqual({"operation": "qualify", "package": "request_seal", "package-directory": "."}, shared["with"])
        # The qualified artifact is read only by a later job, after its producer has finalized it.
        self.assertFalse([step for step in package["steps"] if step.get("uses", "").startswith("actions/download-artifact@")])
        self.assertEqual(["gate", "hex-package"], evidence_job["needs"])
        steps = evidence_job["steps"]
        download = next(step for step in steps if step.get("uses", "").startswith("actions/download-artifact@"))
        self.assertEqual({"name": "hex-hexpm-request_seal", "path": "${{ runner.temp }}/qualified-hex"}, download["with"])
        attestations = [step["with"] for step in steps if step.get("uses", "").startswith("actions/attest@")]
        self.assertEqual(2, len(attestations))
        for filename in ("package.tar", "docs.tar.gz", "corpus.tar.gz", "sbom.cdx.json"):
            self.assertIn(filename, attestations[0]["subject-path"])
        self.assertTrue(attestations[1]["sbom-path"].endswith("/sbom.cdx.json"))
        self.assertTrue(attestations[1]["subject-path"].endswith("/package.tar"))

        readback = jobs(text("publish.yml"))["read-back"]
        self.assertEqual(["release-preflight", "upload"], readback["needs"])
        self.assertEqual({"contents": "read", "actions": "read", "attestations": "read"}, readback["permissions"])
        steps = readback["steps"]
        shared = next(step for step in steps if step.get("id") == "hex")
        self.assertEqual({"operation": "read-back", "package": "request_seal", "package-directory": ".",
                          "release-commit": "${{ inputs.release_commit }}", "release-assets-directory": "${{ runner.temp }}/release-assets",
                          "qualification-run": "${{ needs.upload.outputs.qualification-run }}",
                          "qualification-sha256": "${{ needs.upload.outputs.qualification-sha256 }}"}, shared["with"])
        evidence = next(step for step in steps if step.get("uses", "").startswith("actions/download-artifact@"))
        self.assertEqual("request-seal-release-evidence", evidence["with"]["name"])
        self.assertEqual("${{ needs.upload.outputs.qualification-run }}", evidence["with"]["run-id"])
        verification = next(step for step in steps if "gh attestation verify" in step.get("run", ""))
        self.assertEqual("${{ steps.hex.outputs.commit }}", verification["env"]["PUBLISHED_COMMIT"])
        for required in ('.github/workflows/ci.yml', '--source-ref "refs/heads/kci/$PUBLISHED_COMMIT"',
                         '--source-digest "$PUBLISHED_COMMIT"', '--deny-self-hosted-runners',
                         'https://cyclonedx.org/bom', 'https://slsa.dev/provenance/v1'):
            self.assertIn(required, verification["run"])
        destinations = next(step for step in steps if "--check-destinations" in step.get("run", ""))
        bundle = next(step for step in steps if step.get("with", {}).get("name") == "release-assets")
        for previous, following in zip((shared, evidence, verification, destinations),
                                       (evidence, verification, destinations, bundle)):
            self.assertLess(steps.index(previous), steps.index(following))
        for filename in (".tar", "-docs.tar.gz", "SHA256SUMS", "corpus.tar.gz", "corpus.sha256", "sbom.cdx.json"):
            self.assertIn(filename, bundle["with"]["path"])

    def test_every_upload_sets_retention_for_its_reader(self):
        # CI rule: 1 day for an artifact a later job of the same run
        # downloads, 7 days for anything read after the run.
        found = 0
        for workflow in workflows():
            steps = [step for body in jobs(workflow.read_text()).values() for step in body.get("steps", [])]
            downloads = [step["with"] for step in steps if step_identity(step) == "actions/download-artifact"]
            downloaded = {download.get("name") for download in downloads}
            # `gh run download "$GITHUB_RUN_ID" --pattern "<prefix>$…"` reads this run's artifacts.
            same_run = [match.group(1).split("$", 1)[0] for step in steps
                        for match in re.finditer(r'gh run download "\$GITHUB_RUN_ID"[^\n]*(?:\\\n[^\n]*)*?'
                                                 r'--pattern "([^"]+)"', step.get("run", ""))]
            for step in steps:
                if step_identity(step) == "actions/upload-artifact":
                    found += 1
                    name = step["with"].get("name")
                    with self.subTest(workflow=workflow.name, name=name):
                        expected = "1" if (name in downloaded or name.startswith("npm-inspected-") or
                                           any(prefix and name.startswith(prefix) for prefix in same_run)) else "7"
                        self.assertEqual(expected, step["with"].get("retention-days"))
        self.assertGreater(found, 0)

    def test_only_the_default_branch_warmer_saves_caches(self):
        warmer = load_workflow(text("cache-warmer.yml"))
        self.assertEqual({"push": {"branches": ["main"]}, "schedule": [{"cron": "19 6 * * *"}],
                          "workflow_dispatch": ""}, warmer["on"])
        self.assertNotIn("secrets.", text("cache-warmer.yml"))
        for name, job in warmer["jobs"].items():
            self.assertNotIn("environment", job)
            self.assertEqual('test "$GITHUB_REF" = "refs/heads/$DEFAULT_BRANCH"', job["steps"][0]["run"], name)
        for path in workflows():
            for body in jobs(path.read_text()).values():
                for step in body["steps"]:
                    action = step.get("uses", "").split("@", 1)[0]
                    self.assertNotEqual("actions/cache", action)
                    if action == "actions/cache/save":
                        self.assertEqual("cache-warmer.yml", path.name)
                    if action.startswith("actions/cache/"):
                        self.assertEqual(action + "@55cc8345863c7cc4c66a329aec7e433d2d1c52a9", step["uses"])
                        self.assertNotIn("restore-keys", step["with"])
                    if action.startswith("actions/setup-"):
                        self.assertNotEqual("true", step.get("with", {}).get("cache"))
                    if action == "actions/setup-node":
                        self.assertEqual("false", step["with"]["package-manager-cache"])

    def test_qualification_restores_the_exact_caches_the_warmer_saves(self):
        def restores(job):
            return [step for step in job["steps"] if step_identity(step) == "actions/cache/restore"]

        def template(lane, pins, environment):
            expr = lambda value: "$" + "{{ " + value + " }}"
            lock = expr("hashFiles('mix.lock')")
            config = expr("hashFiles('mix.exs', 'config/**/*.exs')")
            return (f"mix-{lane}-{expr(pins + '.elixir')}-{expr(pins + '.otp')}-{environment}-"
                    f"{expr('runner.os')}-{expr('runner.arch')}-{lock}-{config}")

        warmer = jobs(text("cache-warmer.yml"))
        ci = jobs(text("ci.yml"))
        mix_lookups = restores(warmer["mix"])
        mix, plt, restore_for_plt = mix_lookups
        benchmark, = restores(warmer["benchmark"])
        self.assertEqual("${{ fromJSON(needs.toolchain.outputs.matrix) }}", warmer["mix"]["strategy"]["matrix"])
        self.assertEqual("${{ matrix.mix_env }}", warmer["mix"]["env"]["MIX_ENV"])
        cache_matrix = next(step for step in warmer["toolchain"]["steps"] if step.get("id") == "matrix")
        self.assertIn('python3 scripts/qualify.py --matrix --cache-environments', cache_matrix["run"])
        self.assertEqual(template("${{ matrix.lane }}", "matrix", "${{ matrix.mix_env }}"), mix["with"]["key"])
        self.assertEqual(mix["with"]["key"], restore_for_plt["with"]["key"])
        self.assertEqual(mix["with"]["path"], restore_for_plt["with"]["path"])
        self.assertEqual("matrix.lane == 'latest' && matrix.mix_env == 'dev'", plt["if"])

        for job, lookups in ((warmer["mix"], (mix, plt)), (warmer["benchmark"], (benchmark,))):
            saves = [step for step in job["steps"] if step_identity(step) == "actions/cache/save"]
            self.assertEqual(len(lookups), len(saves))
            for lookup, save in zip(lookups, saves):
                identifier = lookup["id"]
                self.assertEqual("true", lookup["with"]["lookup-only"])
                self.assertEqual(lookup["with"]["path"], save["with"]["path"])
                self.assertEqual("${{ steps." + identifier + ".outputs.cache-primary-key }}", save["with"]["key"])
                self.assertIn(f"steps.{identifier}.outputs.cache-hit != 'true'", save["if"])
        root_steps = warmer["mix"]["steps"]
        commands = [step.get("run", "") for step in root_steps]
        compile_deps = commands.index("mix deps.compile")
        build_plt = commands.index("mix dialyzer --plt")
        save_deps = next(root_steps.index(step) for step in root_steps
                         if step_identity(step) == "actions/cache/save")
        self.assertLess(compile_deps, save_deps)
        self.assertLess(save_deps, build_plt)
        warm_bench = next(step["run"] for step in warmer["benchmark"]["steps"]
                          if "mix deps.compile" in step.get("run", ""))
        self.assertIn("mix deps.compile --skip-local-deps", warm_bench)

        verify_test, verify_dev, verify_prod, verify_plt = restores(ci["verify"])
        self.assertEqual("matrix.proof == 'tests'", verify_test["if"])
        self.assertEqual("matrix.lane != 'mid'", verify_dev["if"])
        self.assertEqual("matrix.lane == 'latest' && matrix.proof == 'tests'", verify_prod["if"])
        self.assertEqual("matrix.proof == 'analysis'", verify_plt["if"])
        for env, restore in zip(("test", "dev", "prod"), (verify_test, verify_dev, verify_prod)):
            self.assertEqual(template("${{ matrix.lane }}", "matrix", env), restore["with"]["key"])
            self.assertEqual(f"deps\n_build/{env}\n", restore["with"]["path"])
        mutation, = restores(ci["mutations"])
        self.assertEqual(verify_test["with"]["path"], mutation["with"]["path"])
        self.assertEqual(template("latest", "needs.gate.outputs", "test"), mutation["with"]["key"])
        self.assertNotIn("if", mutation)
        self.assertEqual("dialyzer-plt-" + verify_dev["with"]["key"], verify_plt["with"]["key"])
        self.assertEqual(verify_plt["with"], {key: plt["with"][key] for key in ("key", "path")})
        self_check = ci["release-gate-self-check"]
        restored_benchmark, = restores(self_check)
        for output in ("elixir", "otp"):
            self.assertEqual("${{ steps.pins.outputs." + output + " }}", ci["gate"]["outputs"][output])
            self.assertEqual(ci["gate"]["outputs"][output], warmer["toolchain"]["outputs"][output])
        self.assertEqual(
            next(step for step in warmer["toolchain"]["steps"] if step.get("id") == "pins"),
            next(step for step in ci["gate"]["steps"] if step.get("id") == "pins"),
        )
        # Each workflow reads the same pins through its own producer.
        benchmark_key = benchmark["with"]["key"].replace("needs.toolchain.outputs.", "needs.gate.outputs.")
        self.assertEqual({"key": benchmark_key, "path": benchmark["with"]["path"]}, restored_benchmark["with"])
        self.assertIn(template("latest", "needs.gate.outputs", "prod"), restored_benchmark["with"]["key"])
        steps = self_check["steps"]
        run = next(step for step in steps if "scripts/jwe_release_gates.py round" in step.get("run", ""))
        self.assertLess(steps.index(restored_benchmark), steps.index(run))
        self.assertIn('--build-directory "$RUNNER_TEMP/release-gate-build"', run["run"])


class TypeScriptWorkflowTest(unittest.TestCase):
    def test_package_metadata_and_root_ownership(self):
        sdk = ROOT / "sdks/typescript"
        for duplicate in (".github", ".tool-versions", "scripts/toolchain.sh",
                          "interop/elixir/.tool-versions", "interop/replay-v2/.tool-versions"):
            self.assertFalse((sdk / duplicate).exists(), duplicate)
        manifest = json.loads((sdk / "package.json").read_text())
        self.assertEqual("@request-seal/core", manifest["name"])
        repository = "https://github.com/baselabs/request_seal"
        self.assertEqual({"type": "git", "url": f"git+{repository}.git", "directory": "sdks/typescript"},
                         manifest["repository"])
        self.assertEqual({"url": repository + "/issues"}, manifest["bugs"])
        self.assertEqual(repository + "/tree/main/sdks/typescript#readme", manifest["homepage"])
        lock = json.loads((sdk / "package-lock.json").read_text())
        for entry in (lock, lock["packages"][""]):
            self.assertEqual(manifest["name"], entry["name"])
            self.assertEqual(manifest["version"], entry["version"])
            for field in ("repository", "bugs", "homepage"):
                if field in entry:
                    self.assertEqual(manifest[field], entry[field])
        self.assertEqual("* @corepay @palermo-git", (ROOT / ".github/CODEOWNERS").read_text().strip())
        updates = load_workflow((ROOT / ".github/dependabot.yml").read_text())["updates"]
        directories = {(item["package-ecosystem"], directory.lstrip("/"))
                       for item in updates for directory in
                       (item["directories"] if "directories" in item else [item["directory"]])}
        npm_directories = {path.parent.relative_to(ROOT).as_posix() for path in sdk.rglob("package-lock.json")
                           if "node_modules" not in path.parts}
        self.assertEqual(npm_directories, {directory for ecosystem, directory in directories
                                          if ecosystem == "npm" and directory.startswith("sdks/typescript")})
        self.assertIn(("mix", "sdks/typescript/interop/replay-v2"), directories)
        self.assertEqual(1, sum(item["package-ecosystem"] == "github-actions" for item in updates))

    def test_elixir_docs_link_to_public_sdk_source_outside_the_hex_archive(self):
        configuration = source_configuration(ROOT)
        paths = public_paths(ROOT)
        references = {"WORKTREE": (configuration, dict.fromkeys(paths, "100644"))}
        source = "https://github.com/baselabs/request_seal/blob/main/"
        published = configuration["documents"]
        for target in ("sdks/typescript/README.md", "sdks/typescript/CONTRIBUTING.md",
                       "sdks/typescript/SECURITY.md", "sdks/typescript/docs/releasing.md"):
            with self.subTest(target=target):
                self.assertNotIn(target, published)
                self.assertEqual([], first_party_link_errors(ROOT, "README.md", source + target, None,
                                                              published, references))
        for target, reason in (("sdks/typescript/missing.md", "missing"),
                               ("docs/adr/0044-qualify-hex-release-archives.md", "repository-only document")):
            errors = first_party_link_errors(ROOT, "README.md", source + target, None, published, references)
            self.assertTrue(any(reason in error for error in errors), errors)

    def test_sdk_workflow_preserves_lanes_and_uses_the_warmers_download_cache(self):
        ci = jobs(text("ci.yml"))
        warmer_jobs = jobs(text("cache-warmer.yml"))
        warmer = warmer_jobs["npm"]
        lookup = next(step for step in warmer["steps"] if step.get("id") == "npm-cache")
        save = next(step for step in warmer["steps"] if step_identity(step) == "actions/cache/save")
        cache = dict(lookup["with"])
        self.assertEqual("true", cache.pop("lookup-only"))
        self.assertEqual("~/.npm/_cacache", cache["path"])
        self.assertIn("hashFiles('sdks/typescript/**/package-lock.json')", cache["key"])
        self.assertEqual({"path": cache["path"], "key": "${{ steps.npm-cache.outputs.cache-primary-key }}"},
                         save["with"])
        self.assertEqual("${{ steps.npm-manager.outputs.npm }}", ci["gate"]["outputs"]["npm"])
        self.assertEqual(ci["gate"]["outputs"]["npm"], warmer_jobs["toolchain"]["outputs"]["npm"])
        self.assertEqual(
            next(step for step in warmer_jobs["toolchain"]["steps"] if step.get("id") == "npm-manager"),
            next(step for step in ci["gate"]["steps"] if step.get("id") == "npm-manager"),
        )
        self.assertEqual(
            [{"path": cache["path"], "key": cache["key"].replace("needs.toolchain.outputs.npm",
                                                               "steps.npm-manager.outputs.npm")}],
            [step["with"] for step in ci["gate"]["steps"] if step_identity(step) == "actions/cache/restore"],
        )
        cache["key"] = cache["key"].replace("needs.toolchain.outputs.npm", "needs.gate.outputs.npm")
        for name in ("ts-node", "ts-native", "ts-os-trust-denied", "ts-browsers", "ts-reciprocal"):
            with self.subTest(name=name):
                job = ci[name]
                self.assertEqual("gate", job["needs"])
                self.assertIn(name, ci["qualified"]["needs"])
                self.assertEqual({"shell": "bash", "working-directory": "sdks/typescript"}, job["defaults"]["run"])
                steps = job["steps"]
                restores = [step["with"] for step in steps if step_identity(step) == "actions/cache/restore"]
                self.assertEqual([] if name == "ts-os-trust-denied" else [cache], restores)
                commands = "\n".join(step.get("run", "") for step in steps)
                self.assertNotIn("GH_TOKEN", str(job))
                for command in re.findall(r"^npm ci[^\n]*", commands, re.M):
                    self.assertIn("--ignore-scripts", command)
                if name != "ts-os-trust-denied":
                    self.assertIn("npm ci --ignore-scripts", commands)
        reciprocal = "\n".join(step.get("run", "") for step in ci["ts-reciprocal"]["steps"])
        self.assertIn("mix deps.get --check-locked && mix hex.audit && mix deps.audit", reciprocal)
        self.assertIn("npm run typecheck --prefix interop/reciprocal", reciprocal)
        replay_peer = next(step for step in ci["ts-reciprocal"]["steps"]
                           if step.get("working-directory") == "sdks/typescript/interop/replay-v2")
        self.assertEqual("mix deps.get --check-locked && mix hex.audit && mix deps.audit && mix compile --warnings-as-errors",
                         replay_peer["run"])
        self.assertIn("test/replay-v2-reciprocal.test.ts", reciprocal)
        node = ci["ts-node"]["steps"]
        extraction = next(step for step in node if "extract-elixir-reasons" in step.get("run", ""))
        self.assertIn("77ba2b1f9affd7d58eeb95856279fc0396afc2c3^{commit}", extraction["run"])
        self.assertEqual({"REQUEST_SEAL_REPO": "${{ github.workspace }}"}, extraction["env"])
        self.assertLess(node.index(extraction), node.index({"uses": "./.github/actions/postgres"}))

    def test_npm_publisher_stages_only_the_checksum_bound_archive_then_verifies_registry(self):
        source = text("publish.yml")
        publication = jobs(source)
        prepare, stage, readback, consumer = [publication["npm-" + name] for name in
                                              ("prepare", "stage", "read-back", "published-package")]
        self.assertEqual("release-preflight", prepare["needs"])
        plan = publication["npm-stage-plan"]
        self.assertEqual("npm-prepare", plan["needs"])
        self.assertNotIn("environment", plan)
        self.assertEqual({"contents": "read"}, plan["permissions"])
        self.assertIn("inputs.package == '@request-seal/core' && needs.npm-prepare.outputs.action == 'stage'", plan["if"])
        self.assertEqual(["npm-prepare", "npm-stage-plan"], stage["needs"])
        self.assertNotIn("inputs.package", stage["if"])
        self.assertEqual("publish", stage["environment"])
        self.assertEqual({"contents": "read", "id-token": "write"}, stage["permissions"])
        self.assertEqual(["npm-prepare", "npm-stage"], readback["needs"])
        self.assertEqual(["npm-stage", "npm-read-back"], consumer["needs"])
        for job in (prepare, readback, consumer):
            self.assertNotIn("environment", job)
            self.assertNotIn("id-token", job.get("permissions", {}))
        for job in (prepare, plan, readback, consumer):
            self.assertIn("inputs.package == '@request-seal/core'", job["if"])
        for job in (prepare, plan, stage, readback, consumer):
            self.assertNotRegex(str(job), r"NODE_AUTH_TOKEN|NPM_TOKEN|secrets\.")
        prepare_steps = "\n".join(step.get("run", "") for step in prepare["steps"])
        sequence = ("registry-check.ts existing", "baselabs_request_seal_core-v",
                    "npm run build", "npm pack --json --ignore-scripts", "packaged CHANGELOG",
                    "registry-check.ts plan")
        order = [prepare_steps.index(command) for command in sequence]
        self.assertEqual(sorted(order), order)
        self.assertEqual("${{ steps.archive.outputs.artifact-id }}", prepare["outputs"]["archive-id"])
        self.assertEqual("${{ steps.inspect.outputs.sha256 }}", prepare["outputs"]["sha256"])
        self.assertEqual('test "$RELEASE_COMMIT" = "$GITHUB_SHA"',
                         next(step["run"] for step in stage["steps"]
                              if step.get("name") == "Require the dispatch commit for an npm provenance statement"))
        for job, operation in ((stage, 'npm stage publish "$RUNNER_TEMP/npm-inspected/package.tgz" --provenance --ignore-scripts'),
                               (readback, 'registry-check.ts" read-back')):
            download = next(step for step in job["steps"] if step_identity(step) == "actions/download-artifact")
            self.assertEqual("${{ needs.npm-prepare.outputs.archive-id }}", download["with"]["artifact-ids"])
            check = next(step for step in job["steps"] if "sha256sum --strict --check" in step.get("run", ""))
            self.assertEqual({"EXPECTED_SHA256": "${{ needs.npm-prepare.outputs.sha256 }}"}, check["env"])
            self.assertIn('printf \'%s  package.tgz\\n\' "$EXPECTED_SHA256" | sha256sum --strict --check', check["run"])
            command = next(step for step in job["steps"] if operation in step.get("run", ""))
            self.assertLess(job["steps"].index(download), job["steps"].index(check))
            self.assertLess(job["steps"].index(check), job["steps"].index(command))
        self.assertEqual(1, source.count("npm stage publish"))
        self.assertIn('"$PUBLISHED" = true',
                      "\n".join(step.get("run", "") for step in consumer["steps"]))
        self.assertIn("npm audit signatures", str(consumer))
        self.assertIn("${{ needs.npm-read-back.outputs.published }}", str(consumer))

    def test_npm_stage_has_no_checkout_or_project_execution(self):
        publication = jobs(text("publish.yml"))
        prepare, stage = (publication[name] for name in ("npm-prepare", "npm-stage"))
        self.assertEqual("${{ steps.pins.outputs.nodejs }}", prepare["outputs"]["nodejs"])
        self.assertEqual("${{ steps.manager.outputs.npm }}", prepare["outputs"]["npm"])
        steps = stage["steps"]
        self.assertNotIn("defaults", stage)
        self.assertEqual(["actions/setup-node", "actions/download-artifact"],
                         [step_identity(step) for step in steps if "uses" in step])
        self.assertEqual("${{ needs.npm-prepare.outputs.nodejs }}", steps[2]["with"]["node-version"])
        self.assertEqual({"EXPECTED_NODE": "${{ needs.npm-prepare.outputs.nodejs }}"}, steps[3]["env"])
        self.assertEqual({"EXPECTED_NPM": "${{ needs.npm-prepare.outputs.npm }}"}, steps[4]["env"])
        self.assertEqual("${{ runner.temp }}/npm-inspected", steps[5]["with"]["path"])
        self.assertEqual("${{ runner.temp }}/npm-inspected", steps[6]["working-directory"])
        self.assertEqual("${{ runner.temp }}", steps[4]["working-directory"])
        self.assertEqual("${{ runner.temp }}", steps[-1]["working-directory"])
        self.assertEqual([
            'test "$GITHUB_REF" = "refs/heads/$DEFAULT_BRANCH"',
            '[[ "$RELEASE_COMMIT" =~ ^[0-9a-f]{40}$ ]]',
            'test "$RELEASE_COMMIT" = "$GITHUB_SHA"',
            'test "$(node --version)" = "v$EXPECTED_NODE"',
            'npm install --global "npm@$EXPECTED_NPM" --ignore-scripts',
            'test "$(npm --version)" = "$EXPECTED_NPM"',
            '[[ "$EXPECTED_SHA256" =~ ^[0-9a-f]{64}$ ]]',
            'printf \'%s  package.tgz\\n\' "$EXPECTED_SHA256" | sha256sum --strict --check',
            'npm stage publish "$RUNNER_TEMP/npm-inspected/package.tgz" --provenance --ignore-scripts',
        ], [line for step in steps for line in step.get("run", "").splitlines()])

    def test_npm_retains_inspected_bytes_on_refusal_and_bundles_published_archives(self):
        publication = jobs(text("publish.yml"))
        prepare, readback = (publication[name] for name in ("npm-prepare", "npm-read-back"))
        self.assertIn("needs.npm-prepare.result == 'success'", readback["if"])
        self.assertEqual("${{ steps.inspect.outputs.version }}", prepare["outputs"]["version"])
        inspect = next(step for step in prepare["steps"] if step.get("id") == "inspect")
        self.assertIn("Path('artifacts/SHA256SUMS').write_text", inspect["run"])
        self.assertIn("git', 'ls-tree', '-rz', '--name-only', 'HEAD'", inspect["run"])
        self.assertIn("package.extractfile(member).read() == committed", inspect["run"])
        docs, plan, retained = prepare["steps"][-3:]
        self.assertEqual({"RELEASE_COMMIT": "${{ inputs.release_commit }}",
                          "VERSION": "${{ steps.inspect.outputs.version }}"}, docs["env"])
        for text_part in ("test -f site-dist/index.html", "--arg package '@request-seal/core'",
                          '--arg version "$VERSION" --arg commit "$RELEASE_COMMIT"',
                          "'{package: $package, version: $version, commit: $commit}' > site-dist/release.json",
                          "cd site-dist", 'tar -czf "../artifacts/request-seal-core-$VERSION-docs.tar.gz" -- *'):
            self.assertIn(text_part, docs["run"])
        self.assertEqual("registry", plan["id"])
        self.assertEqual("always() && steps.inspect.outcome == 'success' && steps.changelog.outcome == 'success'",
                         retained["if"])
        self.assertEqual("sdks/typescript/artifacts/", retained["with"]["path"])
        read, assembly, bundle = readback["steps"][-3:]
        self.assertEqual("readback", read["id"])
        self.assertEqual({"GH_TOKEN": "${{ github.token }}",
                          "RELEASE_COMMIT": "${{ inputs.release_commit }}"}, read["env"])
        self.assertIn('git show "$GITHUB_WORKFLOW_SHA:sdks/typescript/scripts/registry-check.ts"', read["run"])
        self.assertIn('node --experimental-strip-types --no-warnings "$verifier/registry-check.ts" read-back', read["run"])
        self.assertEqual("steps.readback.outputs.published == 'true'", assembly["if"])
        self.assertEqual(assembly["if"], bundle["if"])
        self.assertEqual({"VERSION": "${{ needs.npm-prepare.outputs.version }}"}, assembly["env"])
        for line in ('package="request-seal-core-$VERSION.tgz"', 'docs="request-seal-core-$VERSION-docs.tar.gz"',
                     'mv -- package.tgz "$package"', 'sha256sum "$package" "$docs" > SHA256SUMS',
                     'sha256sum --strict --check SHA256SUMS'):
            self.assertIn(line, assembly["run"].splitlines())
        self.assertEqual("release-assets", bundle["with"]["name"])
        self.assertEqual("true", bundle["with"]["overwrite"])
        self.assertEqual(["sdks/typescript/artifacts/" + name for name in (
            "request-seal-core-${{ needs.npm-prepare.outputs.version }}.tgz",
            "request-seal-core-${{ needs.npm-prepare.outputs.version }}-docs.tar.gz",
            "SHA256SUMS", "pack.json", "CHANGELOG.md", "registry.json", "provenance.json", "provenance.sigstore.json",
        )], bundle["with"]["path"].splitlines())

    def test_pages_is_dispatch_only_with_a_locked_sdk_build(self):
        pages = load_workflow(text("pages.yml"))
        self.assertEqual({"workflow_dispatch"}, set(pages["on"]))
        build, deploy = (pages["jobs"][name] for name in ("build", "deploy"))
        self.assertEqual("build", deploy["needs"])
        self.assertEqual("github-pages", build["environment"])
        self.assertEqual("github-pages", deploy["environment"]["name"])
        self.assertEqual(build["if"], deploy["if"])
        self.assertIn("github.actor", build["if"])
        self.assertIn("github.triggering_actor", build["if"])
        for job in (build, deploy):
            self.assertIn('test "$GITHUB_REF" = "refs/heads/$DEFAULT_BRANCH"', job["steps"][0]["run"])
        preflight = jobs(text("publish.yml"))["release-preflight"]["steps"]
        guard, checkout, ancestry, qualification, pins = build["steps"][:5]
        for actual, expected in zip((guard, checkout, ancestry, qualification),
                                    (*preflight[:3], preflight[-3])):
            self.assertEqual(expected, {key: value for key, value in actual.items() if key != "working-directory"})
            if "run" in actual:
                self.assertEqual(".", actual["working-directory"])
        self.assertEqual("pins", pins["id"])
        self.assertEqual({"contents": "read", "checks": "read"}, build["permissions"])
        self.assertEqual({"shell": "bash", "working-directory": "sdks/typescript"}, build["defaults"]["run"])
        self.assertEqual(["npm ci --ignore-scripts", "npm run docs"],
                         [step["run"] for step in build["steps"][-3:-1]])
        self.assertEqual({"path": "sdks/typescript/site-dist"}, build["steps"][-1]["with"])
        self.assertEqual({"pages": "write", "id-token": "write"}, deploy["permissions"])

    def test_shell_and_checkout_boundaries_cover_each_root_workflow(self):
        for path in workflows():
            workflow = load_workflow(path.read_text())
            defaults = workflow["defaults"]["run"]
            self.assertEqual("bash", defaults["shell"])
            for name, job in workflow["jobs"].items():
                self.assertEqual("bash", job.get("defaults", {"run": defaults})["run"]["shell"],
                                 (path.name, name))
                for step in job["steps"]:
                    self.assertEqual("bash", step.get("shell", "bash"))
                    if step_identity(step) == "actions/checkout":
                        self.assertEqual("false", step["with"]["persist-credentials"])


if __name__ == "__main__":
    unittest.main()
