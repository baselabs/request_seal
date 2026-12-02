#!/usr/bin/env python3
"""Run the qualification gate and changed-path proofs with the declared hosted toolchain."""
import argparse
from collections import Counter
import json
import os
import math
import re
import time
from pathlib import Path
import subprocess
import sys
import unittest

# Support the isolated, source-only invocations allowed by the local contract.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from release import development_snapshot, package_version, release_notes
from processes import cleanup_on_exit, command, install_signal_handlers, run, temporary_directory
from workflow_yaml import load as load_workflow

ROOT = Path(__file__).resolve().parents[1]

DIALYZER_SUPPRESSION_CHECK = r'''
unless File.lstat(".dialyzer_ignore.exs") == {:error, :enoent} do
  Mix.raise("Dialyzer suppression is forbidden: .dialyzer_ignore.exs")
end

if Keyword.has_key?(Mix.Project.config()[:dialyzer] || [], :ignore_warnings) do
  Mix.raise("Dialyzer suppression is forbidden: ignore_warnings in mix.exs")
end

for path <- ["mix.exs" | Path.wildcard("lib/**/*.{ex,exs}", match_dot: true)] do
  path
  |> File.read!()
  |> Code.string_to_quoted!(file: path)
  |> Macro.prewalk(fn
    {:ignore_warnings, _} when path == "mix.exs" ->
      Mix.raise("Dialyzer suppression is forbidden: ignore_warnings in mix.exs")

    {:@, _, [{:dialyzer, _, _}]} ->
      Mix.raise("Dialyzer suppression is forbidden: @dialyzer in #{path}")

    node ->
      node
  end)
end
'''


def check_dialyzer():
    run(["mix", "dialyzer"], extra_env={"MIX_ENV": "dev"})


def check_dialyzer_source():
    run(["mix", "run", "--no-start", "--no-compile", "--no-deps-check",
         "-e", DIALYZER_SUPPRESSION_CHECK], extra_env={"MIX_ENV": "dev"})


SDK = ROOT / "sdks/typescript"


def hex_declaration_differences(declared, prepared, field=""):
    missing = object()
    pending = [(field, declared, prepared)]
    while pending:
        field, declared, prepared = pending.pop()
        if declared is missing:
            yield f"{field}: declared <missing>, Hex produced {prepared!r}"
        elif prepared is missing:
            yield f"{field}: declared {declared!r}, Hex produced <missing>"
        elif isinstance(declared, dict) and isinstance(prepared, dict):
            for key in sorted(declared.keys() | prepared.keys(), reverse=True):
                path = f"{field}.{key}" if field else key
                pending.append((path, declared.get(key, missing), prepared.get(key, missing)))
        elif field == "request_seal.files" and isinstance(declared, list) and all(isinstance(path, str) for path in declared):
            declared_counts, prepared_counts = Counter(declared), Counter(prepared)
            for path in sorted(declared_counts.keys() | prepared_counts.keys()):
                before, after = declared_counts[path], prepared_counts[path]
                if before != after:
                    yield f"{field}[{path!r}]: declared count {before}, Hex count {after}"
        elif type(declared) is not type(prepared) or declared != prepared:
            yield f"{field or '.github/hex-packages.json'}: declared {declared!r}, Hex produced {prepared!r}"


def check_hex_declaration():
    # Start Mix directly to keep its archive paths available for metadata preparation.
    metadata = run(["elixir", "-e", """
Mix.start()

Mix.Project.in_project(:request_seal, ".", fn _project ->
  Mix.Hex.start()
  task = Mix.Task.get!("hex.build")
  %{meta: metadata} = task.prepare_package()
  requirements = Map.new(metadata.requirements, &Map.pop!(&1, :name))
  files =
    Enum.flat_map(metadata.files, fn path ->
      case File.lstat!(path).type do
        :regular -> [path]
        :directory -> []
        _ -> Mix.raise("Hex package path must be a regular file: #{inspect(path)}")
      end
    end)

  descriptor = %{name: metadata.name, app: metadata.app, directory: ".",
                 requirements: requirements, files: files}
  IO.puts(["REQUESTSEAL_HEX\t", :json.encode(descriptor)])
end)
"""], extra_env={"MIX_ENV": "dev"}, stdout=subprocess.PIPE, text=True, timeout=120)
    marker = "REQUESTSEAL_HEX\t"
    descriptor, = (json.loads(line[len(marker):]) for line in metadata.stdout.splitlines()
                   if line.startswith(marker))
    name = descriptor.pop("name")
    declarations = json.loads((ROOT / ".github/hex-packages.json").read_text())
    differences = list(hex_declaration_differences(declarations, {"request_seal": descriptor}))
    if name != "request_seal":
        differences.append(f"request_seal.name: declared 'request_seal', Hex produced {name!r}")
    if differences:
        raise ValueError(".github/hex-packages.json differs from Hex package metadata:\n" + "\n".join(differences))


def check_dependency_locks():
    names = ("mix.exs", "mix.lock", "package.json", "package-lock.json")
    listing = run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--",
                   *(f":(glob)**/{name}" for name in names)],
                  capture_output=True, text=True).stdout
    paths = {ROOT / name for name in listing.split("\0") if name and (ROOT / name).is_file()}
    # The root project's test environment exposes its conditional dependencies.
    for directory in sorted({path.parent for path in paths if path.name in names[:2]}):
        if not all((directory / name).is_file() for name in names[:2]):
            raise ValueError(f"{directory.relative_to(ROOT)}: mix.exs and mix.lock must be committed together")
        mix_env = "dev"
        if directory == ROOT:
            mix_env = "test"
        elif directory.is_relative_to(ROOT / "bench/release_gates"):
            mix_env = "prod"
        with temporary_directory(prefix="requestseal-lock-") as scratch:
            environment = {"MIX_ENV": mix_env, "MIX_DEPS_PATH": str(Path(scratch) / "deps"),
                           "MIX_BUILD_PATH": str(Path(scratch) / "build")}
            run(["mix", "deps.get", "--check-locked"], directory, extra_env=environment)
            run(["mix", "deps.unlock", "--check-unused"], directory, extra_env=environment)
    for directory in sorted({path.parent for path in paths if path.name in names[2:]}):
        if not all((directory / name).is_file() for name in names[2:]):
            raise ValueError(f"{directory.relative_to(ROOT)}: package.json and package-lock.json must be committed together")
        run(["npm", "ci", "--ignore-scripts", "--no-audit", "--dry-run"], directory)


def check_postgres_declaration():
    reference = (ROOT / ".github/postgres.ref").read_text().removesuffix("\n")
    if not re.fullmatch(r"ghcr\.io/baselabs/postgres:\d+\.\d+-inputs-[0-9a-f]{64}@sha256:[0-9a-f]{64}", reference):
        raise ValueError(".github/postgres.ref must name the platform image by tag and digest")


# These tooling tests consume generated docs, released artifacts, or live processes and sockets.
# Everything else in test/*_test.py runs on source or tooling fixtures in the gate.
PYTHON_PROOFS = (
    "http_deadline_test.",
    "http_proxy_test.",
    "processes_test.",
    "public_docs_test.NotebookProcessTest.",
    "process_integration_test.ProcessIntegrationTest.test_beam_death_",
    "process_integration_test.ProcessIntegrationTest.test_cleanup_pipe_",
    "documentation_links_test.DocumentationLinksTest.test_current_and_published_",
    "documentation_links_test.DocumentationLinksTest.test_failed_published_",
    "documentation_links_test.DocumentationLinksTest.test_missing_pages_",
    "documentation_links_test.DocumentationLinksTest.test_current_output_",
    "documentation_links_test.DocumentationLinksTest.test_check_run_builds_",
    "documentation_links_test.DocumentationLinksTest.test_every_approved_",
    "documentation_links_test.DocumentationLinksTest.test_released_hex_",
    "documentation_links_test.DocumentationLinksTest.test_unavailable_published_",
    "release_test.ReleaseIdentityTest.test_dispatch_and_push_fetch_",
    "release_test.DestinationRegressionTest.test_redirect_failure_",
    "release_test.DestinationRegressionTest.test_decode_failure_",
    "release_test.DestinationRegressionTest.test_slow_drip_",
    "release_test.DestinationRegressionTest.test_body_reads_",
    "release_test.DestinationRegressionTest.test_truncated_body_",
    "release_test.DestinationRegressionTest.test_issue_number_redirect_",
    "release_test.ReleaseWorkflowTest.test_postpublication_check_",
    "release_test.ReleaseWorkflowTest.test_live_http_",
    "release_test.ReleaseWorkflowTest.test_permanent_http_",
    "release_test.ReleaseWorkflowTest.test_429_retry_",
    "release_test.ReleaseWorkflowTest.test_socket_timeout_",
)


def python_checks(*, proofs):
    def cases(suite):
        for item in suite:
            if isinstance(item, unittest.TestSuite):
                yield from cases(item)
            else:
                yield item

    discovered = unittest.defaultTestLoader.discover(str(ROOT / "test"), pattern="*_test.py")
    suite = unittest.TestSuite(test for test in cases(discovered) if
                               test.id().startswith(PYTHON_PROOFS) == proofs)
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)


def check_gate():
    run(["scripts/toolchain.sh", "--self-test"])
    check_ci_actions()
    check_dco()
    check_corpus_release()
    run(["mix", "format", "--check-formatted"])
    run(["mix", "format", "--check-formatted"], ROOT / "tools/notebooks")
    check_hex_declaration()
    check_postgres_declaration()
    check_dialyzer_source()
    run([sys.executable, "-I", "-B", "scripts/check_docs.py", "--source-only"])
    from verify_corpus import verify
    if any((ROOT / "corpus").rglob(".DS_Store")):
        raise ValueError("Refusing to package corpus containing .DS_Store")
    verify(ROOT / "corpus")
    check_dependency_locks()
    python_checks(proofs=False)
    run([sys.executable, "-I", "-B", "-m", "unittest", "discover", "-v", "-s", "test",
         "-p", "toolchain_test.py"], SDK)
    run([sys.executable, "-I", "-B", "-m", "unittest", "discover", "-v", "-s", "test",
         "-p", "dco_test.py"], SDK)
    run([sys.executable, "-I", "-B", "scripts/check-dco.py"], SDK)


def check_dco(root=ROOT):
    """Require the author's DCO trailer from the first addition of IPR.md onward."""
    def git(*arguments):
        return run(["git", *arguments], cwd=root, capture_output=True, text=True, timeout=30).stdout

    if git("rev-parse", "--is-shallow-repository").strip() != "false":
        raise ValueError("DCO check requires full Git history")
    additions = git("log", "--first-parent", "--diff-filter=A", "--format=%H",
                    "--reverse", "HEAD", "--", "IPR.md").splitlines()
    if not additions:
        raise ValueError("DCO check could not find the IPR.md introduction")

    # Include the introduction and every reachable commit outside its parent history.
    format_string = "%H%n%an <%ae>%n%(trailers:key=Signed-off-by,valueonly,unfold=true)"
    history = git("log", "-z", f"--format={format_string}", "HEAD", f"{additions[0]}^!")
    missing = []
    for record in history.rstrip("\0").split("\0"):
        commit, author, signoffs = record.split("\n", 2)
        if author not in signoffs.split("\n"):
            missing.append(commit)
    if missing:
        raise ValueError("DCO check requires a matching Signed-off-by trailer on: " + ", ".join(missing))
    print("PASS: DCO sign-offs match commit authors")


def execute_notebook(script, completion, timeout=300, maximum_output=1_048_576):
    """Execute a real exported notebook with bounded bytes, time, and descendants."""
    if not math.isfinite(timeout) or timeout <= 0 or maximum_output <= 0:
        raise ValueError("Notebook execution limits must be positive and finite")
    if not completion or "\n" in completion or "\r" in completion:
        raise ValueError("Notebook completion must be one nonempty line")
    script = Path(script).resolve(strict=True)
    # Run from the script's own directory with a private Mix.install cache: a
    # path dependency must not land inside this repository's Mix project, and
    # an inherited MIX_HOME (version-manager shims export one) would otherwise
    # gate the notebook on a shared install cache it never declared.
    environment = dict(os.environ)
    environment["MIX_INSTALL_DIR"] = str(script.parent / "mix_install")
    # Select the project's runtime before leaving its version-manager scope.
    # Notebook code still runs outside the project, with the usual empty argv.
    bootstrap = ("[script] = System.argv(); System.argv([]); "
                 "File.cd!(Path.dirname(script)); Code.require_file(script)")
    with command(["elixir", "-e", bootstrap, "--", str(script)], cwd=ROOT, env=environment,
                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        output = read_notebook(process, timeout, maximum_output)
    if process.returncode:
        raise ValueError(f"Notebook failed ({process.returncode}):\n{output}")
    if output.splitlines().count(completion) != 1:
        raise ValueError(f"Notebook did not complete exactly once:\n{output}")
    return output, process.returncode


def read_notebook(process, timeout, maximum_output):
    deadline = time.monotonic() + timeout
    output = bytearray()
    events = process.events
    def unregister_output():
        if process.stdout.fileno() in events.files:
            events.unregister(process.stdout)

    with cleanup_on_exit(unregister_output):
        events.register(process.stdout, "output")
        while process.stdout.fileno() in events.files or not events.exited:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Notebook execution deadline exceeded:\n" + output.decode("utf-8", errors="replace"))
            for fd, _ in events.select(remaining):
                chunk = os.read(fd, 65536)
                if not chunk:
                    events.unregister(fd)
                    continue
                if len(output) + len(chunk) > maximum_output:
                    raise ValueError("Notebook output limit exceeded:\n" + output.decode("utf-8", errors="replace"))
                output.extend(chunk)
    return output.decode("utf-8")


PINNED_ACTION = re.compile(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}")
POSTGRES_ACTION = "./.github/actions/postgres"


def ci_action_errors(workflow, required_actions=None):
    """Require the build's essential actions and immutable commit identities.

    Local workflow calls and the PostgreSQL composite are fixed by the checked-out commit."""
    errors = []
    try:
        workflow = load_workflow(workflow)
    except ValueError as error:
        return [f"CI workflow YAML: {error}"]
    jobs = workflow.get("jobs", {})
    if not isinstance(jobs, dict) or any(not isinstance(job, dict) for job in jobs.values()):
        return ["CI workflow jobs must be mappings"]
    calls, actions = [], []
    for job in jobs.values():
        if "uses" in job:
            calls.append(job["uses"])
        steps = job.get("steps", [])
        if not isinstance(steps, list) or any(not isinstance(step, dict) for step in steps):
            return ["CI workflow steps must be mappings"]
        actions.extend(step["uses"] for step in steps if "uses" in step)
    if required_actions is None:
        required_actions = {"actions/checkout", "erlef/setup-beam", "actions/setup-python", "actions/setup-node"}
    local = re.compile(r"\./\.github/workflows/[A-Za-z0-9_.-]+\.yml")
    if (not required_actions.issubset({ref.split("@", 1)[0] for ref in [*calls, *actions] if isinstance(ref, str)})
            or any(not isinstance(call, str) or not local.fullmatch(call) or ".." in call for call in calls)
            or any(not isinstance(action, str) or
                   (action != POSTGRES_ACTION and not PINNED_ACTION.fullmatch(action)) for action in actions)):
        errors.append("CI actions must use immutable commit identities")
    return errors


def check_ci_actions():
    workflows = ROOT / ".github/workflows"
    errors = ci_action_errors((workflows / "ci.yml").read_text(), {
        "actions/checkout", "erlef/setup-beam", "actions/setup-python", "actions/setup-node",
        "actions/attest", "baselabs/.github/.github/actions/hex-publish", POSTGRES_ACTION,
        "denoland/setup-deno", "oven-sh/setup-bun",
    })
    errors += ci_action_errors((workflows / "publish.yml").read_text(), {
        "actions/checkout", "erlef/setup-beam", "actions/setup-python", "actions/setup-node",
        "actions/upload-artifact", "actions/download-artifact",
        "baselabs/.github/.github/actions/hex-publish",
    })
    for workflow in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        errors += [f"{workflow.name}: {error}" for error in ci_action_errors(workflow.read_text(), set())]
    action = load_workflow((ROOT / POSTGRES_ACTION / "action.yml").read_text())["runs"]
    if action["using"] != "composite" or any(
            "uses" in step and not PINNED_ACTION.fullmatch(step["uses"]) for step in action["steps"]):
        errors.append("Platform PostgreSQL must be a composite with immutable external actions")
    if errors:
        raise ValueError("\n".join(errors))
    print("PASS: CI actions use immutable commits")


def corpus_release_errors(sources):
    """Publication refuses mismatched package, corpus, or release-note identities."""
    import json
    try:
        version = package_version(sources["mix.exs"])
    except ValueError as error:
        return [str(error)]
    try:
        release = json.loads(sources["corpus/index.json"]).get("elixir_release")
    except (ValueError, AttributeError):
        release = None
    if release != "v" + version:
        return [f"corpus/index.json: elixir_release must be v{version} to match mix.exs"]
    if not development_snapshot(version):
        try:
            release_notes(sources.get("CHANGELOG.md", ""), version)
        except ValueError as error:
            return [str(error)]
    return []


def check_corpus_release():
    errors = corpus_release_errors({path: (ROOT / path).read_text() for path in ("mix.exs", "corpus/index.json", "CHANGELOG.md")})
    if errors:
        raise ValueError("\n".join(errors))
    print("PASS: corpus/index.json elixir_release matches the package version")


def check_sbom():
    from sbom import generate
    with temporary_directory(prefix="sbom-check-") as directory:
        generate(Path(directory) / "sbom.cdx.json")


def normalize_exdoc_inventory(output, project_root=ROOT):
    # ExDoc 0.40 emits absolute paths for copied Livebooks in its cleanup inventory.
    # Keep cleanup functional without including developer paths in served artifacts.
    output = output.resolve()
    project_root = project_root.resolve()
    for inventory in sorted(output.glob(".build*")):
        if not inventory.is_file() or inventory.is_symlink():
            raise ValueError("ExDoc inventory must be a regular generated file")
        entries = []
        for value in inventory.read_text().splitlines():
            item = Path(value)
            target = (item if item.is_absolute() else output / item).resolve()
            # EPUB uses paths relative to the invoking project; HTML/Markdown
            # inventories use paths relative to their output directory.
            if not item.is_absolute() and not target.is_file() and inventory.name == ".build.epub":
                target = (project_root / item).resolve()
            if not target.is_relative_to(output) or not target.is_file():
                raise ValueError("ExDoc inventory targets a missing or outside file")
            entries.append(target.relative_to(output).as_posix())
        inventory.write_text("".join(entry + "\n" for entry in entries))


def doc_link_errors(output):
    # Every relative link in generated HTML must reach an existing file and,
    # when it names a fragment, an element id in that file. A summary copied
    # onto another page keeps its module-local links, which break there.
    from html import unescape
    from html.parser import HTMLParser
    from urllib.parse import unquote, urlsplit

    class Collector(HTMLParser):
        def __init__(self):
            super().__init__()
            self.ids, self.hrefs = set(), []

        def handle_starttag(self, tag, attrs):
            for name, value in attrs:
                if name == "id" and value is not None:
                    self.ids.add(unescape(value))
                elif name == "href" and tag == "a" and value is not None:
                    self.hrefs.append(value)

    pages = {}
    for page in sorted(output.rglob("*.html")):
        collector = Collector()
        collector.feed(page.read_text())
        pages[page.resolve()] = collector
    errors = []
    version = package_version((ROOT / "mix.exs").read_text())
    current_hexdocs = {"hexdocs.pm": "/request_seal/" + version + "/", "request-seal.hexdocs.pm": "/" + version + "/"}
    for page, collector in pages.items():
        for href in collector.hrefs:
            parts = urlsplit(href)
            prefix = current_hexdocs.get(parts.netloc)
            if parts.scheme == "https" and prefix and parts.path.startswith(prefix):
                # Absolute authored links to this version must retain the same
                # generated-page and fragment checks as local ExDoc links.
                parts = parts._replace(scheme="", netloc="", path=parts.path[len(prefix):])
            if parts.scheme or parts.netloc or href.startswith("//"):
                continue
            target = (page.parent / unquote(parts.path)).resolve() if parts.path else page
            if not target.is_relative_to(output.resolve()) or not target.is_file():
                errors.append(f"{page.relative_to(output.resolve()).as_posix()}: {href} has no target")
                continue
            fragment = unquote(parts.fragment)
            if fragment and target.suffix == ".html" and fragment not in pages[target].ids:
                errors.append(f"{page.relative_to(output.resolve()).as_posix()}: {href} has no target")
    return errors


def check_doc_links(output):
    errors = doc_link_errors(output)
    if errors:
        raise ValueError("Generated documentation has broken links:\n" + "\n".join(errors))


def check_documentation():
    with temporary_directory(prefix="requestseal-docs-") as scratch:
        output = Path(scratch) / "current"
        run(["mix", "docs", "--warnings-as-errors", "--output", output], extra_env={"MIX_ENV": "dev"})
        run([sys.executable, "scripts/check_docs.py", "--docs-output", output])
        normalize_exdoc_inventory(output)
        check_doc_links(output)


def notebooks():
    from check_optional_clients import packed_source, running_toolchain
    tooling = ROOT / "tools/notebooks"
    run(["mix", "deps.get", "--check-locked"], tooling)
    run(["mix", "hex.audit"], tooling)
    run(["mix", "deps.audit"], tooling)
    run(["mix", "run", "--no-start", "check.exs", "--self-test"], tooling)
    _, runtime_path = running_toolchain()
    with packed_source(runtime_path) as source, temporary_directory(prefix="requestseal-notebooks-") as temporary:
        scratch = Path(temporary)
        run(["mix", "run", "--no-start", "check.exs", str(scratch)], tooling,
            extra_env={"REQUESTSEAL_PYTHON": sys.executable, "REQUESTSEAL_PACKED_SOURCE": str(source)})
        execute_notebooks(scratch)


def execute_notebooks(scratch):
    manifest = json.loads((scratch / "manifest.json").read_text())
    for entry in manifest:
        output, _ = execute_notebook(scratch / entry["script"], entry["completion"])
        print("\n".join(line for line in output.splitlines() if line != entry["completion"]))
        print(f'PASS {entry["notebook"]}: {entry["cells"]} nonempty Elixir cells exported; completion receipt verified')
    print(f"PASS {len(manifest)} notebooks; no external peer or UI acceptance claimed")


def test_proofs():
    run(["mix", "test", "--warnings-as-errors"])
    run([sys.executable, "scripts/check_optional_clients.py"])
    run(["mix", "run", "scripts/check_corpus_mutations.exs"], extra_env={"MIX_ENV": "test"})


def analysis_proofs():
    run(["mix", "deps.get", "--check-locked"], extra_env={"MIX_ENV": "dev"})
    run(["mix", "compile", "--warnings-as-errors"], extra_env={"MIX_ENV": "dev"})
    check_dialyzer()
    run([sys.executable, "-B", "scripts/check_jose_libraries.py"])
    python_checks(proofs=True)
    check_documentation()
    run(["mix", "hex.audit"])
    run(["mix", "deps.audit"], extra_env={"MIX_ENV": "dev"})
    notebooks()


def sdk_proofs():
    for directory in (SDK, SDK / "interop", SDK / "interop/adapters", SDK / "interop/migration"):
        run(["npm", "ci", "--ignore-scripts"], directory)
    for task in ("build", "test", "self-checks", "conformance", "pack:check", "docs"):
        run(["npm", "run", task], SDK)
    run(["node", "--experimental-strip-types", "--no-warnings", "--test", "--test-reporter=spec",
         "interop/migration/claims.test.ts"], SDK)


def covering_proofs(base):
    merge_base = run(["git", "merge-base", "HEAD", base], capture_output=True, text=True).stdout.strip()
    sources = run(["git", "diff", "--name-only", "--no-renames", "-z", merge_base, "--"],
                  capture_output=True, text=True).stdout
    untracked = run(["git", "ls-files", "--others", "--exclude-standard", "-z"],
                    capture_output=True, text=True).stdout
    paths = set((sources + untracked).split("\0")) - {""}
    shared = any(path.startswith((".github/", "scripts/", "corpus/")) or path == ".tool-versions"
                 for path in paths)
    elixir = any(not path.startswith(("sdks/", "documentation/", "docs/", "livebooks/", "tools/notebooks/"))
                 and not path.endswith((".md", ".livemd")) for path in paths)
    if shared or elixir:
        run(["mix", "deps.get", "--check-locked"], extra_env={"MIX_ENV": "test"})
        test_proofs()
    if shared or any(not path.startswith("sdks/") for path in paths):
        analysis_proofs()
    if shared or any(path.startswith(("sdks/typescript/", "lib/", "config/")) or path in {"mix.exs", "mix.lock"}
                     for path in paths):
        sdk_proofs()


if __name__ == "__main__":
    install_signal_handlers()
    class SelectCheck(argparse.Action):
        def __call__(self, parser, namespace, values, option_string=None):
            selected = getattr(namespace, self.dest) or []
            setattr(namespace, self.dest, [*selected, option_string])

    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--notebooks-only", action="store_true",
                       help="Run only notebooks; cannot combine with focused check flags")
    modes.add_argument("--gate", action="store_true",
                       help="Run only the hosted gate battery; cannot combine with focused check flags")
    modes.add_argument("--proofs", choices=("tests", "analysis"),
                       help="Run one hosted Elixir proof shard; cannot combine with focused check flags")
    parser.add_argument("--base", default="origin/main",
                        help="Comparison ref for the changed-path proofs after the declared gate commands")
    for flag in ("--ci-actions-only", "--corpus-release-only", "--sbom-only"):
        parser.add_argument(flag, dest="focused_checks", action=SelectCheck, nargs=0,
                            help="Run only this check; can combine with other focused checks, "
                                 "but not with --notebooks-only, --gate, or --proofs")
    args = parser.parse_args()
    if args.focused_checks and (args.notebooks_only or args.gate or args.proofs):
        mode = "--notebooks-only" if args.notebooks_only else "--gate" if args.gate else "--proofs"
        parser.error(f"argument {mode}: not allowed with argument {args.focused_checks[0]}")
    try:
        focused = [
            ("--ci-actions-only", check_ci_actions),
            ("--corpus-release-only", check_corpus_release),
            ("--sbom-only", check_sbom),
        ]
        if args.focused_checks:
            for flag, operation in focused:
                if flag in args.focused_checks:
                    operation()
            raise SystemExit(0)
        if args.notebooks_only:
            check_ci_actions()
            run(["mix", "format", "--check-formatted"], ROOT / "tools/notebooks")
            notebooks()
        elif args.proofs == "tests":
            test_proofs()
        elif args.proofs == "analysis":
            analysis_proofs()
        elif args.gate:
            check_gate()
        else:
            run([sys.executable, "-B", "scripts/covering_parity.py", "gate"])
            covering_proofs(args.base)
    except subprocess.TimeoutExpired as error:
        raise SystemExit(f"Command deadline exceeded after {error.timeout}s: {error.cmd}")
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode)
    except (ValueError, TimeoutError) as error:
        raise SystemExit(str(error))
    print("PASS: selected RequestSeal checks")
