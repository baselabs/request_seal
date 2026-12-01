import hashlib
import importlib.util
import json
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = ROOT.parents[1]
spec = importlib.util.spec_from_file_location('package_manager', ROOT / 'scripts/package-manager.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
MANIFEST = ROOT.joinpath('package.json').read_text()
CI = (REPOSITORY / '.github/workflows/ci.yml').read_text()


def read_outputs(source):
    return dict(line.split('=', 1) for line in source.splitlines())


def shared_outputs():
    child = subprocess.run(['scripts/toolchain.sh'], cwd=REPOSITORY, text=True,
                           capture_output=True, check=True, timeout=10)
    return read_outputs(child.stdout)


class ToolchainTest(unittest.TestCase):
    def test_shared_reader_identity_and_executable_mode(self):
        reader = REPOSITORY / 'scripts/toolchain.sh'
        self.assertEqual(hashlib.sha256(reader.read_bytes()).hexdigest(),
                         '25bbfa023b7f031256428b498fe300fcc460988fea81277072355e4c0d933764')
        # Git records one executable bit; the checkout's umask decides group and other bits.
        index = subprocess.run(['git', 'ls-files', '-s', '--', 'scripts/toolchain.sh'], cwd=REPOSITORY,
                               capture_output=True, text=True, check=True).stdout.split()
        self.assertEqual(index[0], '100755')
        self.assertEqual(reader.stat().st_mode & stat.S_IXUSR, stat.S_IXUSR)

    def test_complete_exact_inventory_through_shared_outputs(self):
        actual = shared_outputs()
        tools = {'nodejs', 'deno', 'bun', 'elixir', 'erlang', 'python'}
        self.assertEqual(set(actual), tools | {name + '_lanes' for name in tools} | {'otp', 'beam_lanes'})
        self.assertEqual([actual['nodejs'], *json.loads(actual['nodejs_lanes'])],
                         ['24.21.0', '22.12.0', '22.23.1', '26.11.1'])
        self.assertEqual(actual['deno'], '2.5.6')
        self.assertEqual(json.loads(actual['deno_lanes']), ['2.9.7'])
        self.assertEqual(actual['bun'], '1.3.14')
        self.assertRegex(actual['elixir'], r'^1\.20\.\d+-otp-29$')
        self.assertEqual(actual['otp'], actual['erlang'])
        self.assertRegex(actual['otp'], r'^29\.\d+\.\d+$')
        self.assertEqual(actual['python'], '3.14.7')
        for tool in tools:
            values = [actual[tool], *json.loads(actual[tool + '_lanes'])]
            pattern = r'\d+\.\d+\.\d+-otp-\d+' if tool == 'elixir' else r'\d+\.\d+\.\d+(?:\.\d+)?'
            self.assertEqual(len(set(values)), len(values), tool)
            for value in values:
                self.assertRegex(value, '^' + pattern + '$')
        for tool in ('bun', 'python'):
            self.assertEqual(json.loads(actual[tool + '_lanes']), [], tool)
        for probe in json.loads(actual['deno_lanes']):
            self.assertGreater(tuple(map(int, probe.split('.'))), tuple(map(int, actual['deno'].split('.'))))

    def test_matrices_use_every_shared_lane_without_rereading_declarations(self):
        job = CI.split('      - name: Compose runtime matrices from shared outputs\n')[1].split('      - name: Check the SDK toolchain contracts')[0]
        self.assertIn('id: sdk-matrix', job)
        bindings = {'NODEJS': 'nodejs', 'NODEJS_LANES': 'nodejs_lanes',
                    'DENO': 'deno', 'DENO_LANES': 'deno_lanes', 'BUN': 'bun'}
        for name, output in bindings.items():
            self.assertIn(f'{name}: ${{{{ steps.pins.outputs.{output} }}}}', job)
        script = textwrap.dedent(job.split("<<'PYTHON'\n")[1].split('          PYTHON')[0])
        versions = shared_outputs()
        # A changed default and extra lanes must flow through the actual workflow body.
        variants = [versions, {**versions, 'nodejs': '30.1.2', 'nodejs_lanes': '["28.1.0","26.2.3"]',
                               'deno': '3.1.0', 'deno_lanes': '["3.2.0","3.3.0"]', 'bun': '2.1.0'}]
        for variant in variants:
            with self.subTest(nodejs=variant['nodejs']):
                child = subprocess.run([sys.executable, '-I', '-B', '-c', script], cwd=ROOT,
                                       env={name: variant[output] for name, output in bindings.items()},
                                       text=True, capture_output=True, check=True, timeout=10)
                actual = {name: json.loads(value) for name, value in read_outputs(child.stdout).items()}
                self.assertEqual(actual, {
                    'nodes': [variant['nodejs'], *json.loads(variant['nodejs_lanes'])],
                    'native': [{'runtime': 'deno', 'version': variant['deno']},
                               {'runtime': 'bun', 'version': variant['bun']}],
                    'deno_os_trust': json.loads(variant['deno_lanes']),
                })

    def test_deno_runs_without_the_python_library_path(self):
        # setup-python exports LD_LIBRARY_PATH; Deno refuses to spawn subprocesses
        # under a scoped --allow-run while it is set.
        jobs = dict(re.findall(r'^  ([a-z][a-z0-9-]*):\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)',
                               CI.split('jobs:\n', 1)[1], re.M | re.S))
        checked = 0
        for job, body in jobs.items():
            if 'uses: actions/setup-python@' not in body:
                continue
            for script in re.findall(r"run: \|\n((?:          .*\n)+)", body):
                if re.search(r"^\s+(?:bash scripts/red-proof\.sh )?deno (?:test|run)\b", script, re.M):
                    with self.subTest(job=job):
                        self.assertLess(script.index('unset LD_LIBRARY_PATH'),
                                        re.search(r"^\s+(?:bash scripts/red-proof\.sh )?deno ", script, re.M).start())
                    checked += 1
        self.assertEqual(checked, 2, 'both Deno steps after setup-python are checked')

    def test_native_version_probes_are_separate_from_deno_test_library_path_changes(self):
        for name, command in (
            ('Refuse a different native runtime version', 'scripts/toolchain.sh --installed "$EXPECTED_RUNTIME=$EXPECTED_VERSION"'),
            ('Refuse a different Deno version', 'scripts/toolchain.sh --installed "deno=$EXPECTED_DENO"'),
        ):
            step = CI.split(f'      - name: {name}\n', 1)[1].split('      - ', 1)[0]
            self.assertIn('run: ' + command, step)
            self.assertNotIn('LD_LIBRARY_PATH', step)
            self.assertNotIn('--allow-run', step)

    def test_python_refusal_accepts_the_pin_and_rejects_a_mismatch(self):
        for expected, status in ((shared_outputs()['python'], 0), ('0.0.0', 1)):
            with self.subTest(expected=expected):
                child = subprocess.run(['scripts/toolchain.sh', '--installed', f'python={expected}'], cwd=REPOSITORY,
                                       text=True, capture_output=True, timeout=10)
                self.assertEqual(child.returncode, status, child.stderr)

    def test_no_repository_owned_runtime_declaration_reader_remains(self):
        self.assertFalse((ROOT / 'scripts/tool-versions.py').exists())
        for script in (ROOT / 'scripts').iterdir():
            if script.is_file() and script.name != 'toolchain.sh':
                self.assertNotIn('.tool-versions', script.read_text(), str(script.relative_to(ROOT)))
        for name in ('runtime-matrix.test.ts', 'foundation-fixes.test.ts', 'reciprocal.test.ts'):
            source = (ROOT / 'test' / name).read_text()
            self.assertIn('readToolchain(', source)
            self.assertNotRegex(source, r'(?:read|readFileSync)\([^\n]*\.tool-versions')
        helper = (ROOT / 'test/support/toolchain.ts').read_text()
        self.assertIn("spawnSync('../../scripts/toolchain.sh'", helper)
        self.assertNotIn('readFileSync', helper)

    def test_requires_an_exact_npm_package_manager(self):
        self.assertEqual(module.read_npm(MANIFEST), '11.19.0')
        for manager in (None, 11, 'npm@11', 'npm@latest', 'pnpm@10.0.0', 'npm@11.19.0+sha512.abc'):
            manifest = json.loads(MANIFEST)
            manifest['packageManager'] = manager
            with self.subTest(manager=manager), self.assertRaises(ValueError):
                module.read_npm(json.dumps(manifest))
        with self.assertRaises(ValueError):
            module.read_npm('{}')

    def test_every_repository_manifest_declares_the_selected_manager(self):
        self.assertEqual(module.check_managers(ROOT), module.read_npm(MANIFEST))
        with tempfile.TemporaryDirectory(prefix='request-seal-managers-') as directory:
            root = Path(directory)
            manifests = ['package.json', *[str(path.relative_to(ROOT)) for path in (ROOT / 'interop').rglob('package.json')
                                          if 'node_modules' not in path.parts]]
            for relative in manifests:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(MANIFEST)
            self.assertEqual(module.check_managers(root), module.read_npm(MANIFEST))
            target = root / 'interop/adapters/package.json'
            target.write_text(json.dumps({'packageManager': 'npm@99.0.0'}))
            with self.assertRaisesRegex(ValueError, 'interop/adapters/package.json must declare'):
                module.check_managers(root)
