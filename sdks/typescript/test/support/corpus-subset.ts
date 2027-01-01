import {readFile, rm, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {canonicalJson} from '../../tools/conformance/loader.ts';

type Entry = Readonly<{id: string; manifest: string}>;

/**
 * Reduce a corpus copy to the named cases, their positive baselines and the known positive.
 * An entry that ends in `/` names a whole folder. Use it where a test changes one case;
 * the complete inventory has its own tests. Run the copy with `unpinned`.
 */
export async function keepCases(root: string, names: readonly string[]): Promise<void> {
  const path = join(root, 'index.json'), index = JSON.parse(await readFile(path, 'utf8'));
  const entries = new Map<string, Entry>(index.cases.map((entry: Entry) => [entry.id, entry]));
  const pending: string[] = [index.known_positive, ...names.flatMap(name => {
    const found = [...entries.keys()].filter(id => name.endsWith('/') ? id.startsWith(name) : id === name);
    if (found.length === 0) throw new Error(`No corpus case matches ${name}`);
    return found;
  })];
  const kept = new Set<string>();
  while (pending.length > 0) {
    const id = pending.pop()!, entry = entries.get(id);
    if (!entry) throw new Error(`Missing corpus case ${id}`);
    if (kept.has(id)) continue;
    kept.add(id);
    const {positive} = JSON.parse(await readFile(join(root, entry.manifest), 'utf8'));
    if (positive !== undefined) pending.push(positive);
  }
  const dropped = new Set([...entries.values()].filter(({id}) => !kept.has(id)).map(({manifest}) => manifest));
  for (const manifest of dropped) await rm(join(root, manifest));
  index.elixir_release = 'development';
  index.cases = index.cases.filter(({id}: Entry) => kept.has(id));
  index.files = index.files.filter((file: {path: string}) => !dropped.has(file.path));
  await writeFile(path, canonicalJson(index));
}
