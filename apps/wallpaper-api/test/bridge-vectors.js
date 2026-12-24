import { readFileSync } from 'node:fs';
// e622 tests the same examples.
export const vectors = JSON.parse(readFileSync(new URL('./fixtures/bridge-wire.json', import.meta.url)));
export function changed(base, change) {
  const copy = structuredClone(base);
  for (const [path, value] of Object.entries(change)) {
    const keys = path.split('.'),
      last = keys.pop();
    keys.reduce((at, key) => at[key], copy)[last] = value;
  }
  return copy;
}
export const example = (name) => vectors.records.valid.find((vector) => vector.name === name).input;
