import { readFileSync } from 'node:fs';
// e622 tests the same examples.
export const vectors = JSON.parse(readFileSync(new URL('./fixtures/bridge-wire.json', import.meta.url)));
