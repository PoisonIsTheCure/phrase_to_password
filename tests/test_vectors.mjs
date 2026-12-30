// Run from the repo root: node tests/test_vectors.mjs
// Tests the code inside index.html itself, not a copy.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
const read = f => readFileSync(new URL(f, import.meta.url), 'utf8');
const core = read('../index.html').split('/*CORE*/')[1].split('/*END*/')[0];
const makePassword = new Function(core + ';return makePassword')();
const vectors = JSON.parse(read('./vectors.json'));
for (const { password, ...input } of vectors) assert.equal((await makePassword(input)).pw, password);
console.log(`${vectors.length} vectors OK`);
