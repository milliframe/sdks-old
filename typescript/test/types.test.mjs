// The published declarations type analyze() by the client's runtime: test/fixtures/analyze-types.ts must compile
// under `strict` against dist/ (built by `npm test` first). It did not when analyze() was typed as a union.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const tsc = require.resolve('typescript/bin/tsc');
const fixture = fileURLToPath(new URL('./fixtures/analyze-types.ts', import.meta.url));

test('analyze() is a BatchJob on a Cloud client and an InferenceEvent on a self-hosted one, with no cast', () => {
	const run = spawnSync(
		process.execPath,
		[tsc, '--ignoreConfig', '--noEmit', '--strict', '--target', 'ES2022', '--module', 'NodeNext', '--moduleResolution', 'NodeNext', '--lib', 'ES2022,DOM', '--skipLibCheck', fixture],
		{ encoding: 'utf8' }
	);
	assert.equal(run.status, 0, run.stdout + run.stderr);
});
