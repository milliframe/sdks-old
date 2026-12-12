// params_sha256 as the engine binds a request, and a job held to the request it states.
// The digests are the engine's own (fixtures/params-vectors.json): written by a self-hosted server in the events it
// answered with, or accepted by its own receipt verifier for a job stating the request. The Python SDK's tests read the
// same file, so both SDKs are held to the same digests.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { canonicalJson, computeCustodyDigest, computeParamsSha256, parseJson, verifyCustodyDigest } from '../dist/index.js';

const VECTORS_TEXT = readFileSync(new URL('./fixtures/params-vectors.json', import.meta.url), 'utf8');
const VECTORS = parseJson(VECTORS_TEXT);
const BY_NAME = Object.fromEntries(VECTORS.vectors.map((vector) => [vector.name, vector]));
const JOB_TEXT = readFileSync(new URL('./fixtures/engine/doc-redact.job.json', import.meta.url), 'utf8');
const TERMS = ['Jane Roe', 'Zoë Ångström', '王小明'];
const sha256 = (text) => `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;
const paramsOf = (vector, modelOptions = vector.model_options) =>
	computeParamsSha256({ models: vector.models, modelOptions: modelOptions ?? undefined, output: vector.output, mode: vector.mode });

test('every request hashes to the digest the engine wrote, however a job states it', async () => {
	assert.equal(VECTORS.vectors.length, 29);
	let restated = 0;
	for (const vector of VECTORS.vectors) {
		assert.equal(await paramsOf(vector), vector.params_sha256, vector.name);
		for (const [form, options] of Object.entries(vector.restated ?? {})) {
			restated += 1;
			assert.equal(await paramsOf(vector, options), vector.params_sha256, `${vector.name} ${form}`);
		}
	}
	assert.equal(restated, 35);
	for (const [left, right] of VECTORS.same) assert.equal(await paramsOf(BY_NAME[left]), await paramsOf(BY_NAME[right]));
	for (const [left, right] of VECTORS.other) assert.notEqual(await paramsOf(BY_NAME[left]), await paramsOf(BY_NAME[right]));
});

test('read by JSON.parse, a box binds alike and only a float outside a box is lost', async () => {
	// A side of a box is bound with its fraction whatever spelling it lost; a float elsewhere (note: 1.0) and the sign of
	// a zero side (-0.0) are what JSON.parse cannot keep, and parseJson can.
	const differ = [];
	for (const vector of JSON.parse(VECTORS_TEXT).vectors) {
		if ((await paramsOf(vector)) !== vector.params_sha256) differ.push(vector.name);
	}
	assert.deepEqual(differ, ['box-repr-edges', 'another-member-a-float']);
});

test("the bytes hashed are the engine's: terms by their number, every side of a box with a fraction", async () => {
	const asked = { 'doc-redact': { regions: [{ page: 1, bbox_pt: [72, 700, 200.5, 712] }], deny_terms: ['Bra Coran', 'Del Umwick'], rules: ['email'] } };
	const canonical =
		'{\n  "mode": "enforce",\n  "model_options": {\n    "doc-redact": {\n      "deny_terms": {\n        "count": 2\n' +
		'      },\n      "regions": [\n        {\n          "bbox_pt": [\n            72.0,\n            700.0,\n' +
		'            200.5,\n            712.0\n          ],\n          "page": 1\n        }\n      ],\n      "rules": [\n' +
		'        "email"\n      ]\n    }\n  },\n  "models": [\n    "doc-redact"\n  ],\n  "output": "json"\n}\n';
	assert.equal(await computeParamsSha256({ models: ['doc-redact'], modelOptions: asked, output: 'json' }), sha256(canonical));
});

test("the contract's own doc-redact job: terms listed or counted, sides whole or with a fraction, one digest", async () => {
	const stated = { regions: [{ page: 1, bbox_pt: [72, 700, 200, 712] }], rules: ['us_ssn', 'email'], deny_terms: { count: 2 }, exemption: 'PII' };
	for (const deny_terms of [{ count: 2 }, ['Ced Marlow', 'Ina Vosk']]) {
		for (const sides of ['[72, 700, 200, 712]', '[72.0, 700.0, 200.0, 712.0]']) {
			const regions = parseJson(`[{"page": 1, "bbox_pt": ${sides}}]`);
			assert.equal(
				await computeParamsSha256({ models: ['doc-redact'], modelOptions: { 'doc-redact': { ...stated, deny_terms, regions } }, output: 'json' }),
				'sha256:5cfedef9a6fe5572a034e3f8940583916820697d4bc96b55bc31fcb65d756b43'
			);
		}
	}
});

test("the engine's own doc-redact events: each request it was run with hashes to its digest", async () => {
	for (const [options, digest] of [
		[{ exemption: 'PII', rules: 'all' }, 'sha256:f3b629018cdbcc863e28f37dd06cc3831f44b644e44277b8ee5d966b08e88339'],
		[{}, 'sha256:c00298322841a3081354e026664520c848b9a4476b88ba14b808d51ae868e750'],
		[{ regions: [{ page: 1, bbox_pt: [80, 520, 120, 560] }] }, 'sha256:a0b6217579004e268dce7c65760ad1b6cc1be298f1b27bf54831bfb4350688df']
	]) {
		assert.equal(await computeParamsSha256({ models: ['doc-redact'], modelOptions: { 'doc-redact': options }, output: 'json' }), digest);
	}
});

test("a caller's own numbers: a box is bound as the engine reads what JSON.stringify sent", async () => {
	const box = (bbox_pt) => ({ 'doc-redact': { regions: [{ page: 1, bbox_pt }] } });
	const digest = (modelOptions) => computeParamsSha256({ models: ['doc-redact'], modelOptions });
	const read = (sides) => parseJson(`{"doc-redact": {"regions": [{"page": 1, "bbox_pt": ${sides}}]}}`);
	// JSON.stringify sends -0 as 0, a whole number bound as 0.0; a float -0.0 read from the wire keeps its sign.
	assert.equal(JSON.stringify(-0), '0');
	assert.equal(await digest(box([-0, 0, 612, 792])), await digest(read('[0, 0, 612, 792]')));
	assert.notEqual(await digest(box([-0, 0, 612, 792])), await digest(read('[-0.0, 0, 612, 792]')));
	// Past 1e21 JSON.stringify writes an exponent, and the engine reads a float; below it, digits it binds as one.
	assert.equal(await digest(box([1e21, 0, 2 ** 60, 1])), await digest(read('[1e+21, 0, 1152921504606846976, 1]')));
	assert.equal(await digest(box([0.1, 1e-7, 72.5, 712])), await digest(read('[0.1, 1e-07, 72.5, 712.0]')));
	// JSON.stringify sends NaN as null, which no rule binds: a side that is no number stays as it came.
	assert.equal(await digest(box([Number.NaN, 0, 1, 1])), await digest(read('[null, 0, 1, 1]')));
});

test('a side read as the integer -0 is the whole number 0, bound as 0.0; a float -0.0 keeps its sign', async () => {
	// The engine reads -0 as the integer 0 and binds it as 0.0; it reads -0.0 as a float and keeps it.
	const read = (sides) => parseJson(`{"doc-redact": {"regions": [{"page": 1, "bbox_pt": ${sides}}]}}`);
	const digest = (modelOptions) => computeParamsSha256({ models: ['doc-redact'], modelOptions, output: 'json' });
	assert.equal(await digest(read('[-0, 0, 612, 792]')), await digest(read('[0, 0, 612, 792]')));
	assert.notEqual(await digest(read('[-0.0, 0, 612, 792]')), await digest(read('[0, 0, 612, 792]')));
});

test("a caller's own object is hashed as the engine reads what JSON.stringify sends of it", async () => {
	const options = { big: 2 ** 60, huge: 1e21, tiny: 5e-324, nan: Number.NaN, gone: undefined, when: new Date(0), whole: 3, half: 0.5 };
	const canonical =
		'{\n  "mode": "enforce",\n  "model_options": {\n    "office-forensics": {\n      "big": 1152921504606847000,\n' +
		'      "half": 0.5,\n      "huge": 1e+21,\n      "nan": null,\n      "tiny": 5e-324,\n' +
		'      "when": "1970-01-01T00:00:00.000Z",\n      "whole": 3\n    }\n  },\n  "models": [\n    "office-forensics"\n  ],\n' +
		'  "output": "json"\n}\n';
	assert.equal(await computeParamsSha256({ models: ['office-forensics'], modelOptions: { 'office-forensics': options }, output: 'json' }), sha256(canonical));
	// The same object as JSON.stringify sends it and parseJson reads it again: the same digest.
	const sent = parseJson(JSON.stringify({ 'office-forensics': options }));
	assert.equal(await computeParamsSha256({ models: ['office-forensics'], modelOptions: sent, output: 'json' }), sha256(canonical));
	// Read by parseJson, a document keeps its own spellings: 1.0 stays a float, digits past 2^53 stay as written.
	const read = parseJson('{"office-forensics": {"one": 1.0, "big": 1152921504606846976}}');
	assert.equal(
		await computeParamsSha256({ models: ['office-forensics'], modelOptions: read, output: 'json' }),
		sha256('{\n  "mode": "enforce",\n  "model_options": {\n    "office-forensics": {\n      "big": 1152921504606846976,\n      "one": 1.0\n    }\n  },\n  "models": [\n    "office-forensics"\n  ],\n  "output": "json"\n}\n')
	);
});

test('every other pack is bound as it came, and a pack given no options object is given none', async () => {
	const digest = (models, modelOptions) => computeParamsSha256({ models, modelOptions, output: 'json' });
	const given = parseJson('{"regions": [{"bbox_pt": [1, 2, 3, 4]}], "deny_terms": ["kept"], "threshold": 1.0}');
	assert.equal(await digest(['office-forensics'], { 'office-forensics': given }), sha256(
		'{\n  "mode": "enforce",\n  "model_options": {\n    "office-forensics": {\n      "deny_terms": [\n        "kept"\n      ],\n' +
			'      "regions": [\n        {\n          "bbox_pt": [\n            1,\n            2,\n            3,\n            4\n' +
			'          ]\n        }\n      ],\n      "threshold": 1.0\n    }\n  },\n  "models": [\n    "office-forensics"\n  ],\n' +
			'  "output": "json"\n}\n'
	));
	const nothing = await digest(['doc-redact'], undefined);
	for (const modelOptions of [{ 'doc-redact': null }, { 'doc-redact': ['a b c'] }, { 'doc-redact': 'all' }, ['doc-redact'], {}, { 'doc-forensics': { evidence_text: true } }]) {
		assert.equal(await digest(['doc-redact'], modelOptions), nothing, JSON.stringify(modelOptions));
	}
	// A model's name is never looked up among an object's inherited members.
	assert.equal(await digest(['constructor'], {}), sha256('{\n  "mode": "enforce",\n  "model_options": {\n    "constructor": {}\n  },\n  "models": [\n    "constructor"\n  ],\n  "output": "json"\n}\n'));
});

test("the caller's options are left as they were", async () => {
	const options = { 'doc-redact': { deny_terms: [...TERMS], regions: [{ page: 1, bbox_pt: [72, 700, 200, 712] }] } };
	const before = structuredClone(options);
	await computeParamsSha256({ models: ['doc-redact'], modelOptions: options });
	assert.deepEqual(options, before);
});

/** The engine's finished doc-redact job, stating `modelOptions` and a receipt that binds `params`, as its JSON text. */
async function jobText(modelOptions, params, { models = ['doc-redact'], output = 'json' } = {}) {
	const job = parseJson(JOB_TEXT);
	job.models = models;
	job.output = output;
	job.model_options = modelOptions;
	const custody = job.custody;
	custody.bundle_sha256s = Object.fromEntries(models.map((model) => [model, custody.bundle_sha256s['doc-redact']]));
	custody.pipeline_sha256s = Object.fromEntries(models.map((model) => [model, custody.pipeline_sha256s['doc-redact']]));
	custody.params_sha256 = params;
	custody.digest_sha256 = await computeCustodyDigest(custody);
	return canonicalJson(job, { allowFloats: true });
}

const REQUEST = { 'doc-redact': { regions: [{ page: 1, bbox_pt: [72, 700, 200, 712] }], rules: ['us_ssn', 'email'], deny_terms: TERMS } };

test('a job is held to its own request, whichever way it states it', async () => {
	const params = await computeParamsSha256({ models: ['doc-redact'], modelOptions: REQUEST, output: 'json' });
	const counted = { 'doc-redact': { ...REQUEST['doc-redact'], deny_terms: { count: 3 } } };
	const bound = parseJson('{"doc-redact": {"regions": [{"page": 1, "bbox_pt": [72.0, 700.0, 200.0, 712.0]}], "rules": ["us_ssn", "email"], "deny_terms": {"count": 3}}}');
	for (const options of [REQUEST, counted, bound]) {
		const text = await jobText(options, params);
		for (const document of [text, parseJson(text), JSON.parse(text)]) {
			const check = await verifyCustodyDigest(document);
			assert.equal(check.ok, true, check.problems.join('; '));
			assert.equal(check.checkedFiles.request, true);
		}
	}
});

test('a receipt of another request is refused, and the refusal names no term', async () => {
	const params = await computeParamsSha256({ models: ['doc-redact'], modelOptions: REQUEST, output: 'json' });
	const asked = REQUEST['doc-redact'];
	const others = [
		[{ 'doc-redact': { ...asked, deny_terms: [...TERMS, 'Ola Brenn'] } }, {}],
		[{ 'doc-redact': { ...asked, regions: [{ page: 1, bbox_pt: [72, 700, 200, 713] }] } }, {}],
		[{ 'doc-redact': { ...asked, rules: ['email'] } }, {}],
		[REQUEST, { output: 'both' }],
		[REQUEST, { models: ['doc-redact', 'doc-forensics'] }]
	];
	for (const [options, job] of others) {
		const check = await verifyCustodyDigest(await jobText(options, params, job));
		assert.equal(check.ok, false);
		assert.equal(check.checkedFiles.request, false);
		const refusal = check.problems.find((problem) => problem.startsWith("params_sha256 is not the hash of the job's own request"));
		assert.ok(refusal, check.problems.join('; '));
		assert.ok(!refusal.includes('sha256:'), refusal);
		for (const term of [...TERMS, 'Ola Brenn']) assert.ok(!check.problems.join(' ').includes(term));
	}
	// The SDKs' former rule hashed doc-redact's options as given: a receipt binding that digest binds the terms.
	const overTerms = sha256(canonicalJson({ models: ['doc-redact'], model_options: REQUEST, output: 'json', mode: 'enforce' }, { allowFloats: true }));
	const former = await verifyCustodyDigest(await jobText(REQUEST, overTerms));
	assert.equal(former.ok, false);
	assert.equal(former.checkedFiles.request, false);
});

test('a job read by JSON.parse is held all the same: a request it cannot hash is refused, and says why', async () => {
	// Read as text, the job's 1.0 is a float and its request holds. Read by JSON.parse it is 1: refused, never passed.
	const options = parseJson('{"doc-redact": {"deny_terms": ["abc"], "note": 1.0}}');
	const params = await computeParamsSha256({ models: ['doc-redact'], modelOptions: options, output: 'json' });
	const text = await jobText(options, params);
	assert.equal((await verifyCustodyDigest(text)).checkedFiles.request, true);
	const lossy = await verifyCustodyDigest(JSON.parse(text));
	assert.equal(lossy.ok, false);
	assert.equal(lossy.checkedFiles.request, false);
	assert.ok(lossy.problems.some((problem) => problem.includes('Read it with parseJson() or pass its text')), lossy.problems.join('; '));
	// A doc-redact job of another request, read by JSON.parse: refused, though every number in it is a whole one.
	const asked = { 'doc-redact': { deny_terms: { count: 2 }, rules: ['us_ssn', 'email'], regions: [{ page: 1, bbox_pt: [72, 700, 200, 712] }] } };
	const other = { 'doc-redact': { ...asked['doc-redact'], rules: ['email'] } };
	const tampered = await jobText(asked, await computeParamsSha256({ models: ['doc-redact'], modelOptions: other, output: 'json' }));
	for (const document of [tampered, JSON.parse(tampered)]) {
		const check = await verifyCustodyDigest(document);
		assert.equal(check.ok, false);
		assert.equal(check.checkedFiles.request, false);
	}
});

test('a receipt of other packs than the job names is refused, as the engine refuses it', async () => {
	const params = await computeParamsSha256({ models: ['doc-redact'], modelOptions: REQUEST, output: 'json' });
	const job = parseJson(await jobText(REQUEST, params));
	for (const member of ['bundle_sha256s', 'pipeline_sha256s']) {
		job.custody[member] = { 'doc-forensics': job.custody[member]['doc-redact'] };
	}
	job.custody.digest_sha256 = await computeCustodyDigest(job.custody);
	const check = await verifyCustodyDigest(job);
	assert.equal(check.ok, false);
	assert.equal(check.checkedFiles.request, false);
	assert.ok(check.problems.includes(`bundle_sha256s names ["doc-forensics"], and the job's models are ["doc-redact"].`), check.problems.join('; '));
	assert.ok(check.problems.includes(`pipeline_sha256s names ["doc-forensics"], and the job's models are ["doc-redact"].`), check.problems.join('; '));
});

test('only a job states a request: a receipt or an event is held to none', async () => {
	const job = parseJson(await jobText(REQUEST, `sha256:${'0'.repeat(64)}`));
	for (const document of [job.custody, { ...job, session_id: 'ses_0123' }]) {
		const check = await verifyCustodyDigest(document);
		assert.equal(check.ok, true, check.problems.join('; '));
		assert.equal(check.checkedFiles.request, undefined);
	}
	const event = readFileSync(new URL('./fixtures/engine/doc-redact.event.json', import.meta.url));
	assert.equal((await verifyCustodyDigest(new Uint8Array(event))).checkedFiles.request, undefined);
});

test('a job whose request has no JSON form is refused', async () => {
	// JSON.stringify sends Infinity as null, which has a form; a BigInt has none.
	const job = parseJson(await jobText(REQUEST, `sha256:${'0'.repeat(64)}`));
	job.model_options = { 'doc-redact': { regions: [{ page: 1, bbox_pt: [1n, 0, 1, 1] }] } };
	const check = await verifyCustodyDigest(job);
	assert.equal(check.ok, false);
	assert.equal(check.checkedFiles.request, false);
	assert.ok(check.problems.some((problem) => problem.startsWith("The job's request has no canonical form")), check.problems.join('; '));
});
