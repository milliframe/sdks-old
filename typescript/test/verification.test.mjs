// Offline custody digest, canonical JSON, and webhook HMAC verification tests.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
	MilliframeClient,
	canonicalJson,
	computeCustodyDigest,
	computeEventResultSha256,
	computeParamsSha256,
	parseJson,
	sha256Bytes,
	verifyCustodyDigest,
	verifyWebhookHeaders,
	verifyWebhookSignature
} from '../dist/index.js';

const encoder = new TextEncoder();

// Known-answer unsigned custody receipt vector.
const UNSIGNED_VECTOR = {
	bundle_sha256s: {
		'doc-forensics': 'sha256:d798e8118926e702a9dc4d5b3931fe584464bcace3fd49682f552086a289b09d'
	},
	digest_sha256: 'sha256:de5a4318485c007cfd29d6b81f16d7e9e2509c8411b4484393967ebd9d440982',
	input_sha256: 'sha256:aaeab4d2ca0d19227106d365c5bd7449a794ec2547cbd243fa2a3b5adcce0b58',
	output_sha256: null,
	outputs_sha256: {
		events_jsonl: 'sha256:585dd29b5d6ddff40ed261c46e2dc90cf748dbda52b7996d7c08fe63b3c9f9ba',
		result: 'sha256:720f755946a04f46685c4f74288c878055e4c59518726f0a6e4814a620fe9518'
	},
	params_sha256: 'sha256:d7c453abfe01db78c47d8ed1bd3d867b81e1b18c8075fdf30f9a6bacab7b10dc',
	pipeline_sha256s: {
		'doc-forensics': 'sha256:d92a69882265000e2ee842be0ba0edf65478b9f396c6b9c198cf35e042ac8c5f'
	},
	signature: null,
	signed_at_utc: null,
	signer_kind: 'none',
	signing_key_id: null
};

test('params_sha256 matches known contract vectors byte-for-byte', async () => {
	assert.equal(
		await computeParamsSha256({ models: ['doc-forensics'], output: 'json', mode: 'enforce' }),
		'sha256:d7c453abfe01db78c47d8ed1bd3d867b81e1b18c8075fdf30f9a6bacab7b10dc'
	);
	assert.equal(
		await computeParamsSha256({
			models: ['pii-audio', 'pii-audio-live', 'pii-video'],
			modelOptions: {
				'pii-video': {
					blur_style: 'pixelate',
					classes: ['face', 'plate'],
					exclude_track_ids: [1, 7]
				}
			},
			output: 'both',
			mode: 'enforce'
		}),
		'sha256:715aed6bd089b2220acc8b6308cebd193b22d52dc7664e0ba38e783d049014d6'
	);
});

test('canonicalJson sorts keys and rejects floats by default', () => {
	assert.throws(() => canonicalJson({ score: 0.5 }), RangeError);
	assert.equal(canonicalJson({ b: 1, a: null, empty: {} }), '{\n  "a": null,\n  "b": 1,\n  "empty": {}\n}\n');
});

test('unsigned custody vector verifies and tampered variants fail', async () => {
	assert.equal(await computeCustodyDigest(UNSIGNED_VECTOR), UNSIGNED_VECTOR.digest_sha256);

	const okRes = await verifyCustodyDigest(UNSIGNED_VECTOR);
	assert.equal(okRes.ok, true);
	assert.deepEqual(okRes.problems, []);
	assert.equal(okRes.computedDigest, UNSIGNED_VECTOR.digest_sha256);

	// Tampered digest
	const badDigest = await verifyCustodyDigest({ ...UNSIGNED_VECTOR, digest_sha256: `sha256:${'0'.repeat(64)}` });
	assert.equal(badDigest.ok, false);
	assert.ok(badDigest.problems.some((p) => p.includes('digest_sha256 mismatch')));

	// Pack mismatch
	const badPacks = {
		...UNSIGNED_VECTOR,
		pipeline_sha256s: { 'pii-video': `sha256:${'1'.repeat(64)}` }
	};
	badPacks.digest_sha256 = await computeCustodyDigest(badPacks);
	const resPacks = await verifyCustodyDigest(badPacks);
	assert.equal(resPacks.ok, false);
	assert.ok(resPacks.problems.some((p) => p.includes('same packs')));

	// Unsigned carrying a signing_key_id
	const badUnsigned = await verifyCustodyDigest({ ...UNSIGNED_VECTOR, signing_key_id: 'rcpt-key-selftest' });
	assert.equal(badUnsigned.ok, false);

	// Signed key-family prefix checks
	const badCloud = await verifyCustodyDigest({
		...UNSIGNED_VECTOR,
		signer_kind: 'milliframe_cloud_sig',
		signing_key_id: 'wrong-key-01',
		signature: `${'A'.repeat(86)}==`,
		signed_at_utc: '2026-12-01T12:00:00Z'
	});
	assert.equal(badCloud.ok, false);
	assert.ok(badCloud.problems.some((p) => p.includes('rcpt-key-')));

	const badCustomer = await verifyCustodyDigest({
		...UNSIGNED_VECTOR,
		signer_kind: 'customer_sig',
		signing_key_id: 'rcpt-key-reserved',
		signature: `${'A'.repeat(86)}==`,
		signed_at_utc: '2026-12-01T12:00:00Z'
	});
	assert.equal(badCustomer.ok, false);
	assert.ok(badCustomer.problems.some((p) => p.includes('reserved')));
});

test('verifyCustodyDigest checks embedded custody plus input/output/pack bytes', async () => {
	const rawIn = encoder.encode('raw-input');
	const rawOut = encoder.encode('raw-output');
	const rawPack = encoder.encode('pack-bytes');

	const custody = {
		input_sha256: await sha256Bytes(rawIn),
		output_sha256: await sha256Bytes(rawOut),
		outputs_sha256: { output_media: await sha256Bytes(rawOut) },
		bundle_sha256s: { 'pii-video': await sha256Bytes(rawPack) },
		pipeline_sha256s: { 'pii-video': await sha256Bytes(encoder.encode('{}\n')) },
		params_sha256: await computeParamsSha256({ models: ['pii-video'] }),
		signer_kind: 'none',
		signing_key_id: null,
		signature: null,
		signed_at_utc: null
	};
	custody.digest_sha256 = await computeCustodyDigest(custody);

	const job = { job_id: 'job_01CUSTODY1', custody };
	const ok = await verifyCustodyDigest(job, {
		inputBytes: rawIn,
		outputBytes: rawOut,
		outputs: { output_media: rawOut },
		packs: { 'pii-video': rawPack }
	});
	assert.equal(ok.ok, true);
	assert.deepEqual(ok.checkedFiles, {
		input: true,
		output_media: true,
		'output:output_media': true,
		'pack:pii-video': true
	});

	const bad = await verifyCustodyDigest(job, { inputBytes: encoder.encode('tampered') });
	assert.equal(bad.ok, false);
	assert.equal(bad.checkedFiles.input, false);
});

test('webhook HMAC-SHA256 verification handles valid, tampered, and expired deliveries', async () => {
	const secret = 'test_webhook_secret_value';
	const payload = '{"job_id":"job_01WH0001","status":"completed"}';
	const ts = 1796086800;
	const sig = createHmac('sha256', secret).update(`${ts}.${payload}`).digest('hex');

	assert.equal(await verifyWebhookSignature(payload, sig, ts, secret, { toleranceSec: 300, nowSec: ts + 60 }), true);
	assert.equal(
		await verifyWebhookSignature(encoder.encode(payload), sig.toUpperCase(), String(ts), secret, {
			toleranceSec: 300,
			nowSec: ts
		}),
		true
	);
	assert.equal(
		await verifyWebhookHeaders(
			payload,
			new Headers({ 'X-Milliframe-Signature': sig, 'X-Milliframe-Timestamp': String(ts) }),
			secret,
			{ toleranceSec: 300, nowSec: ts }
		),
		true
	);
	assert.equal(
		await verifyWebhookHeaders(
			payload,
			{ 'x-milliframe-signature': sig, 'x-milliframe-timestamp': String(ts) },
			secret,
			{ toleranceSec: null }
		),
		true
	);

	// Expired
	assert.equal(await verifyWebhookSignature(payload, sig, ts, secret, { toleranceSec: 300, nowSec: ts + 301 }), false);
	// Wrong secret / tampered payload / malformed signature
	assert.equal(await verifyWebhookSignature(payload, sig, ts, 'wrong', { toleranceSec: null }), false);
	assert.equal(await verifyWebhookSignature(`${payload} `, sig, ts, secret, { toleranceSec: null }), false);
	assert.equal(await verifyWebhookSignature(payload, 'zzzz', ts, secret, { toleranceSec: null }), false);
	assert.equal(await verifyWebhookHeaders(payload, {}, secret, { toleranceSec: null }), false);
});

// Events the engine wrote (mf analyze over each shipped pack's own golden input: test/fixtures/engine/README.md). Every
// one holds floats written as 1.0 inside its deterministic result, which JSON.parse reads as 1.
const PACKS = ['doc-forensics', 'office-forensics', 'agent-payload-cdr', 'doc-redact'];
const engineFile = (name) => new Uint8Array(readFileSync(new URL(`./fixtures/engine/${name}`, import.meta.url)));
const decoder = new TextDecoder();

test('an engine event of each shipped pack is held to its outputs_sha256.result', async () => {
	for (const pack of PACKS) {
		const bytes = engineFile(`${pack}.event.json`);
		const text = decoder.decode(bytes);
		const bound = JSON.parse(text).custody.outputs_sha256.result;
		assert.ok(/:1\.0[,}\]]/.test(text), `${pack}: the event holds a float written as 1.0`);
		// As text, as bytes, and as read by parseJson: the result is recomputed and matches.
		for (const given of [text, bytes, parseJson(text)]) {
			const check = await verifyCustodyDigest(given);
			assert.equal(check.ok, true, `${pack}: ${check.problems.join('; ')}`);
			assert.equal(check.checkedFiles.result, true, pack);
			assert.deepEqual(check.unchecked, [], pack);
		}
		assert.equal(await computeEventResultSha256(parseJson(text)), bound, pack);
		assert.equal(await computeEventResultSha256(text), bound, pack);
		// Read by JSON.parse, 1.0 is 1 and the digest cannot be taken again: said so, and never reported as matched.
		assert.notEqual(await computeEventResultSha256(JSON.parse(text)), bound, pack);
		const lossy = await verifyCustodyDigest(JSON.parse(text));
		assert.equal(lossy.ok, true, pack);
		assert.equal(lossy.checkedFiles.result, undefined, pack);
		assert.equal(lossy.unchecked.length, 1, pack);
		assert.ok(lossy.unchecked[0].includes('parseJson'), pack);
	}
});

test('a tampered result is caught, a float rewritten as an integer included', async () => {
	for (const pack of PACKS) {
		const text = decoder.decode(engineFile(`${pack}.event.json`));
		const expectMismatch = async (tampered, why) => {
			const check = await verifyCustodyDigest(tampered);
			assert.equal(check.ok, false, `${pack}: ${why}`);
			assert.equal(check.checkedFiles.result, false, `${pack}: ${why}`);
			assert.ok(check.problems.some((problem) => problem.includes('deterministic result SHA-256 mismatch')), `${pack}: ${why}`);
		};
		// The confidence of a finding written 1 where the engine wrote 1.0: the same number to JavaScript, another answer to the receipt.
		const respelled = text.replace('"confidence":1.0', '"confidence":1');
		assert.notEqual(respelled, text);
		await expectMismatch(respelled, 'a float rewritten as an integer');
		// Another verdict.
		const event = parseJson(text);
		const verdict = event.fused_verdict === 'block' ? 'ok' : 'block';
		await expectMismatch(text.replace(`"fused_verdict":"${event.fused_verdict}"`, `"fused_verdict":"${verdict}"`), 'another verdict');
		// A reason code dropped.
		const dropped = parseJson(text);
		dropped.reason_codes = dropped.reason_codes.slice(1);
		await expectMismatch(dropped, 'a reason code dropped');
		// A tampered event read by JSON.parse is never vouched for: its result is either a mismatch or unchecked.
		const lossy = await verifyCustodyDigest(JSON.parse(respelled));
		assert.notEqual(lossy.checkedFiles.result, true, pack);
		// The receipt's own binding replaced: the digest no longer binds it, and the result no longer matches it.
		const rebound = parseJson(text);
		rebound.custody.outputs_sha256.result = `sha256:${'0'.repeat(64)}`;
		const check = await verifyCustodyDigest(rebound);
		assert.equal(check.ok, false, pack);
		assert.ok(check.problems.some((problem) => problem.includes('digest_sha256 mismatch')), pack);
		assert.equal(check.checkedFiles.result, false, pack);
	}
});

test('a doc-redact job: its receipt binds the events, the result and the redacted PDF it delivered', async () => {
	const job = decoder.decode(engineFile('doc-redact.job.json'));
	const events = engineFile('doc-redact.job.events.jsonl');
	const pdf = engineFile('doc-redact.job.redacted.pdf');
	const read = parseJson(job);
	assert.equal(read.status, 'completed');
	assert.deepEqual(Object.keys(read.artifacts.structured_urls), ['redacted_pdf']);
	const line = events.subarray(0, events.indexOf(0x0a));
	const check = await verifyCustodyDigest(job, { event: line, outputs: { redacted_pdf: pdf, events_jsonl: events } });
	assert.equal(check.ok, true, check.problems.join('; '));
	assert.deepEqual(check.checkedFiles, { 'output:redacted_pdf': true, 'output:events_jsonl': true, result: true });
	assert.equal(parseJson(line).models['doc-redact'].output.sha256, await sha256Bytes(pdf));
	// The job states no output of its own: its request is the contract's default, output both, and its receipt binds that.
	assert.equal(read.custody.params_sha256, await computeParamsSha256({ models: ['doc-redact'], output: 'both', mode: 'enforce' }));
	// One byte of the document changed: the receipt says so.
	const altered = pdf.slice();
	altered[altered.length - 10] ^= 0x01;
	const tampered = await verifyCustodyDigest(job, { event: line, outputs: { redacted_pdf: altered } });
	assert.equal(tampered.ok, false);
	assert.equal(tampered.checkedFiles['output:redacted_pdf'], false);
	// A job without its event: everything else is checked, and the result is not claimed.
	const alone = await verifyCustodyDigest(read);
	assert.equal(alone.ok, true);
	assert.equal(alone.checkedFiles.result, undefined);
});

test('an event the client reads from a server is held to its result as it came', async () => {
	const text = decoder.decode(engineFile('doc-forensics.event.json'));
	const client = MilliframeClient.fromLocalServer('http://127.0.0.1:9', {
		maxRetries: 0,
		fetch: async () => new Response(text, { status: 200, headers: { 'content-type': 'application/json' } })
	});
	const event = await client.analyze({ data: encoder.encode('%PDF-1.7'), filename: 'invoice.pdf', model: 'doc-forensics' });
	const check = await verifyCustodyDigest(event);
	assert.equal(check.ok, true, check.problems.join('; '));
	assert.equal(check.checkedFiles.result, true);
	assert.deepEqual(event, JSON.parse(text));
});
