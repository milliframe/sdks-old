// Comprehensive client tests against local loopback servers (Cloud API, self-hosted, ESM + CJS).
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { after, before, test } from 'node:test';
import {
	ApiError,
	AuthenticationError,
	ConflictError,
	JobTimeoutError,
	MilliframeClient,
	MilliframeError,
	NotFoundError,
	PaymentRequiredError,
	PermissionDeniedError,
	RateLimitError,
	ValidationError,
	VerificationError,
	computeCustodyDigest,
	sha256Bytes
} from '../dist/index.js';

const encoder = new TextEncoder();

async function sampleCustody(inputBytes, outputBytes = null) {
	const outSha = outputBytes ? await sha256Bytes(outputBytes) : null;
	const outputs = { events_jsonl: await sha256Bytes(encoder.encode('{"ok":true}\n')) };
	if (outSha) outputs.output_media = outSha;
	const base = {
		input_sha256: await sha256Bytes(inputBytes),
		output_sha256: outSha,
		outputs_sha256: outputs,
		bundle_sha256s: { 'pii-video': `sha256:${'a'.repeat(64)}` },
		pipeline_sha256s: { 'pii-video': `sha256:${'b'.repeat(64)}` },
		params_sha256: `sha256:${'c'.repeat(64)}`,
		signer_kind: 'none',
		signing_key_id: null,
		signature: null,
		signed_at_utc: null
	};
	base.digest_sha256 = await computeCustodyDigest(base);
	return base;
}

function sampleJob(jobId = 'job_01TSJOB0001', overrides = {}) {
	const status = overrides.status ?? 'queued';
	const done = status === 'completed';
	return {
		schema_version: '1.0.0',
		job_id: jobId,
		status,
		delivery_mode: 'cloud_batch',
		source_uri: 'r2://scratch/org/uploads/clip.mp4',
		media_kind: 'video',
		preset: null,
		models: ['pii-video'],
		model_versions: { 'pii-video': '2027.01' },
		resolved_model_versions: done ? { 'pii-video': '2027.01' } : null,
		output: 'both',
		model_options: null,
		chunk_sec: 60,
		output_ttl_sec: 3600,
		webhook_url: null,
		created_at_utc: '2026-12-04T00:00:00Z',
		completed_at_utc: done ? '2026-12-04T00:01:00Z' : null,
		expires_at_utc: done ? '2026-12-04T01:01:00Z' : null,
		billing: done
			? {
					billing_unit: 'minute',
					billable_units: 1,
					media_duration_sec: 60,
					chunks_processed: 1,
					source_fps: 30,
					billed_usd: 0.035
				}
			: null,
		artifacts: null,
		custody: null,
		error: null,
		...overrides
	};
}

function makeLoopback() {
	const seen = [];
	let handler = () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"status":"ok"}' });
	const server = createServer((req, res) => {
		const chunks = [];
		req.on('data', (chunk) => chunks.push(chunk));
		req.on('end', () => {
			const body = Buffer.concat(chunks);
			const record = { method: req.method, url: req.url, headers: req.headers, body };
			seen.push(record);
			const reply = handler(record);
			res.writeHead(reply.status, reply.headers ?? { 'content-type': 'application/json' });
			res.end(reply.body ?? '');
		});
	});
	return {
		server,
		seen,
		setHandler(fn) {
			handler = fn;
		}
	};
}

const api = makeLoopback();
const storage = makeLoopback();
let apiBase = '';
let storageBase = '';

before(async () => {
	await new Promise((resolve) => api.server.listen(0, '127.0.0.1', resolve));
	await new Promise((resolve) => storage.server.listen(0, '127.0.0.1', resolve));
	apiBase = `http://127.0.0.1:${api.server.address().port}`;
	storageBase = `http://127.0.0.1:${storage.server.address().port}`;
});

after(async () => {
	await new Promise((resolve) => api.server.close(resolve));
	await new Promise((resolve) => storage.server.close(resolve));
});

test('missing API key throws AuthenticationError on authenticated calls', async () => {
	const prev = process.env.MILLIFRAME_API_KEY;
	delete process.env.MILLIFRAME_API_KEY;
	try {
		const client = new MilliframeClient({ baseUrl: apiBase, maxRetries: 0 });
		await assert.rejects(client.getJob('job_01TSJOB0001'), (err) => {
			assert.ok(err instanceof AuthenticationError);
			assert.equal(err.code, 'missing_api_key');
			return true;
		});
	} finally {
		if (prev !== undefined) process.env.MILLIFRAME_API_KEY = prev;
	}
});

test('Cloud presigned upload, analyze, waitForJob, getReceipt, and verified downloadOutput', async () => {
	api.seen.length = 0;
	storage.seen.length = 0;

	const inputBytes = encoder.encode('sample-mp4-binary-payload');
	const outputBytes = encoder.encode('redacted-mp4-binary-payload');
	const custody = await sampleCustody(inputBytes, outputBytes);
	let pollCount = 0;

	api.setHandler((req) => {
		if (req.method === 'POST' && req.url === '/v1/uploads') {
			const body = JSON.parse(req.body.toString('utf8'));
			return {
				status: 201,
				body: JSON.stringify({
					upload_id: 'upl_01TSUPLOAD1',
					upload_url: `${storageBase}/bucket/clip.mp4?sig=123`,
					upload_method: 'PUT',
					upload_headers: {
						'Content-Length': String(body.size_bytes),
						'Content-Type': body.content_type
					},
					upload_expires_in_sec: 900,
					source_uri: 'r2://scratch/org/uploads/clip.mp4'
				})
			};
		}
		if (req.method === 'POST' && req.url === '/v1/analyze') {
			const body = JSON.parse(req.body.toString('utf8'));
			return {
				status: 202,
				body: JSON.stringify({
					job: sampleJob('job_01TSJOB0001', { models: body.models, media_kind: body.media_kind }),
					funding: 'credits',
					watermark: false,
					max_duration_sec: 300
				})
			};
		}
		if (req.method === 'GET' && req.url === '/v1/jobs/job_01TSJOB0001') {
			pollCount += 1;
			if (pollCount === 1) {
				return { status: 200, body: JSON.stringify(sampleJob('job_01TSJOB0001', { status: 'processing' })) };
			}
			return {
				status: 200,
				body: JSON.stringify(
					sampleJob('job_01TSJOB0001', {
						status: 'completed',
						artifacts: {
							output_media_url: `${storageBase}/bucket/out.mp4?sig=456`,
							audit_certificate_url: `${apiBase}/v1/jobs/job_01TSJOB0001/receipt`
						},
						custody
					})
				)
			};
		}
		if (req.method === 'GET' && req.url === '/v1/jobs/job_01TSJOB0001/receipt') {
			return { status: 200, body: JSON.stringify(custody) };
		}
		return { status: 404, body: JSON.stringify({ error: 'not_found', message: 'No route' }) };
	});

	storage.setHandler((req) => {
		if (req.method === 'PUT') return { status: 200, headers: {}, body: '' };
		if (req.method === 'GET') return { status: 200, headers: { 'content-type': 'video/mp4' }, body: Buffer.from(outputBytes) };
		return { status: 404, headers: {}, body: '' };
	});

	const client = new MilliframeClient({ apiKey: 'test-ts-token', baseUrl: apiBase, maxRetries: 0 });
	const job = await client.analyze({
		data: inputBytes,
		filename: 'clip.mp4',
		models: ['pii-video@2027.01', 'pii-audio'],
		modelOptions: { 'pii-video': { blur_style: 'pixelate' } },
		idempotencyKey: 'idem-00000002',
		wait: true,
		pollIntervalMs: 10,
		waitTimeoutMs: 5_000
	});

	assert.equal(job.status, 'completed');
	assert.equal(job.job_id, 'job_01TSJOB0001');

	// Verify presigned PUT had exact Content-Length & NO authorization leak.
	const putReq = storage.seen.find((r) => r.method === 'PUT');
	assert.ok(putReq);
	assert.equal(putReq.headers['content-length'], String(inputBytes.byteLength));
	assert.equal(putReq.headers['content-type'], 'video/mp4');
	assert.equal(putReq.headers.authorization, undefined);
	assert.deepEqual(new Uint8Array(putReq.body), inputBytes);

	// Verify POST /v1/analyze request body and headers.
	const analyzeReq = api.seen.find((r) => r.url === '/v1/analyze');
	assert.ok(analyzeReq);
	assert.equal(analyzeReq.headers.authorization, 'Bearer test-ts-token');
	assert.equal(analyzeReq.headers['idempotency-key'], 'idem-00000002');
	const sent = JSON.parse(analyzeReq.body.toString('utf8'));
	assert.deepEqual(sent.models, ['pii-video', 'pii-audio']);
	assert.deepEqual(sent.model_versions, { 'pii-video': '2027.01' });
	assert.equal(sent.media_kind, 'video');

	// Download and verify SHA-256 against custody receipt.
	const downloaded = await client.downloadOutput(job);
	assert.deepEqual(downloaded, outputBytes);
	const storageGet = storage.seen.find((r) => r.method === 'GET');
	assert.equal(storageGet.headers.authorization, undefined);

	// Same-origin receipt fetch sends Bearer auth.
	const certBytes = await client.downloadOutput(job, { artifact: 'audit_certificate' });
	assert.equal(JSON.parse(new TextDecoder().decode(certBytes)).digest_sha256, custody.digest_sha256);

	const receipt = await client.getReceipt('job_01TSJOB0001');
	assert.equal(receipt.digest_sha256, custody.digest_sha256);
});

test('downloadOutput rejects tampered bytes unless verifyDigest is false', async () => {
	const custody = await sampleCustody(encoder.encode('in'), encoder.encode('expected-out'));
	const job = sampleJob('job_01TAMPER001', {
		status: 'completed',
		artifacts: { output_media_url: `${storageBase}/bucket/tampered.mp4` },
		custody
	});
	storage.setHandler(() => ({ status: 200, headers: {}, body: Buffer.from('corrupt-bytes') }));

	const client = new MilliframeClient({ apiKey: 'test-ts-token', baseUrl: apiBase, maxRetries: 0 });
	await assert.rejects(client.downloadOutput(job), (err) => {
		assert.ok(err instanceof VerificationError && err instanceof MilliframeError);
		assert.match(err.message, /SHA-256 verification/);
		assert.deepEqual(err.problems, ["output_media is not the file the job's custody record binds"]);
		return true;
	});
	const raw = await client.downloadOutput(job, { verifyDigest: false });
	assert.equal(new TextDecoder().decode(raw), 'corrupt-bytes');
});

test('HTTP error status mapping, retries, listJobs, timeout, and failure handling', async () => {
	const client = new MilliframeClient({ apiKey: 'test-ts-token', baseUrl: apiBase, maxRetries: 0 });
	const cases = [
		[400, ValidationError, { error: 'bad_request', message: 'Bad request.' }],
		[401, AuthenticationError, { error: 'unauthorized', message: 'Bad key.' }],
		[402, PaymentRequiredError, { error: 'insufficient_credits', message: 'No credits.' }],
		[403, PermissionDeniedError, { error: 'cloud_terms_required', message: 'Accept terms.' }],
		[404, NotFoundError, { error: 'not_found', message: 'Missing.' }],
		[409, ConflictError, { error: 'model_not_available', message: 'Closed.' }],
		[422, ValidationError, { error: 'invalid_model_options', message: 'Invalid.', problems: ['bad field'] }],
		[429, RateLimitError, { error: 'concurrency_limit', message: 'Slow down.' }],
		[500, ApiError, { error: 'internal', message: 'Oops.' }],
		[503, ApiError, { error: 'not_open', message: 'Not open.' }]
	];

	for (const [status, ErrClass, payload] of cases) {
		api.setHandler(() => ({
			status,
			headers: status === 429 ? { 'content-type': 'application/json', 'retry-after': '2' } : { 'content-type': 'application/json' },
			body: JSON.stringify(payload)
		}));
		await assert.rejects(client.getJob('job_01ERR00001'), (err) => {
			assert.ok(err instanceof ErrClass);
			assert.ok(err instanceof MilliframeError);
			assert.equal(err.statusCode, status);
			assert.equal(err.code, payload.error);
			if (status === 422) assert.deepEqual(err.reasons, ['bad field']);
			if (status === 429) assert.equal(err.retryAfterSec, 2);
			return true;
		});
	}

	// Retry on GET 503
	let attempts = 0;
	api.setHandler((req) => {
		if (req.url.startsWith('/v1/jobs?')) {
			return { status: 200, body: JSON.stringify({ jobs: [sampleJob('job_01LIST0001')] }) };
		}
		attempts += 1;
		if (attempts === 1) return { status: 503, body: JSON.stringify({ error: 'busy', message: 'Retry.' }) };
		return { status: 200, body: JSON.stringify(sampleJob('job_01RETRY001', { status: 'processing' })) };
	});

	const retrying = new MilliframeClient({
		apiKey: 'test-ts-token',
		baseUrl: apiBase,
		maxRetries: 2,
		retryBackoffMs: 5
	});
	const list = await retrying.listJobs({ limit: 5 });
	assert.equal(list.length, 1);
	const retried = await retrying.getJob('job_01RETRY001');
	assert.equal(retried.job_id, 'job_01RETRY001');
	assert.equal(attempts, 2);

	// waitForJob timeout
	await assert.rejects(
		client.waitForJob('job_01RETRY001', { pollIntervalMs: 10, timeoutMs: 30 }),
		(err) => err instanceof JobTimeoutError
	);

	// waitForJob failure
	api.setHandler(() => ({
		status: 200,
		body: JSON.stringify(
			sampleJob('job_01FAIL0001', {
				status: 'failed',
				error: { code: 'rejected_corrupt', message: 'Corrupt stream.', retryable: false }
			})
		)
	}));
	const failed = await client.waitForJob('job_01FAIL0001', { pollIntervalMs: 10 });
	assert.equal(failed.status, 'failed');
	await assert.rejects(
		client.waitForJob('job_01FAIL0001', { pollIntervalMs: 10, throwOnFailure: true }),
		(err) => err instanceof ApiError && err.code === 'rejected_corrupt'
	);
});

test('self-hosted local server status, health, direct analyze, and nested refusal errors', async () => {
	api.seen.length = 0;
	const pdfBytes = encoder.encode('%PDF-1.7 sample');
	api.setHandler((req) => {
		if (req.method === 'GET' && req.url === '/health') {
			return { status: 200, body: JSON.stringify({ status: 'ok' }) };
		}
		if (req.method === 'GET' && req.url === '/v1/status') {
			return {
				status: 200,
				body: JSON.stringify({
					status: 'ok',
					engine_bundle: 'milliframe-engine 0.1.0',
					engine_bundle_hash: `sha256:${'1'.repeat(64)}`,
					delivery_mode: 'self_hosted_container',
					models: { 'doc-forensics': '2026.12.0' },
					graphs: {},
					license: null,
					receipts: 'none',
					dev_keys: false
				})
			};
		}
		if (req.method === 'POST' && req.url.startsWith('/v1/analyze')) {
			if (req.headers['x-mf-session-id'] === 'fail-session') {
				return {
					status: 400,
					body: JSON.stringify({
						error: {
							code: 'request_refused',
							message: 'unknown option',
							reasons: ['unknown option', 'invalid page limit']
						}
					})
				};
			}
			return {
				status: 200,
				body: JSON.stringify({
					schema_version: '1.0.0',
					session_id: 'sess_ts_local_1',
					delivery_mode: 'self_hosted_container',
					mode: 'shadow',
					runtime_ms: 2.1,
					engine_bundle: 'milliframe-engine 0.1.0',
					engine_bundle_hash: `sha256:${'1'.repeat(64)}`,
					model_versions: { 'doc-forensics': '2026.12.0' },
					models: { 'doc-forensics': { revisions: 1 } },
					ok: true,
					fused_verdict: 'ok',
					reason_codes: []
				})
			};
		}
		return { status: 404, body: '{}' };
	});

	const local = MilliframeClient.fromLocalServer(apiBase);
	assert.deepEqual(await local.health(), { status: 'ok' });
	const st = await local.status();
	assert.equal(st.open, true);
	assert.equal(st.delivery_mode, 'self_hosted_container');
	assert.deepEqual(st.models, { 'doc-forensics': '2026.12.0' });

	const event = await local.analyze({
		data: pdfBytes,
		filename: 'doc.pdf',
		model: 'doc-forensics',
		mode: 'shadow',
		modelOptions: { 'doc-forensics': { evidence_text: true } },
		sessionId: 'sess_ts_local_1'
	});
	assert.equal(event.ok, true);
	assert.equal(event.fused_verdict, 'ok');

	const postReq = api.seen.find((r) => r.method === 'POST');
	assert.equal(postReq.url, '/v1/analyze?models=doc-forensics&mode=shadow');
	assert.equal(postReq.headers['content-type'], 'application/pdf');
	assert.equal(postReq.headers['x-mf-session-id'], 'sess_ts_local_1');
	assert.deepEqual(JSON.parse(postReq.headers['x-mf-model-options']), { 'doc-forensics': { evidence_text: true } });
	assert.equal(postReq.headers.authorization, undefined);

	await assert.rejects(
		local.analyze({ data: pdfBytes, model: 'doc-forensics', sessionId: 'fail-session' }),
		(err) => {
			assert.ok(err instanceof ValidationError);
			assert.equal(err.code, 'request_refused');
			assert.deepEqual(err.reasons, ['unknown option', 'invalid page limit']);
			return true;
		}
	);
});

test('CommonJS entrypoints load cleanly alongside ESM', () => {
	const require = createRequire(import.meta.url);
	const cjsMain = require('../dist/cjs/index.js');
	const cjsBrowser = require('../dist/cjs/browser/index.js');

	assert.equal(typeof cjsMain.MilliframeClient, 'function');
	assert.equal(typeof cjsMain.status, 'function');
	assert.equal(typeof cjsMain.verifyCustodyDigest, 'function');
	assert.equal(typeof cjsMain.verifyWebhookSignature, 'function');
	assert.equal(typeof cjsBrowser.WasmRuntime, 'function');
	assert.equal(typeof cjsBrowser.OpfsModelCache, 'function');
	assert.equal(typeof cjsBrowser.BrowserRedactorWorker, 'function');
});
