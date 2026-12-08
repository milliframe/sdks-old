// A transfer may take longer than a request may wait for its answer, and a Cloud call drops no setting in silence.
// Loopback only: the storage stand-in below answers slowly on purpose.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { MilliframeClient, MilliframeError, ValidationError } from '../dist/index.js';

const SLOW_MS = 700;
const REQUEST_TIMEOUT_MS = 200;

function listen(handler) {
	return new Promise((resolve) => {
		const server = createServer(handler);
		server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` }));
	});
}

test('an upload and a download that outlast timeoutMs still finish; transferTimeoutMs is their own limit', async () => {
	let stored = 0;
	const body = new Uint8Array(256 * 1024).fill(7);
	const storage = await listen((request, response) => {
		if (request.method === 'PUT') {
			request.on('data', (chunk) => (stored += chunk.length));
			request.on('end', () => setTimeout(() => response.writeHead(200).end(), SLOW_MS));
			return;
		}
		// A download whose body arrives in two halves, the second after the request timeout.
		response.writeHead(200, { 'content-length': String(body.length) });
		response.write(body.subarray(0, body.length / 2));
		setTimeout(() => response.end(body.subarray(body.length / 2)), SLOW_MS);
	});
	const api = await listen((request, response) => {
		let text = '';
		request.on('data', (chunk) => (text += chunk));
		request.on('end', () => {
			const sent = JSON.parse(text);
			response.writeHead(201, { 'content-type': 'application/json' });
			response.end(
				JSON.stringify({
					upload_id: 'upl_01SLOWUPLOAD1',
					upload_url: `${storage.url}/bucket/clip.mp4?sig=abc`,
					upload_method: 'PUT',
					upload_headers: { 'Content-Length': String(sent.size_bytes), 'Content-Type': 'video/mp4' },
					upload_expires_in_sec: 900,
					source_uri: 'r2://scratch/org/uploads/clip.mp4'
				})
			);
		});
	});
	try {
		const client = new MilliframeClient({ apiKey: 'test-key', baseUrl: api.url, timeoutMs: REQUEST_TIMEOUT_MS, maxRetries: 0 });
		assert.equal(client.transferTimeoutMs, null);
		const target = await client.uploadBytes(body, { filename: 'clip.mp4', contentType: 'video/mp4' });
		assert.equal(target.source_uri, 'r2://scratch/org/uploads/clip.mp4');
		assert.equal(stored, body.length);
		const got = await client.downloadOutput(`${storage.url}/bucket/out.mp4`, { verifyDigest: false });
		assert.equal(got.length, body.length);

		const capped = new MilliframeClient({ apiKey: 'test-key', baseUrl: api.url, transferTimeoutMs: REQUEST_TIMEOUT_MS, maxRetries: 0 });
		await assert.rejects(capped.uploadBytes(body, { filename: 'clip.mp4', contentType: 'video/mp4' }), MilliframeError);
		await assert.rejects(
			capped.downloadOutput(`${storage.url}/bucket/out.mp4`, { verifyDigest: false }),
			(error) => error instanceof MilliframeError,
			'a download cut off mid-body is a MilliframeError like every other failure'
		);
		assert.throws(() => new MilliframeClient({ apiKey: 'k', transferTimeoutMs: 0 }), ValidationError);
	} finally {
		api.server.closeAllConnections();
		storage.server.closeAllConnections();
		api.server.close();
		storage.server.close();
	}
});

test('the Cloud refuses a self-hosted setting before anything is sent', async () => {
	let asked = 0;
	const api = await listen((_request, response) => {
		asked += 1;
		response.writeHead(500).end();
	});
	try {
		const client = new MilliframeClient({ apiKey: 'test-key', baseUrl: api.url, maxRetries: 0 });
		for (const setting of [{ mode: 'shadow' }, { sessionId: 's-1' }]) {
			await assert.rejects(
				client.analyze({ data: new Uint8Array([1, 2, 3]), filename: 'clip.mp4', model: 'pii-video', ...setting }),
				(error) => error instanceof ValidationError && /self-hosted/.test(error.message)
			);
		}
		assert.equal(asked, 0);
	} finally {
		api.server.close();
	}
});
