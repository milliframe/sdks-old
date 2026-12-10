// A self-hosted server reached over a Unix socket (`mf-server --unix PATH`), and a closed Cloud answered at once.
// Real sockets only: a stand-in server listens on a socket file in a fresh temporary folder.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { MilliframeClient, MilliframeError, ServiceUnavailableError, ValidationError } from '../dist/index.js';
import { MilliframeClient as RequiredClient } from '../dist/cjs/index.js';

const EVENT = {
	schema_version: '1.0.0',
	session_id: 'sess_unix_socket',
	delivery_mode: 'self_hosted_container',
	mode: 'enforce',
	runtime_ms: 1.25,
	engine_bundle: 'milliframe-engine 0.1.0',
	engine_bundle_hash: `sha256:${'5'.repeat(64)}`,
	model_versions: { 'doc-forensics': '2026.12.0' },
	unavailable_modalities: [],
	models: { 'doc-forensics': { verdict: 'review' } },
	ok: false,
	fused_verdict: 'review',
	reason_codes: []
};

async function socketServer(t) {
	// A short folder name: a socket path is limited to about 100 bytes.
	const folder = mkdtempSync(join(tmpdir(), 'mfs'));
	const path = join(folder, 'mf.sock');
	const seen = [];
	const server = createServer((request, response) => {
		const chunks = [];
		request.on('data', (chunk) => chunks.push(chunk));
		request.on('end', () => {
			const body = Buffer.concat(chunks);
			seen.push({ method: request.method, url: request.url, host: request.headers.host, type: request.headers['content-type'], body });
			const send = (status, value) => {
				const raw = JSON.stringify(value);
				response.writeHead(status, { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(raw)) });
				response.end(raw);
			};
			if (request.url === '/v1/status') return send(200, { status: 'ok', delivery_mode: 'self_hosted_container' });
			if (request.url === '/health') return send(200, { status: 'ok' });
			if (request.url.startsWith('/v1/analyze?models=refuse')) {
				return send(400, { error: { code: 'request_refused', message: 'the plugin takes no model_options' } });
			}
			if (request.url.startsWith('/v1/analyze')) return send(200, EVENT);
			return send(404, { error: { code: 'not_found', message: 'nothing here' } });
		});
	});
	await new Promise((resolve) => server.listen(path, resolve));
	t.after(() => {
		server.close();
		rmSync(folder, { recursive: true, force: true });
	});
	return { path, seen, folder };
}

test('status, health and analyze go over the socket, from ESM and from CommonJS', async (t) => {
	const { path, seen } = await socketServer(t);
	for (const Client of [MilliframeClient, RequiredClient]) {
		const client = Client.fromLocalServer(undefined, { unixSocket: path });
		assert.equal(client.unixSocket, path);
		assert.equal(client.baseUrl, 'http://localhost');
		assert.equal(client.runtime, 'self_hosted');
		assert.equal((await client.status()).open, true);
		assert.deepEqual(await client.health(), { status: 'ok' });

		const pdf = new Uint8Array(4096).map((_, index) => index % 251);
		const event = await client.analyze({ data: pdf, filename: 'invoice.pdf', model: 'doc-forensics' });
		assert.equal(event.fused_verdict, 'review');
		const post = seen.filter((entry) => entry.method === 'POST').at(-1);
		assert.equal(post.url, '/v1/analyze?models=doc-forensics');
		assert.equal(post.type, 'application/pdf');
		assert.equal(post.host, 'localhost');
		assert.deepEqual(new Uint8Array(post.body), pdf);
	}
});

test('a named host only fills the Host header', async (t) => {
	const { path, seen } = await socketServer(t);
	const client = MilliframeClient.fromLocalServer('http://mf.internal', { unixSocket: path });
	assert.equal((await client.status()).status, 'ok');
	assert.equal(seen.at(-1).host, 'mf.internal');
});

test('a server refusal keeps its type and code', async (t) => {
	const { path } = await socketServer(t);
	const client = MilliframeClient.fromLocalServer(undefined, { unixSocket: path });
	await assert.rejects(client.analyze({ data: new Uint8Array([37, 80, 68, 70]), filename: 'a.pdf', model: 'refuse' }), (error) => {
		assert.ok(error instanceof ValidationError);
		assert.equal(error.statusCode, 400);
		assert.equal(error.code, 'request_refused');
		return true;
	});
});

test('a missing socket is named in the error', async (t) => {
	const { folder } = await socketServer(t);
	const missing = join(folder, 'absent.sock');
	const client = MilliframeClient.fromLocalServer(undefined, { unixSocket: missing, maxRetries: 0 });
	await assert.rejects(client.status(), (error) => {
		assert.ok(error instanceof MilliframeError);
		assert.match(error.message, /over the Unix socket .*absent\.sock/);
		return true;
	});
});

test('another origin is not sent into the socket', async (t) => {
	const { path, seen } = await socketServer(t);
	const other = createServer((request, response) => response.writeHead(200, { 'content-length': '2' }).end('ok'));
	await new Promise((resolve) => other.listen(0, '127.0.0.1', resolve));
	t.after(() => other.close());
	const client = MilliframeClient.fromLocalServer(undefined, { unixSocket: path });
	const data = await client.downloadOutput(`http://127.0.0.1:${other.address().port}/file.bin`);
	assert.equal(new TextDecoder().decode(data), 'ok');
	assert.equal(seen.length, 0);
});

test('a socket is only for a self-hosted server, and never beside a fetch of its own', () => {
	assert.throws(() => new MilliframeClient({ apiKey: 'mf_test', unixSocket: '/tmp/mf.sock' }), /self-hosted/);
	assert.throws(() => new MilliframeClient({ runtime: 'self_hosted', unixSocket: '' }), /socket file/);
	assert.throws(() => new MilliframeClient({ runtime: 'self_hosted', unixSocket: '/tmp/mf.sock', fetch: globalThis.fetch }), /not both/);
});

test('the Cloud answers not_open with a typed error at once, never retried', async (t) => {
	let asked = 0;
	const body = JSON.stringify({ error: 'not_open', message: 'The API is not open yet. Models, prices and docs: https://milliframe.com' });
	const api = createServer((request, response) => {
		asked += 1;
		response.writeHead(503, { 'content-type': 'application/json' }).end(body);
	});
	await new Promise((resolve) => api.listen(0, '127.0.0.1', resolve));
	t.after(() => api.close());
	const client = new MilliframeClient({ apiKey: 'mf_test_key', baseUrl: `http://127.0.0.1:${api.address().port}`, maxRetries: 3, retryBackoffMs: 5_000 });
	const started = Date.now();
	await assert.rejects(client.listJobs(), (error) => {
		assert.ok(error instanceof ServiceUnavailableError);
		assert.equal(error.statusCode, 503);
		assert.equal(error.code, 'not_open');
		assert.match(error.message, /not open yet/);
		return true;
	});
	assert.equal(asked, 1);
	assert.ok(Date.now() - started < 4_000);
});
