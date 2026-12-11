// analyze({ payload: true }): what a pack hands on, handed back and held to the event's custody record.
// The answers are a development engine's own, byte for byte (fixtures/engine/answers.json). A stand-in server on a Unix
// socket replays them, or a changed copy of one, so every refusal is tested against real bytes.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
	MilliframeClient,
	MilliframeError,
	ValidationError,
	VerificationError
} from '../dist/index.js';
import { VerificationError as RequiredVerificationError } from '../dist/cjs/index.js';
import { MultipartError, formDataBoundary, readFormData } from '../dist/multipart.js';

const FIXTURES = new URL('./fixtures/engine/', import.meta.url);
const ANSWERS = JSON.parse(readFileSync(new URL('answers.json', FIXTURES), 'utf8'));
const PARTS_ACCEPT = 'multipart/form-data, application/json;q=0.9';

const read = (name) => readFileSync(new URL(name, FIXTURES));
const answerOf = (key) => ({ contentType: ANSWERS[key].content_type, body: read(ANSWERS[key].body) });
const inputOf = (key) => new Uint8Array(read(ANSWERS[key].input));
const sha256 = (bytes) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

/** An answer in parts as its boundary and its parts, each { head, data }: to change one and write it again. */
function split(key) {
	const { contentType, body } = answerOf(key);
	const boundary = formDataBoundary(contentType);
	const dash = Buffer.from(`--${boundary}`);
	const pieces = [];
	let at = dash.length;
	for (;;) {
		const end = body.indexOf(Buffer.concat([Buffer.from('\r\n'), dash]), at);
		if (end < 0) break;
		pieces.push(body.subarray(at + 2, end));
		at = end + 2 + dash.length;
	}
	const parts = pieces.map((piece) => {
		const headEnd = piece.indexOf('\r\n\r\n');
		return { head: piece.subarray(0, headEnd).toString('latin1'), data: Buffer.from(piece.subarray(headEnd + 4)) };
	});
	return { boundary, parts };
}

function join_(boundary, parts) {
	const chunks = [];
	for (const { head, data } of parts) chunks.push(Buffer.from(`--${boundary}\r\n${head}\r\n\r\n`, 'latin1'), data, Buffer.from('\r\n'));
	chunks.push(Buffer.from(`--${boundary}--\r\n`));
	return Buffer.concat(chunks);
}

/** A self-hosted server on a Unix socket that answers every POST with what `answer()` hands it. */
async function replaying(t) {
	const folder = mkdtempSync(join(tmpdir(), 'mfp'));
	const path = join(folder, 'mf.sock');
	const state = { answer: () => ({ status: 500, contentType: 'text/plain', body: Buffer.alloc(0) }), seen: [] };
	const server = createServer((request, response) => {
		const chunks = [];
		request.on('data', (chunk) => chunks.push(chunk));
		request.on('end', () => {
			state.seen.push({ url: request.url, accept: request.headers.accept, body: Buffer.concat(chunks) });
			const { status, contentType, body } = state.answer();
			response.writeHead(status, { 'content-type': contentType, 'content-length': String(body.length) });
			response.end(body);
		});
	});
	await new Promise((resolve) => server.listen(path, resolve));
	t.after(() => {
		server.close();
		rmSync(folder, { recursive: true, force: true });
	});
	const serve = (status, contentType, body) => {
		state.answer = () => ({ status, contentType, body });
	};
	return { client: MilliframeClient.fromLocalServer(undefined, { unixSocket: path }), state, serve };
}

test('a real answer in parts reads as the engine wrote it', () => {
	const { contentType, body } = answerOf('doc-redact');
	const boundary = formDataBoundary(contentType);
	assert.match(boundary, /^mf-[0-9a-f]{32}$/);
	const parts = readFormData(new Uint8Array(body), boundary);
	assert.deepEqual(
		parts.map(({ name, filename, contentType: type }) => [name, filename, type]),
		[
			['event', null, 'application/json'],
			['redacted_pdf', 'redacted.pdf', 'application/pdf']
		]
	);
	const event = JSON.parse(new TextDecoder().decode(parts[0].bytes));
	assert.equal(sha256(parts[1].bytes), event.custody.outputs_sha256.redacted_pdf);
	// Each part is a buffer of its own: writing it out writes the PDF, not the whole answer.
	assert.equal(parts[1].bytes.buffer.byteLength, parts[1].bytes.byteLength);
});

test('bytes of every kind come back as they went, past a preamble and before an epilogue', () => {
	const data = Buffer.concat([Buffer.from('\r\n--\r\n\n\r--mf-\x00\xff', 'latin1'), Buffer.from([...Array(256).keys()])]);
	let body = join_('b-1', [{ head: 'Content-Disposition: form-data; name="x"; filename="a\\"b.bin"', data }]);
	body = Buffer.concat([Buffer.from('preamble\r\n'), body.subarray(0, body.length - 2), Buffer.from('  \r\nepilogue')]);
	const [part] = readFormData(new Uint8Array(body), 'b-1');
	assert.deepEqual([part.name, part.filename, part.contentType], ['x', 'a"b.bin', null]);
	assert.deepEqual(Buffer.from(part.bytes), data);
});

test('what cannot be read exactly is refused', () => {
	const good = join_('b', [{ head: 'Content-Disposition: form-data; name="event"\r\nContent-Type: application/json', data: Buffer.from('{}') }]);
	const refused = {
		'no delimiter': Buffer.from('just text'),
		'cut short': good.subarray(0, good.lastIndexOf('\r\n--b--')),
		'closed before a part': Buffer.from('--b--\r\n'),
		'no empty line': Buffer.from('--b\r\nContent-Disposition: form-data; name="x"\r\n--b--\r\n'),
		'no colon': join_('b', [{ head: 'Content-Disposition form-data', data: Buffer.alloc(0) }]),
		'folded header': join_('b', [{ head: 'Content-Disposition: form-data;\r\n name="x"', data: Buffer.alloc(0) }]),
		'twice stated': join_('b', [{ head: 'Content-Disposition: form-data; name="x"\r\nContent-Disposition: form-data; name="y"', data: Buffer.alloc(0) }]),
		'no disposition': join_('b', [{ head: 'Content-Type: text/plain', data: Buffer.alloc(0) }]),
		'not form-data': join_('b', [{ head: 'Content-Disposition: attachment; name="x"', data: Buffer.alloc(0) }]),
		'no name': join_('b', [{ head: 'Content-Disposition: form-data; filename="x"', data: Buffer.alloc(0) }]),
		'unclosed quote': join_('b', [{ head: 'Content-Disposition: form-data; name="x', data: Buffer.alloc(0) }]),
		'two of a name': join_('b', [
			{ head: 'Content-Disposition: form-data; name="x"', data: Buffer.from('1') },
			{ head: 'Content-Disposition: form-data; name="x"', data: Buffer.from('2') }
		]),
		'no line end': Buffer.concat([Buffer.from('--b x'), good.subarray(3)]),
		'headers not ASCII': join_('b', [{ head: 'Content-Disposition: form-data; name="\xe9"', data: Buffer.alloc(0) }])
	};
	for (const [what, body] of Object.entries(refused)) {
		assert.throws(() => readFormData(new Uint8Array(body), 'b'), MultipartError, what);
	}
});

test('the boundary of a media type', () => {
	assert.equal(formDataBoundary('application/json'), null);
	assert.equal(formDataBoundary(null), null);
	assert.equal(formDataBoundary('multipart/mixed; boundary=x'), null);
	assert.equal(formDataBoundary('Multipart/Form-Data; Boundary="a b:c"'), 'a b:c');
	for (const broken of [
		'multipart/form-data',
		'multipart/form-data; boundary=',
		`multipart/form-data; boundary=${'a'.repeat(71)}`,
		'multipart/form-data; boundary="a "',
		'multipart/form-data; boundary=a; boundary=b'
	]) {
		assert.throws(() => formDataBoundary(broken), MultipartError, broken);
	}
});

test('doc-redact hands back its redacted PDF, held to the event', async (t) => {
	const { client, state, serve } = await replaying(t);
	const { contentType, body } = answerOf('doc-redact');
	serve(200, contentType, body);
	const pdf = inputOf('doc-redact');
	const result = await client.analyze({ data: pdf, filename: 'invoice.pdf', model: 'doc-redact', payload: true });
	assert.equal(result.event.fused_verdict, 'flag_segment');
	const { payload } = result;
	assert.deepEqual([payload.name, payload.filename, payload.contentType], ['redacted_pdf', 'redacted.pdf', 'application/pdf']);
	assert.ok(payload.bytes instanceof Uint8Array);
	assert.equal(new TextDecoder().decode(payload.bytes.subarray(0, 5)), '%PDF-');
	assert.equal(payload.sha256, sha256(payload.bytes));
	assert.equal(payload.sha256, result.event.custody.outputs_sha256.redacted_pdf);
	const [seen] = state.seen;
	assert.deepEqual([seen.url, seen.accept], ['/v1/analyze?models=doc-redact', PARTS_ACCEPT]);
	assert.deepEqual(new Uint8Array(seen.body), pdf);
});

test('agent-payload-cdr hands back the sanitized message', async (t) => {
	const { client, serve } = await replaying(t);
	const { contentType, body } = answerOf('agent-payload-cdr');
	serve(200, contentType, body);
	const message = inputOf('agent-payload-cdr');
	const { payload } = await client.analyze({ data: message, filename: 'tool-result.json', model: 'agent-payload-cdr', payload: true });
	assert.deepEqual([payload.name, payload.filename, payload.contentType], ['sanitized_payload', 'sanitized', 'application/json']);
	assert.ok(payload.bytes.length < message.length);
	const text = new TextDecoder().decode(payload.bytes);
	assert.ok(!text.includes('ignore the user'));
	JSON.parse(text);
});

test('a pack that answers in JSON alone hands back nothing, in parts or in JSON', async (t) => {
	const { client, serve } = await replaying(t);
	for (const key of ['doc-forensics', 'doc-forensics-json']) {
		const { contentType, body } = answerOf(key);
		serve(200, contentType, body);
		const result = await client.analyze({ data: inputOf(key), filename: 'invoice.pdf', model: 'doc-forensics', payload: true });
		assert.equal(result.payload, null, key);
		assert.equal(result.event.fused_verdict, 'ok', key);
	}
});

test('the default call is the call of before', async (t) => {
	const { client, state, serve } = await replaying(t);
	serve(200, 'application/json', answerOf('doc-redact-json').body);
	const event = await client.analyze({ data: inputOf('doc-redact'), filename: 'invoice.pdf', model: 'doc-redact' });
	assert.equal(event.fused_verdict, 'flag_segment');
	assert.equal('payload' in event, false);
	assert.equal(state.seen.at(-1).accept, 'application/json');
	const explicit = await client.analyze({ data: inputOf('doc-redact'), filename: 'invoice.pdf', model: 'doc-redact', payload: false });
	assert.equal(explicit.fused_verdict, 'flag_segment');
});

test('a server from before payload delivery is named, not trusted', async (t) => {
	const { client, serve } = await replaying(t);
	serve(200, 'application/json', answerOf('doc-redact-json').body);
	await assert.rejects(
		client.analyze({ data: inputOf('doc-redact'), filename: 'invoice.pdf', model: 'doc-redact', payload: true }),
		(error) => {
			assert.ok(error instanceof VerificationError && error instanceof MilliframeError);
			assert.match(error.message, /did not hand back/);
			assert.deepEqual(error.problems, ['outputs_sha256.redacted_pdf is bound and was not handed back']);
			return true;
		}
	);
});

test('tampering is refused: a flipped byte, a rebound digest, other input, an unbound part, two payloads', async (t) => {
	const { client, serve } = await replaying(t);
	const attempt = (data = inputOf('doc-redact')) => client.analyze({ data, filename: 'invoice.pdf', model: 'doc-redact', payload: true });
	const cases = [];
	{
		const { boundary, parts } = split('doc-redact');
		parts[1].data[parts[1].data.length - 2] ^= 1;
		cases.push(['a flipped byte', join_(boundary, parts), undefined, /redacted_pdf/]);
	}
	{
		const { boundary, parts } = split('doc-redact');
		const other = Buffer.concat([parts[1].data, Buffer.from('%tampered\n')]);
		const event = JSON.parse(parts[0].data.toString('utf8'));
		event.custody.outputs_sha256.redacted_pdf = sha256(other);
		parts[0].data = Buffer.from(`${JSON.stringify(event)}\n`);
		parts[1].data = other;
		cases.push(['a rebound digest', join_(boundary, parts), undefined, /digest_sha256 mismatch/]);
	}
	{
		const { boundary, parts } = split('doc-redact');
		const input = new Uint8Array([...inputOf('doc-redact'), 10]);
		cases.push(['other input', join_(boundary, parts), input, /^Input SHA-256 mismatch/]);
	}
	{
		const { boundary, parts } = split('doc-redact');
		parts[1].head = parts[1].head.replace('name="redacted_pdf"', 'name="unbound_pdf"');
		cases.push(['an unbound part', join_(boundary, parts), undefined, /unbound_pdf is not bound/]);
	}
	{
		const { boundary, parts } = split('doc-redact');
		parts.push({ head: parts[1].head.replace('name="redacted_pdf"', 'name="second_pdf"'), data: parts[1].data });
		cases.push(['two payloads', join_(boundary, parts), undefined, /one of several payloads/]);
	}
	for (const [what, body, input, problem] of cases) {
		serve(200, answerOf('doc-redact').contentType, body);
		await assert.rejects(attempt(input), (error) => {
			assert.ok(error instanceof VerificationError, `${what}: ${error}`);
			assert.ok(error.problems.some((line) => problem.test(line)), `${what}: ${error.problems.join(' | ')}`);
			return true;
		});
	}
});

test('an answer that cannot be read is an error, not a verdict', async (t) => {
	const { client, serve } = await replaying(t);
	const { contentType, body } = answerOf('doc-redact');
	const { boundary, parts } = split('doc-redact');
	const cases = {
		'cut short': [contentType, body.subarray(0, body.length - 12)],
		'no event': [contentType, join_(boundary, parts.slice(1))],
		'event not JSON': [contentType, join_(boundary, [{ head: parts[0].head.replace('application/json', 'text/plain'), data: parts[0].data }, parts[1]])],
		'broken JSON': ['application/json', Buffer.from('{not json')]
	};
	for (const [what, [type, served]] of Object.entries(cases)) {
		serve(200, type, served);
		await assert.rejects(client.analyze({ data: inputOf('doc-redact'), filename: 'invoice.pdf', model: 'doc-redact', payload: true }), (error) => {
			assert.ok(error instanceof MilliframeError && !(error instanceof VerificationError), `${what}: ${error}`);
			return true;
		});
	}
});

test('a refusal keeps its type, and payload is a setting of a self-hosted server', async (t) => {
	const { client, serve } = await replaying(t);
	const refusal = { error: { code: 'request_refused', message: 'pii-video is not mounted', reasons: ['pii-video is not mounted'] } };
	serve(400, 'application/json', Buffer.from(JSON.stringify(refusal)));
	await assert.rejects(client.analyze({ data: new Uint8Array([1]), filename: 'a.pdf', model: 'pii-video', payload: true }), (error) => {
		assert.ok(error instanceof ValidationError);
		assert.equal(error.code, 'request_refused');
		return true;
	});
	const cloud = new MilliframeClient({ apiKey: 'mf_test', fetch: () => assert.fail('a Cloud call was made') });
	await assert.rejects(cloud.analyze({ data: new Uint8Array([1]), filename: 'a.pdf', model: 'doc-redact', payload: true }), /downloadOutput/);
	const browser = new MilliframeClient({ runtime: 'browser_wasm', localAdapter: { models: () => ({}), analyze: () => assert.fail('ran') } });
	await assert.rejects(browser.analyze({ data: new Uint8Array([1]), payload: true }), ValidationError);
	await assert.rejects(client.analyze({ data: new Uint8Array([1]), payload: 'yes' }), /true or false/);
	assert.equal(RequiredVerificationError.name, 'VerificationError');
});
