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
	VerificationError,
	canonicalJson,
	computeCustodyDigest,
	computeEventResultSha256,
	computeParamsSha256,
	parseJson,
	verifyCustodyDigest
} from '../dist/index.js';
import { wireJson, wireOptions } from '../dist/verification.js';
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
			state.seen.push({
				url: request.url,
				accept: request.headers.accept,
				options: request.headers['x-mf-model-options'],
				body: Buffer.concat(chunks)
			});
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

// The request a call sent, held to the receipt of the answer: the engine's answers to options naming terms in four scripts,
// a box of whole numbers and two rules (doc-redact-terms), and the same options to a server that ran two packs nobody
// named (doc-redact-unnamed).
const OPTIONS = ANSWERS['doc-redact-terms'].model_options;
const TERMS = OPTIONS['doc-redact'].deny_terms;

async function analyzing(t, key) {
	const { client, state, serve } = await replaying(t);
	const { contentType, body } = answerOf(key);
	serve(200, contentType, body);
	const analyze = (options = {}) =>
		client.analyze({ data: inputOf(key), filename: 'invoice.pdf', payload: true, modelOptions: OPTIONS, ...options });
	return { analyze, state, serve };
}

test('terms in any script reach the server as written, in a header of visible ASCII', async (t) => {
	const { analyze, state } = await analyzing(t, 'doc-redact-terms');
	await analyze({ model: 'doc-redact' });
	const sent = state.seen.at(-1).options;
	assert.match(sent, /^[\x20-\x7e]+$/);
	assert.ok(sent.includes('\\u738b'), sent);
	assert.deepEqual(parseJson(sent), OPTIONS);
});

test('a request that names terms is held to the receipt without them', async (t) => {
	const { analyze } = await analyzing(t, 'doc-redact-terms');
	const result = await analyze({ model: 'doc-redact' });
	assert.equal(result.payload.name, 'redacted_pdf');
	assert.equal(result.event.models['doc-redact'].verdict, 'redacted');
	assert.equal(Buffer.from(result.payload.bytes).includes('Jane Roe'), false);
	const body = answerOf('doc-redact-terms').body;
	for (const term of TERMS) {
		assert.equal(body.includes(term), false, term);
		assert.equal(body.includes(JSON.stringify(term)), false, term);
	}
});

test('a document made from other options than the ones sent is refused', async (t) => {
	const asked = OPTIONS['doc-redact'];
	const others = [
		['the header lost on the way', 'doc-redact', {}],
		['one term more', 'doc-redact-terms', { modelOptions: { 'doc-redact': { ...asked, deny_terms: [...TERMS, 'Ola Brenn'] } } }],
		['a term fewer', 'doc-redact-terms', { modelOptions: { 'doc-redact': { ...asked, deny_terms: TERMS.slice(1) } } }],
		['a box moved', 'doc-redact-terms', { modelOptions: { 'doc-redact': { ...asked, regions: [{ page: 1, bbox_pt: [72, 596, 260, 613] }] } } }],
		['a rule fewer', 'doc-redact-terms', { modelOptions: { 'doc-redact': { ...asked, rules: ['email'] } } }],
		['no options sent', 'doc-redact-terms', { modelOptions: undefined }],
		['another mode', 'doc-redact-terms', { mode: 'shadow' }]
	];
	for (const [label, key, options] of others) {
		const { analyze } = await analyzing(t, key);
		await assert.rejects(analyze({ model: 'doc-redact', ...options }), (error) => {
			assert.ok(error instanceof VerificationError, label);
			assert.ok(error.problems.some((problem) => problem.startsWith('params_sha256 is not the hash of the request that was sent')), label);
			for (const term of [...TERMS, 'Ola Brenn']) assert.ok(!error.problems.join(' ').includes(term), label);
			return true;
		});
	}
});

test('options for a pack that did not run never reached the server: refused', async (t) => {
	// A server refuses options for a pack it does not run, so an answer from a run without that pack is the answer to a
	// request without the options: here doc-forensics ran alone, and the options named doc-redact.
	for (const key of ['doc-forensics', 'doc-forensics-json']) {
		for (const named of [{}, { model: 'doc-forensics' }]) {
			const { analyze } = await analyzing(t, key);
			await assert.rejects(analyze(named), (error) => {
				assert.ok(error instanceof VerificationError);
				assert.deepEqual(error.problems, [
					'model_options names doc-redact, which did not run: the options did not reach the server (a proxy may have dropped the x-mf-model-options header), so the answer is to another request'
				]);
				return true;
			});
		}
	}
	const { analyze } = await analyzing(t, 'doc-redact-terms');
	await assert.rejects(analyze({ model: 'doc-redact', modelOptions: { 'doc-redact': ['a b c'] } }), (error) => {
		assert.ok(error.problems.some((problem) => problem.startsWith('model_options.doc-redact was sent as no object')));
		return true;
	});
});

test('options no server can read are refused before anything is sent', async (t) => {
	// A caller's own object is refused by the header writer; a parsed one changed afterwards, by the read-back of what the
	// writer wrote. A lone surrogate is no text a server reads.
	const changed = parseJson('{"doc-redact": {"deny_terms": ["abc"]}}');
	changed['doc-redact'].deny_terms.push('ab\ud800c');
	for (const modelOptions of [{ 'doc-redact': { deny_terms: ['ab\ud800c'] } }, changed]) {
		const { analyze, state } = await analyzing(t, 'doc-redact-terms');
		await assert.rejects(analyze({ model: 'doc-redact', modelOptions }), (error) => {
			assert.ok(error instanceof ValidationError);
			assert.equal(error.code, 'invalid_request');
			return true;
		});
		assert.equal(state.seen.length, 0);
	}
});

test('a receipt proves how many terms were asked for, never which', async (t) => {
	const { analyze } = await analyzing(t, 'doc-redact-terms');
	const others = ['Ced Marlow', 'Ina Vosk', 'Ola Brenn', 'Pim Arden'];
	const result = await analyze({ model: 'doc-redact', modelOptions: { 'doc-redact': { ...OPTIONS['doc-redact'], deny_terms: others } } });
	assert.equal(result.payload.name, 'redacted_pdf');
});

test('a receipt verifies from the request you sent, terms listed', async (t) => {
	// The default call answers in JSON, which binds output json.
	const { client, serve } = await replaying(t);
	const { contentType, body } = answerOf('doc-redact-terms-json');
	serve(200, contentType, body);
	const data = inputOf('doc-redact-terms-json');
	const event = await client.analyze({ data, filename: 'invoice.pdf', model: 'doc-redact', modelOptions: OPTIONS });
	assert.equal(event.custody.params_sha256, await computeParamsSha256({ models: ['doc-redact'], modelOptions: OPTIONS, output: 'json' }));
	const check = await verifyCustodyDigest(event, { inputBytes: data });
	assert.equal(check.ok, true, check.problems.join('; '));
});

test('packs nobody named are held in the order they ran', async (t) => {
	// The server mounted doc-redact, then doc-forensics, and ran both; the event lists them the other way round.
	assert.ok(answerOf('doc-redact-unnamed').body.includes('"models":{"doc-forensics":'));
	const { analyze, state } = await analyzing(t, 'doc-redact-unnamed');
	const result = await analyze();
	assert.equal(result.payload.name, 'redacted_pdf');
	assert.equal(state.seen.at(-1).url, '/v1/analyze');
	await assert.rejects(analyze({ modelOptions: { 'doc-redact': { ...OPTIONS['doc-redact'], rules: ['email'] } } }), VerificationError);
	// Named in an order other than the one they ran in, the packs are another request.
	await assert.rejects(analyze({ models: ['doc-forensics', 'doc-redact'] }), VerificationError);
});

test('more packs than can be put in order must be named', async (t) => {
	// An event of seven packs nobody named: the order they ran in could be any of 5,040, and none is stated.
	const event = parseJson(answerOf('doc-forensics-json').body);
	const answer = event.models['doc-forensics'];
	event.models = Object.fromEntries(Array.from({ length: 7 }, (_, index) => [`pack-${index}`, answer]));
	event.model_versions = Object.fromEntries(Object.keys(event.models).map((name) => [name, '2026.12.0']));
	const custody = event.custody;
	custody.bundle_sha256s = Object.fromEntries(Object.keys(event.models).map((name) => [name, custody.bundle_sha256s['doc-forensics']]));
	custody.pipeline_sha256s = Object.fromEntries(Object.keys(event.models).map((name) => [name, custody.pipeline_sha256s['doc-forensics']]));
	custody.outputs_sha256.result = await computeEventResultSha256(event);
	custody.digest_sha256 = await computeCustodyDigest(custody);
	const { client, serve } = await replaying(t);
	serve(200, 'application/json', Buffer.from(canonicalJson(event, { allowFloats: true })));
	await assert.rejects(client.analyze({ data: inputOf('doc-forensics-json'), filename: 'invoice.pdf', payload: true }), (error) => {
		assert.ok(error instanceof VerificationError);
		assert.deepEqual(error.problems, [
			'7 packs ran that the call did not name, in an order the event does not state: name them (models: [...]) to have the request held to params_sha256'
		]);
		return true;
	});
});

test('the header holds visible ASCII alone, a delete character escaped too', async (t) => {
	const { client, state, serve } = await replaying(t);
	serve(400, 'application/json', Buffer.from(JSON.stringify({ error: { code: 'request_refused', message: 'no', reasons: [] } })));
	const modelOptions = { 'doc-redact': { deny_terms: ['a\u007fb c', 'Zo\u00eb'] } };
	await assert.rejects(client.analyze({ data: new Uint8Array([1]), filename: 'a.pdf', model: 'doc-redact', modelOptions }), ValidationError);
	assert.equal(state.seen.at(-1).options, '{"doc-redact":{"deny_terms":["a\\u007fb c","Zo\\u00eb"]}}');
});

test('the options header is the request that is hashed: a parsed float keeps its fraction, a caller object goes as JSON.stringify sends it', async (t) => {
	const refusal = Buffer.from(JSON.stringify({ error: { code: 'request_refused', message: 'no', reasons: [] } }));
	const cases = [
		[parseJson('{"office-forensics": {"threshold": 1.0, "big": 1152921504606846976, "box": [0.0, 0.85, 1.0, 1.0]}}'), '{"office-forensics":{"big":1152921504606846976,"box":[0.0,0.85,1.0,1.0],"threshold":1.0}}'],
		[{ 'office-forensics': { big: 2 ** 60, huge: 1e21, nan: Number.NaN, gone: undefined, when: new Date(0) } }, '{"office-forensics":{"big":1152921504606847000,"huge":1e+21,"nan":null,"when":"1970-01-01T00:00:00.000Z"}}'],
		[{ 'office-forensics': parseJson('{"threshold": 1.0}'), 'doc-forensics': undefined }, '{"office-forensics":{"threshold":1.0}}']
	];
	for (const [modelOptions, header] of cases) {
		const { client, state, serve } = await replaying(t);
		serve(400, 'application/json', refusal);
		await assert.rejects(client.analyze({ data: new Uint8Array([1]), filename: 'a.pdf', model: 'office-forensics', modelOptions }), ValidationError);
		assert.equal(state.seen.at(-1).options, header);
		assert.equal(wireJson(wireOptions(modelOptions)), header);
		// What the server reads of the header, hashed, is what the caller's own options hash to.
		assert.equal(
			await computeParamsSha256({ models: ['office-forensics'], modelOptions: parseJson(header), output: 'json' }),
			await computeParamsSha256({ models: ['office-forensics'], modelOptions, output: 'json' })
		);
	}
});

test('options with no JSON form are a ValidationError before anything is sent, with or without the payload', async (t) => {
	const cycle = {};
	cycle.self = cycle;
	for (const modelOptions of [{ 'doc-redact': { regions: [{ page: 1, bbox_pt: [1n, 0, 1, 1] }] } }, { 'doc-redact': cycle }]) {
		for (const payload of [false, true]) {
			const { client, state } = await replaying(t);
			await assert.rejects(client.analyze({ data: new Uint8Array([1]), filename: 'a.pdf', model: 'doc-redact', modelOptions, payload }), (error) => {
				assert.ok(error instanceof ValidationError);
				assert.equal(error.code, 'invalid_request');
				assert.ok(error.message.startsWith('modelOptions cannot be sent as JSON'));
				return true;
			});
			assert.equal(state.seen.length, 0);
		}
	}
});
