// The canonical form's numbers and the lossless reader: floats as Python's repr writes them, 1.0 kept apart from 1.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { MAX_JSON_DEPTH, canonicalJson, parseJson } from '../dist/index.js';

const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url));

function doubleOf(bitsHex) {
	const view = new DataView(new ArrayBuffer(8));
	view.setBigUint64(0, BigInt(`0x${bitsHex}`));
	return view.getFloat64(0);
}

test('a float is written as Python repr writes it, for every double of the vectors', () => {
	const { cases } = JSON.parse(fixture('python-float-repr.json'));
	assert.ok(cases.length > 2500);
	const wrong = [];
	for (const [bits, repr] of cases) {
		const value = doubleOf(bits);
		// Read from a float literal of another spelling than the expected one: the writer works from the double alone.
		const literal = Object.is(value, -0) ? '-0.0' : value.toExponential(20);
		const written = canonicalJson(parseJson(`[${literal}]`), { allowFloats: true });
		if (written !== `[\n  ${repr}\n]\n`) wrong.push(`${bits}: ${written.trim()} where Python writes ${repr}`);
	}
	assert.deepEqual(wrong, []);
});

test('an integer and a float of the same value stay two spellings', () => {
	const read = parseJson('{"int": 1, "float": 1.0, "zero": -0, "neg_zero_float": -0.0, "exp": 1E2, "padded": 1.50, "tiny": 1e-7, "big": 1e16}');
	// The values are the ordinary numbers JSON.parse gives.
	assert.deepEqual(read, JSON.parse('{"int": 1, "float": 1.0, "zero": -0, "neg_zero_float": -0.0, "exp": 1E2, "padded": 1.50, "tiny": 1e-7, "big": 1e16}'));
	assert.equal(
		canonicalJson(read, { allowFloats: true }),
		'{\n  "big": 1e+16,\n  "exp": 100.0,\n  "float": 1.0,\n  "int": 1,\n  "neg_zero_float": -0.0,\n  "padded": 1.5,\n  "tiny": 1e-07,\n  "zero": 0\n}\n'
	);
	// Read by JSON.parse, the float 1.0 is the integer 1 and nothing says otherwise.
	assert.equal(canonicalJson(JSON.parse('[1.0, 0.1, 1e-7]'), { allowFloats: true }), '[\n  1,\n  0.1,\n  1e-07\n]\n');
	// Nested arrays and objects keep their own numbers' spellings.
	assert.equal(canonicalJson(parseJson('{"a": [[2.0, 3], {"b": 4.0}]}'), { allowFloats: true }), '{\n  "a": [\n    [\n      2.0,\n      3\n    ],\n    {\n      "b": 4.0\n    }\n  ]\n}\n');
	// A custody document holds no float: 1.0 read losslessly is refused there as 0.5 is.
	assert.throws(() => canonicalJson(parseJson('{"a": 1.0}')), RangeError);
	assert.equal(canonicalJson(parseJson('{"a": 1}')), '{\n  "a": 1\n}\n');
});

test('an integer past 2^53 is written digit for digit', () => {
	const text = '[12345678901234567890, -9223372036854775807, 9007199254740993]';
	assert.equal(canonicalJson(parseJson(text)), '[\n  12345678901234567890,\n  -9223372036854775807,\n  9007199254740993\n]\n');
	// An integer-valued number of a value built in code is an integer, written in full.
	assert.equal(canonicalJson([2 ** 70, 1e21]), '[\n  1180591620717411303424,\n  1000000000000000000000\n]\n');
	// However long the literal, its digits are kept, as Python reads any integer exactly; one no double can hold is
	// refused, as 1e400 is.
	const long = '9'.repeat(300);
	assert.equal(canonicalJson(parseJson(`[${long}]`)), `[\n  ${long}\n]\n`);
	assert.throws(() => parseJson(`[${'9'.repeat(400)}]`), SyntaxError);
});

test('a large document reads in one pass', () => {
	const values = Array.from({ length: 50_000 }, (_, index) => (index % 2 ? `${index}.0` : `${index}`));
	const started = performance.now();
	const read = parseJson(`[${values.join(',')}]`);
	const written = canonicalJson(read, { allowFloats: true });
	assert.equal(read.length, 50_000);
	assert.ok(written.includes('\n  1.0,\n  2,\n  3.0,\n'));
	assert.ok(performance.now() - started < 5_000, 'well under a second on a laptop; five is the ceiling');
});

test('the reader refuses what the engine refuses, and reads what JSON.parse reads', () => {
	const encoder = new TextEncoder();
	for (const text of [
		'',
		' ',
		'{"a": 1, "a": 2}',
		'"\\ud800"',
		'"\\udc00\\ud800"',
		'"a\u0001b"',
		'[1,]',
		'{"a":1,}',
		'01',
		'+1',
		'.5',
		'1.',
		'1e',
		'NaN',
		'Infinity',
		'1e400',
		'[1] [2]',
		'{"a" 1}',
		"'a'",
		'"\\x41"',
		`${'['.repeat(MAX_JSON_DEPTH + 1)}${']'.repeat(MAX_JSON_DEPTH + 1)}`
	]) {
		assert.throws(() => parseJson(text), SyntaxError, JSON.stringify(text.slice(0, 40)));
	}
	assert.doesNotThrow(() => parseJson(`${'['.repeat(MAX_JSON_DEPTH)}${']'.repeat(MAX_JSON_DEPTH)}`));
	// Bytes: strict UTF-8, and a byte-order mark is no JSON.
	assert.throws(() => parseJson(new Uint8Array([0xef, 0xbb, 0xbf, 0x31])), SyntaxError);
	assert.throws(() => parseJson(new Uint8Array([0x22, 0xff, 0x22])), SyntaxError);
	assert.deepEqual(parseJson(encoder.encode('{"café": "😀", "esc": "\\u00e9\\ud83d\\ude00\\n\\/"}')), {
		'café': '😀',
		esc: 'é😀\n/'
	});
	// A member named __proto__ is a member, as JSON.parse reads it, never the object's prototype.
	const sneaky = parseJson('{"__proto__": {"polluted": true}}');
	assert.equal(Object.getPrototypeOf(sneaky), Object.prototype);
	assert.deepEqual(Object.keys(sneaky), ['__proto__']);
	assert.equal({}.polluted, undefined);
	// Every value JSON.parse reads from a document of ours, this reader reads the same.
	for (const name of ['doc-forensics', 'office-forensics', 'agent-payload-cdr', 'doc-redact']) {
		const text = fixture(`engine/${name}.event.json`).toString('utf8');
		assert.deepEqual(parseJson(text), JSON.parse(text), name);
	}
});
