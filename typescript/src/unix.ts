/**
 * `fetch` over one Unix domain socket: what `mf-server --unix PATH` listens on. Node.js only (a browser
 * cannot open a socket file). It is Node's own `http` module with `socketPath`, loaded the first time a
 * request is sent, so the package keeps zero dependencies and a browser bundle never reaches for it.
 */

/** The few members of Node's `http` module this file uses (the package carries no Node type definitions). */
interface NodeIncomingMessage {
	statusCode?: number;
	statusMessage?: string;
	headers: Record<string, string | string[] | undefined>;
	on(event: 'data', listener: (chunk: Uint8Array) => void): unknown;
	on(event: 'end', listener: () => void): unknown;
	on(event: 'error', listener: (error: Error) => void): unknown;
}

interface NodeClientRequest {
	on(event: 'error', listener: (error: Error) => void): unknown;
	end(body?: Uint8Array | string): unknown;
}

interface NodeHttp {
	request(
		options: {
			socketPath: string;
			path: string;
			method: string;
			headers: Record<string, string>;
			signal?: AbortSignal;
		},
		callback: (response: NodeIncomingMessage) => void
	): NodeClientRequest;
}

/** Held in a variable so that no bundler tries to resolve it for a browser. */
const NODE_HTTP = 'node:http';
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

let loaded: Promise<NodeHttp> | undefined;

function nodeHttp(): Promise<NodeHttp> {
	loaded ??= import(/* webpackIgnore: true */ /* @vite-ignore */ NODE_HTTP).then((module) => module as NodeHttp);
	return loaded;
}

function bodyBytes(body: BodyInit | null | undefined): Uint8Array | string | undefined {
	if (body === undefined || body === null) return undefined;
	if (typeof body === 'string') return body;
	if (body instanceof ArrayBuffer) return new Uint8Array(body);
	if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
	throw new TypeError('A request over a Unix socket sends a string or bytes as its body.');
}

function concat(chunks: Uint8Array[]): Uint8Array<ArrayBuffer> {
	const out = new Uint8Array(chunks.reduce((total, chunk) => total + chunk.byteLength, 0));
	let at = 0;
	for (const chunk of chunks) {
		out.set(chunk, at);
		at += chunk.byteLength;
	}
	return out;
}

/** A `fetch` that sends every request to `socketPath`, whatever host its URL names (that only fills `Host`). */
export function unixSocketFetch(socketPath: string): typeof fetch {
	const send = async (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const headers: Record<string, string> = {};
		new Headers(init.headers).forEach((value, name) => {
			headers[name] = value;
		});
		headers.host ??= url.host;
		const body = bodyBytes(init.body);
		if (body !== undefined) {
			headers['content-length'] = String(typeof body === 'string' ? new TextEncoder().encode(body).byteLength : body.byteLength);
		}
		const http = await nodeHttp();
		return new Promise<Response>((resolve, reject) => {
			const request = http.request(
				{
					socketPath,
					path: `${url.pathname}${url.search}`,
					method: (init.method ?? 'GET').toUpperCase(),
					headers,
					...(init.signal ? { signal: init.signal } : {})
				},
				(response) => {
					const chunks: Uint8Array[] = [];
					response.on('data', (chunk) => chunks.push(chunk));
					response.on('error', reject);
					response.on('end', () => {
						const answer = new Headers();
						for (const [name, value] of Object.entries(response.headers)) {
							if (value === undefined) continue;
							for (const one of Array.isArray(value) ? value : [value]) answer.append(name, one);
						}
						const status = response.statusCode ?? 502;
						const bytes = concat(chunks);
						resolve(
							new Response(NULL_BODY_STATUSES.has(status) ? null : bytes, {
								status,
								statusText: response.statusMessage ?? '',
								headers: answer
							})
						);
					});
				}
			);
			request.on('error', (error) => reject(new TypeError(`${socketPath}: ${error.message}`, { cause: error })));
			request.end(body);
		});
	};
	return send as typeof fetch;
}
