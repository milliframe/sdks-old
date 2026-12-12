// Compile-time checks (test/types.test.mjs runs tsc over this file): the client's runtime decides what analyze()
// is typed as, with no cast, so the README's blocks compile under `strict` as written.
import { MilliframeClient, type Analysis, type AnalyzeOptions, type BatchJob, type DocForensicsOptions, type InferenceEvent, type ModelOptionsMap } from '../../dist/index.js';

export async function cloudJob(): Promise<BatchJob> {
	const cloud = new MilliframeClient({ apiKey: 'mf_key' });
	const job = await cloud.analyze({ data: new Uint8Array([1]), filename: 'clip.mp4', wait: true });
	const bytes: Uint8Array = await cloud.downloadOutput(job);
	const jobId: string = job.job_id;
	void bytes;
	void jobId;
	return job;
}

export async function selfHostedEvent(): Promise<InferenceEvent> {
	const local = MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' });
	const event = await local.analyze({ data: new Uint8Array([1]), filename: 'a.pdf', model: 'doc-forensics' });
	const verdict: string = event.fused_verdict;
	const codes: string[] = event.reason_codes.map((code) => code.code);
	void verdict;
	void codes;
	return event;
}

export async function namedRuntime(): Promise<InferenceEvent> {
	const local = new MilliframeClient({ runtime: 'self_hosted', baseUrl: 'http://127.0.0.1:8080' });
	return local.analyze({ data: new Uint8Array([1]) });
}

export async function eitherRuntime(runtime: 'cloud' | 'self_hosted'): Promise<BatchJob | InferenceEvent> {
	const client = new MilliframeClient({ runtime, apiKey: 'mf_key' });
	return client.analyze({ data: new Uint8Array([1]) });
}

export async function aMistakeStillFails(): Promise<void> {
	const cloud = new MilliframeClient({ apiKey: 'mf_key' });
	// @ts-expect-error a Cloud client's analyze() gives a BatchJob, never an InferenceEvent
	const wrong: InferenceEvent = await cloud.analyze({ data: new Uint8Array([1]) });
	void wrong;
}

export async function selfHostedPayload(): Promise<Uint8Array | null> {
	const local = MilliframeClient.fromLocalServer(undefined, { unixSocket: 'mf-sock/mf.sock' });
	const result: Analysis = await local.analyze({ data: new Uint8Array([1]), filename: 'a.pdf', model: 'doc-redact', payload: true });
	const verdict: string = result.event.fused_verdict;
	const name: string | undefined = result.payload?.name;
	void verdict;
	void name;
	// Without it, or with it false, the call is the call of before.
	const event: InferenceEvent = await local.analyze({ data: new Uint8Array([1]), payload: false });
	void event;
	return result.payload?.bytes ?? null;
}

export async function aPayloadIsNoEvent(): Promise<void> {
	const local = MilliframeClient.fromLocalServer();
	// @ts-expect-error analyze({ payload: true }) gives an Analysis, never an InferenceEvent
	const wrong: InferenceEvent = await local.analyze({ data: new Uint8Array([1]), payload: true });
	void wrong;
}

export async function optionsTypedAsBefore(options: AnalyzeOptions): Promise<InferenceEvent> {
	// Options built ahead and typed as AnalyzeOptions are the call of before: an event, never a union.
	const local = MilliframeClient.fromLocalServer();
	const event = await local.analyze(options);
	const verdict: string = event.fused_verdict;
	void verdict;
	return event;
}

export async function aFlagKnownOnlyAtRunTime(flag: boolean): Promise<InferenceEvent | Analysis> {
	const local = MilliframeClient.fromLocalServer();
	return local.analyze({ data: new Uint8Array([1]), payload: flag });
}

export function docForensicsOptions(): ModelOptionsMap {
	const asked: DocForensicsOptions = { evidence_text: true };
	// @ts-expect-error doc-forensics takes evidence_text alone: max_pages is no option of it
	const retired: DocForensicsOptions = { max_pages: 10 };
	void retired;
	// @ts-expect-error nor inside the map of every pack's options
	const inMap: ModelOptionsMap = { 'doc-forensics': { checks: ['fonts'] } };
	void inMap;
	return { 'doc-forensics': asked };
}
