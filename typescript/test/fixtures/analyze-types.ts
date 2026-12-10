// Compile-time checks (test/types.test.mjs runs tsc over this file): the client's runtime decides what analyze()
// is typed as, with no cast, so the README's blocks compile under `strict` as written.
import { MilliframeClient, type BatchJob, type InferenceEvent } from '../../dist/index.js';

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
