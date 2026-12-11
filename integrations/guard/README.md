# milliframe-guard

A PDF you hand to a model can hold a line in white text that tells the model what to do. A tool result can hold Unicode characters that spell an instruction and show up as nothing on screen. milliframe-guard is the Python library under Milliframe's agent and RAG integrations. It runs four checks on your own Milliframe server or on the Milliframe Cloud API, and gives the same result types either way.

```sh
pip install milliframe-guard
```

```python
from milliframe_guard import Guard

guard = Guard.from_env()  # MILLIFRAME_UNIX_SOCKET, MILLIFRAME_SERVER_URL or MILLIFRAME_API_KEY

check = guard.audit_pdf("invoice.pdf")         # doc-forensics
print(check.summary())                          # "doc-forensics flagged this file (verdict review) with 3 findings: ..."

clean = guard.sanitize_payload(tool_output)     # agent-payload-cdr
if not clean.blocked:
    hand_on(clean.text)

guard.audit_office("order.docx")                # office-forensics: .docx .xlsx .pptx .doc .xls .ppt .eml
guard.redact_pdf_to("release.pdf", "release.redacted.pdf", rules=["us_ssn", "email"])  # doc-redact
```

`Guard(client)` also takes a `milliframe.Client` you built yourself: `Client(api_key=...)` for the Cloud API, or `Client.from_local_server(unix_socket="mf-sock/mf.sock")` for a server in a `--network=none` container.

## What you get back

`Check`, `Sanitized` and `Redaction` hold the verdict, the findings and a `Custody` record. Before any of them is returned, the guard recomputes the custody digest, the SHA-256 of the bytes it sent and the digest of the answer's result. If one differs, it raises `UnverifiedAnswerError` and returns nothing.

agent-payload-cdr writes no byte of its own. What it hands on is the input with some stretches removed. The guard rebuilds that text from the input and the answer's list of removals and holds it to the digest the answer states for it. So the text you hand on is the one the server vouched for.

`to_dict()` gives JSON for a model or a log. It leaves out evidence that quotes the file (`sample`, `text_before`, `text_after`), because a model that reads a hidden instruction may follow it. The full evidence stays on the object.

## Many texts at once

On the Cloud API each call is one scan. `guard.sanitize_texts(pages)` sends many texts in one call and splits the answer back, one result a text. Where a removal runs across two texts, those are sent again one by one. `CorpusGuard` adds a check of each source file, once a file, for RAG pipelines, and the LangChain and LlamaIndex packages use it.

## Agents

`milliframe_guard.openai_agents` has two guardrails for the OpenAI Agents SDK (`pip install "milliframe-guard[openai-agents]"`). `payload_output_guardrail()` runs each tool result through agent-payload-cdr before the model reads it. `payload_input_guardrail()` stops a run whose input holds hidden content, before the model sees it.

## Tests without a network

`milliframe_guard.testing.FakeMilliframe` runs a stand-in server in your test process. It speaks the routes of the Cloud API and of a self-hosted server, over TCP or a Unix socket, with real-shaped job envelopes and custody records, and answers what you script. It checks nothing itself.

```python
from milliframe_guard.testing import FakeMilliframe, Scripted, reason

with FakeMilliframe("cloud") as fake:
    fake.script("doc-forensics", Scripted(verdict="review", reasons=[reason("HIDDEN_WHITE_ON_WHITE", page=1)]))
    assert fake.guard().audit_pdf(pdf_bytes).flagged
```

The four packs are described at [milliframe.com/models](https://milliframe.com/models?ref=gh_guard). Licensed under the [Apache License 2.0](LICENSE).
