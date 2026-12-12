# Milliframe integrations

A model that reads a document or a tool's output reads the whole thing, including text a person can't see: a line in white on a white page, an HTML comment, Unicode tag characters that spell an instruction. These packages put Milliframe's document and payload checks in front of the model, in the tools you already use. Each runs the same on your own Milliframe server, which can run with no network, and on the Milliframe Cloud API. The Python packages also run through the Milliframe CLI on your machine, with no server at all.

| Package | For | Install |
|---|---|---|
| [milliframe-mcp](mcp) | Claude, Cursor, VS Code and any MCP client: four tools to check PDFs, Office files and payloads, and to redact PDFs. | `uvx milliframe-mcp` |
| [langchain-milliframe](langchain) | LangChain agents and RAG: a middleware that sanitizes each tool result, four tools, a document transformer. | `pip install "langchain-milliframe[agents]"` |
| [llama-index-postprocessor-milliframe](llamaindex) | LlamaIndex: a node postprocessor for retrieved passages and a transform for ingestion. | `pip install llama-index-postprocessor-milliframe` |
| [milliframe-ai-sdk](agent-frameworks/vercel-ai-sdk) | The Vercel AI SDK: each tool result sanitized before the model reads it. | `npm install milliframe-ai-sdk` |
| [milliframe-guard](guard) | Python: the checks under the packages above, and guardrails for the OpenAI Agents SDK. | `pip install milliframe-guard` |

CrewAI and the OpenAI Agents SDK also run milliframe-mcp as an MCP server. [agent-frameworks](agent-frameworks) shows each in a few lines.

## The four checks

| Pack | Checks |
|---|---|
| doc-forensics | A PDF: text a reader can't see, instructions in it written for an AI, black boxes over text still in the file, edits made after the file was first saved. |
| office-forensics | A Word, Excel or PowerPoint file or an email: hidden or white text, very hidden sheets, tracked changes that still hold deleted text, macros. |
| agent-payload-cdr | A tool result, fetched page or MCP message: hidden Unicode tag and direction characters, terminal escapes, HTML comments and remote image markup are taken out, and nothing is added. |
| doc-redact | A PDF: text, images and shapes under each area are taken out for good, and the result is checked for anything left. |

## Where files go

One environment variable decides, in each package:

- `MILLIFRAME_UNIX_SOCKET`, the socket of your own server in a `--network=none` container. Files stay on your machine.
- `MILLIFRAME_SERVER_URL`, the address of your own server.
- `MILLIFRAME_CLI`, the Milliframe CLI on your machine, with `MILLIFRAME_PACKS` (its pack files or their folder) and `MILLIFRAME_LICENSE`. Python packages only.
- `MILLIFRAME_API_KEY`, the Milliframe Cloud API. The free Sandbox has 200 document scans a month.

With two set, the packages refuse to guess. Each answer carries a custody digest. Before it uses the answer, the client recomputes it, with the digest of the bytes it sent and of the file handed back, and holds it to the request it sent.

## Tests

The tests run against a stand-in server in the test process (`milliframe_guard.testing`) and reach no network. From the repository root:

```sh
make integrations-test
```

Each package here is licensed under the Apache License 2.0 and carries its own copy of the licence.
