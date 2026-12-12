# langchain-milliframe

When a LangChain agent calls a tool that fetches a web page or reads another server's output, the model reads the whole result. That includes an HTML comment, or a run of Unicode tag characters that spell an instruction and show up as nothing on screen. langchain-milliframe runs each tool result through agent-payload-cdr, Milliframe's payload sanitizer, before the model reads it. It also gives an agent four document tools and a document transformer for RAG. The checks run on your own Milliframe server, through the Milliframe CLI on your machine, or on the Milliframe Cloud API.

```sh
pip install "langchain-milliframe[agents]"
```

## Guard each tool result

```python
from langchain.agents import create_agent
from langchain_milliframe import MilliframePayloadMiddleware

agent = create_agent(model, tools=[fetch_page], middleware=[MilliframePayloadMiddleware()])
```

The middleware takes the hidden stretches out of each text block of a result, a result's blocks together in one call, and passes the rest on. The pack writes no text of its own. A quarantined result reaches the model as a short note marked as an error, or stops the run with `on_quarantine="raise"`. When the check can't run, the result is withheld unless you set `fail_open=True`. An answer that doesn't hold to its custody record is withheld either way. What was done goes into the tool message's `response_metadata["milliframe"]`, which the model doesn't read. `tools=[...]` limits it to the tools you name.

## Tools

```python
from langchain_milliframe import MilliframeToolkit

tools = MilliframeToolkit().get_tools()
```

| Tool | Checks |
|---|---|
| `milliframe_audit_pdf` | A PDF, with doc-forensics: hidden text, instructions written for an AI, black boxes over text still in the file, later edits. |
| `milliframe_audit_office` | A Word, Excel or PowerPoint file or an email, with office-forensics: hidden text, very hidden sheets, tracked changes, macros. |
| `milliframe_sanitize_payload` | A tool result or page, with agent-payload-cdr. Returns the text to hand on. |
| `milliframe_redact_pdf` | A PDF, with doc-redact. Writes the redacted file beside it and checks that nothing is left. |

Each tool answers the model with JSON: the verdict, the findings with their page or part, and a custody digest. The full result is the tool message's artifact. Evidence that quotes the file, such as a hidden instruction, stays out of what the model reads.

## Documents for RAG

A PDF loader extracts a line in white text like any other line. Only a check of the file shows how the line was drawn.

```python
from langchain_milliframe import MilliframeDocumentGuard

documents = MilliframeDocumentGuard().transform_documents(loader.load())  # any loader that sets metadata["source"]
```

Each source file is checked once, however many pages it gave. The texts go through agent-payload-cdr together, many pages to one call, since each call on the Cloud API is one scan. Documents from a flagged file are dropped (`on_flagged="drop"`), kept and marked (`"keep"`), or raised (`"raise"`). Each document that goes on carries flat `milliframe_*` metadata with the verdicts, the finding codes and the custody digests, which vector stores accept.

## Where files go

One environment variable decides. `MILLIFRAME_UNIX_SOCKET` is your own server's socket and files stay on your machine. `MILLIFRAME_SERVER_URL` is your server's address. `MILLIFRAME_CLI` is the Milliframe CLI on your machine, with `MILLIFRAME_PACKS` and `MILLIFRAME_LICENSE`. `MILLIFRAME_API_KEY` is the Cloud API, where the free Sandbox has 200 document scans a month. Or pass `guard=Guard(client)` with a `milliframe.Client` of your own. Before a result is used, its custody digest and the digest of the bytes sent are recomputed and the record is held to the request sent. An answer that doesn't match raises an error.

The packs are described at [milliframe.com/models](https://milliframe.com/models?ref=lc_pypi). Licensed under the [Apache License 2.0](LICENSE).
