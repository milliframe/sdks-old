# llama-index-postprocessor-milliframe

A PDF can hold a line in white text that no reader sees. Load it into a LlamaIndex index and the line goes in with the rest. When a query retrieves that page, the line reaches the model, which may follow it. This package checks retrieved passages, and the files they came from, with Milliframe before they go into a prompt. The checks run on your own Milliframe server, through the Milliframe CLI on your machine, or on the Milliframe Cloud API.

```sh
pip install llama-index-postprocessor-milliframe
```

## After retrieval

```python
from llama_index.postprocessor.milliframe import MilliframeNodePostprocessor

query_engine = index.as_query_engine(node_postprocessors=[MilliframeNodePostprocessor()])
```

A query's passages go through agent-payload-cdr, Milliframe's payload sanitizer, together in one call. Each comes back without hidden Unicode tag characters, HTML comments, terminal escapes or remote image markup. The pack adds no text of its own. With `audit_sources=True`, the default, each local file the passages came from (`metadata["file_path"]`) is checked once: a PDF with doc-forensics, a Word, Excel or PowerPoint file or an email with office-forensics. A passage from a flagged file, or one whose text was quarantined, is dropped (`on_flagged="drop"`), kept and marked (`"keep"`), or raised (`"raise"`). Scores are kept, and the retrieved nodes themselves are left as they were.

## At ingestion

```python
from llama_index.core.ingestion import IngestionPipeline
from llama_index.postprocessor.milliframe import MilliframeIngestionGuard

pipeline = IngestionPipeline(transformations=[MilliframeIngestionGuard(), splitter, embed_model])
```

The same checks, before the text is embedded. Each node that goes on carries flat `milliframe_*` metadata: the verdicts, the finding codes and the custody digests.

## Where files go

One environment variable decides. `MILLIFRAME_UNIX_SOCKET` is your own server's socket and files stay on your machine. `MILLIFRAME_SERVER_URL` is your server's address. `MILLIFRAME_CLI` is the Milliframe CLI on your machine, with `MILLIFRAME_PACKS` and `MILLIFRAME_LICENSE`. `MILLIFRAME_API_KEY` is the Cloud API, where the free Sandbox has 200 document scans a month. Or pass `guard=` a `milliframe_guard.Guard`. On the Cloud API each call is one scan, which is why passages go many to a call. Each answer's custody digest is recomputed before it is used.

The packs are described at [milliframe.com/models](https://milliframe.com/models?ref=llamaindex_hub). Licensed under the [Apache License 2.0](LICENSE).
