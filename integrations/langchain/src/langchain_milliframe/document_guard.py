"""A document transformer that guards documents before they are split, embedded or read by a model."""

from __future__ import annotations

from typing import Any, Optional, Sequence

from langchain_core.documents import BaseDocumentTransformer, Document
from milliframe_guard import CorpusGuard, Guard, Passage
from milliframe_guard.corpus import OnFlagged

#: Where loaders put the file a document came from (PyPDFLoader and most file loaders: ``source``).
SOURCE_KEYS = ("source", "file_path")


class MilliframeDocumentGuard(BaseDocumentTransformer):
    """Checks loaded documents with Milliframe before they go into an index or a prompt.

    Two checks, both on by default:

    - ``audit_sources``: each local file the documents came from (``metadata["source"]`` or ``["file_path"]``) is
      checked once, a PDF with doc-forensics and a Word, Excel, PowerPoint file or an email with office-forensics. A PDF
      can hold white-on-white text that a loader extracts like any other line. Only the file shows how it was drawn.
    - ``sanitize_text``: each document's text goes through agent-payload-cdr, many documents to one call, and comes back
      without hidden Unicode tag characters, HTML comments, terminal escapes or remote image markup.

    ``on_flagged`` says what happens to a document from a flagged file, or whose text was quarantined: ``"drop"``
    (default), ``"keep"`` (kept and marked; a quarantined text is emptied) or ``"raise"``
    (:class:`milliframe_guard.FlaggedContentError`). Every document that goes on carries flat ``milliframe_*`` metadata:
    the verdicts, the finding codes and the custody digests.
    """

    def __init__(
        self,
        guard: Optional[Guard] = None,
        *,
        sanitize_text: bool = True,
        audit_sources: bool = True,
        on_flagged: OnFlagged = "drop",
        source_keys: Sequence[str] = SOURCE_KEYS,
        image_hosts: Optional[Sequence[str]] = None,
    ) -> None:
        self.guard = guard if guard is not None else Guard.from_env()
        self.source_keys = tuple(source_keys)
        self._corpus = CorpusGuard(
            self.guard,
            sanitize_text=sanitize_text,
            audit_sources=audit_sources,
            on_flagged=on_flagged,
            image_hosts=image_hosts,
        )
        #: What became of each document in the last call, dropped ones included (``milliframe_guard.Guarded``).
        self.last_results: list[Any] = []

    def _source(self, document: Document) -> Optional[str]:
        for key in self.source_keys:
            value = document.metadata.get(key)
            if isinstance(value, str) and value:
                return value
        return None

    def transform_documents(self, documents: Sequence[Document], **kwargs: Any) -> Sequence[Document]:
        """The documents that go on, guarded, in order. Nothing is changed in place."""
        listed = list(documents)
        results = self._corpus.run([Passage(document.page_content, self._source(document)) for document in listed])
        self.last_results = results
        out: list[Document] = []
        for document, result in zip(listed, results):
            if not result.keep:
                continue
            metadata = {**document.metadata, **result.metadata()}
            out.append(Document(page_content=result.text, metadata=metadata, id=document.id))
        return out
