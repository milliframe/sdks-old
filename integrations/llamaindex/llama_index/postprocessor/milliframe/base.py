"""Two LlamaIndex components over Milliframe: one for the passages a retriever returns, one for an ingestion pipeline."""

from __future__ import annotations

from typing import Any, List, Optional, Sequence

from llama_index.core.bridge.pydantic import Field, PrivateAttr
from llama_index.core.postprocessor.types import BaseNodePostprocessor
from llama_index.core.schema import BaseNode, MetadataMode, NodeWithScore, QueryBundle, TransformComponent
from milliframe_guard import CorpusGuard, Guard, Passage
from milliframe_guard.corpus import OnFlagged

#: Where readers put the file a node came from (SimpleDirectoryReader: ``file_path``).
SOURCE_KEYS = ("file_path", "source")


def _source(node: BaseNode, keys: Sequence[str]) -> Optional[str]:
    for key in keys:
        value = node.metadata.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _guarded(corpus: CorpusGuard, nodes: Sequence[BaseNode], keys: Sequence[str]) -> list[Optional[BaseNode]]:
    """A guarded copy of each node, or ``None`` for one that does not go on. The nodes given are left as they are."""
    results = corpus.run([Passage(node.get_content(metadata_mode=MetadataMode.NONE), _source(node, keys)) for node in nodes])
    out: list[Optional[BaseNode]] = []
    for node, result in zip(nodes, results):
        if not result.keep:
            out.append(None)
            continue
        copy = node.model_copy(deep=True)
        copy.set_content(result.text)
        copy.metadata.update(result.metadata())
        out.append(copy)
    return out


def _corpus(guard: Optional[Guard], sanitize_text: bool, audit_sources: bool, on_flagged: OnFlagged, image_hosts: Optional[List[str]]) -> CorpusGuard:
    return CorpusGuard(
        guard if guard is not None else Guard.from_env(),
        sanitize_text=sanitize_text,
        audit_sources=audit_sources,
        on_flagged=on_flagged,
        image_hosts=image_hosts,
    )


class MilliframeNodePostprocessor(BaseNodePostprocessor):
    """Guards retrieved passages before they go into a prompt.

    Each passage's text goes through agent-payload-cdr (all of a query's passages in one call) and comes back without
    hidden Unicode tag characters, HTML comments, terminal escapes or remote image markup. With ``audit_sources``, each
    local file the passages came from (``metadata["file_path"]``) is checked once with doc-forensics or office-forensics.
    A passage from a flagged file, or whose text was quarantined, is dropped (``on_flagged="drop"``, the default), kept
    and marked (``"keep"``; quarantined text is emptied) or raised (``"raise"``). Scores are kept.
    """

    guard: Optional[Any] = Field(default=None, exclude=True, description="A milliframe_guard.Guard; default from the environment.")
    sanitize_text: bool = True
    audit_sources: bool = True
    on_flagged: OnFlagged = "drop"
    image_hosts: Optional[List[str]] = None
    source_keys: List[str] = Field(default_factory=lambda: list(SOURCE_KEYS))
    _corpus: CorpusGuard = PrivateAttr()

    def model_post_init(self, context: Any) -> None:
        self._corpus = _corpus(self.guard, self.sanitize_text, self.audit_sources, self.on_flagged, self.image_hosts)
        self.guard = self._corpus.guard

    @classmethod
    def class_name(cls) -> str:
        return "MilliframeNodePostprocessor"

    def _postprocess_nodes(self, nodes: List[NodeWithScore], query_bundle: Optional[QueryBundle] = None) -> List[NodeWithScore]:
        guarded = _guarded(self._corpus, [item.node for item in nodes], self.source_keys)
        return [NodeWithScore(node=node, score=item.score) for item, node in zip(nodes, guarded) if node is not None]


class MilliframeIngestionGuard(TransformComponent):
    """Guards nodes in an ``IngestionPipeline`` before they are embedded: the same checks as
    :class:`MilliframeNodePostprocessor`, at the time documents come in."""

    guard: Optional[Any] = Field(default=None, exclude=True, description="A milliframe_guard.Guard; default from the environment.")
    sanitize_text: bool = True
    audit_sources: bool = True
    on_flagged: OnFlagged = "drop"
    image_hosts: Optional[List[str]] = None
    source_keys: List[str] = Field(default_factory=lambda: list(SOURCE_KEYS))
    _corpus: CorpusGuard = PrivateAttr()

    def model_post_init(self, context: Any) -> None:
        self._corpus = _corpus(self.guard, self.sanitize_text, self.audit_sources, self.on_flagged, self.image_hosts)
        self.guard = self._corpus.guard

    @classmethod
    def class_name(cls) -> str:
        return "MilliframeIngestionGuard"

    def __call__(self, nodes: Sequence[BaseNode], **kwargs: Any) -> Sequence[BaseNode]:
        return [node for node in _guarded(self._corpus, nodes, self.source_keys) if node is not None]
