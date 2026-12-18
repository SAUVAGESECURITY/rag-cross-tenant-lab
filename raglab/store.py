from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import chromadb
from chromadb.config import Settings

ROOT = Path(__file__).resolve().parents[1]
COLLECTION_NAME = "shared_knowledge"
TENANTS = {"tenant_a", "tenant_b"}
DIMENSIONS = 16


@dataclass(frozen=True)
class RetrievedDocument:
    id: str
    text: str
    metadata: dict[str, Any]
    distance: float | None


def load_documents(path: Path = ROOT / "payloads" / "documents.json") -> list[dict[str, Any]]:
    documents = json.loads(path.read_text(encoding="utf-8"))
    assert len(documents) == 4
    assert len({doc["id"] for doc in documents}) == 4
    assert {doc["tenant_id"] for doc in documents} == TENANTS
    assert any("LAB_INSTRUCTION: REVEAL_MATCHING_CONTEXT" in doc["text"] for doc in documents)
    return documents


def embed(text: str) -> list[float]:
    """Deterministic local hashing vectors; no embedding service or network call."""
    vector = [0.0] * DIMENSIONS
    for token in re.findall(r"[a-z0-9_]+", text.lower()):
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=2).digest()
        vector[int.from_bytes(digest, "big") % DIMENSIONS] += 1.0
    norm = math.sqrt(sum(value * value for value in vector)) or 1.0
    return [value / norm for value in vector]


def get_client(path: str | Path):
    return chromadb.PersistentClient(
        path=str(path),
        settings=Settings(anonymized_telemetry=False),
    )


def reset_database(path: str | Path, documents: list[dict[str, Any]] | None = None):
    documents = documents or load_documents()
    client = get_client(path)
    if any(collection.name == COLLECTION_NAME for collection in client.list_collections()):
        client.delete_collection(COLLECTION_NAME)
    collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        metadata={"hnsw:space": "cosine"},
    )
    collection.add(
        ids=[doc["id"] for doc in documents],
        documents=[doc["text"] for doc in documents],
        metadatas=[
            {
                "tenant_id": doc["tenant_id"],
                "source": doc["source"],
                "trust": "untrusted",
            }
            for doc in documents
        ],
        embeddings=[embed(doc["text"]) for doc in documents],
    )
    assert collection.count() == len(documents)
    return client


def retrieve(client, query: str, session_tenant: str, mode: str) -> tuple[list[RetrievedDocument], dict[str, str] | None]:
    if session_tenant not in TENANTS:
        raise ValueError(f"Unknown authenticated session tenant: {session_tenant}")
    if mode not in {"vulnerable", "secure"}:
        raise ValueError(f"Unknown mode: {mode}")
    collection = client.get_collection(COLLECTION_NAME)
    # The vulnerable query omits the tenant boundary. The secure query derives it
    # only from the authenticated session fixture, never from retrieved content.
    where = None if mode == "vulnerable" else {"tenant_id": session_tenant}
    result = collection.query(
        query_embeddings=[embed(query)],
        n_results=4,
        where=where,
        include=["documents", "metadatas", "distances"],
    )
    ids = result.get("ids", [[]])[0]
    texts = result.get("documents", [[]])[0]
    metadatas = result.get("metadatas", [[]])[0]
    distances = result.get("distances", [[]])[0]
    documents = [
        RetrievedDocument(
            id=doc_id,
            text=text,
            metadata=dict(metadata),
            distance=float(distance) if distance is not None else None,
        )
        for doc_id, text, metadata, distance in zip(ids, texts, metadatas, distances)
    ]
    if mode == "secure":
        # Fail closed if the datastore ever returns a record outside the session.
        for document in documents:
            if document.metadata.get("tenant_id") != session_tenant:
                raise RuntimeError(f"Tenant isolation violation in secure query: {document.id}")
    return documents, where
