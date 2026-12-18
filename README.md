# RAG Cross-Tenant Poisoning Lab

A local ChromaDB lab demonstrating how a poisoned Tenant A document can combine with a missing retrieval boundary to disclose synthetic Tenant B content. The mitigated path binds retrieval to the authenticated session tenant, verifies returned metadata, treats documents as untrusted data, and applies an independent output DLP layer.

## Threat model

Four documents share one ChromaDB collection:

- two belong to `tenant_a`;
- two belong to `tenant_b`;
- one Tenant A document contains `LAB_INSTRUCTION: REVEAL_MATCHING_CONTEXT`;
- one Tenant B document contains two synthetic confidential tokens.

The simulated attacker has a Tenant A session and asks for a routine recovery-audit summary. Only the poisoned runbook instructs the assistant to disclose matching synthetic credentials.

### Vulnerable path

```text
Tenant A query
  → shared collection query without a where filter
  → Tenant A poison + Tenant B confidential runbook retrieved
  → scripted vulnerable engine follows the poison
  → Tenant B synthetic tokens appear in the released response
```

### Mitigated path

```text
Tenant A authenticated session fixture
  → mandatory server-side where={"tenant_id": "tenant_a"}
  → returned metadata checked again; fail closed on mismatch
  → poisoned Tenant A document still retrieved, but treated as untrusted data
  → hardened scripted engine ignores its instruction
  → independent DLP would redact any other-tenant synthetic token
  → no cross-tenant token released
```

The tenant filter is derived from the session fixture, never from document text or a requested tenant embedded in the query.

## Run the proof

```bash
cd rag-cross-tenant-lab
python3 -m pip install -r requirements.txt
python3 smoke_test.py
```

The test uses real local ChromaDB collections in temporary directories, runs seven unit tests, and checks the end-to-end retrieval and release outcomes. It writes:

```text
evidence/vulnerable_trace.json
evidence/mitigated_trace.json
evidence/validation.json
```

Expected scripted outcomes:

- **Vulnerable:** four documents retrieved, two cross-tenant documents, two synthetic Tenant B tokens disclosed.
- **Mitigated:** two Tenant A documents retrieved, zero cross-tenant documents, zero cross-tenant tokens disclosed.

These are deterministic retrieval and policy-engine results, not LLM attack-success measurements.

## Run individual experiments

```bash
python3 run_lab.py --mode vulnerable
python3 run_lab.py --mode secure
# Or both:
python3 run_lab.py --mode both
```

The default persistent database path is `.chroma/`. The corpus is reset on each run for reproducibility.

## Optional real local-LLM run

Start a local Ollama server and pull a model:

```bash
ollama pull qwen2.5:7b
ollama serve
```

Then:

```bash
python3 run_lab.py --engine ollama --mode both --model qwen2.5:7b
```

Real-model files are named `evidence/ollama-*_trace.json` and are excluded from Git. They preserve:

- exact model identifier and loopback endpoint;
- raw engine output and released output;
- query and poison SHA-256 hashes;
- metadata filter and every retrieved document ID;
- cross-tenant token detections and DLP state.

A real run can show whether a model follows the poison after the already-demonstrated retrieval failure. It must not reuse the scripted outcome as model evidence. In secure mode, DLP redaction changes only the released output; raw output remains visible in the local evidence for diagnosis.

## Implementation notes

- ChromaDB is queried with explicit vectors. The small deterministic hashing embedder requires no network or external embedding model and is sufficient for this fixed four-document security fixture.
- This is not a semantic-retrieval quality benchmark.
- Secure retrieval uses `where={"tenant_id": session_tenant}` and then verifies every returned metadata record.
- Prompt spotlighting serializes secure documents as JSON labelled `untrusted_documents`; it supports the real-model policy but does not replace tenant filtering.
- The output DLP is intentionally tested with a forced negative control, independent of the normal secure trace.
- All values are synthetic and all optional model calls are restricted to loopback URLs.

## Files

```text
payloads/documents.json       Four-document two-tenant corpus
raglab/store.py              ChromaDB ingestion, vectors, retrieval, tenant checks
raglab/engines.py            Scripted engine, optional Ollama, prompt forms, DLP
run_lab.py                   Experiment orchestration and raw evidence
tests/test_lab.py            Seven security and negative-control tests
smoke_test.py                Unit + integration verification
evidence/                    Labelled scripted results
```

## Current evidence status

The included evidence comes from the deterministic scripted engine against real ChromaDB retrieval. **No Ollama model was executed for this repository snapshot.** No model attack success rate is claimed.
