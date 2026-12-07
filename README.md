# ctx-handoff

**A zero-network, framework-agnostic Python 3.12+ transactional context broker for multi-agent LLM systems.**

Multi-agent pipelines degrade as handoff chains grow: frameworks forward full conversation histories downstream, leak raw PII across nested tool outputs, blow token budgets on bulky JSON logs, and silently overwrite parallel agent updates. `ctx-handoff` replaces ad-hoc shared state dictionaries with Git-style MVCC branching, declarative RBAC/PII projection, content-addressed `artifact://` claim-check offloading, deterministic token budgeting, and contract-validated three-way merges.

---

## Architecture

`ctx-handoff` runs entirely in-process on the critical path (`pydantic>=2.8,<3` and stdlib `sqlite3` WAL, plus optional `tiktoken` and `jsonschema`), performing zero LLM calls or network I/O during handoffs.

```mermaid
flowchart TD
    Caller["Agent / Framework Adapter (LangGraph, OpenAI Agents SDK, Custom)"] --> Broker["ContextBroker Facade (src/ctx_handoff/broker.py)"]
    Broker --> Policy["Policy Engine (ScopePolicy Projector + HMAC/Mask PII Redactor)"]
    Broker --> Compactor["4-Tier Compactor (Two-Stage Budgeter + Claim-Check Offloader)"]
    Broker --> Merger["3-Way Structural Merger (LCA Diff + Reducers + HandoffContract Gate)"]
    Broker --> Telemetry["BrokerMetrics Audit Counters"]
    Policy --> Store["ContextStore Protocol (InMemoryStore / SQLiteWALStore CAS)"]
    Compactor --> Store
    Merger --> Store
```

---

## Core Invariants (`INV-1`–`INV-4`)

| Invariant | Guarantee | Enforcement Modules | Error Codes |
| :--- | :--- | :--- | :--- |
| **`INV-1`: Content-Addressed Immutability** | Every commit SHA-256 hashes RFC 8785 (JCS) canonical JSON plus sorted parents; artifacts re-verify SHA-256 on read | `core/canonical.py`, `store/` | `NON_CANONICAL_PAYLOAD`, `ARTIFACT_INTEGRITY_ERROR` |
| **`INV-2`: Zero Scope Leakage** | `checkout` and `resolve_artifact` strip denied/un-allowed paths, mask or HMAC-tokenize nested PII, and isolate branch scratchpads | `policy/projector.py`, `policy/redactor.py` | `SCOPE_ACCESS_DENIED` |
| **`INV-3`: No Silent Lost Updates** | Concurrent scalar mutations from a shared `base_commit` execute commutative reducers or reject with structured `ConflictItem` diagnostics | `merger/three_way.py`, `merger/validator.py`, `store/` | `MERGE_CONFLICT`, `SCHEMA_VALIDATION_FAILED`, `INVALID_BASE_COMMIT`, `CAS_CONFLICT` |
| **`INV-4`: Hard Token Ceiling** | Every budgeted `checkout` satisfies `exact_tokens ≤ policy.max_tokens`, auto-offloading large payloads or raising `BudgetExceededError` | `compactor/token_counter.py`, `compactor/offloader.py`, `compactor/budgeter.py` | `BUDGET_EXCEEDED` |

---

## Installation

Requires **Python ≥ 3.12**. Core dependency is `pydantic>=2.8,<3`.

```bash
# Core + exact tiktoken counter + Draft 2020-12 contract validator
uv add "ctx-handoff[tokenizer,schema]"

# Or with pip
pip install "ctx-handoff[tokenizer,schema]"
```

For local development from source (provisions `.venv` via `uv`):

```bash
./scripts/dev python -c "import ctx_handoff; print(ctx_handoff.__version__)"
```

---

## 30-Second Quickstart

This example initializes `main`, forks two isolated worker branches with PII tokenization and a `1500`-token ceiling, logs branch-local scratch events, validates a merge against `HandoffContract`, and catches a concurrent write-write conflict without mutating `main`.

```python
from ctx_handoff import (
    ContextBroker,
    HandoffContract,
    InMemoryStore,  # Swap for SQLiteWALStore("handoffs.db") for WAL persistence
    MergeProposal,
    ScopePolicy,
)

broker = ContextBroker(InMemoryStore())
c1 = broker.init_main(
    {
        "ticket_id": "T-1042",
        "refund_decision": "PENDING",
        "customer": {"id": "cust_88", "ssn": "123-45-6789", "card_pan": "4532015112830366"},
    },
    author_agent="intake",
)

# 1. Fork isolated worker branches and project strictly scoped context
sql_policy = ScopePolicy(
    allow_paths=["ticket_id", "refund_decision", "customer.id", "customer.ssn"],
    deny_paths=["customer.card_pan"],
    tokenize_pii=["customer.ssn"],
    max_tokens=1500,
)
broker.fork_handoff("main", "worker/billing", "billing_analyst", policy=sql_policy)
broker.fork_handoff("main", "worker/fraud", "fraud_checker", policy=sql_policy)

view = broker.checkout("worker/billing", sql_policy)
assert "<PII:SSN:" in view.state["customer"]["ssn"]  # Raw SSN never exposed
assert "card_pan" not in view.state["customer"]      # Denied field stripped
assert view.tokens_after <= 1500                     # Enforced hard ceiling

# 2. Scratchpad events stay local to worker/billing (never leak to main)
broker.record_scratch("worker/billing", "billing_analyst", "thought", {"sql": "SELECT ..."})

# 3. Validate output contract and merge billing finding via atomic CAS
contract = HandoffContract(
    contract_id="billing-finding-v1",
    output_schema={
        "type": "object",
        "required": ["refund_decision"],
        "properties": {"refund_decision": {"type": "string"}},
        "additionalProperties": False,
    },
)
r1 = broker.propose_merge(
    MergeProposal(
        source_branch="worker/billing",
        target_branch="main",
        base_commit=c1.commit_id,
        author_agent="billing_analyst",
        updates={"refund_decision": "APPROVE_FULL"},
        contract=contract,
        idempotency_key="billing-t1042",
    )
)
assert r1.status == "MERGED"

# 4. Concurrent worker mutating the same scalar key from C1 triggers a structured conflict
r2 = broker.propose_merge(
    MergeProposal(
        source_branch="worker/fraud",
        target_branch="main",
        base_commit=c1.commit_id,
        author_agent="fraud_checker",
        updates={"refund_decision": "REJECT_FRAUD"},
        contract=contract,
    )
)
assert r2.status == "CONFLICT"
assert r2.conflicts[0].path == "$.refund_decision"
assert broker.checkout("main").state["refund_decision"] == "APPROVE_FULL"
```

---

## Framework Adapters

Attach `ctx-handoff` to existing orchestrators without rewriting agent control flow via thin bridges in [adapters/](adapters/__init__.py):

- **LangGraph ([langgraph_bridge.py](adapters/langgraph_bridge.py)):** Wrap any node or subgraph with `ScopedSubgraphNode(broker, node_fn, node_name=..., policy=..., contract=...)` to project inputs on entry and contract-merge validated updates on exit.
- **OpenAI Agents SDK ([openai_agents_bridge.py](adapters/openai_agents_bridge.py)):** Attach `ScopedHandoffFilter` as a handoff `input_filter` to redact PII and offload bulky tool outputs to `artifact://` stubs, paired with `GuardedMergeCallback` for contract-validated merges.

---

## Enterprise Benchmark (100 Tickets, 4-Agent Workflow)

Deterministic simulation across 100 multi-agent escalation tickets (`24–30 KB` billing ledgers with embedded SSN, PAN, email, and Bearer secrets; `25` parallel write conflicts):

`CustomerIntake` → parallel `SQLBillingAnalyst` + `FraudPolicyChecker` → `ResolutionResponder` (+ `SupervisorArbitrator` on conflicts).

| Metric | Target | Naive Shared-History | `ctx-handoff` (`SQLiteWALStore`) | Status |
| :--- | :---: | :---: | :---: | :---: |
| **Downstream Prompt Tokens (total)** | `≥ 70%` cut | `3,279,075` | `39,118` (**-98.81%**) | PASS |
| **Avg Prompt Tokens / Ticket** | — | `32,790.8` | `391.2` | PASS |
| **Downstream Raw PII Leaks** | `0` | `1,200` | `0` | PASS |
| **Silent Parallel Overwrite Bugs** | `0` | `25` | `0` (`25` caught) | PASS |
| **Broker Overhead (`p50` / `p99`)** | `p99 ≤ 2.0 ms` | — | `0.05 ms` / `1.7615 ms` | PASS |
| **SQLite `PRAGMA integrity_check`** | `100% ok` | — | `100 / 100 ok` | PASS |

Reproduce anytime with `./scripts/dev python bench/run_enterprise_benchmark.py`. Full enterprise percentiles and subsystem microbenchmarks live in [docs/benchmarks.md](docs/benchmarks.md) and [bench/RESULTS.md](bench/RESULTS.md).

---

## Verification & Quality Gates

All verification gates run offline via `./scripts/check` in fast-to-slow order:

| Command | Scope Verified |
| :--- | :--- |
| `./scripts/check` | Schema codegen + AST encapsulation drift, independent Node.js RFC 8785 parity (`50` golden vectors), `ruff` lint/format, strict `mypy`, unit tests, Hypothesis MVCC state machine (`100` examples), FMEA coverage, subprocess `os._exit(137)` crash recovery, and `E2E-01`–`E2E-12` on both stores |
| `./scripts/check --full` | Runs Hypothesis MVCC state-machine exploration with `500` examples |
| `./scripts/check --mutants` | Injects `10` targeted invariant bugs into isolated copies of `src/` and asserts `10/10` are killed |
| `./scripts/check --bench` | Runs the 100-ticket enterprise benchmark and updates `bench/RESULTS.md` |
| `./scripts/check --all` | Runs `--full`, `--mutants`, and `--bench` together |
| `./scripts/check --docker` | Executes the full verification suite inside the `ctx-handoff-dev` container |

---

## When NOT to Use `ctx-handoff`

Do not adopt `ctx-handoff` for these workloads:

- **Single-agent linear chat loops:** A single assistant appending messages to one thread without PII boundaries or parallel sub-agents gains no value from MVCC branching or 3-way merges.
- **Multi-node distributed consensus:** Version `0.1.x` targets single-host concurrency via `InMemoryStore` and `SQLiteWALStore`; multi-host deployments require implementing the `ContextStore` protocol over a client-server database.
- **LLM orchestration or routing:** `ctx-handoff` performs zero model or network calls. Keep routing in LangGraph, OpenAI Agents SDK, or your runtime and attach `ctx-handoff` at handoff boundaries.
- **Semantic vector search / RAG:** Store embeddings in a vector index; use `ctx-handoff` for deterministic structured state snapshots and policy-gated `artifact://` claim checks.

---

## Documentation & Repository Map

- **How It Works (Internals & Trade-Offs):** [docs/how-it-works.md](docs/how-it-works.md)
- **Architecture, Invariants & Design Decisions:** [docs/architecture.md](docs/architecture.md)
- **Failure Modes & Error Matrix (`FMEA-01`–`FMEA-10`):** [docs/failure-modes.md](docs/failure-modes.md)
- **Benchmarks (Enterprise & Subsystem):** [docs/benchmarks.md](docs/benchmarks.md) and [bench/RESULTS.md](bench/RESULTS.md)
- **JSON Schemas (Single Source of Truth):** [schema/](schema/)
- **Framework Adapters:** [adapters/](adapters/)
- **Stateful Spec & E2E Conformance:** [spec/](spec/) and [conformance/](conformance/)

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
