# `ctx-handoff` Architecture Specification

`ctx-handoff` is a zero-network, framework-agnostic Python 3.12+ transactional context broker for multi-agent LLM systems. It replaces ad-hoc shared state dictionaries and raw conversation forwarding with Git-style MVCC branching, declarative RBAC/PII projection, content-addressed `artifact://` claim-check offloading, deterministic token-budgeted compaction, and contract-validated three-way merges.

---

## 1. System Overview & Data Model

### Layered Architecture

```mermaid
flowchart TD
    Caller["Agent / Adapter (LangGraph, OpenAI Agents SDK, Custom)"] --> Broker["ContextBroker Facade (src/ctx_handoff/broker.py)"]
    Broker --> Policy["Policy Engine (ScopePolicy Projector + HMAC/Mask PII Redactor)"]
    Broker --> Compactor["Tiered Compactor (Two-Stage Budgeter + Claim-Check Offloader)"]
    Broker --> Merger["3-Way Structural Merger (LCA Diff + Reducers + HandoffContract Gate)"]
    Broker --> Telemetry["BrokerMetrics Audit Counters"]
    Policy --> Store["ContextStore Protocol (InMemoryStore / SQLiteWALStore CAS)"]
    Compactor --> Store
    Merger --> Store
```

### Core Transactional Primitives

All wire and storage models are generated as frozen Pydantic v2 models (`ConfigDict(frozen=True, extra="forbid")`) from normative JSON Schema Draft 2020-12 definitions in [`schema/`](../schema/).

| Primitive | Key Fields | Semantics |
| :--- | :--- | :--- |
| **`Commit`** | `commit_id`, sorted `parents`, `state_tree`, `subtree_hashes`, `author_agent`, `source_branch`, `base_commit`, `timestamp_ns`, `reason`, `idempotency_key` | Immutable snapshot content-addressed by SHA-256 over RFC 8785 canonical JSON and sorted parent IDs (`INV-1`). |
| **`BranchRef`** | `name`, `commit_id`, `parent_branch`, `base_commit`, `owner_agent`, `handoff_depth`, `delegation_chain`, `created_at_ns`, `updated_at_ns` | Named branch pointer advanced exclusively via atomic Compare-And-Swap (`UPDATE refs SET commit_id = ? WHERE name = ? AND commit_id = ?`). |
| **`ScratchEvent`** | `event_id`, `branch`, `turn_index`, `agent_id`, `kind`, `status`, `tool_name`, `payload`, `timestamp_ns` | Append-only branch-local working memory; never leaked across sibling branches or merged onto `main`. |
| **`ArtifactPointer`** | `uri`, `sha256`, `byte_size`, `media_type`, `schema_hint`, `preview`, `origin_path`, `created_by` | Claim-check stub (`artifact://sha256/<64hex>`) replacing oversized payloads; raw bytes live in the CAS `artifacts` store and are SHA-256 verified on every read. |
| **`ScopePolicy`** | `allow_paths`, `deny_paths`, `pinned_paths`, `required_paths`, `field_priorities`, `mask_paths`, `tokenize_pii`, `redaction_rules`, `max_tokens`, `artifact_threshold_bytes`, `allow_artifacts`, `prune_superseded_retries`, `keep_last_n_turns`, `max_handoff_depth`, `allow_cycles` | Declarative security, PII redaction, token budget, and delegation circuit-breaker policy applied at handoff boundaries. |
| **`HandoffContract`** | `contract_id`, `version`, `output_schema`, `channel_reducers`, `allowed_write_paths`, `strip_undeclared_keys`, `post_merge_schema` | Strict Draft 2020-12 JSON Schema and reducer contract validated before any merge diff or CAS commit. |
| **`MergeProposal` / `MergeReceipt`** | Proposal: `source_branch`, `target_branch`, `base_commit`, `updates`, `deleted_paths`, `contract`, `idempotency_key`, `resolution_parents`<br>Receipt: `status` (`MERGED`/`CONFLICT`/`REJECTED`), `merged_commit_id`, `conflicts`, `error_code`, `validation_errors`, `replayed` | Atomic merge submission and structured audit receipt carrying `ConflictItem` diagnostics or cached idempotent replays. |

---

## 2. Formal Core Invariants (`INV-1`–`INV-4`)

### `INV-1`: Content-Addressed Immutability

Every committed snapshot is immutable and uniquely identified by the SHA-256 digest of its RFC 8785 (JCS) canonical JSON representation combined with its sorted parent commit IDs:

- **Formal Condition:**
  `∀ c ∈ Commits: c.commit_id = SHA256(JCS({"parents": sort(c.parents), "state_tree": c.state_tree}))`,
  and `store.get_commit(c.commit_id)` always returns byte-identical canonical state. Payloads containing non-JSON values, non-string dict keys, lone UTF-16 surrogates, or `NaN` / `±Infinity` are rejected prior to hashing. Every `get_artifact` recomputes SHA-256 over stored bytes before returning.
- **Enforcement Modules:** `src/ctx_handoff/core/canonical.py`, `src/ctx_handoff/store/`
- **Error Codes:** `NON_CANONICAL_PAYLOAD`, `ARTIFACT_INTEGRITY_ERROR`

### `INV-2`: Zero Scope Leakage

A `checkout(branch, policy)` projection and any `resolve_artifact(uri, policy)` call never expose keys, nested fields, PII patterns, or foreign scratchpad events disallowed or redacted by `policy`—including inside nested arrays of dicts, JSON-encoded strings inside tool outputs, and exception tracebacks.

- **Formal Condition:**
  Let `F(x)` be all field paths and sensitive pattern matches in `x`, and `D(policy)` be all denied paths, un-allowed paths (when `allow_paths ≠ ∅`), and un-redacted PII patterns. Then:
  `∀ b, policy: F(checkout(b, policy).state) ∩ D(policy) = ∅`,
  and `∀ b' ≠ b: scratch_events(b') ∩ checkout(b, policy) = ∅`.
  Furthermore, `resolve_artifact(uri, policy)` rejects unless `policy.allow_artifacts = True` and `pointer.origin_path` is allowed by `policy`, then projects and redacts JSON/text artifact payloads anchored at `origin_path` (failing closed on opaque binary blobs when descendant `deny_paths` or redaction rules apply).
- **Enforcement Modules:** `src/ctx_handoff/policy/projector.py`, `src/ctx_handoff/policy/redactor.py`, `src/ctx_handoff/broker.py`
- **Error Codes:** `SCOPE_ACCESS_DENIED`

### `INV-3`: No Silent Lost Updates

Concurrent writes to the same scalar JSON path from a shared lowest common ancestor `base_commit` never silently overwrite each other.

- **Formal Condition:**
  For any path `p` during `propose_merge(worker_branch → target_branch)` with `base = LCA(target_head, worker_head)`:
  - If `p` has a declared commutative channel reducer (`append_unique`, `sum_num`, `max_val`, `min_val`, `lww_timestamp`) ⇒ apply the reducer deterministically.
  - Else if `worker[p] = base[p]` ⇒ keep `main[p]`.
  - Else if `main[p] = base[p]` ⇒ accept `worker[p]` (or delete when `worker[p]` is absent).
  - Else if `main[p] = worker[p]` and no nested path under `p` declares a reducer ⇒ convergent edit, keep `main[p]`.
  - Else if `base[p]`, `main[p]`, and `worker[p]` are all dicts ⇒ recurse structurally.
  - Otherwise ⇒ reject the merge with `MergeReceipt(status="CONFLICT", conflicts=[ConflictItem(...)])` and leave `refs[target_branch]` untouched via atomic CAS (`cas_ref`).
- **Enforcement Modules:** `src/ctx_handoff/merger/three_way.py`, `src/ctx_handoff/merger/reducers.py`, `src/ctx_handoff/merger/validator.py`, `src/ctx_handoff/store/`
- **Error Codes:** `MERGE_CONFLICT`, `SCHEMA_VALIDATION_FAILED`, `INVALID_BASE_COMMIT`, `CAS_CONFLICT`

### `INV-4`: Hard Token Ceiling

Every `checkout(branch, policy)` with a configured `max_tokens` stays strictly within budget, or fails fast when pinned invariants alone exceed the ceiling.

- **Formal Condition:**
  `∀ b, policy` with `policy.max_tokens = M > 0`:
  either `exact_tokens(checkout(b, policy)) ≤ M`,
  or `exact_tokens(pinned_subset(b, policy)) > M` (covering `pinned_paths`, `required_paths`, `field_priorities` Tier-0 keys, contract-required paths, and protected `artifact://` pointers), in which case `checkout` raises `BudgetExceededError` (`BUDGET_EXCEEDED`) deterministically without dropping required fields or returning an oversized payload.
- **Enforcement Modules:** `src/ctx_handoff/compactor/token_counter.py`, `src/ctx_handoff/compactor/offloader.py`, `src/ctx_handoff/compactor/budgeter.py`
- **Error Codes:** `BUDGET_EXCEEDED`

---

## 3. Architectural Design Decisions

The architecture reflects eight settled design decisions that govern correctness, latency, security, and maintainability.

### 3.1 Zero-Network, In-Process Critical Path
- **Decision:** Keep the core runtime dependency footprint to `pydantic>=2.8,<3` and stdlib `sqlite3` (with optional `tiktoken` and `jsonschema`), performing zero LLM API calls or network I/O on `checkout`, `record_scratch`, `offload_artifact`, `resolve_artifact`, or `propose_merge`.
- **Rationale:** Handoff operations sit inside every agent step. Keeping them deterministic and local bounds overhead to `< 2 ms` `p99` (`< 0.2%` of a typical `1–3 s` model round-trip) and prevents cascading network failures inside context management.

### 3.2 Pure-Python RFC 8785 (JCS) Canonicalization & Single-Pass Merkle Hashing
- **Decision:** Implement strict RFC 8785 canonical JSON serialization in `core/canonical.py` with UTF-16BE key sorting (`key.encode("utf-16-be")`), ECMAScript `Number::toString` float formatting, `-0.0 → "0"` normalization, raw NFC/NFD Unicode preservation, a C `json.dumps` fast path for ASCII float-free containers, and single-pass bottom-up `subtree_hashes` computation on every `Commit`.
- **Rationale:** UTF-16BE sorting orders BMP characters (`U+E000`..`U+FFFF`) after supplementary surrogate pairs (`U+1F600`), guaranteeing 100% byte-for-byte SHA-256 parity with JavaScript/Node.js runtimes (`golden/vectors.json`). Preserving raw NFC vs. NFD avoids silent hash collisions. Storing `subtree_hashes` on every commit enables O(1) subtree equality skips during 3-way structural merges.

### 3.3 SQLite WAL Concurrency, Off-Path Checkpointing & Bottom-Up Crash Atomicity
- **Decision:** Configure per-thread `SQLiteWALStore` connections with `isolation_level=None`, explicit `BEGIN IMMEDIATE`, `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA temp_store=MEMORY`, `PRAGMA busy_timeout=5000`, and `PRAGMA wal_autocheckpoint=0` (with explicit off-path `checkpoint()`). Guard short write transactions with an intra-process `threading.RLock`, keep all heavy compute (projection, PII redaction, compaction, canonical hashing, 3-way diff) outside the lock and transaction, and execute writes in strict bottom-up dependency order (`artifacts` → `commits` → `refs` CAS → `idempotency_receipts`) with up to `32` CAS retries.
- **Rationale:** `BEGIN IMMEDIATE` prevents `DEFERRED` read-to-write upgrade deadlocks. Disabling synchronous `wal_autocheckpoint` removes periodic checkpoint stalls from the write hot path. Serializing intra-process writes with a fair lock eliminates SQLite's coarse busy-handler sleep tails under 8-thread contention while keeping `p99` write latency at `1.58 ms` (`0.14 ms` DB execution). Dependency-ordered persistence ensures process termination (`os._exit(137)` / `SIGKILL`) at any boundary leaves `refs.main` pointing cleanly to the pre-crash commit with `PRAGMA integrity_check == "ok"`, and `idempotency_key` enables duplicate-free replay.

### 3.4 Two-Stage Token Counter Calibrated to `⌈utf8_bytes / 1.4⌉`
- **Decision:** Estimate payload size first via `est = ceil(len(utf8_bytes) / 1.4)`. Accept immediately when `est ≤ 0.80 × max_tokens`; invoke exact `tiktoken` (`o200k_base`) whenever `est > 0.80 × max_tokens` or during final eviction checks.
- **Rationale:** Dense payloads exhibit far fewer bytes per token than English prose (`base64`: `1.45 B/tok`, `sql_table`: `1.97 B/tok`, `json_logs`: `2.33 B/tok`, `cjk_unicode`: `2.88 B/tok`). Calibrating the Stage-1 divisor to `1.4` guarantees zero undercounts across all tested payload classes while avoiding unconditional `tiktoken` overhead (**8.49x** faster on `50 KB` payloads with zero `INV-4` ceiling violations).

### 3.5 Path-Trie RBAC, Substring-Guarded PII Scanning & Referential HMAC
- **Decision:** Enforce deny-overrides-allow path filtering with `$..` descendant globs and strict branch-local scratchpad isolation. Compile field redaction rules into an O(1) exact-path prefix trie plus descendant rule set that preserves path context across list-of-dict arrays, recursively unpacks JSON-encoded strings, and gates unstructured regex scans (`@`-windowed `[-64, +128]` email check, `"Bearer "` prefix check, `len ≥ 11` + `\d{3}` + Luhn mod-10 PAN verification). Pseudonymize matched PII with memoized 32-bit truncated HMAC-SHA256 tokens (`<PII:TYPE:8hex>`). Protect `resolve_artifact` with three sequential barriers: CAS SHA-256 verification, `origin_path` policy access control, and detached subtree projection (failing closed on unfilterable binary blobs with active rules).
- **Rationale:** Substring-guarded scanners avoid catastrophic regex backtracking across thousands of clean fields (`0.59 ms` `p99` at `64 KB`, `2.14 ms` `p99` at `266 KB`), Luhn validation prevents false positives on non-PAN 16-digit order IDs, deterministic HMAC tokens preserve cross-turn entity joinability without exposing raw secrets, and 3-barrier artifact checks close confused-deputy URI forwarding attacks.

### 3.6 4-Tier Deterministic Compaction & Claim-Check Offloading
- **Decision:** Compact contexts deterministically without LLM calls in strict order: (1) Tier-1 `artifact://` offloading above `artifact_threshold_bytes` (default `4096 B`) with small-list descent (`len ≤ 32`) and optional write-time `max_inline_blob_bytes`, (2) Tier-2 dead-retry pruning of `failed`/`superseded` scratch events older than `keep_last_n_turns`, (3) pre-eviction pinned-subset sanity check across `pinned_paths`, `required_paths`, Tier-0 `field_priorities`, and contract-required paths, and (4) bounded budget-fit fallbacks (oldest-first scratch eviction → optional caller `SummarizerHook` → aggressive `256 B` offload → descending size eviction of non-pinned top-level keys → final exact ceiling check raising `BudgetExceededError`).
- **Rationale:** Replacing large tool dumps with bounded `ArtifactPointer` stubs (`256`-byte preview + schema hint) prevents `O(depth × payload_size)` token blowup (`-98.81%` token reduction in the enterprise benchmark) while keeping raw payloads losslessly recoverable via authorized `resolve_artifact`.

### 3.7 Contract-Validated 3-Way Structural Merger & Append-Only Audit History
- **Decision:** Validate `idempotency_key`, DAG ancestry (`is_ancestor`), `allowed_write_paths`, optional `strip_undeclared_keys`, and Draft 2020-12 `HandoffContract` (`additionalProperties: false`) before diffing. Construct worker views via copy-on-write `apply_updates`, distinguish omitted keys from JSON `null` using a private `MISSING` sentinel, short-circuit equality in four stages (`is` identity → type check → `subtree_hashes` → structural `==`), evaluate commutative reducers (`append_unique`, `sum_num`, `max_val`, `min_val`, `lww_timestamp`) before equality shortcuts with nested-reducer guards on convergent edits, validate optional `post_merge_schema`, record dual `resolution_parents` on conflict resolutions, and implement `rollback` as a forward immutable commit rather than history deletion.
- **Rationale:** Separating contract validation, 3-way structural conflict detection, and CAS ref updates guarantees zero silent overwrites, clean self-correction retry loops, and complete time-travel auditability (`reconstruct_checkout`).

### 3.8 Single-Source Schema Codegen & Cross-Runtime Verification
- **Decision:** Treat `schema/*.schema.json` as the single source of truth for all 11 data models, generate `src/ctx_handoff/generated/models.py` via `scripts/gen_models.py`, enforce drift and AST encapsulation checks in `./scripts/check`, and validate RFC 8785 and 3-way merge semantics against independently generated Node.js golden vectors (`golden/vectors.json`).
- **Rationale:** Prevents schema/code divergence and guarantees canonicalization semantics cannot silently drift between Python and non-Python runtimes.

---

## 4. Latency, Concurrency & Durability Budgets

### Subsystem Budgets & Measured Performance

Full benchmark tables live in [docs/benchmarks.md](benchmarks.md) and [bench/RESULTS.md](../bench/RESULTS.md).

| Subsystem | Workload | Target Budget | Measured Result |
| :--- | :--- | :--- | :--- |
| **SQLite WAL CAS** | 8 writer threads × 200 cycles (`64 KB` commits) | `p99 ≤ 2.0 ms`; `0` lock errors | `p99 1.5836 ms` (`db_exec p99 0.1361 ms`); `0` lock errors |
| **Canonical Hashing** | RFC 8785 + SHA-256 across 1,000 adversarial trees | `100%` parity vs. Node.js | `1,000 / 1,000` exact byte & SHA-256 matches |
| **Token Budgeter** | Two-stage `⌈utf8_bytes / 1.4⌉` + 80% `tiktoken` guard | `≥ 5x` speedup; `0` overruns | `8.49x` speedup on `50 KB`; `0 / 500` overruns |
| **PII Redactor** | Path trie + guarded regex + Luhn PAN scan | `p99 < 1.0 ms` @ `64 KB`; `< 2.5 ms` @ `256 KB` | `0.5889 ms` @ `64 KB`; `2.1439 ms` @ `266 KB`; `0` false negatives |
| **3-Way Structural Merge** | `(base, main, worker)` diff on `267 KB` (`1,003` keys) | `p99 < 1.5 ms`; `0` lost updates | `0.0371 ms` merge / `0.0436 ms` conflict `p99` |
| **End-to-End Broker** | 100-ticket 4-agent enterprise workflow | `p99 ≤ 2.0 ms`; `≥ 70%` token cut | `1.7615 ms` `p99`; `-98.81%` tokens; `0` PII leaks; `0` overwrites |

### Concurrency Queueing Model (Little's Law)

SQLite WAL permits concurrent readers alongside one serialized writer. By Little's Law (`L = λ · W`):

- At arrival rate `λ = 500` transactional handoffs/sec and mean write-transaction service time `W = 2.0 ms = 0.002 s`, mean active writer concurrency is `L = 500 · 0.002 = 1.0`.
- Under 8–16 concurrent worker threads performing read-heavy `checkout()` calls and periodic `64 KB` `propose_merge()` CAS commits, keeping heavy computation outside `_write_lock` and setting `PRAGMA busy_timeout=5000` absorbs short write bursts without lock failures.

### Memory & Crash-Durability Bounds

- **Prompt Footprint:** Values larger than `artifact_threshold_bytes` (default `4096 B`) are stored once in content-addressed `artifacts` rows and represented inline by bounded `ArtifactPointer` stubs (`256`-byte preview + schema hint).
- **Power-Loss / `SIGKILL` Atomicity:** Dependency-ordered writes (`artifacts` → `commits` → `refs` CAS → `idempotency_receipts`) ensure abrupt termination (`os._exit(137)` injected via `CTX_CRASH_AT` at `after_artifact_write`, `after_commit_insert`, or `before_ref_cas`) leaves `refs.main` cleanly at the pre-crash commit with `PRAGMA integrity_check == "ok"`.

---

## 5. Ecosystem Comparison & Integration Strategy

Agent orchestration frameworks excel at control-flow graphs and tool invocation, while treating inter-agent context as mutable shared state or raw message forwarding. `ctx-handoff` complements them at handoff boundaries via thin bridges in [`adapters/`](../adapters/).

| Capability | LangGraph | OpenAI Agents SDK | Google ADK | `ctx-handoff` |
| :--- | :--- | :--- | :--- | :--- |
| **Branch Isolation & MVCC** | Per-superstep checkpoints; no explicit worker branches + LCA 3-way merge | Shared mutable `RunContext` + linear history | Flat mutable `Session.state` with key prefixes | Immutable SHA-256 commit DAG + `BranchRef` CAS |
| **Field-Level RBAC & PII** | Full `TypedDict` state or manual mapper nodes | Imperative `input_filter` callback; no declarative policy | Prefix scopes (`temp:`, `user:`, `app:`), no deep path redaction | Declarative `ScopePolicy` + recursive HMAC/mask scrubbing |
| **Conflict Detection** | `Annotated` reducers or last-writer-wins overwrite | Shared mutable context permits silent races | Concurrent sub-agent writes overwrite keys silently | LCA 3-way diff; commutative reducers or `ConflictItem` |
| **Token Ceiling & Offload** | Manual trimming; no policy-gated URI dereference | No hard token ceiling or `artifact://` claim checks | `ArtifactService` decoupled from token budgeting | 4-tier compactor + `artifact://` CAS + `BudgetExceededError` |
| **Crash Idempotency** | Thread checkpoints; no `idempotency_key` merge CAS | In-memory run state; no transactional handoff log | Session persistence without 3-way merge CAS | WAL CAS + `idempotency_key` + `os._exit(137)` verified |

- **LangGraph Integration ([`langgraph_bridge.py`](../adapters/langgraph_bridge.py)):** `ScopedSubgraphNode` projects incoming state through `ScopePolicy` on node entry and contract-merges validated outputs on exit.
- **OpenAI Agents SDK Integration ([`openai_agents_bridge.py`](../adapters/openai_agents_bridge.py)):** `ScopedHandoffFilter` drops into `input_filter` to redact PII and offload bulky tool items to `artifact://` stubs, paired with `GuardedMergeCallback` for contract-validated merges.

---

## 6. Explicit Anti-Scope ("When NOT to Use `ctx-handoff`")

Do not adopt `ctx-handoff` for the following workloads:

1. **Single-agent linear chat loops:** A single assistant appending messages to one thread without PII boundaries or parallel sub-agents gains no value from MVCC branching or 3-way merges.
2. **Multi-node distributed consensus:** Version `0.1.x` targets single-host concurrency via `InMemoryStore` and `SQLiteWALStore`; multi-pod clusters require implementing the [`ContextStore`](../src/ctx_handoff/store/base.py) protocol over a client-server database (e.g., PostgreSQL MVCC/CAS).
3. **LLM scheduling or prompt routing:** `ctx-handoff` executes zero model or network calls. Keep routing in LangGraph, OpenAI Agents SDK, or your runtime and attach `ctx-handoff` at handoff boundaries.
4. **Semantic vector search / RAG:** `ctx-handoff` manages structured JSON state snapshots, policy-gated `artifact://` claim checks, and branch scratchpads—not embeddings or ANN indexes.
5. **Multi-gigabyte binary media storage:** Storing multi-GB media blobs in SQLite `artifacts` rows bloats local WAL files; store large binaries in object storage (S3/GCS) and pass signed metadata references.
6. **Key management or secrets vaulting:** `ctx-handoff` accepts caller-supplied HMAC keys for `<PII:TYPE:8hex>` pseudonymization; KMS custody and key rotation remain the host application's responsibility.

---

## 7. Module Boundaries

| Package / Module | Responsibility | Primary Invariants |
| :--- | :--- | :--- |
| `src/ctx_handoff/generated/` | Auto-generated frozen Pydantic v2 models from `schema/` | Single-source schema contracts |
| `src/ctx_handoff/core/` | RFC 8785 canonical JSON, SHA-256 hashing, `Clock` / `VirtualClock`, `CTX_CRASH_AT` hooks, `HandoffError` | `INV-1`, determinism |
| `src/ctx_handoff/store/` | `ContextStore` protocol, `InMemoryStore`, `SQLiteWALStore` CAS & integrity checks | `INV-1`, `INV-3`, durability |
| `src/ctx_handoff/policy/` | `ScopePolicy` path projection, scratch isolation, path-trie + guarded regex/Luhn + HMAC PII scrubber | `INV-2` |
| `src/ctx_handoff/compactor/` | Two-stage token counter, Tier-1 `artifact://` offloader, Tier-2 retry pruner, 4-tier budgeter | `INV-4` |
| `src/ctx_handoff/merger/` | LCA verification, 3-way structural diff, commutative reducers, `HandoffContract` validator | `INV-3` |
| `src/ctx_handoff/broker.py` | Public `ContextBroker` API (`init_main`, `fork_handoff`, `commit_state`, `checkout`, `reconstruct_checkout`, `record_scratch`, `offload_artifact`, `resolve_artifact`, `propose_merge`, `rollback`) | `INV-1`–`INV-4` |
| `src/ctx_handoff/telemetry/` | `BrokerMetrics` audit counters (`tokens_saved_total`, `pii_redactions_total`, `conflicts_detected`, latencies) | Observability parity |
