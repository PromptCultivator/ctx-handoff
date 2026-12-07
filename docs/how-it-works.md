# How `ctx-handoff` Works: Execution Model, Internals & Trade-Offs

**Mental Model:** `ctx-handoff` treats every agent-to-agent handoff as an explicit database transaction rather than a shared mutable dictionary or an ever-growing chat transcript. State lives in an immutable Git-style MVCC commit graph, every read (`checkout` / `resolve_artifact`) passes through an RBAC/PII projection lens and a 4-tier hard token budgeter, and every write (`propose_merge`) passes through JSON Schema validation, a three-way structural diff, and an atomic SQLite WAL compare-and-swap.

---

## 1. Why Naive Multi-Agent Handoffs Fail

Consider a four-agent enterprise support workflow handling a customer billing escalation (`CustomerIntake` → parallel `SQLBillingAnalyst` + `FraudPolicyChecker` → `ResolutionResponder`):

1. **Prompt Token Explosion:** `CustomerIntake` attaches a `24–30 KB` billing ledger. Forwarding raw history across downstream agents sends `~32,790` prompt tokens per ticket instead of the `~391` tokens each specialist needs.
2. **Deep PII & Secret Smuggling:** Even when top-level keys appear sanitized, SSNs, payment card PANs, emails, and Bearer JWTs hide inside `orders[2].billing_notes`, JSON-encoded tool output strings, or Python exception tracebacks.
3. **Silent Parallel Overwrites:** `SQLBillingAnalyst` writes `refund_decision = "APPROVE_FULL"` while `FraudPolicyChecker` concurrently writes `refund_decision = "REJECT_FRAUD"`. A plain `state.update(...)` silently clobbers whichever finished first.
4. **Partial Writes & Crash Corruption:** Terminating a worker (`SIGKILL` / `os._exit(137)`) midway between storing a bulky tool log and updating shared state leaves dangling pointers, duplicated commits on retry, or database corruption.

`ctx-handoff` addresses all four failure classes deterministically **in-process** with zero LLM calls and zero network I/O on the critical path.

```mermaid
flowchart TD
    Caller["Agent / Adapter (LangGraph, OpenAI Agents SDK, Custom)"] --> Broker["ContextBroker (src/ctx_handoff/broker.py)"]
    Broker -->|"Read path: checkout / resolve_artifact"| Policy["RBAC Projector & PII Redactor"]
    Policy --> Compactor["4-Tier Compactor & Token Counter"]
    Compactor -->|"Offload > threshold"| Store["ContextStore (SQLiteWALStore / InMemoryStore)"]
    Broker -->|"Write path: init_main / propose_merge / rollback"| Canonical["RFC 8785 Canonical Hasher"]
    Canonical --> Merger["Contract Validator & 3-Way Merger"]
    Merger -->|"Atomic CAS"| Store
    Broker --> Telemetry["BrokerMetrics Audit Counters"]
```

---

## 2. End-to-End Handoff Lifecycle

Every workflow executes through [`ContextBroker`](../src/ctx_handoff/broker.py) in explicit transactional stages:

```mermaid
sequenceDiagram
    participant App as "Orchestrator / Adapter"
    participant Broker as "ContextBroker"
    participant Policy as "Projector & PiiRedactor"
    participant Compactor as "4-Tier Compactor"
    participant Merger as "3-Way Merger & Contract"
    participant Store as "SQLiteWALStore / InMemoryStore"

    App->>Broker: 1. init_main(initial_state)
    Broker->>Store: put_commit(C1) + create_branch("main" -> C1)

    App->>Broker: 2. fork_handoff("main", "worker/sql", "sql_analyst", policy)
    Broker->>Store: check cycle & max_handoff_depth -> create_branch(base=C1)

    App->>Broker: 3. checkout("worker/sql", policy, contract)
    Broker->>Policy: project_state(C1) + project_scratch(branch="worker/sql")
    Policy-->>Broker: allowed, masked, and <PII:TYPE:8hex> view
    Broker->>Compactor: compact_context(state, scratch, max_tokens)
    Compactor->>Store: put_artifact(sha256, bytes) [for values > threshold]
    Compactor-->>App: CheckoutResult(state, scratch, tokens_after <= max_tokens)

    App->>Broker: 4. resolve_artifact("artifact://sha256/...", policy)
    Broker->>Store: get_artifact(sha256) [re-verifies SHA-256 on read]
    Broker->>Policy: check_artifact_access + project_artifact_payload
    Policy-->>App: scoped & redacted bytes

    App->>Broker: 5. propose_merge(MergeProposal from C1 -> "main")
    Broker->>Merger: idempotency check -> is_ancestor(C1) -> HandoffContract -> 3-way diff
    alt Disjoint or Reducible
        Merger->>Store: put_commit(C2) + cas_ref("main", C1 -> C2)
        Store-->>App: MergeReceipt(status="MERGED", merged_commit_id=C2)
    else Contradictory Scalar Edit
        Merger-->>App: MergeReceipt(status="CONFLICT", conflicts=[ConflictItem])
    end
```

### Method-by-Method Behavior

1. **`init_main(initial_state)`:** Optionally offloads inline blobs exceeding `max_inline_blob_bytes`, creates immutable root commit `C1` (`parents=[]`), persists it in `commits`, and binds `refs["main"] = C1` with `handoff_depth = 0` and `delegation_chain = [author_agent]`.
2. **`fork_handoff(parent_branch, worker_branch, worker_agent, policy)`:** Loads `parent_ref`, computes `new_depth = parent_ref.handoff_depth + 1`, enforces cycle detection (`worker_agent in delegation_chain` when `allow_cycles=False` → `DELEGATION_CYCLE_DETECTED`) and depth bounds (`new_depth > max_handoff_depth` → `MAX_HANDOFF_DEPTH_EXCEEDED`), and inserts a new `BranchRef` anchored at `base_commit = parent_ref.commit_id`.
3. **`checkout(branch, policy, contract)`:** Projects state and branch-local scratch events through `ScopePolicy`, scrubs nested and unstructured PII, enforces `max_tokens` through the 4-tier compactor, updates latency/savings counters, and returns a frozen `CheckoutResult`.
4. **`record_scratch(branch, ...)`:** Appends intermediate reasoning (`thought`), tool calls (`tool_call`), tool outputs (`tool_result`), failed traces (`tool_error`, `status="failed"`), or summaries (`summary`) scoped strictly to `branch`. Other branches never see foreign scratch events.
5. **`propose_merge(proposal)`:** Runs idempotency lookup, DAG ancestry verification, and `HandoffContract` validation, executes a three-way structural diff against the live `target_branch` head, checks optional `post_merge_schema`, persists commit `C2`, and atomically swings `refs[target_branch]` via `cas_ref`.
6. **`rollback(branch, target_commit_id)` & `reconstruct_checkout(commit_id, policy)`:** Rollback preserves append-only audit history by writing a new forward commit whose `state_tree` matches `target_commit_id` byte-for-byte (`parents = [current_head]`). Audit replay invokes `_checkout_commit` on any historical commit ID to reproduce the exact byte-for-byte view an agent received.

---

## 3. Git-Style MVCC Commit DAG & RFC 8785 Canonical Hashing

Multi-Version Concurrency Control (MVCC) guarantees readers never block writers and historical snapshots never mutate in place.

[`canonical.py`](../src/ctx_handoff/core/canonical.py) implements RFC 8785 JSON Canonicalization Scheme (JCS) so semantically identical payloads always produce identical bytes and SHA-256 digests across Python and JavaScript/Node.js runtimes (`INV-1`):

1. **Strict Input Rejection:** Any nested `NaN`, `+Infinity`, `-Infinity`, lone Unicode surrogate, or non-`str` dictionary key raises `NonCanonicalPayloadError` (`NON_CANONICAL_PAYLOAD`) prior to hashing or persistence.
2. **Float Normalization:** `-0.0` and `0.0` both serialize to `"0"`. Finite floats follow ECMAScript `Number::toString`, using decimal form when exponent `n` satisfies `0 < n ≤ 21` or `-6 < n ≤ 0`, and stripped exponential notation (`1e+25`, never `1e+05`) outside that range.
3. **UTF-16BE Object Key Sorting:** Keys sort by `key.encode("utf-16-be")` per RFC 8785 §3.2.3, placing BMP characters (`\ue000`..`\uffff`) after supplementary emoji surrogate pairs (`\U0001f600`, encoded as `0xD83D 0xDE00`), matching JavaScript `Array.prototype.sort()`.
4. **C Fast Path for Clean Trees:** `_can_use_c_json` checks iteratively whether all dict keys are ASCII strings and no Python `float` values exist; when clean, serialization delegates directly to C `json.dumps(..., sort_keys=True, ensure_ascii=False, separators=(",", ":"))`.
5. **Raw Unicode Preservation:** Strings serialize with C `_json.encode_basestring` without folding NFC (`café`) into NFD (`cafe\u0301`), preventing silent digest collisions.
6. **Single-Pass Merkle `subtree_hashes`:** Creating a `Commit` computes both `subtree_hashes["$.a.b"] = SHA256(canonical_bytes(subtree))` for every dict node and `commit_id = SHA256(JCS({"parents": sorted(parents), "state_tree": root_canon}))` in one bottom-up walk, enabling O(1) subtree equality skips during merges.

---

## 4. Crash-Safe SQLite WAL Persistence & Optimistic CAS

[`SQLiteWALStore`](../src/ctx_handoff/store/sqlite_wal.py) persists state across five tables (`commits`, `refs`, `artifacts`, `scratch_events`, `idempotency_receipts`), while [`InMemoryStore`](../src/ctx_handoff/store/memory.py) implements identical semantics in RAM for ephemeral runs and unit testing.

### Connection Tuning & Locking Model

Per-thread connections apply five coordinated settings to maintain `< 2 ms` `p99` write latency with zero lock errors under 8-thread contention:

1. **`isolation_level=None` + `BEGIN IMMEDIATE`:** Acquires write intent upfront on every mutation, preventing `DEFERRED` read-to-write upgrade deadlocks that bypass `busy_timeout`.
2. **WAL & Durability Pragmas:** `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA temp_store=MEMORY`, and `PRAGMA busy_timeout=5000`.
3. **Off-Path Checkpointing (`PRAGMA wal_autocheckpoint=0`):** Moves WAL checkpoint truncation off the write critical path into explicit `checkpoint()` calls.
4. **Intra-Process Fair Write Lock (`threading.RLock`):** Serializes short DB transactions in Python to avoid SQLite's coarse busy-sleep polling tails under thread contention.
5. **Compute Outside the Lock:** Policy projection, PII redaction, compaction, canonical hashing, and 3-way structural diffing execute entirely outside `_write_lock` and SQLite transactions.

### Dependency-Ordered Writes & `os._exit(137)` Recovery

Mutations write bottom-up so no branch pointer ever references missing commits or artifacts:

```text
1. artifacts            (CAS blob + SHA-256)        ──[crash here: unreferenced blob; main untouched]──▶
2. commits              (immutable snapshot)        ──[crash here: unreferenced commit; main untouched]─▶
3. refs CAS             (UPDATE refs ... WHERE commit_id = expected_commit_id)
4. idempotency_receipts (cached MergeReceipt keyed by idempotency_key)
```

In [`conformance/test_crash_recovery.py`](../conformance/test_crash_recovery.py), real child processes terminate via `os._exit(137)` at `after_artifact_write:1`, `after_commit_insert:1`, and `before_ref_cas:1` (`CTX_CRASH_AT`). On restart:

- `PRAGMA integrity_check` returns `"ok"`.
- `refs["main"]` remains cleanly at pre-crash commit `C1`.
- Replaying the identical `MergeProposal(idempotency_key=...)` commits `C2` atomically once; subsequent replays return the cached `MergeReceipt(replayed=True)` without creating a duplicate commit.

---

## 5. RBAC/PII Projection & Confused-Deputy Protection

[`projector.py`](../src/ctx_handoff/policy/projector.py) and [`redactor.py`](../src/ctx_handoff/policy/redactor.py) enforce `INV-2` (Zero Scope Leakage) in four stages.

### Stage 1: Declarative Path Filtering

1. Normalize `allow_paths` and `deny_paths` segments (`"$.customer.ssn"` → `("customer", "ssn")`, including `$..secret` descendant globs).
2. Walk the state tree recursively:
   - Matching `deny_paths` drops the subtree immediately (**deny always overrides allow**).
   - When `allow_paths` is non-empty, paths neither inside an allowed subtree nor an ancestor prefix of one are dropped.
   - Allowed subtrees with no possible descendant `deny_paths` pass through without redundant traversal.
3. Apply the same filter to `scratch` after dropping every event where `ev.branch != branch`.

### Stage 2: Deep Nested PII Scanning (`PiiRedactor`)

1. **O(1) Rule Lookup:** Compiles `mask_paths`, `tokenize_pii`, and `redaction_rules` into an exact-path prefix trie (`_exact_trie`) plus leaf-name descendant rules (`_descendant_rules`). Arrays of dicts (`orders[2].billing_notes`) retain the current trie node across elements so list nesting cannot evade field rules.
2. **Embedded JSON String Unpacking:** When a string starts with `{` or `[`, `_scrub_string` parses it via `json.loads`, recursively redacts the inner JSON structure, and re-serializes it—catching secrets smuggled inside stringified tool outputs.
3. **Substring-Guarded Regex + Luhn PAN Verification:** Avoids backtracking across clean fields by gating each scanner cheaply:
   - **Emails:** Scans only a `[-64, +128]` character window around `"@"` characters (absent `"@"` skips instantly).
   - **Bearer Tokens / JWTs:** Runs `BEARER_RE` only when `"Bearer "` appears in the string.
   - **SSNs & Payment Cards:** Runs `DIGIT_PII_RE` only when `len(text) ≥ 11` and `HAS_3DIGITS` matches. Candidate PANs must pass a **Luhn mod-10 checksum** (`luhn_valid`), keeping non-Luhn 16-digit order/invoice IDs (`"1000000000000001"`) intact.

### Stage 3: Referential HMAC-SHA256 Tokenization

Matched fields or regex patterns configured for `tokenize_hmac` produce deterministic tokens:

```text
HMAC-SHA256(key=broker._hmac_key, msg=f"{pii_type}:{normalized_val}")[:8]  →  "<PII:SSN:39bad3e5>"
```

PAN digits are stripped of spaces/dashes and emails are lowercased before hashing, with tokens memoized per redactor call. An SSN appearing in `customer.ssn` and again inside a Turn 2 tool traceback maps to the same `<PII:SSN:39bad3e5>` token, enabling cross-turn correlation without exposing raw PII while `main` retains the original value for authorized responders.

### Stage 4: Confused-Deputy Defense on `resolve_artifact`

If a privileged worker passes an `artifact://sha256/...` URI to an unauthorized downstream agent, `resolve_artifact(uri, caller_policy)` enforces three sequential barriers:

1. **CAS Integrity Check:** Recomputes SHA-256 over the stored bytes (`ARTIFACT_INTEGRITY_ERROR` on corruption).
2. **Origin Access Control (`check_artifact_access`):** Requires `policy.allow_artifacts == True`, checks `pointer.origin_path` against `deny_paths` and `allow_paths`, and rejects opaque non-JSON payloads when sub-path filtering is required (`ScopeAccessDeniedError`).
3. **Detached Subtree Projection (`project_artifact_payload`):** Parses JSON or `text/*` artifact bytes anchored at `pointer.origin_path`, strips denied descendant keys, and runs `PiiRedactor` over the payload (failing closed with `ScopeAccessDeniedError` on binary artifacts with active redaction rules).

---

## 6. `artifact://` Claim-Check Offloader

[`offloader.py`](../src/ctx_handoff/compactor/offloader.py) implements the Claim-Check pattern so bulky tool dumps never inflate downstream prompts:

1. **Pin Guard:** Paths covered by `pinned_paths`, `required_paths`, Tier-0 `field_priorities`, or `extract_contract_required_paths(contract)` are never offloaded.
2. **Threshold Fast Path:** Primitive scalars (`None`, `bool`, `int`, `float`) and short strings where `len(v) × 4 + 2 ≤ threshold` skip canonical serialization.
3. **Small-List Descent (`len ≤ 32`):** Short lists (such as multi-turn message lists) are traversed item-by-item first so a single bulky tool response inside `messages[4]["content"]` becomes an `ArtifactPointer` without hiding the rest of the list.
4. **CAS Persist & Pointer Substitution:** Payloads exceeding `artifact_threshold_bytes` (default `4096 B`) are stored in `artifacts` and replaced inline by a bounded `ArtifactPointer`:
   ```json
   {
     "uri": "artifact://sha256/9f86d081...",
     "sha256": "9f86d081...",
     "byte_size": 122880,
     "media_type": "application/json",
     "schema_hint": "array(len=420)",
     "preview": "[{\"ts\":\"2026-12-01...",
     "origin_path": "$.server_logs",
     "created_by": "log_collector"
   }
   ```
5. **Optional Write-Time Offload:** Setting `ContextBroker(..., max_inline_blob_bytes=4096)` runs `_offload_inline_blobs` during `init_main`, `commit_state`, and `propose_merge` so oversized blobs never bloat `commits.state_json`.

---

## 7. Hard Token Budgeter & 4-Tier Compaction Pipeline

`INV-4` guarantees that whenever `policy.max_tokens = M`, every `checkout` either satisfies `exact_tokens ≤ M` or raises `BudgetExceededError`.

### Two-Stage Token Counting (`token_counter.py`)

[`TokenCounter.fits_budget`](../src/ctx_handoff/compactor/token_counter.py) pairs a conservative UTF-8 byte upper bound with exact `tiktoken` (`o200k_base`) counting:

1. Compute Stage-1 bound `est = ceil(len(text.encode("utf-8")) / 1.4)`. Because dense payloads pack down to `1.45 B/tok` (base64), `1.97 B/tok` (SQL tables), `2.33 B/tok` (JSON logs), and `2.88 B/tok` (CJK), dividing by `1.4` guarantees zero undercounts across all tested payload classes.
2. If `est ≤ 0.80 × max_tokens`, accept immediately without calling `tiktoken` (**8.49x** faster on `50 KB` payloads; see [docs/benchmarks.md](benchmarks.md)).
3. If `est > 0.80 × max_tokens`, run exact `tiktoken.encode` (`o200k_base`) and verify `exact ≤ max_tokens`.

### 4-Tier Compaction Cascade (`budgeter.py`)

[`compact_context`](../src/ctx_handoff/compactor/budgeter.py) enforces budgets deterministically in strict order:

1. **Measure Baseline:** Compute `tokens_before` (using the fast bound when payload exceeds `artifact_threshold_bytes`).
2. **Tier 1 — Standard Claim-Check Offload:** Offload values exceeding `policy.artifact_threshold_bytes` while protecting pinned and contract-required paths.
3. **Tier 2 — Dead-Retry Pruning:** When `policy.prune_superseded_retries=True`, drop scratch events with `status` in `{"failed", "superseded"}` older than the newest `policy.keep_last_n_turns` turns.
4. **Pre-Eviction Pinned Sanity Check:** Extract only pinned and required paths; if that subset alone exceeds `max_tokens`, raise `BudgetExceededError` immediately.
5. **Ordered Fallbacks (only if still above `max_tokens`):**
   - Return immediately if `fits_budget` succeeds.
   - Evict remaining `scratch` events oldest-first until within budget.
   - Invoke optional caller-supplied `SummarizerHook(state, max_tokens)` when configured.
   - Re-run Tier-1 offloading aggressively with `threshold_override=256` bytes on remaining non-pinned fields.
   - Evict largest non-pinned, non-`ArtifactPointer` top-level keys in descending canonical byte-size order.
   - Run a final exact `count_payload` check and raise `BudgetExceededError` if still `> max_tokens`.

---

## 8. Contract-Validated Three-Way Structural Merger

[`propose_merge`](../src/ctx_handoff/broker.py) prevents silent lost updates (`INV-3`) across five sequential phases:

1. **Pre-Merge Validation Gates:**
   - Return cached `MergeReceipt(replayed=True)` if `idempotency_key` already committed.
   - Verify `base_commit` exists and `store.is_ancestor(base_commit, target_ref.commit_id)` (`INVALID_BASE_COMMIT` otherwise).
   - Reject with `SCHEMA_VALIDATION_FAILED` if `require_contract_on_merge=True` and `proposal.contract is None`.
   - Run [`validate_handoff_contract`](../src/ctx_handoff/merger/validator.py): optionally strip undeclared keys (`strip_undeclared_keys=True`), verify every updated leaf path against `allowed_write_paths`, and validate `output_schema` with `Draft202012Validator`.
2. **Copy-on-Write Worker View (`apply_updates`):** Shallow-copies only dicts along modified or deleted paths so untouched subtrees preserve Python object identity (`wv is bv`).
3. **Sentinel-Aware 3-Way Structural Diff (`three_way_merge`):** Uses a private `MISSING = object()` sentinel to distinguish omitted keys from explicit JSON `null` (`None`). Subtree equality short-circuits in four stages: `a is b` → `type(a) is not type(b)` → `subtree_hashes` SHA-256 match → structural `a == b`.
4. **Key-by-Key Merge Rules & Truth Table:**
   Reducers are checked before equality shortcuts, and convergent edits guard against nested reducers (`not _has_reducer_under(child_path)`) so equal deltas inside nested counters (e.g., `$.metrics.risk_score`) never swallow updates.

   | Case | `base` | `main` | `worker` | Reducer | Outcome (`merged`, `conflicts`) |
   | :--- | :---: | :---: | :---: | :---: | :--- |
   | Unchanged / Main-only edit | `v0` | `m1` | `v0` | None | Keep `m1`, no conflict |
   | Worker-only add or edit | `∅` / `v0` | `∅` / `v0` | `w1` | None | Accept `w1`, no conflict |
   | Worker-only delete | `v0` | `v0` | `∅` | None | Delete key, no conflict |
   | Convergent edit / delete | `v0` | `v1` / `∅` | `v1` / `∅` | None | Accept `v1` / delete, no conflict |
   | Concurrent disjoint nested edits | `{a:1,b:2}` | `{a:10,b:2}` | `{a:1,b:20}` | None | Recursive merge `{a:10,b:20}` |
   | Scalar write-write conflict | `PENDING` | `APPROVE` | `REJECT` | None | Keep `main`, emit `ConflictItem` (`concurrent_scalar_mutation`) |
   | Delete-vs-modify conflict | `alive` | `∅` | `edited` | None | Keep `main`, emit `ConflictItem` (`delete_vs_modify`) |
   | List set union | `["init"]` | `["init","sec"]` | `["init","sec","lic"]` | `append_unique` | `["init","sec","lic"]` (canonical-JSON dedup, preserves `main` order) |
   | Numeric delta sum | `10` | `15` (`+5`) | `17` (`+7`) | `sum_num` | `10 + 5 + 7 = 22` (`main + (worker - base)`) |
   | Monotonic max / min | `2` / `50` | `4` / `30` | `7` / `20` | `max_val` / `min_val` | `7` / `20` |
   | Last-writer-wins timestamp | `{ts:100}` | `{ts:200}` | `{ts:250}` | `lww_timestamp` | `{ts:250, ...}` (`worker` wins on `w_ts ≥ m_ts`) |

5. **Post-Merge Schema Gate & 32-Retry CAS Loop:** Non-empty `conflicts` immediately returns `MergeReceipt(status="CONFLICT")` with zero writes. Clean merges validate optional `post_merge_schema`, build an immutable `Commit` (combining `main_head`, optional `worker_head`, and any arbitrator `resolution_parents`), and call `cas_ref` with up to `32` retries against concurrent advances.

---

## 9. Framework Adapters & Verification Stack

### Framework Bridges (`adapters/`)

- **LangGraph ([`ScopedSubgraphNode`](../adapters/langgraph_bridge.py)):** Wraps any LangGraph node `fn(state) -> updates`. Syncs incoming state into `main`, forks `worker/<node>/<seq>`, projects and compacts inputs through `ScopePolicy`, invokes `fn`, and merges validated outputs via `HandoffContract`.
- **OpenAI Agents SDK ([`ScopedHandoffFilter`](../adapters/openai_agents_bridge.py) & [`GuardedMergeCallback`](../adapters/openai_agents_bridge.py)):** Attaches to handoff `input_filter`, commits incoming `HandoffInputData` (`input_history`, `pre_handoff_items`, `new_items`, `context`), returns a redacted/offloaded/budgeted view, and merges results back through `GuardedMergeCallback`.

### Offline Verification Gates (`./scripts/check`)

Every verification layer runs offline:

1. **Schema Codegen & Cross-Runtime Parity:** [`gen_models.py`](../scripts/gen_models.py) validates generated Pydantic v2 models and AST encapsulation against the 11 JSON Schemas in [`schema/`](../schema/); Node.js checks 50 golden RFC 8785 and 3-way merge vectors in [`golden/vectors.json`](../golden/vectors.json).
2. **Static Analysis:** `ruff check`, `ruff format --check`, and `mypy --strict`.
3. **Stateful Property & Mutation Verification:** [`test_mvcc_state_machine.py`](../spec/test_mvcc_state_machine.py) exercises randomized multi-branch DAG topologies via Hypothesis (`100` examples default, `500` with `--full`), and [`spec-mutants`](../scripts/spec-mutants) injects `10` targeted invariant bugs into isolated copies of `src/` (`--mutants`), asserting `10/10` are killed.
4. **Mechanical FMEA, Subprocess Crash & Dual-Store E2E Suites:** [`conftest.py`](../conformance/conftest.py) enforces 100% test coverage of `FMEA-01`–`FMEA-10` in [docs/failure-modes.md](failure-modes.md) and all 12 `HandoffErrorCode` variants; [`test_crash_recovery.py`](../conformance/test_crash_recovery.py) verifies real `os._exit(137)` crash recovery; [`test_e2e_workflows.py`](../conformance/e2e/test_e2e_workflows.py) runs `E2E-01`–`E2E-12` on both `InMemoryStore` and `SQLiteWALStore` with automatic post-test `PRAGMA integrity_check`, DAG hash audit, FD leak check, and telemetry counter parity.

---

## 10. Strengths, Trade-Offs & Approach Comparison

### Strengths (Measured)

| Capability | Measured Evidence ([`benchmarks.md`](benchmarks.md)) | Production Impact |
| :--- | :--- | :--- |
| **Token & Cost Reduction** | **`-98.81%`** downstream prompt tokens across 100 tickets (`3,279,075` → `39,118`; avg `391.2` tokens/ticket) | Prevents context rot, lowers latency, and cuts prompt spend on tool-heavy workflows |
| **Zero-Trust PII Containment** | **`0` vs. `1,200`** raw PII leaks across nested dicts, lists, JSON strings, and tracebacks (`0.59 ms` `p99` @ `64 KB`) | Enforces least-privilege boundaries while preserving cross-turn `<PII:TYPE:8hex>` joinability |
| **Zero Silent Write Races** | **`0` vs. `25`** silent parallel overwrites (`25/25` caught with structured `ConflictItem` diagnostics) | Makes parallel fan-out safe for billing, fraud, and state-mutating decisions |
| **Sub-2 ms Local Overhead** | `SQLiteWALStore` overall **`0.05 ms` `p50` / `1.7615 ms` `p99`**; `267 KB` 3-way diff in `0.0371 ms` `p99` | Adds `< 0.2%` latency relative to a `1–3 s` model call with zero network hops |
| **Crash Atomicity & Auditability** | `100 / 100` `PRAGMA integrity_check == "ok"`, `os._exit(137)` safe recovery, append-only rollbacks | Provides reproducible compliance replay via `reconstruct_checkout` |
| **Framework Independence** | Zero-network core (`pydantic>=2.8,<3` only) + thin LangGraph & OpenAI Agents SDK bridges | Adopts incrementally without rewriting orchestration graphs |

### Trade-Offs & Known Limitations

1. **Single-Host Concurrency Ceiling (`SQLiteWALStore`):** Uses a local WAL file and intra-process `threading.RLock` (`~500` writes/s at `2 ms` mean write service time). Multi-pod clusters require implementing the [`ContextStore`](../src/ctx_handoff/store/base.py) protocol over a client-server database (such as PostgreSQL MVCC/CAS).
2. **Upfront Policy & Schema Authoring:** Defining `ScopePolicy` and `HandoffContract` adds setup effort compared to passing raw dictionaries in simple 1–2 agent prototypes.
3. **Fail-Closed Caller Responsibility:** Refusing silent truncation and silent overwrites means callers must handle `MergeReceipt(status="CONFLICT")` (arbitration), `SCHEMA_VALIDATION_FAILED` (retry), and `BUDGET_EXCEEDED` (widening `max_tokens` or trimming `pinned_paths`).
4. **Structured vs. Natural-Language PII Detection:** Sub-millisecond guarded regexes + Luhn checks catch SSNs, PANs, emails, and Bearer tokens across nested structures and tracebacks, but do not detect free-form natural-language PII (e.g., `"Patient Alice lives at 42 Oak St"`) unless covered by a `ScopePolicy` path rule or an external NER/DLP classifier.
5. **Full-Snapshot Commit Storage:** Each `Commit` stores the complete canonical `state_json` and `subtree_hashes_json` rather than binary deltas. High-commit-rate sessions should configure `max_inline_blob_bytes` (deduplicating large payloads into `artifacts`) and archive old databases periodically.
6. **32-Bit Truncated HMAC Tokens (`8hex`):** `<PII:TYPE:8hex>` truncates HMAC-SHA256 to 32 bits (`4.29B` buckets) to stay compact for LLM prompts; it is collision-safe per ticket/workflow rather than for global deduplication across hundreds of millions of secrets, and rotating `hmac_key` changes tokens across epochs.
7. **Intentional Non-Goals:** Does not provide vector search/RAG, execute LLM calls, or replace workflow orchestrators.

### Approach Comparison

| Dimension | Raw Transcript Forwarding | Framework Default Shared State | Vector Memory / RAG | `ctx-handoff` |
| :--- | :--- | :--- | :--- | :--- |
| **Token Scaling** | `O(depth × size)` bloat | Manual trimming / `input_filter` | Bounded `top-k` chunks | **`-98.81%`** via `artifact://` stubs + hard ceiling |
| **PII & Secret Scope** | None; forwards everything | Ad-hoc mappers or coarse prefixes | Namespace filtering | Path-trie RBAC + nested regex/Luhn + HMAC tokens |
| **Concurrent Workers** | Last-writer-wins / interleaved | Implicit reducers or overwrite | Append-only chunks | **3-way LCA diff** + commutative reducers + `ConflictItem` |
| **Crash & Audit Model** | None | Thread checkpoints (no 3-way CAS) | Eventual index updates | Immutable SHA-256 DAG + `cas_ref` + `reconstruct_checkout` |
| **Best Fit** | Single-agent linear chats | Linear flows without strict PII | Unstructured corpus search | Multi-agent workflows with PII, large tool dumps, or parallel branches |

For failure-mode bindings (`FMEA-01`–`FMEA-10`), see [docs/failure-modes.md](failure-modes.md); for full benchmark data, see [docs/benchmarks.md](benchmarks.md).
