# Failure Modes and Effects Analysis (`docs/failure-modes.md`)

Exhaustive failure catalog, detection bounds, error taxonomy, and recovery invariants for `ctx-handoff`. Stable row identifiers (`FMEA-01`–`FMEA-10`) and every `HandoffErrorCode` enum variant are verified mechanically at pytest collection startup by [`conformance/conftest.py`](../conformance/conftest.py).

## Unconditional System Invariants

1. **`INV-1` (Content-Addressed Immutability):** Every committed snapshot is immutable and uniquely addressed by the SHA-256 digest of its RFC 8785 canonical JSON plus sorted parent commit IDs; artifact bytes are re-verified by SHA-256 on read.
2. **`INV-2` (Zero Scope Leakage):** `checkout(branch, ScopePolicy)` and `resolve_artifact(uri, ScopePolicy)` never expose denied paths, un-allowed fields, foreign branch scratchpads, or unredacted PII patterns.
3. **`INV-3` (No Silent Lost Updates):** Concurrent mutations to the same scalar path from a shared `base_commit` never overwrite silently; `propose_merge` either applies an explicit commutative channel reducer or rejects with `MergeConflict` leaving the target branch unchanged.
4. **`INV-4` (Hard Token Ceiling):** Every token-budgeted `checkout` satisfies `exact_tokens ≤ policy.max_tokens` or fails fast with `BUDGET_EXCEEDED` when pinned invariants alone exceed the ceiling.

---

## Failure Mode and Effects Analysis (FMEA) Matrix

| ID | Trigger / Failure Mode | Detected By | Detection Bound | Error Code / Signal | Blast Radius | Recovery Invariant |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| **FMEA-01** | Worker submits updates violating `HandoffContract` schema (wrong type, missing required field, or undeclared key) | `validate_handoff_contract` (`Draft202012Validator`) before diff/CAS | Immediate (pre-merge, `< 1 ms`) | `SCHEMA_VALIDATION_FAILED` (`MergeReceipt.status = "REJECTED"`) | None (`main` untouched; `schema_rejections_total` incremented) | Worker corrects its branch updates and resubmits `MergeProposal` cleanly |
| **FMEA-02** | Nested PII field or smuggled regex secret (list of dicts, JSON-encoded string, traceback) or confused-deputy `artifact://` read attempts scope bypass | `ScopePolicy` path projector, `PiiRedactor` (path trie + guarded regex + Luhn), and `check_artifact_access` | Immediate (`p99 < 1.0 ms` @ `64 KB`; `< 2.5 ms` @ `256 KB`) | Zero leakage (`<PII:TYPE:8hex>` / stripped) or `SCOPE_ACCESS_DENIED` | None (`main` remains lossless and uncorrupted) | `INV-2`: caller receives only permitted/redacted projection; unauthorized `resolve_artifact` raises `ScopeAccessDeniedError` |
| **FMEA-03** | Oversized (`100 KB+`) SQL/MCP tool output exceeds `policy.max_tokens` during handoff | Tier-1 `offload_large_values` (`> artifact_threshold_bytes`) + Tier-2 retry pruning + `TokenCounter` | Immediate (during `checkout`) | Auto-offload to `artifact://sha256/...` (`ArtifactPointer`) | Bounded prompt (`≤ max_tokens`, `> 90%` token reduction) | `INV-4`: original bytes remain in CAS `artifacts` table and are recoverable via authorized `resolve_artifact` |
| **FMEA-04** | Parallel workers write contradictory values to the same scalar JSON path from a shared `base_commit` | `three_way_merge` LCA structural diff + `cas_ref` optimistic concurrency | Immediate (`< 1.5 ms` `p99`) | `MERGE_CONFLICT` (`MergeReceipt.status = "CONFLICT"`, `ConflictItem`) | None (`main` stays at pre-merge head; `merges_conflicted` incremented) | `INV-3`: arbitrator inspects `ConflictItem(path, base_val, main_val, worker_val)` and merges resolution with dual `resolution_parents` |
| **FMEA-05** | Process terminated (`os._exit(137)`) mid-merge between artifact/commit write and `main` ref CAS | SQLite WAL transaction atomicity + `PRAGMA integrity_check` + `idempotency_key` lookup | On next DB open / retry | Exit `137` (`CTX_CRASH_AT`), `main` stays on pre-crash commit | None (`refs.main` clean; `integrity_check == "ok"`) | Replaying identical `MergeProposal(idempotency_key=...)` completes atomically once; subsequent replays return cached `MergeReceipt(replayed=True)` |
| **FMEA-06** | Pinned invariants (`pinned_paths`, `required_paths`, contract-required paths) alone exceed `policy.max_tokens` | `compact_context` pre-eviction pinned-subset check + final `TokenCounter` ceiling check | Immediate (during `checkout`) | `BUDGET_EXCEEDED` (`BudgetExceededError`) | None (no oversized payload returned) | `INV-4`: caller widens `max_tokens` or narrows pinned fields |
| **FMEA-07** | Worker proposes merge from a missing, non-ancestor, or forged `base_commit` | `ContextBroker.propose_merge` DAG check (`has_commit` and `is_ancestor`) | Immediate (pre-diff) | `INVALID_BASE_COMMIT` (`MergeReceipt.status = "REJECTED"`) | None (`target_branch` untouched) | Worker re-syncs from a valid ancestor commit on `target_branch` |
| **FMEA-08** | Dangling, malformed, or bit-flipped `artifact://sha256/<hex>` blob read | `parse_artifact_uri` + `store.get_artifact` SHA-256 recomputation | Immediate (on read) | `ARTIFACT_INTEGRITY_ERROR` (`ArtifactIntegrityError`) | None (corrupt bytes never returned) | `INV-1`: fail closed on digest mismatch; operator re-ingests clean source artifact |
| **FMEA-09** | Cyclic delegation (`A → B → A`) or delegation chain exceeding `max_handoff_depth` | `ContextBroker.fork_handoff` depth and `delegation_chain` checks | Immediate (on `fork_handoff`) | `DELEGATION_CYCLE_DETECTED` or `MAX_HANDOFF_DEPTH_EXCEEDED` | None (`main` clean; existing branches inspectable) | Circuit breaker halts unbounded delegation loops deterministically |
| **FMEA-10** | Payload containing `NaN`, `±Infinity`, lone Unicode surrogates, or non-string dict keys injected | `canonical_dumps` (`math.isfinite` and key/string checks) on commit, offload, or hash | Immediate (pre-persist) | `NON_CANONICAL_PAYLOAD` (`NonCanonicalPayloadError`) | None (invalid state never hashed or persisted) | `INV-1`: reject non-RFC-8785 payloads prior to storage |

---

## Complete `HandoffErrorCode` Coverage Mapping

Every variant of [`HandoffErrorCode`](../schema/handoff_error_code.schema.json) (`12 / 12`) is bound to automated conformance tests:

| `HandoffErrorCode` | Primary Trigger | Bound Conformance Test |
| :--- | :--- | :--- |
| `SCHEMA_VALIDATION_FAILED` | `HandoffContract` validation failure on `propose_merge` | `test_fmea_01_contract_schema_violation` |
| `SCOPE_ACCESS_DENIED` | Unauthorized `resolve_artifact` / confused-deputy URI access | `test_fmea_02_nested_pii_and_scope_bypass` |
| `MERGE_CONFLICT` | Concurrent conflicting scalar or delete-vs-modify mutation | `test_fmea_04_parallel_scalar_merge_conflict` |
| `BUDGET_EXCEEDED` | Pinned fields alone exceed `policy.max_tokens` | `test_fmea_06_pinned_invariants_exceed_budget` |
| `INVALID_BASE_COMMIT` | Missing or non-ancestor `base_commit` on `propose_merge` | `test_fmea_07_non_ancestor_base_commit_rejected` |
| `ARTIFACT_INTEGRITY_ERROR` | Malformed URI, missing blob, or SHA-256 mismatch on `get_artifact` | `test_fmea_08_dangling_and_corrupt_artifact_rejected` |
| `MAX_HANDOFF_DEPTH_EXCEEDED` | `fork_handoff` exceeds `policy.max_handoff_depth` | `test_fmea_09_cyclic_and_deep_delegation_halted` |
| `DELEGATION_CYCLE_DETECTED` | `fork_handoff` repeats an agent in `delegation_chain` (`allow_cycles=False`) | `test_fmea_09_cyclic_and_deep_delegation_halted` |
| `NON_CANONICAL_PAYLOAD` | `NaN`, `±Infinity`, non-string dict keys, or mismatched commit ID | `test_fmea_10_non_canonical_floats_rejected` |
| `BRANCH_NOT_FOUND` | Reading or merging to/from an unknown branch name | `test_store_lookup_and_cas_error_codes` |
| `COMMIT_NOT_FOUND` | Loading or rolling back to an unknown `commit_id` | `test_store_lookup_and_cas_error_codes` |
| `CAS_CONFLICT` | Duplicate branch creation or stale CAS ref update failure | `test_store_lookup_and_cas_error_codes` |

---

## Mechanical CI Traceability Enforcement

At pytest collection startup, [`conformance/conftest.py`](../conformance/conftest.py):

1. Parses every `FMEA-XX` row identifier declared in the FMEA matrix above (`parse_declared_fmea_ids`).
2. Enumerates every `HandoffErrorCode` member from `ctx_handoff.generated`.
3. Collects all `@fmea(...)` and `@error_code(...)` markers attached to conformance tests.
4. Fails immediately with `pytest.UsageError` if any declared `FMEA-XX` row or `HandoffErrorCode` variant lacks automated coverage.
