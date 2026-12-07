#!/usr/bin/env node
/**
 * Independent zero-shared-code Node.js stdlib golden vector generator (Phase 2 T2.3).
 * Uses only node:crypto, node:fs, and node:path.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const GOLDEN_PATH = path.join(REPO_ROOT, "golden", "vectors.json");

function jcs(val) {
  if (val === null) return "null";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      throw new Error(`Non-finite float: ${val}`);
    }
    return Object.is(val, -0) ? "0" : JSON.stringify(val);
  }
  if (typeof val === "string") return JSON.stringify(val);
  if (Array.isArray(val)) {
    return "[" + val.map(jcs).join(",") + "]";
  }
  if (typeof val === "object") {
    const keys = Object.keys(val).sort();
    return "{" + keys.map((k) => `${JSON.stringify(k)}:${jcs(val[k])}`).join(",") + "}";
  }
  throw new Error(`Unsupported value type: ${typeof val}`);
}

function sha256Utf8(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function sha256Bytes(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function makeCanonicalVector(id, description, rawJson) {
  const parsed = JSON.parse(rawJson);
  const canonical = jcs(parsed);
  return {
    id,
    description,
    input_raw_json: rawJson,
    expected_canonical: canonical,
    expected_sha256: sha256Utf8(canonical),
  };
}

function makeCommitVector(id, description, stateTree, parents) {
  const preimage = jcs({
    parents: [...parents].sort(),
    state_tree: stateTree,
  });
  return {
    id,
    description,
    state_tree: stateTree,
    parents,
    expected_canonical_preimage: preimage,
    expected_commit_id: sha256Utf8(preimage),
  };
}

function makeArtifactVector(id, description, payloadUtf8) {
  const buf = Buffer.from(payloadUtf8, "utf8");
  const digest = sha256Bytes(buf);
  return {
    id,
    description,
    payload_utf8: payloadUtf8,
    expected_sha256: digest,
    expected_byte_size: buf.length,
    expected_uri: `artifact://sha256/${digest}`,
  };
}

function makeMergeVector(id, description, base, main, worker, reducers, expectedMerged, expectedConflicts) {
  return {
    id,
    description,
    base,
    main,
    worker,
    reducers,
    expected_merged: expectedMerged,
    expected_conflicts: expectedConflicts,
    expected_merged_sha256: sha256Utf8(jcs(expectedMerged)),
  };
}

function buildVectors() {
  const canonical = [
    makeCanonicalVector("C01", "null literal", "null"),
    makeCanonicalVector("C02", "boolean true", "true"),
    makeCanonicalVector("C03", "boolean false", "false"),
    makeCanonicalVector("C04", "negative integer", "-9007199254740991"),
    makeCanonicalVector("C05", "positive zero and negative zero", '{"neg":-0.0,"pos":0.0}'),
    makeCanonicalVector("C06", "bare negative zero", "-0.0"),
    makeCanonicalVector("C07", "integer-valued float 1.0", "1.0"),
    makeCanonicalVector("C08", "small decimal boundary 1e-6", "1e-6"),
    makeCanonicalVector("C09", "exponential lower boundary 1e-7", "1e-7"),
    makeCanonicalVector("C10", "large decimal boundary 1e20", "1e20"),
    makeCanonicalVector("C11", "exponential upper boundary 1e21", "1e21"),
    makeCanonicalVector("C12", "IEEE-754 pi and subnormal 5e-324", "[3.141592653589793,5e-324,1.7976931348623157e308]"),
    makeCanonicalVector("C13", "string escaping control chars", JSON.stringify('a"b\\c\b\f\n\r\t\u0000\u001f')),
    makeCanonicalVector("C14", "forward slash unescaped", JSON.stringify("artifact://sha256/abc/123")),
    makeCanonicalVector("C15", "NFC vs NFD preserved", JSON.stringify({ nfc: "caf\u00e9", nfd: "cafe\u0301" })),
    makeCanonicalVector("C16", "UTF-16BE key sort BMP vs astral emoji", '{"\uFFFF":1,"\u{1F600}":2,"\uE000":3,"z":4}'),
    makeCanonicalVector("C17", "key permutation A", '{"z":1,"a":{"d":4,"b":2},"m":[true,false,null]}'),
    makeCanonicalVector("C18", "key permutation B (same digest as C17)", '{"m":[true,false,null],"a":{"b":2,"d":4},"z":1}'),
    makeCanonicalVector("C19", "empty object and empty array", '{"arr":[],"obj":{},"empty":""}'),
    makeCanonicalVector("C20", "CJK multilingual text", JSON.stringify({ zh: "交易审计", ja: "顧客承認", ko: "검증완료" })),
    makeCanonicalVector("C21", "deeply nested mixed array", '[1,{"b":[2,{"c":-0.0,"d":0.10000000000000001}]},[]]'),
    makeCanonicalVector("C22", "float precision 0.1 + 0.2", "0.30000000000000004"),
    makeCanonicalVector("C23", "negative exponential float", "-1.2345678901234567e-12"),
    makeCanonicalVector("C24", "numeric string keys lexicographical UTF-16", '{"10":1,"2":2,"1":3,"":0}'),
    makeCanonicalVector("C25", "realistic handoff state tree", JSON.stringify({
      customer: { id: "cust-42", ssn: "<PII:SSN:39bad3e5>" },
      issue: "Double charge on Oct 12",
      flags: ["triage", "billing"],
      risk_score: 15,
    })),
  ];

  const pA = "a".repeat(64);
  const pB = "b".repeat(64);
  const pC = "c".repeat(64);

  const commit_id = [
    makeCommitVector("K01", "genesis commit with zero parents", { init: true, step: 0 }, []),
    makeCommitVector("K02", "single parent commit", { customer: { id: "c1" }, status: "open" }, [pA]),
    makeCommitVector("K03", "two unsorted parents (b before a)", { merged: true, score: 7 }, [pB, pA]),
    makeCommitVector("K04", "two sorted parents (same ID as K03)", { score: 7, merged: true }, [pA, pB]),
    makeCommitVector("K05", "three unsorted parents", { sections: { sec: "ok", perf: "ok" } }, [pC, pA, pB]),
    makeCommitVector("K06", "nested array of objects", { orders: [{ id: 2, amt: 10.5 }, { id: 1, amt: -0.0 }] }, [pA]),
    makeCommitVector("K07", "Unicode UTF-16BE keys in commit", { "\uFFFF": "bmp", "\u{1F600}": "emoji" }, [pB]),
    makeCommitVector("K08", "empty state tree with parent", {}, [pA]),
    makeCommitVector("K09", "artifact pointer embedded in commit", {
      log_ref: {
        uri: `artifact://sha256/${"f".repeat(64)}`,
        sha256: "f".repeat(64),
        byte_size: 122880,
      },
    }, [pA]),
    makeCommitVector("K10", "rollback target state commit", { pricing_tier: "standard", discount: 0 }, [pB, pC]),
  ];

  const artifact = [
    makeArtifactVector("A01", "empty payload", ""),
    makeArtifactVector("A02", "small JSON artifact", '{"rows":[{"id":1,"status":"ok"}]}'),
    makeArtifactVector("A03", "multiline tool traceback", "Traceback (most recent call last):\n  File \"app.py\", line 12\nValueError: bad"),
    makeArtifactVector("A04", "UTF-8 CJK + emoji artifact", "审计日志: ✅ 顧客確認 완료"),
    makeArtifactVector("A05", "repeated 4KB structured payload", JSON.stringify({ data: "x".repeat(4096) })),
  ];

  const three_way_merge = [
    makeMergeVector(
      "M01",
      "disjoint key updates",
      { a: 1, b: 2 },
      { a: 10, b: 2 },
      { a: 1, b: 20 },
      {},
      { a: 10, b: 20 },
      [],
    ),
    makeMergeVector(
      "M02",
      "convergent identical edit",
      { status: "PENDING" },
      { status: "APPROVED" },
      { status: "APPROVED" },
      {},
      { status: "APPROVED" },
      [],
    ),
    makeMergeVector(
      "M03",
      "worker-only deletion",
      { keep: 1, drop: 2 },
      { keep: 1, drop: 2 },
      { keep: 1 },
      {},
      { keep: 1 },
      [],
    ),
    makeMergeVector(
      "M04",
      "disjoint nested subtree merge",
      { sections: { sec: "old", perf: "old" } },
      { sections: { sec: "pass", perf: "old" } },
      { sections: { sec: "old", perf: "fast" } },
      {},
      { sections: { sec: "pass", perf: "fast" } },
      [],
    ),
    makeMergeVector(
      "M05",
      "scalar write-write conflict leaves main unchanged",
      { refund_decision: "PENDING" },
      { refund_decision: "APPROVE_FULL" },
      { refund_decision: "REJECT_FRAUD" },
      {},
      { refund_decision: "APPROVE_FULL" },
      [{ path: "$.refund_decision", base_val: "PENDING", main_val: "APPROVE_FULL", worker_val: "REJECT_FRAUD" }],
    ),
    makeMergeVector(
      "M06",
      "delete-vs-modify conflict",
      { note: "initial" },
      {},
      { note: "revised" },
      {},
      {},
      [{ path: "$.note", base_val: "initial", main_val: null, worker_val: "revised" }],
    ),
    makeMergeVector(
      "M07",
      "append_unique list reducer",
      { flags: ["initial"] },
      { flags: ["initial", "billing"] },
      { flags: ["initial", "fraud", "billing"] },
      { "$.flags": "append_unique" },
      { flags: ["initial", "billing", "fraud"] },
      [],
    ),
    makeMergeVector(
      "M08",
      "sum_num delta reducer",
      { risk_score: 10 },
      { risk_score: 15 },
      { risk_score: 17 },
      { "$.risk_score": "sum_num" },
      { risk_score: 22 },
      [],
    ),
    makeMergeVector(
      "M09",
      "max_val and min_val reducers",
      { max_sev: 2, min_lat: 50 },
      { max_sev: 4, min_lat: 30 },
      { max_sev: 7, min_lat: 20 },
      { "$.max_sev": "max_val", "$.min_lat": "min_val" },
      { max_sev: 7, min_lat: 20 },
      [],
    ),
    makeMergeVector(
      "M10",
      "lww_timestamp reducer",
      { decision: { ts: 100, val: "init" } },
      { decision: { ts: 200, val: "main" } },
      { decision: { ts: 250, val: "worker" } },
      { "$.decision": "lww_timestamp" },
      { decision: { ts: 250, val: "worker" } },
      [],
    ),
  ];

  return {
    schema_version: "1.0.0",
    generator: "scripts/gen_golden_independent.mjs",
    counts: {
      canonical: canonical.length,
      commit_id: commit_id.length,
      artifact: artifact.length,
      three_way_merge: three_way_merge.length,
      total: canonical.length + commit_id.length + artifact.length + three_way_merge.length,
    },
    canonical,
    commit_id,
    artifact,
    three_way_merge,
  };
}

const args = new Set(process.argv.slice(2));
const rendered = `${JSON.stringify(buildVectors(), null, 2)}\n`;

if (args.has("--check")) {
  if (!fs.existsSync(GOLDEN_PATH)) {
    console.error(`Missing golden vectors file: ${GOLDEN_PATH}`);
    process.exit(1);
  }
  const actual = fs.readFileSync(GOLDEN_PATH, "utf8");
  if (actual !== rendered) {
    console.error(`Golden vector drift detected in ${GOLDEN_PATH}. Re-run node scripts/gen_golden_independent.mjs`);
    process.exit(1);
  }
  const parsed = JSON.parse(rendered);
  console.log(`Golden vectors up-to-date (${parsed.counts.total} vectors)`);
  process.exit(0);
}

fs.mkdirSync(path.dirname(GOLDEN_PATH), { recursive: true });
fs.writeFileSync(GOLDEN_PATH, rendered, "utf8");
const parsed = JSON.parse(rendered);
console.log(`Generated ${parsed.counts.total} golden vectors into ${GOLDEN_PATH}`);
