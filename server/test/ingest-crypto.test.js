// Unit tests: no database or chain needed.
import { test } from "node:test";
import assert from "node:assert";
import { loadAllVersions, diffVersions, canonicalDecimal, KEY_FIELDS } from "../src/ingest.js";
import { recordDigest, makeToken, unsaltedDigest } from "../src/crypto.js";

const versions = loadAllVersions();

test("real versions load with checked SHA-256 and expected counts", () => {
  assert.deepEqual(versions.map((v) => v.records.size), [58, 101, 106]);
  const v2 = versions[1];
  assert.equal(v2.activities, 149);
  assert.equal(v2.transactions, 1720);
  assert.equal(v2.negatives, 26);
  assert.equal(v2.humanitarianActivities, 14);
  assert.equal([...v2.records.values()].filter((r) => r.humanitarian).length, 24);
  assert.equal(new Set([...v2.records.values()].map((r) => r.activity_id)).size, 57);
});

test("real differences between versions", () => {
  const a = diffVersions(versions[0], versions[1]);
  assert.deepEqual([a.inserted, a.updated, a.removed], [43, 2, 0]);
  const b = diffVersions(versions[1], versions[2]);
  assert.deepEqual([b.inserted, b.updated, b.removed], [48, 0, 43]);
});

test("canonical number form", () => {
  assert.equal(canonicalDecimal("1.50E3"), "1500");
  assert.equal(canonicalDecimal("-0012.3400"), "-12.34");
  assert.equal(canonicalDecimal("0.000"), "0");
  assert.equal(canonicalDecimal("250000"), "250000");
  assert.throws(() => canonicalDecimal("abc"));
});

test("digest and token are identical to the Python prototype", () => {
  // Reference values computed with prototype/evidence_proto (crypto.record_digest, crypto.make_token)
  const recs = [...versions[1].records.values()].sort((x, y) => {
    for (const k of KEY_FIELDS) { if (x[k] < y[k]) return -1; if (x[k] > y[k]) return 1; }
    return 0;
  });
  const r = recs[5];
  assert.equal(recordDigest(r, "00112233445566778899aabbccddeeff"), "d3251f28752fe052d56dc348c02c604299c613db580969048dd873176f41a8a9");
  assert.equal(makeToken("11".repeat(32), r), "0f96b45268f94e5e63c7412207809ed0d8676e8c0dc52edb928311d33c344beb");
});

test("salting changes the digest; a changed amount changes the digest", () => {
  const r = [...versions[1].records.values()][0];
  const salt = "aa".repeat(16);
  assert.notEqual(recordDigest(r, salt), unsaltedDigest(r));
  assert.notEqual(recordDigest(r, salt), recordDigest({ ...r, value: r.value + "1" }, salt));
});
