import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  STUDIO_VERSION,
  ECS_MERKLE_LEAF_KEYS,
  MIN_PBKDF2_ITERATIONS,
  TRUTH_STATES,
  evaluateMethodRun,
  packCharsAndDwords,
  EcsRigidbodyArena,
  encodeBytesToDna2Bit,
  decodeDna2BitToBytes,
  analyzeDna,
  generateSyntheticCameraFrame,
  buildEcsMerkleTree,
  sealEcsMerkleBundle,
  verifyEcsMerkleBundle,
  encryptBoxSnapshot,
  decryptBoxSnapshot,
  TruthLedger,
} from "../src/studio-engine.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test("Package parity: src/studio-engine.js and docs/studio-engine.js are byte-identical", () => {
  assert.equal(STUDIO_VERSION, "1.0.0");
  const a = fs.readFileSync(path.join(__dirname, "../src/studio-engine.js"), "utf8");
  const b = fs.readFileSync(path.join(__dirname, "../docs/studio-engine.js"), "utf8");
  assert.equal(a, b);
});

test("Safe AST method evaluator handles math & rejects code injection fail-closed", () => {
  assert.equal(evaluateMethodRun("sqrt(x * x + y * y)", 3, 4), 5);
  assert.equal(evaluateMethodRun("2 ^ 3 + max(x, y)", 2, 10), 18);
  assert.throws(() => evaluateMethodRun("process.exit(1)", 1, 1), /FORBIDDEN_TOKEN|FORBIDDEN_FUNCTION|UNKNOWN_IDENTIFIER/);
  assert.throws(() => evaluateMethodRun("x / 0", 5, 0), /DIVIDE_BY_ZERO/);
});

test("ECS-Rigidbody Chars/DWORDs stay strictly inside bounds for 300 ticks & DNA roundtrips losslessly", async () => {
  const sample = "ECS-DATA-BOX-2026";
  const packed = packCharsAndDwords(sample);
  assert.equal(packed.chars.length, sample.length);
  assert.equal(packed.dwords.length, Math.ceil(sample.length / 4));

  for (const mode of ["chars", "dwords"]) {
    const arena = new EcsRigidbodyArena({ mode, text: sample, width: 540, height: 190 });
    for (let i = 0; i < 300; i++) arena.step(1 / 60);
    const stats = arena.stats();
    assert.equal(stats.outOfBoundsCount, 0);
    assert.ok(stats.wallBounces > 0);
  }

  const dna = encodeBytesToDna2Bit(sample);
  assert.equal(new TextDecoder().decode(decodeDna2BitToBytes(dna)), sample);
  const stats = analyzeDna(dna);
  assert.ok(stats.shannonEntropyBits > 0 && stats.shannonEntropyBits <= 2.0);

  const f1 = await generateSyntheticCameraFrame(64, 48, 1);
  const f1Repeat = await generateSyntheticCameraFrame(64, 48, 1);
  const f2 = await generateSyntheticCameraFrame(64, 48, 2);
  assert.equal(f1.sha256Hex, f1Repeat.sha256Hex);
  assert.notEqual(f1.sha256Hex, f2.sha256Hex);
});

test("3-Layer RFC 6962 Merkle Tree + Ed25519 detects tampering on every individual leaf", async () => {
  const leaves = {
    day: "Thu",
    month: "12",
    year: "2026",
    terminal: ":> SHA OK",
    dna: "ACGTACGTACGTACGT",
    code: "main()",
    time: "12:48:00",
    media: "deadbeef",
  };
  const tree = await buildEcsMerkleTree(leaves);
  assert.equal(tree.layer1.length, 8);
  assert.equal(tree.layer2.length, 4);
  assert.equal(tree.layer2Upper.length, 2);

  const bundle = await sealEcsMerkleBundle(leaves);
  const cleanVer = await verifyEcsMerkleBundle(bundle);
  assert.equal(cleanVer.ok, true);

  for (let i = 0; i < ECS_MERKLE_LEAF_KEYS.length; i++) {
    const key = ECS_MERKLE_LEAF_KEYS[i];
    const tampered = await verifyEcsMerkleBundle(bundle, { ...leaves, [key]: leaves[key] + "-MUTATED" });
    assert.equal(tampered.ok, false);
    assert.equal(tampered.rootBroken, true);
    assert.deepEqual(tampered.tamperedKeys, [key]);
    assert.deepEqual(tampered.brokenLayer1, [i]);
    assert.deepEqual(tampered.brokenLayer2, [Math.floor(i / 2)]);
    assert.deepEqual(tampered.brokenLayer2Upper, [Math.floor(i / 4)]);
  }
});

test("AES-256-GCM .bbox capsule & 9-State TruthLedger fail closed on bad passphrase or 1-byte tamper", async () => {
  assert.equal(MIN_PBKDF2_ITERATIONS, 210000);
  assert.equal(TRUTH_STATES.length, 9);

  const ledger = new TruthLedger();
  ledger.record("k1", "Root verified", "VERIFIED_BY_EXEC", "sha256");
  assert.throws(() => ledger.record("k2", "bad", "FAKE_STATE"), /INVALID_TRUTH_STATE/);

  const enc = await encryptBoxSnapshot({ ledger: ledger.toJSON(), val: 99 }, "studio-pass");
  const dec = await decryptBoxSnapshot(enc.bytes, "studio-pass");
  assert.equal(dec.ok, true);
  assert.equal(dec.payload.val, 99);

  const wrong = await decryptBoxSnapshot(enc.base64, "wrong-pass");
  assert.equal(wrong.ok, false);
  assert.equal(wrong.code, "AES_GCM_AUTH_FAILED");

  const mutated = new Uint8Array(enc.bytes);
  mutated[50] ^= 0x01;
  const tampered = await decryptBoxSnapshot(mutated, "studio-pass");
  assert.equal(tampered.ok, false);
  assert.equal(tampered.code, "CAPSULE_SHA256_MISMATCH");
});
