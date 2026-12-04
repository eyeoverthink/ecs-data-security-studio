/**
 * studio-engine.js
 * Standalone Zero-Dependency Engine for ECS-DATA Security System Studio:
 * - Safe AST math evaluator for Methods: run(x, y) (no eval / Function)
 * - Char [A][B][C] and DWORD [A|B|C|D] packers + deterministic 60Hz EcsRigidbodyArena
 * - Lossless 2-bit ATGC DNA codec & Shannon entropy / GC% / Tm analyzer
 * - Deterministic offline synthetic Camera/Video/Image frame generator + SHA-256
 * - 3-Layer RFC 6962 Merkle Tree ([DAY|Month|Year|Terminal|DNA|Code|Time|Media]) + Ed25519
 * - Authenticated AES-256-GCM .bbox capsules (PBKDF2 >= 210k + gzip + SHA-256) + 9-State TruthLedger
 *
 * SPDX-License-Identifier: Apache-2.0
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const STUDIO_VERSION = "1.0.0";

export const ECS_MERKLE_LEAF_KEYS = Object.freeze([
  "day",
  "month",
  "year",
  "terminal",
  "dna",
  "code",
  "time",
  "media",
]);

export const MIN_PBKDF2_ITERATIONS = 210000;
export const CAPSULE_MAGIC = "BBOX";
export const CAPSULE_VERSION = 1;
const HEADER_BYTES = 38;

export const TRUTH_STATES = Object.freeze([
  "VERIFIED_BY_SOURCE",
  "VERIFIED_BY_EXEC",
  "VERIFIED_BY_TEST",
  "OBSERVED",
  "INFERRED",
  "CLAIMED",
  "NOT_YET_VERIFIED",
  "CONTRADICTED",
  "UNKNOWN",
]);

const TRUTH_STATE_SET = new Set(TRUTH_STATES);
const DNA_ALPHABET = ["A", "C", "G", "T"];
const DNA_LOOKUP = Object.freeze({ A: 0, C: 1, G: 2, T: 3 });

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === "string") return textEncoder.encode(input);
  throw new TypeError("Expected string or Uint8Array");
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(b64, "base64"));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function sha256Hex(input) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", toBytes(input));
  return bytesToHex(new Uint8Array(digest));
}

async function sha256Bytes(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

function fnv1a32(bytes) {
  let h = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

export function createMulberry32(seed = 0x6d2b79f5) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Pure recursive-descent arithmetic evaluator for Methods: run(x, y).
 * Rejects arbitrary JS code / unsupported symbols fail-closed (no eval).
 */
export function evaluateMethodRun(expr, x = 0, y = 0) {
  if (typeof expr !== "string" || !expr.trim()) {
    throw new Error("EMPTY_METHOD_EXPR");
  }
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (/[0-9.]/.test(ch)) {
      let numStr = "";
      let dots = 0;
      while (i < expr.length && /[0-9.]/.test(expr[i])) {
        if (expr[i] === ".") dots += 1;
        if (dots > 1) throw new Error("MALFORMED_NUMBER");
        numStr += expr[i++];
      }
      tokens.push({ type: "num", value: Number(numStr) });
      continue;
    }
    if (/[a-zA-Z_]/.test(ch)) {
      let ident = "";
      while (i < expr.length && /[a-zA-Z0-9_]/.test(expr[i])) ident += expr[i++];
      tokens.push({ type: "ident", value: ident });
      continue;
    }
    if ("+-*/^(),".includes(ch)) {
      tokens.push({ type: ch, value: ch });
      i += 1;
      continue;
    }
    throw new Error(`FORBIDDEN_TOKEN: '${ch}'`);
  }

  let pos = 0;
  const peek = () => tokens[pos] || null;
  const consume = (type) => {
    const tok = peek();
    if (!tok || (type && tok.type !== type)) {
      throw new Error(`PARSE_ERROR: expected ${type || "token"}, got ${tok ? tok.type : "EOF"}`);
    }
    pos += 1;
    return tok;
  };

  function parseExpr() {
    let left = parseTerm();
    while (peek() && (peek().type === "+" || peek().type === "-")) {
      const op = consume().type;
      const right = parseTerm();
      left = op === "+" ? left + right : left - right;
    }
    return left;
  }

  function parseTerm() {
    let left = parsePower();
    while (peek() && (peek().type === "*" || peek().type === "/")) {
      const op = consume().type;
      const right = parsePower();
      if (op === "/") {
        if (right === 0) throw new Error("DIVIDE_BY_ZERO");
        left = left / right;
      } else {
        left = left * right;
      }
    }
    return left;
  }

  function parsePower() {
    const base = parseUnary();
    if (peek() && peek().type === "^") {
      consume("^");
      const exp = parsePower();
      return Math.pow(base, exp);
    }
    return base;
  }

  function parseUnary() {
    if (peek() && peek().type === "-") {
      consume("-");
      return -parseUnary();
    }
    if (peek() && peek().type === "+") {
      consume("+");
      return parseUnary();
    }
    return parsePrimary();
  }

  function parsePrimary() {
    const tok = peek();
    if (!tok) throw new Error("UNEXPECTED_EOF");
    if (tok.type === "num") {
      consume("num");
      return tok.value;
    }
    if (tok.type === "(") {
      consume("(");
      const val = parseExpr();
      consume(")");
      return val;
    }
    if (tok.type === "ident") {
      const name = consume("ident").value;
      if (peek() && peek().type === "(") {
        consume("(");
        const args = [parseExpr()];
        while (peek() && peek().type === ",") {
          consume(",");
          args.push(parseExpr());
        }
        consume(")");
        switch (name) {
          case "sqrt":
            if (args.length !== 1 || args[0] < 0) throw new Error("SQRT_DOMAIN_ERROR");
            return Math.sqrt(args[0]);
          case "abs":
            if (args.length !== 1) throw new Error("ARITY_ERROR");
            return Math.abs(args[0]);
          case "sin":
            if (args.length !== 1) throw new Error("ARITY_ERROR");
            return Math.sin(args[0]);
          case "cos":
            if (args.length !== 1) throw new Error("ARITY_ERROR");
            return Math.cos(args[0]);
          case "min":
            if (args.length < 1) throw new Error("ARITY_ERROR");
            return Math.min(...args);
          case "max":
            if (args.length < 1) throw new Error("ARITY_ERROR");
            return Math.max(...args);
          default:
            throw new Error(`FORBIDDEN_FUNCTION: '${name}'`);
        }
      }
      if (name === "x") return Number(x);
      if (name === "y") return Number(y);
      if (name === "pi" || name === "PI") return Math.PI;
      throw new Error(`UNKNOWN_IDENTIFIER: '${name}'`);
    }
    throw new Error(`UNEXPECTED_TOKEN: '${tok.type}'`);
  }

  const value = parseExpr();
  if (pos !== tokens.length) {
    throw new Error(`TRAILING_TOKEN: '${tokens[pos].value}'`);
  }
  if (!Number.isFinite(value)) throw new Error("NON_FINITE_RESULT");
  return value;
}

/**
 * Packs text into boxed Chars ([A][B][C]) and big-endian 32-bit DWORDs ([A|B|C|D]).
 */
export function packCharsAndDwords(input) {
  const bytes = toBytes(input);
  const decoded = textDecoder.decode(bytes);
  const chars = [];
  let charIdx = 0;
  for (const ch of decoded) {
    const cp = ch.codePointAt(0);
    const chBytes = textEncoder.encode(ch);
    chars.push({
      index: charIdx++,
      char: ch,
      label: cp >= 0x20 && cp <= 0x7e ? ch : `U+${cp.toString(16).toUpperCase()}`,
      codePoint: cp,
      byteHex: bytesToHex(chBytes).toUpperCase(),
    });
  }

  const dwords = [];
  for (let i = 0; i < bytes.length; i += 4) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    const b3 = bytes[i + 3] ?? 0;
    const value = ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
    const slice = [b0, b1, b2, b3].slice(0, Math.min(4, bytes.length - i));
    const printable = slice.map((b) => (b >= 0x21 && b <= 0x7e ? String.fromCharCode(b) : ".")).join("|");
    dwords.push({
      index: dwords.length,
      value,
      hex: `0x${value.toString(16).toUpperCase().padStart(8, "0")}`,
      bytes: slice,
      label: `[${printable}]`,
    });
  }

  return { byteLength: bytes.length, chars, dwords };
}

export class EcsRigidbodyArena {
  constructor({ width = 460, height = 200, mode = "chars", text = "ECS-DATA-BOX", maxEntities = 32 } = {}) {
    this.width = width;
    this.height = height;
    this.mode = mode === "dwords" ? "dwords" : "chars";
    this.ticks = 0;
    this.wallBounces = 0;
    this.pairCollisions = 0;
    this.outOfBoundsCount = 0;
    this.entities = [];
    this.reset(text, this.mode, maxEntities);
  }

  reset(text = "ECS-DATA-BOX", mode = this.mode, maxEntities = 32) {
    this.mode = mode === "dwords" ? "dwords" : "chars";
    const packed = packCharsAndDwords(text);
    const items = this.mode === "dwords" ? packed.dwords : packed.chars;
    const count = Math.max(1, Math.min(maxEntities, items.length));
    const seed = fnv1a32(toBytes(text)) ^ (this.mode === "dwords" ? 0xa5a55a5a : 0x5a5aa5a5);
    const rng = createMulberry32(seed);

    this.ticks = 0;
    this.wallBounces = 0;
    this.pairCollisions = 0;
    this.outOfBoundsCount = 0;
    this.entities = [];

    for (let i = 0; i < count; i++) {
      const item = items[i] || { label: "[]", hex: "0x00" };
      const r = this.mode === "dwords" ? 21 : 14;
      const mass = this.mode === "dwords" ? 4.0 : 1.0;
      const x = r + 8 + rng() * Math.max(10, this.width - 2 * r - 16);
      const y = r + 8 + rng() * Math.max(10, this.height - 2 * r - 16);
      const angle = rng() * Math.PI * 2;
      const speed = (this.mode === "dwords" ? 55 : 88) + rng() * 64;
      this.entities.push({
        id: i,
        label: String(item.label).slice(0, 9),
        hex: item.hex || item.byteHex || "00",
        r,
        mass,
        x,
        y,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
      });
    }
    return this;
  }

  step(dt = 1 / 60) {
    this.ticks += 1;
    const n = this.entities.length;

    for (let i = 0; i < n; i++) {
      const e = this.entities[i];
      e.x += e.vx * dt;
      e.y += e.vy * dt;
      if (e.x - e.r < 0) {
        e.x = e.r;
        e.vx = Math.abs(e.vx);
        this.wallBounces += 1;
      } else if (e.x + e.r > this.width) {
        e.x = this.width - e.r;
        e.vx = -Math.abs(e.vx);
        this.wallBounces += 1;
      }
      if (e.y - e.r < 0) {
        e.y = e.r;
        e.vy = Math.abs(e.vy);
        this.wallBounces += 1;
      } else if (e.y + e.r > this.height) {
        e.y = this.height - e.r;
        e.vy = -Math.abs(e.vy);
        this.wallBounces += 1;
      }
    }

    for (let i = 0; i < n; i++) {
      const a = this.entities[i];
      for (let j = i + 1; j < n; j++) {
        const b = this.entities[j];
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const distSq = dx * dx + dy * dy;
        const minDist = a.r + b.r;
        if (distSq < minDist * minDist) {
          const dist = Math.sqrt(distSq) || 0.001;
          const nx = dx / dist;
          const ny = dy / dist;
          const overlap = (minDist - dist) * 0.5;
          a.x = Math.min(Math.max(a.x - nx * overlap, a.r), this.width - a.r);
          a.y = Math.min(Math.max(a.y - ny * overlap, a.r), this.height - a.r);
          b.x = Math.min(Math.max(b.x + nx * overlap, b.r), this.width - b.r);
          b.y = Math.min(Math.max(b.y + ny * overlap, b.r), this.height - b.r);

          const rvx = b.vx - a.vx;
          const rvy = b.vy - a.vy;
          const velAlongNormal = rvx * nx + rvy * ny;
          if (velAlongNormal < 0) {
            const jImpulse = (-(1 + 0.98) * velAlongNormal) / (1 / a.mass + 1 / b.mass);
            a.vx -= (jImpulse * nx) / a.mass;
            a.vy -= (jImpulse * ny) / a.mass;
            b.vx += (jImpulse * nx) / b.mass;
            b.vy += (jImpulse * ny) / b.mass;
            this.pairCollisions += 1;
          }
        }
      }
    }

    for (let i = 0; i < n; i++) {
      const e = this.entities[i];
      if (e.x < e.r - 1e-6 || e.x > this.width - e.r + 1e-6 || e.y < e.r - 1e-6 || e.y > this.height - e.r + 1e-6) {
        this.outOfBoundsCount += 1;
      }
    }
    return this.stats();
  }

  stats() {
    return {
      mode: this.mode,
      entityCount: this.entities.length,
      ticks: this.ticks,
      wallBounces: this.wallBounces,
      pairCollisions: this.pairCollisions,
      outOfBoundsCount: this.outOfBoundsCount,
    };
  }
}

export function encodeBytesToDna2Bit(input) {
  const bytes = toBytes(input);
  const chars = new Array(bytes.length * 4);
  let pos = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    chars[pos++] = DNA_ALPHABET[(b >>> 6) & 0x03];
    chars[pos++] = DNA_ALPHABET[(b >>> 4) & 0x03];
    chars[pos++] = DNA_ALPHABET[(b >>> 2) & 0x03];
    chars[pos++] = DNA_ALPHABET[b & 0x03];
  }
  return chars.join("");
}

export function decodeDna2BitToBytes(seq) {
  const clean = String(seq).trim().toUpperCase();
  if (clean.length % 4 !== 0) throw new Error("DNA length must be divisible by 4");
  const out = new Uint8Array(clean.length / 4);
  for (let i = 0; i < out.length; i++) {
    let b = 0;
    for (let k = 0; k < 4; k++) {
      const v = DNA_LOOKUP[clean[i * 4 + k]];
      if (v === undefined) throw new Error(`Invalid DNA base '${clean[i * 4 + k]}'`);
      b = (b << 2) | v;
    }
    out[i] = b;
  }
  return out;
}

export function analyzeDna(seq) {
  const clean = String(seq).trim().toUpperCase();
  const counts = { A: 0, C: 0, G: 0, T: 0 };
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (counts[ch] === undefined) throw new Error(`Invalid DNA base '${ch}'`);
    counts[ch] += 1;
  }
  const n = clean.length;
  let shannon = 0;
  if (n > 0) {
    for (const k of DNA_ALPHABET) {
      if (counts[k] > 0) {
        const p = counts[k] / n;
        shannon -= p * Math.log2(p);
      }
    }
  }
  const gcPercent = n === 0 ? 0 : ((counts.G + counts.C) / n) * 100;
  const tmWallaceC = n === 0
    ? 0
    : n < 14
      ? 2 * (counts.A + counts.T) + 4 * (counts.G + counts.C)
      : 64.9 + (41 * (counts.G + counts.C - 16.4)) / n;
  return {
    length: n,
    counts,
    gcPercent: Number(gcPercent.toFixed(2)),
    shannonEntropyBits: Number(shannon.toFixed(4)),
    tmWallaceC: Number(tmWallaceC.toFixed(2)),
  };
}

/**
 * Deterministic 100% offline synthetic video/image frame generator with user silhouette + scanlines.
 */
export async function generateSyntheticCameraFrame(width = 128, height = 96, frameIndex = 0) {
  const rgba = new Uint8ClampedArray(width * height * 4);
  const cx = width * 0.5 + Math.sin(frameIndex * 0.08) * 3;
  const headY = height * 0.36;
  const headR = height * 0.17;
  const torsoY = height * 0.78;
  const torsoRx = width * 0.24;
  const torsoRy = height * 0.26;
  const scanRow = frameIndex % height;

  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const idx = (y * width + x) * 4;
      const inHead = (x - cx) ** 2 + (y - headY) ** 2 <= headR ** 2;
      const inTorso = ((x - cx) / torsoRx) ** 2 + ((y - torsoY) / torsoRy) ** 2 <= 1;
      const onGrid = x % 16 === 0 || y % 16 === 0;
      const onScan = y === scanRow;

      let r = 8;
      let g = 18;
      let b = 34;
      if (onGrid) {
        r = 16; g = 32; b = 56;
      }
      if (inHead || inTorso) {
        r = 42; g = 138; b = 196;
      }
      if (onScan) {
        r = 34; g = 211; b = 166;
      }
      rgba[idx] = r;
      rgba[idx + 1] = g;
      rgba[idx + 2] = b;
      rgba[idx + 3] = 255;
    }
  }
  const shaHex = await sha256Hex(new Uint8Array(rgba.buffer));
  return { width, height, frameIndex, rgba, sha256Hex: shaHex };
}

export function normalizeEcsMerkleLeaves(leavesInput = {}) {
  const out = {};
  for (const key of ECS_MERKLE_LEAF_KEYS) {
    out[key] = leavesInput[key] === undefined || leavesInput[key] === null ? "" : String(leavesInput[key]);
  }
  return out;
}

async function hashLeaf(key, value) {
  return sha256Bytes(concatBytes(new Uint8Array([0x00]), textEncoder.encode(key), new Uint8Array([0x1f]), textEncoder.encode(value)));
}

async function hashInternal(left32, right32) {
  return sha256Bytes(concatBytes(new Uint8Array([0x01]), left32, right32));
}

export async function buildEcsMerkleTree(leavesInput) {
  const normalizedLeaves = normalizeEcsMerkleLeaves(leavesInput);
  const layer1Bytes = await Promise.all(
    ECS_MERKLE_LEAF_KEYS.map((key) => hashLeaf(key, normalizedLeaves[key])),
  );
  const layer2Bytes = await Promise.all([
    hashInternal(layer1Bytes[0], layer1Bytes[1]),
    hashInternal(layer1Bytes[2], layer1Bytes[3]),
    hashInternal(layer1Bytes[4], layer1Bytes[5]),
    hashInternal(layer1Bytes[6], layer1Bytes[7]),
  ]);
  const layer2UpperBytes = await Promise.all([
    hashInternal(layer2Bytes[0], layer2Bytes[1]),
    hashInternal(layer2Bytes[2], layer2Bytes[3]),
  ]);
  const rootBytes = await hashInternal(layer2UpperBytes[0], layer2UpperBytes[1]);
  return {
    leafKeys: [...ECS_MERKLE_LEAF_KEYS],
    normalizedLeaves,
    layer1: layer1Bytes.map(bytesToHex),
    layer2: layer2Bytes.map(bytesToHex),
    layer2Upper: layer2UpperBytes.map(bytesToHex),
    layer3Root: bytesToHex(rootBytes),
  };
}

export async function sealEcsMerkleBundle(leavesInput, options = {}) {
  const sealedAt = options.sealedAt || new Date().toISOString();
  const keyPair =
    options.keyPair ||
    (await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]));
  const tree = await buildEcsMerkleTree(leavesInput);
  const signingPayload = textEncoder.encode(`ECS_STUDIO_MERKLE_V1\n${tree.layer3Root}\n${sealedAt}`);
  const sigBytes = new Uint8Array(
    await globalThis.crypto.subtle.sign("Ed25519", keyPair.privateKey, signingPayload),
  );
  const spkiBytes = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey));
  return {
    version: "ecs-studio-merkle/1",
    sealedAt,
    leavesInput: tree.normalizedLeaves,
    tree,
    rootHex: tree.layer3Root,
    signatureB64: bytesToBase64(sigBytes),
    publicKeySpkiB64: bytesToBase64(spkiBytes),
    edFxTag: `ED-FX:${bytesToHex(sigBytes.slice(0, 8)).toUpperCase()}`,
  };
}

export async function verifyEcsMerkleBundle(bundle, candidateLeavesInput) {
  if (!bundle || bundle.version !== "ecs-studio-merkle/1" || !bundle.tree) {
    return { ok: false, signatureValid: false, rootMatch: false, brokenLayer1: [], brokenLayer2: [], brokenLayer2Upper: [], rootBroken: true, tamperedKeys: [] };
  }
  let signatureValid = false;
  try {
    const pubKey = await globalThis.crypto.subtle.importKey(
      "spki",
      base64ToBytes(bundle.publicKeySpkiB64),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const signingPayload = textEncoder.encode(`ECS_STUDIO_MERKLE_V1\n${bundle.rootHex}\n${bundle.sealedAt}`);
    signatureValid = await globalThis.crypto.subtle.verify("Ed25519", pubKey, base64ToBytes(bundle.signatureB64), signingPayload);
  } catch {
    signatureValid = false;
  }

  const leavesToVerify = candidateLeavesInput ?? bundle.leavesInput;
  const recomputedTree = await buildEcsMerkleTree(leavesToVerify);
  const brokenLayer1 = [];
  const tamperedKeys = [];
  for (let i = 0; i < ECS_MERKLE_LEAF_KEYS.length; i++) {
    if (recomputedTree.layer1[i] !== bundle.tree.layer1[i]) {
      brokenLayer1.push(i);
      tamperedKeys.push(ECS_MERKLE_LEAF_KEYS[i]);
    }
  }
  const brokenLayer2 = [];
  for (let i = 0; i < 4; i++) {
    if (recomputedTree.layer2[i] !== bundle.tree.layer2[i]) brokenLayer2.push(i);
  }
  const brokenLayer2Upper = [];
  for (let i = 0; i < 2; i++) {
    if (recomputedTree.layer2Upper[i] !== bundle.tree.layer2Upper[i]) brokenLayer2Upper.push(i);
  }
  const rootMatch = recomputedTree.layer3Root === bundle.rootHex;
  const ok = signatureValid && rootMatch && brokenLayer1.length === 0 && brokenLayer2.length === 0 && brokenLayer2Upper.length === 0;
  return { ok, signatureValid, rootMatch, recomputedTree, brokenLayer1, brokenLayer2, brokenLayer2Upper, rootBroken: !ok, tamperedKeys };
}

async function gzipCompressIfAvailable(rawBytes) {
  if (typeof globalThis.CompressionStream !== "function") return { data: rawBytes, gzipped: false };
  const stream = new globalThis.CompressionStream("gzip");
  const w = stream.writable.getWriter();
  w.write(rawBytes);
  w.close();
  return { data: new Uint8Array(await new Response(stream.readable).arrayBuffer()), gzipped: true };
}

async function gzipDecompress(bytes) {
  const stream = new globalThis.DecompressionStream("gzip");
  const w = stream.writable.getWriter();
  w.write(bytes);
  w.close();
  return new Uint8Array(await new Response(stream.readable).arrayBuffer());
}

async function deriveAesKey(passphrase, salt, iterations) {
  const baseKey = await globalThis.crypto.subtle.importKey("raw", textEncoder.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return globalThis.crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptBoxSnapshot(payloadObj, passphrase, options = {}) {
  if (typeof passphrase !== "string" || !passphrase) throw new Error("EMPTY_PASSPHRASE");
  const iterations = options.iterations ?? MIN_PBKDF2_ITERATIONS;
  if (!Number.isInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS) throw new Error("WEAK_PBKDF2_ITERATIONS");

  const rawJson = textEncoder.encode(JSON.stringify(payloadObj));
  const { data: plainForCipher, gzipped } = await gzipCompressIfAvailable(rawJson);
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));

  const header = new Uint8Array(HEADER_BYTES);
  header[0] = 0x42; header[1] = 0x42; header[2] = 0x4f; header[3] = 0x58; // 'BBOX'
  header[4] = CAPSULE_VERSION;
  header[5] = gzipped ? 0x01 : 0x00;
  new DataView(header.buffer).setUint32(6, iterations, false);
  header.set(salt, 10);
  header.set(iv, 26);

  const key = await deriveAesKey(passphrase, salt, iterations);
  const cipher = new Uint8Array(
    await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: header }, key, plainForCipher),
  );
  const bodyLen = HEADER_BYTES + 4 + cipher.length;
  const out = new Uint8Array(bodyLen + 32);
  out.set(header, 0);
  new DataView(out.buffer).setUint32(HEADER_BYTES, cipher.length, false);
  out.set(cipher, HEADER_BYTES + 4);
  const footer = await sha256Bytes(out.subarray(0, bodyLen));
  out.set(footer, bodyLen);

  return {
    bytes: out,
    base64: bytesToBase64(out),
    sha256Hex: bytesToHex(footer),
    iterations,
    gzipped,
    plaintextBytes: rawJson.length,
    totalBytes: out.length,
  };
}

export async function decryptBoxSnapshot(bytesOrBase64, passphrase) {
  if (typeof passphrase !== "string" || !passphrase) return { ok: false, code: "EMPTY_PASSPHRASE", error: "Empty passphrase" };
  let bytes;
  try {
    bytes = bytesOrBase64 instanceof Uint8Array ? bytesOrBase64 : base64ToBytes(String(bytesOrBase64).trim());
  } catch (err) {
    return { ok: false, code: "INVALID_ENCODING", error: err.message };
  }
  if (bytes.length < HEADER_BYTES + 4 + 16 + 32) return { ok: false, code: "CAPSULE_TRUNCATED", error: "Truncated capsule" };
  const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
  if (magic !== CAPSULE_MAGIC || bytes[4] !== CAPSULE_VERSION) return { ok: false, code: "INVALID_HEADER", error: "Bad magic or version" };

  const bodyLen = bytes.length - 32;
  const actualFooter = await sha256Bytes(bytes.subarray(0, bodyLen));
  if (!constantTimeEqual(bytes.subarray(bodyLen), actualFooter)) {
    return { ok: false, code: "CAPSULE_SHA256_MISMATCH", error: "Outer SHA-256 verification failed" };
  }

  const iterations = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(6, false);
  if (iterations < MIN_PBKDF2_ITERATIONS) return { ok: false, code: "WEAK_PBKDF2_ITERATIONS", error: "Iterations < 210000" };
  const gzipped = (bytes[5] & 0x01) !== 0;
  const header = bytes.subarray(0, HEADER_BYTES);
  const salt = bytes.subarray(10, 26);
  const iv = bytes.subarray(26, 38);
  const ctLen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(HEADER_BYTES, false);
  if (HEADER_BYTES + 4 + ctLen !== bodyLen) return { ok: false, code: "LENGTH_MISMATCH", error: "Ciphertext length mismatch" };

  try {
    const key = await deriveAesKey(passphrase, salt, iterations);
    let plain = new Uint8Array(
      await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: header }, key, bytes.subarray(HEADER_BYTES + 4, bodyLen)),
    );
    if (gzipped) plain = await gzipDecompress(plain);
    return {
      ok: true,
      payload: JSON.parse(textDecoder.decode(plain)),
      metadata: { iterations, gzipped, totalBytes: bytes.length, sha256Hex: bytesToHex(actualFooter) },
    };
  } catch {
    return { ok: false, code: "AES_GCM_AUTH_FAILED", error: "Wrong passphrase or modified ciphertext" };
  }
}

export class TruthLedger {
  constructor() {
    this.entries = new Map();
  }
  record(id, claim, state, evidence = "", at = new Date().toISOString()) {
    if (!TRUTH_STATE_SET.has(state)) throw new Error(`INVALID_TRUTH_STATE: ${state}`);
    const entry = { id, claim: String(claim), state, evidence: String(evidence), updatedAt: at, history: [{ state, evidence: String(evidence), at }] };
    this.entries.set(id, entry);
    return entry;
  }
  transition(id, nextState, evidence = "", at = new Date().toISOString()) {
    if (!TRUTH_STATE_SET.has(nextState)) throw new Error(`INVALID_TRUTH_STATE: ${nextState}`);
    const entry = this.entries.get(id);
    if (!entry) throw new Error(`UNKNOWN_ENTRY: ${id}`);
    entry.state = nextState;
    entry.evidence = String(evidence);
    entry.updatedAt = at;
    entry.history.push({ state: nextState, evidence: String(evidence), at });
    return entry;
  }
  get(id) {
    return this.entries.get(id) || null;
  }
  list() {
    return Array.from(this.entries.values());
  }
  summary() {
    const counts = {};
    for (const s of TRUTH_STATES) counts[s] = 0;
    for (const e of this.entries.values()) counts[e.state] += 1;
    return { total: this.entries.size, counts, entries: this.list() };
  }
  toJSON() {
    return { schema: "ecs-studio/truth-ledger/1", states: TRUTH_STATES, entries: this.list() };
  }
}
