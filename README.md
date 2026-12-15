<!-- status-badge:start -->
[![Status: Maintained](https://img.shields.io/badge/status-Maintained-blue)](#current-status-dec-14-2026)
<!-- status-badge:end -->

# ECS-DATA Security System Studio (`v1.0.0`)

[![CI](https://github.com/eyeoverthink/ecs-data-security-studio/actions/workflows/ci.yml/badge.svg)](https://github.com/eyeoverthink/ecs-data-security-studio/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Interactive **100% offline** studio implementing a unified **ECS-DATA Security System** across code execution, rigidbody containment, bioinformatics encoding, camera provenance, 3-layer cryptographic binding, and authenticated state capsules:

<!-- status-2026-12-14:start -->
## Current status (Dec 14, 2026)

- **What it is:** An offline interactive studio for the ECS-DATA Security System (v1.0.0).
- **Live / maintained:** Live and maintained: https://eyeoverthink.github.io/ecs-data-security-studio/
- **Just merged:** #1, the Pages workflow now uploads in one job and deploys in a second (deploy verified green).
- **Open PRs pending:** None.
<!-- status-2026-12-14:end -->

- **Live Studio:** https://eyeoverthink.github.io/ecs-data-security-studio/
- **Companion SDK (`v2.0.0`):** [`eyeoverthink/boundary-box-sdk`](https://github.com/eyeoverthink/boundary-box-sdk)
- **Repository:** https://github.com/eyeoverthink/ecs-data-security-studio (`v1.0.0`, Apache-2.0)

---

## Live Architecture

1. **Top Camera Bar:** Real-time browser webcam (`navigator.mediaDevices.getUserMedia`) OR deterministic 100% offline synthetic video/image frame generator hashed live via WebCrypto `SHA-256`.
2. **Code + Methods + Terminal (Left Column):**
   - Editable `CODE` source panel (`public static void main(...)`).
   - Safe recursive-descent AST `methods: run(x, y)` evaluator (`NO eval` / `NO Function`).
   - Live `Terminal` outputting `:> SHA-256` digests and `ED-FX` WebCrypto **Ed25519** signatures.
3. **ECS-Rigidbody + DNA + Video/Image (Right Column):**
   - Deterministic 60Hz 2D rigidbody containment arena toggling between boxed `CHARS` (`[A][B][C]`) and packed `DWORDS` (`[A|B|C|D]`) with strict wall clamping (`outOfBoundsCount === 0`).
   - Lossless 2-bit `ATGC` DNA codec (`00=A, 01=C, 10=G, 11=T`) with exact Shannon entropy (`<= 2.0`), GC%, and Wallace/salt $T_m$.
   - Live User Video/Image canvas.
4. **3-Layer RFC 6962 Merkle Tree + Ed25519 Root (Bottom Diagram):**
   - Leaf strip `[ DAY | Month | Year | Terminal | DNA | Code | Time | Media ]`.
   - 1-click **Tamper Any Leaf** (`Code`, `Terminal`, `DNA`, `Media`, `Time`) visually invalidates the exact broken Layer 1 -> Layer 2 -> Layer 3 path in red, then restores cleanly on **Re-Seal Ed25519 Root**.
5. **Authenticated `.bbox` Capsule + 9-State TruthLedger:**
   - `PBKDF2-HMAC-SHA256` (`>= 210,000` iterations) + `gzip` + `AES-256-GCM` (`AAD = header`) + outer `SHA-256` + explicit 9-state `TruthLedger`.

## Quick Start

```bash
npm test
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
