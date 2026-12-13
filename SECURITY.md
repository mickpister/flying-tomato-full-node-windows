# Security Policy — Flying Tomato Network (`v0.01`)

## Supported Version

| Version | Status |
| :--- | :--- |
| `0.01` (`main`) | Active & Supported |

## Security Scope

Flying Tomato `v0.01` is designed as a zero-IP, fail-closed, post-quantum peer-to-peer network. Security reports are especially welcomed in the following areas:

- **Zero-IP & Clearnet Leak Prevention:** Any clearnet DNS, WebRTC/ICE, HTTP, APT, or socket fallback that bypasses I2P garlic routing or the fail-closed Exit VPN kill-switch.
- **Cryptography & Post-Quantum Primitives:** Issues in `Ed25519`, `X25519`, `ML-KEM-768` (FIPS 203), `X25519MLKEM768` TLS 1.3 (`0x11EC`), `SLH-DSA-SHA2-128f` (FIPS 205), `AES-256-GCM`, `scrypt` DINS blinding, `zkroll` Schnorr proofs, or `HKDF-SHA256` key derivation.
- **Genesis Merkle-DAG & FCFS Consensus:** Backdating attacks, peer-observation timestamp floor bypasses, or `.tomato` handle/domain squatting.
- **Loopback GUI / Browser IPC Isolation:** Any bypass of `127.0.0.1` loopback binding, per-launch session tokens, strict CSP, or `X25519 + AES-256-GCM` IPC anti-replay sequence counters.
- **Encrypted Container & Wallet Isolation:** Two-level LUKS2 container key isolation, seed-phrase exposure, or secret leakage across the DINS-to-IP bridge.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for undisclosed security vulnerabilities.

1. Use GitHub's **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability") on the affected repository.
2. Include a clear reproduction path, affected component/file, and impact assessment.
3. Good-faith non-commercial cryptographic auditing and academic research are permanently protected under Condition 4 of the [LICENSE](./LICENSE).
