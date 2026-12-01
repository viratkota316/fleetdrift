# Post-quantum readiness assessment

Generated 2026-12-01T07:03:10Z by fleetdrift. Each endpoint received one ordinary TLS handshake offering the hybrid post-quantum group X25519MLKEM768; nothing else was sent.

## Summary

- **Quantum-safe key exchange: 3 of 4 endpoints.** These are protected against "harvest now, decrypt later": traffic recorded today cannot be decrypted later with a quantum computer.
- **Quantum-safe certificates: 0 of 4.** Expected: public certificate authorities do not issue ML-DSA certificates yet. Forging a certificate needs a quantum computer at the time of the attack, so this is a future migration item, not a current exposure.

## Endpoints

| Endpoint | TLS | Key exchange | Quantum-safe key exchange | Certificate key | Issuer |
|---|---|---|---|---|---|
| www.vbottechnologies.com | 1.3 | X25519MLKEM768 | ✅ yes | ECDSA 256 | Google Trust Services |
| polycloud.in | 1.3 | X25519MLKEM768 | ✅ yes | rsa 2048 | Let's Encrypt |
| cloudflare.com | 1.3 | X25519MLKEM768 | ✅ yes | ECDSA 256 | Google Trust Services |
| github.com | 1.3 | X25519 | ❌ no | ECDSA 256 | Sectigo Limited |

## What to do

1. **Endpoints you operate without quantum-safe key exchange:** enable X25519MLKEM768. It is a hybrid: X25519 stays in place, so security can only go up. Supported by OpenSSL 3.5+, BoringSSL, rustls with aws-lc-rs, Go 1.24+, current nginx, Caddy and the major CDNs.
2. **Endpoints on TLS 1.2:** move to TLS 1.3 first; post-quantum key exchange does not exist in TLS 1.2.
3. **Endpoints run by vendors:** ask for their post-quantum key-exchange date and track it; this report can be rerun to confirm.
4. **Certificates:** no action yet. Keep an inventory (the CBOM produced with `--cbom`) so the move to ML-DSA certificates is a planned change when CAs support it.

## Scope

This covers what each endpoint negotiates with a modern client. It does not test older clients, internal services not listed, data at rest, or the vendor's internal systems.
