# Address Verdict Engine

The X-ray machine for Bitcoin addresses. A customer hands you an address (their own); this engine answers the only question that matters: **which one was broken — the curve, or an implementation? — for THIS address.**

## Three-tier verdict
| Tier | Meaning |
|---|---|
| `CRACKED` | private key recovered: brainwallet passphrase hit, or ECDSA nonce reuse in public signatures |
| `SUSPICIOUS` | surface anomalies (biased-nonce pre-check recommended) |
| `NOT-CRACKABLE` | math wall (2^128 ECDLP) + observed surface empty (no signatures / healthy profile) |

## Components
- `live_target_forge.py` — customer picks a passphrase in front of you; the address is forged and the break chain recovers the key (and the passphrase) in seconds. `--honest` mints the 256-bit control group every attack fails against. The gap between the two is the product.
- `address-verdict.py` — five-step scan: type & pubkey exposure → tx history → per-signature nonce analysis (duplicate r, low-s profile) → brainwallet dictionary sweep → verdict report (markdown).

## Honesty clause (baked into every report)
- The engine **never attempts ECDLP** (~2^128). "NOT-CRACKABLE" = math wall plus observed surface, not a guarantee against future key misuse.
- Intended for **the customer's own addresses** or verifiably authorized engagements (insurance underwriting, due diligence, lawful recovery). It is a verdict instrument, not a lockpick service.

## Replay
```
python3 address-verdict.py --selftest
python3 address-verdict.py 16qVRutZ7rZuPx7NMtapvZorWYjyaME2Ue   # CRACKED (brainwallet 'password', 0.5 BTC swept)
python3 address-verdict.py 34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo   # NOT-CRACKABLE (Binance cold wallet)
```

*Correctover — agent action-layer evidence & verification.*
