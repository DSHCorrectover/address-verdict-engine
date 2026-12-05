#!/usr/bin/env python3
"""Address verdict engine — the X-ray machine.

Input: any Bitcoin mainnet address (customer's own, or a forged live target).
Output: three-tier verdict report (markdown) covering
  1. address type & pubkey-exposure status
  2. full tx history scan (spend/signature surface)
  3. per-signature nonce analysis (duplicate r, low-s outlier patterns)
  4. entropy profile (brainwallet dictionary sweep against the address itself)
  5. verdict: CRACKED / SUSPICIOUS / NOT-CRACKABLE with reasons

Boundaries (baked in): the engine is for the customer's OWN addresses or
verifiably authorized engagements. It never attempts ECDLP — that is not a
service anyone can sell, and we say so on the report itself.

Replay: python3 address-verdict.py <address> [--out report.md]
Offline self-test: python3 address-verdict.py --selftest
"""
import hashlib, json, sys, os, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ripemd import ripemd160 as _rmd
from live_target_forge import P, N, inv, mul, b58, forge_from_passphrase

API = 'https://blockstream.info/api'

def get_json(path):
    req = urllib.request.Request(API + path, headers={'User-Agent': 'correctover-verdict/1.0'})
    return json.load(urllib.request.urlopen(req, timeout=30))

def addr_type(addr: str) -> str:
    if addr.startswith('1'): return 'P2PKH (pubkey visible in redeem data on spend)'
    if addr.startswith('3'): return 'P2SH (pubkey inside redeem script; exposed on spend or script publish)'
    if addr.startswith('bc1q'): return 'SegWit v0 (P2WPKH/P2WSH; pubkey exposed on first spend)'
    if addr.startswith('bc1p'): return 'Taproot (P2TR; x-only pubkey IS the address — exposed by design)'
    return 'UNKNOWN'

def extract_rs_from_tx(t: dict):
    """Pull ECDSA (r,s) pairs from vin DER signatures of one tx JSON."""
    out = []
    for vin in t.get('vin', []):
        for src in ([vin.get('witness') or []] if vin.get('witness') else []) + [vin.get('scriptsig', '')]:
            blob = ' '.join(src) if isinstance(src, list) else (src or '')
            i = 0
            while True:
                i = blob.find('30', i)
                if i < 0 or i + 8 > len(blob): break
                try:
                    ln = int(blob[i + 2:i + 4], 16)
                    hexblob = blob[i:i + 2 + 2 * ln]
                    if len(hexblob) == 2 + 2 * ln and '02' in hexblob:
                        parts = hexblob[2:].split('0220', 1)
                        if len(parts) == 2 and '02' in parts[1]:
                            r = int(parts[1][:64], 16)
                            s_part = parts[1].split('02', 2)
                            if len(s_part) >= 3 and s_part[2][:2] in ('20', '21'):
                                s = int(s_part[2][2:2 + 2 * int(s_part[2][:2], 16)], 16)
                                if 0 < r < N and 0 < s < N: out.append((r, s, t['txid']))
                except Exception:
                    pass
                i += 2
    return out

def brainwallet_sweep(addr, words):
    for w in words:
        _, a = forge_from_passphrase(w)
        if a == addr: return w
    return None

def verdict(addr: str, sweep_words=('bitcoin','password','123456','satoshi','satoshi nakamoto','correctover','letmein','qwerty','1234567890','hello')):
    st = get_json(f'/address/{addr}')
    cs = st['chain_stats']
    txs = get_json(f'/address/{addr}/txs')[:25]
    all_rs, dup_r = [], []
    spent_sigs = 0
    for t in txs:
        if any(vout.get('spent', False) or cs['spent_txo_sum'] for vout in t.get('vout', [])) and t['vin']:
            pairs = extract_rs_from_tx(t)
            spent_sigs += len(pairs)
            all_rs.extend(pairs)
    rs_map = {}
    for r, s, txid in all_rs:
        rs_map.setdefault(r, []).append((s, txid))
    for r, lst in rs_map.items():
        if len(lst) > 1: dup_r.append((hex(r), lst))
    low_s = sum(1 for r, s, _ in all_rs if s <= N // 2)
    hit = brainwallet_sweep(addr, sweep_words)
    received, swept = cs['funded_txo_sum'] / 1e8, cs['spent_txo_sum'] / 1e8
    # ---- verdict logic ----
    findings, tier = [], []
    if hit:
        tier.append('CRACKED')
        findings.append(f'entropy failure: address recovered from passphrase {hit!r} (brainwallet)')
    if dup_r:
        tier.append('CRACKED')
        findings.append(f'ECDSA nonce reuse: {len(dup_r)} duplicated r-value(s) -> private key recoverable from public signatures')
    if not tier:
        if spent_sigs == 0 and cs['tx_count'] > 0:
            tier.append('NOT-CRACKABLE')
            findings.append(f'{cs["tx_count"]} txs, {received:.8f} BTC received, zero spends -> zero signatures exist; nonce attack surface is empty')
        elif all_rs:
            tier.append('NOT-CRACKABLE')
            findings.append(f'{len(all_rs)} public signatures analyzed: no duplicate r, {low_s}/{len(all_rs)} low-s (healthy RFC6979-style profile); ECDLP remains 2^128')
        else:
            tier.append('NOT-CRACKABLE')
            findings.append('no signatures extractable from recent txs (or P2TR/P2WSH mixed); no entropy shortcut found in dictionary sweep')
    if len(tier) == 1 and tier[0] == 'NOT-CRACKABLE' and low_s and all_rs and low_s / len(all_rs) < 0.4:
        tier[0] = 'SUSPICIOUS'
        findings.append('unusual low-s ratio — biased-nonce pre-check recommended (lattice tier)')
    return {
        'address': addr, 'type': addr_type(addr),
        'txs': cs['tx_count'], 'received_btc': received, 'swept_btc': swept,
        'signatures_analyzed': len(all_rs), 'duplicate_r': len(dup_r),
        'low_s_ratio': (low_s / len(all_rs)) if all_rs else None,
        'brainwallet_hit': hit, 'tier': tier[0], 'findings': findings,
    }

def render(v):
    lines = [
        '# Address Verdict Report (checkup tier)',
        '', f'**Address**: `{v["address"]}`', f'**Type**: {v["type"]}',
        f'**History**: {v["txs"]} txs | received {v["received_btc"]:.8f} BTC | swept {v["swept_btc"]:.8f} BTC',
        f'**Signatures analyzed**: {v["signatures_analyzed"]} | duplicate r: {v["duplicate_r"]} | low-s ratio: {v["low_s_ratio"] if v["low_s_ratio"] is not None else "n/a"}',
        f'**Brainwallet sweep**: {v["brainwallet_hit"] or "no hit"}',
        '', f'## Verdict: **{v["tier"]}**', '',
    ] + [f'- {f}' for f in v['findings']] + ['',
        '## Scope & honesty clause',
        '- This engine never attempts ECDLP (~2^128). "NOT-CRACKABLE" reflects the math wall plus the observed surface, not a guarantee against future key misuse.',
        '- Intended for the customer\'s own addresses or verifiably authorized engagements (insurance underwriting, due diligence, lawful recovery).',
        '- Methodology and replay scripts: github.com/DSHCorrectover/btc-coldwallet-pubkey-verification · github.com/DSHCorrectover/ecdsa-entropy-failure-demo',
        '', '*Correctover — agent action-layer evidence & verification*']
    return '\n'.join(lines)

if __name__ == '__main__':
    if '--selftest' in sys.argv:
        d, a = forge_from_passphrase('password')
        assert a == '16qVRutZ7rZuPx7NMtapvZorWYjyaME2Ue', a
        assert b58(_rmd(b'x' * 20) and b'\x00' + _rmd(b'x' * 20) + b'\x00' * 4).startswith('1')
        print('selftest OK: known weak address reproduced')
        sys.exit(0)
    addr = sys.argv[1]
    v = verdict(addr)
    md = render(v)
    out = None
    if '--out' in sys.argv:
        out = sys.argv[sys.argv.index('--out') + 1]
        open(out, 'w', encoding='utf-8').write(md)
    print(md)
    if out: print('\n[saved]', out)
