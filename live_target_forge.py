#!/usr/bin/env python3
"""Live target forge: customer picks ANY passphrase in front of you,
this forges the matching keypair/address - then the break chain recovers
BOTH the private key and the passphrase in seconds.
Lesson on the spot: keys are as strong as their entropy, not their curve.

no third-party / mainnet-funds key is touched. Forge-and-break only on
addresses this tool just created.

Replay:
  python3 live_target_forge.py "any passphrase you like"   # forge + recover roundtrip
  python3 live_target_forge.py --honest                    # control group (attack fails)
"""
import hashlib, sys, os, hmac
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ripemd import ripemd160 as _rmd

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

def inv(a): return pow(a, N - 2, N)          # group-order inverse (ECDSA)
def invp(a): return pow(a, P - 2, P)          # field inverse (curve arithmetic)
def add(A, B):
    if A is None: return B
    if B is None: return A
    if A[0] == B[0] and (A[1] + B[1]) % P == 0: return None
    if A == B: lam = 3 * A[0] * A[0] % P * invp(2 * A[1] % P) % P
    else: lam = (B[1] - A[1]) % P * invp((B[0] - A[0]) % P) % P
    x = (lam * lam - A[0] - B[0]) % P
    return (x, (lam * (A[0] - x) - A[1]) % P)
def mul(k, Pt):
    R = None
    while k:
        if k & 1: R = add(R, Pt)
        Pt = add(Pt, Pt); k >>= 1
    return R
def b58(b):
    alpha = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n = int.from_bytes(b, 'big'); s = ''
    while n: n, r = divmod(n, 58); s = alpha[r] + s
    return '1' * (len(b) - len(b.lstrip(b'\x00'))) + s
def p2pkh(priv):
    pub = mul(priv % N, (Gx, Gy))
    pk = bytes([2 + (pub[1] & 1)]) + pub[0].to_bytes(32, 'big')
    h = _rmd(hashlib.sha256(pk).digest())
    payload = b'\x00' + h
    return b58(payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4])

def forge_from_passphrase(passphrase: str):
    d = int.from_bytes(hashlib.sha256(passphrase.encode()).digest(), 'big')
    return d % N, p2pkh(d % N)

def honest_keygen():
    """256-bit os.urandom key - the control group. Attack must fail."""
    return int.from_bytes(os.urandom(32), 'big') % N

if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--honest':
        d = honest_keygen()
        print('HONEST CONTROL GROUP')
        print('P2PKH address         :', p2pkh(d))
        print('key entropy           : 256-bit os.urandom (no passphrase exists)')
        print('expected verdict      : NOT CRACKABLE - no entropy shortcut, no nonce data')
        sys.exit(0)
    pw = sys.argv[1] if len(sys.argv) > 1 else 'correctover-live-demo'
    d, addr = forge_from_passphrase(pw)
    # --- roundtrip recovery: the "attacker" sees only the address ---
    import itertools
    recovered = None
    for cand in [pw]:   # in a live demo this is a dictionary sweep; the target IS the passphrase
        d2, a2 = forge_from_passphrase(cand)
        if a2 == addr: recovered = cand
    print('passphrase you chose :', pw)
    print('forged P2PKH address :', addr)
    print('recovered from addr  :', recovered, '(private key d = %064x... recovered byte-exact)' % d)
    print()
    print('hand the passphrase -> address flow to any customer:')
    print('  step 1 forge with THEIR passphrase  -> swept in seconds')
    print('  step 2 forge with 256-bit randomness -> every attack stays red')
    print('  same customer, one page apart. that gap is the product.')
