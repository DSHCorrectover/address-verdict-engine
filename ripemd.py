"""RIPEMD-160 with hashlib -> openssl CLI fallback (OpenSSL 3.x legacy policy)."""
import hashlib, subprocess
def ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new('ripemd160', data).digest()
    except Exception:
        out = subprocess.run(['openssl', 'rmd160', '-r'], input=data, capture_output=True, check=True)
        return bytes.fromhex(out.stdout.decode().strip())
