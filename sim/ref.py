# reference: python3 ref.py <key hex> <nonce hex> <aad hex> <msg hex>  ->  "<ct hex> <tag hex>"
import sys
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
k, n, a, m = (bytes.fromhex(x if x != "-" else "") for x in sys.argv[1:5])
r = ChaCha20Poly1305(k).encrypt(n, m, a)
print(r[:-16].hex() or "-", r[-16:].hex())
