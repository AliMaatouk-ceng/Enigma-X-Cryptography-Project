"""RSA: key generation, hash-then-sign signatures and key encapsulation."""
import hashlib, json, math, os, secrets
from .numtheory import random_prime, inverse

E = 65537

def generate(bits=2048):
    while True:
        p, q = random_prime(bits // 2), random_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(E, phi) == 1:
            n = p * q
            return {"n": n, "e": E}, {"n": n, "d": inverse(E, phi)}

def _size(n):
    return (n.bit_length() + 7) // 8

def _full_hash(message, n):
    """Stretch SHA-256 to almost the size of n (full-domain hash)."""
    out = b"".join(hashlib.sha256(i.to_bytes(4, "big") + message).digest()
                   for i in range(_size(n) // 32 + 1))
    return int.from_bytes(out[:_size(n) - 1], "big")

def sign(private, message):
    n = private["n"]
    return pow(_full_hash(message, n), private["d"], n).to_bytes(_size(n), "big")

def verify(public, message, signature):
    n = public["n"]
    s = int.from_bytes(signature, "big")
    return len(signature) == _size(n) and s < n and pow(s, public["e"], n) == _full_hash(message, n)

def encapsulate(public):
    """Encrypt a random r < n. Returns (ciphertext, secret)."""
    n = public["n"]
    r = secrets.randbelow(n - 2) + 2
    c = pow(r, public["e"], n).to_bytes(_size(n), "big")
    return c, hashlib.sha256(r.to_bytes(_size(n), "big")).digest()

def decapsulate(private, ciphertext):
    n = private["n"]
    c = int.from_bytes(ciphertext, "big")
    if len(ciphertext) != _size(n) or not 1 < c < n - 1:
        raise ValueError("bad RSA ciphertext")
    return hashlib.sha256(pow(c, private["d"], n).to_bytes(_size(n), "big")).digest()

def fingerprint(public):
    return hashlib.sha256(public["n"].to_bytes(_size(public["n"]), "big")).hexdigest()[:32]

def save(key, path, private=False):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if private else 0o644)
    with os.fdopen(fd, "w") as f:
        json.dump(key, f)

def load(path):
    with open(path) as f:
        return json.load(f)
