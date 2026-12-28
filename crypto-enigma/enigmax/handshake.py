"""Three-message authenticated hybrid key exchange (RSA + Diffie-Hellman)."""
import hashlib, os
from . import rsa, dh
from .session import Session

def _h(data):
    return hashlib.sha256(data).digest()

class Client:
    def __init__(self, my_private, server_public):
        self.priv, self.peer = my_private, server_public

    def hello(self):
        self.x, A = dh.keypair()
        ct, self.r = rsa.encapsulate(self.peer)
        body = os.urandom(32) + A.to_bytes(256, "big") + ct
        self.m1 = body + rsa.sign(self.priv, b"M1" + body)
        return self.m1

    def finish(self, m2):
        k = (self.peer["n"].bit_length() + 7) // 8
        body, sig = m2[:-k], m2[-k:]
        if len(body) != 32 + 256 or not rsa.verify(self.peer, b"M2" + _h(self.m1) + body, sig):
            raise ValueError("server signature invalid")
        shared = dh.shared(self.x, int.from_bytes(body[32:], "big"))
        transcript = _h(self.m1 + m2)
        m3 = rsa.sign(self.priv, b"M3" + transcript)
        return m3, Session(_h(b"master" + self.r + shared + transcript), True)

class Server:
    def __init__(self, my_private, client_public):
        self.priv, self.peer = my_private, client_public

    def reply(self, m1):
        k = (self.peer["n"].bit_length() + 7) // 8
        body, sig = m1[:-k], m1[-k:]
        if not rsa.verify(self.peer, b"M1" + body, sig):
            raise ValueError("client signature invalid")
        A = int.from_bytes(body[32:288], "big")
        r = rsa.decapsulate(self.priv, body[288:])
        y, B = dh.keypair()
        shared = dh.shared(y, A)
        out = os.urandom(32) + B.to_bytes(256, "big")
        m2 = out + rsa.sign(self.priv, b"M2" + _h(m1) + out)
        self.transcript = _h(m1 + m2)
        self.master = _h(b"master" + r + shared + self.transcript)
        return m2

    def confirm(self, m3):
        if not rsa.verify(self.peer, b"M3" + self.transcript, m3):
            raise ValueError("client confirmation invalid")
        return Session(self.master, False)
