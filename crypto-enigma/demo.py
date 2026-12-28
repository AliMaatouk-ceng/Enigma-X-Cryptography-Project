"""Local demonstration, including three attacks."""
from enigmax import rsa
from enigmax.handshake import Client, Server

def attempt(label, f):
    try:
        f()
        print(label, "-> ACCEPTED (bad!)")
    except ValueError as e:
        print(label, "-> rejected:", e)

print("generating RSA-2048 keys...")
a_pub, a_key = rsa.generate()
b_pub, b_key = rsa.generate()
m_pub, m_key = rsa.generate()

def handshake(server_key=b_key):
    c, s = Client(a_key, b_pub), Server(server_key, a_pub)
    m3, cs = c.finish(s.reply(c.hello()))
    return cs, s.confirm(m3)

alice, bob = handshake()
rec = alice.seal(b"Hello Bob, this is Alice.")
print("on the wire:", rec.hex()[:64], "...")
print("rotor start:", alice.last_positions)
print("Bob reads:", bob.open(rec).decode())
attempt("replayed record", lambda: bob.open(rec))
bad = bytearray(alice.seal(b"pay 10"))
bad[30] ^= 1
attempt("tampered record", lambda: bob.open(bytes(bad)))
attempt("Mallory posing as Bob", lambda: handshake(m_key))
