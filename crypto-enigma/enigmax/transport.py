"""Length-prefixed frames over TCP."""
import struct

LIMIT = 1 << 20

def send(sock, data):
    sock.sendall(struct.pack(">I", len(data)) + data)

def _exact(sock, n):
    buf = b""
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise ConnectionError("connection closed")
        buf += part
    return buf

def recv(sock):
    n = struct.unpack(">I", _exact(sock, 4))[0]
    if n > LIMIT:
        raise ValueError("frame too large")
    return _exact(sock, n)
