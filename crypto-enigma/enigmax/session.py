"""Record layer: rotor machine, then AES-256-CBC, then HMAC-SHA256."""
import hashlib, hmac, os
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from .rotor import RotorMachine

def _mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()

class Session:
    def __init__(self, master, is_client):
        key = lambda label: hashlib.sha256(label + master).digest()
        send, recv = (b"c2s", b"s2c") if is_client else (b"s2c", b"c2s")
        self.send_dir, self.recv_dir = send, recv
        self.send_enc, self.send_mac = key(send + b"-enc"), key(send + b"-mac")
        self.recv_enc, self.recv_mac = key(recv + b"-enc"), key(recv + b"-mac")
        self.rotor_seed = key(b"rotor")
        self.machine = RotorMachine(self.rotor_seed)
        self.send_seq = self.recv_seq = 0
        self.last_positions = None

    def _positions(self, direction, seq):
        return list(_mac(self.rotor_seed, direction + seq)[:3])

    def seal(self, plaintext):
        seq = self.send_seq.to_bytes(8, "big")
        self.send_seq += 1
        self.last_positions = self._positions(self.send_dir, seq)
        inner = self.machine.process(plaintext, self.last_positions)
        pad = padding.PKCS7(128).padder()
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(self.send_enc), modes.CBC(iv)).encryptor()
        body = seq + iv + enc.update(pad.update(inner) + pad.finalize()) + enc.finalize()
        return body + _mac(self.send_mac, self.send_dir + body)

    def open(self, record):
        if len(record) < 8 + 16 + 16 + 32:
            raise ValueError("record too short")
        body, tag = record[:-32], record[-32:]
        if not hmac.compare_digest(tag, _mac(self.recv_mac, self.recv_dir + body)):
            raise ValueError("authentication failed")      # checked BEFORE decrypting
        seq, iv, ct = body[:8], body[8:24], body[24:]
        if int.from_bytes(seq, "big") != self.recv_seq:
            raise ValueError("replayed or out-of-order record")
        dec = Cipher(algorithms.AES(self.recv_enc), modes.CBC(iv)).decryptor()
        unpad = padding.PKCS7(128).unpadder()
        inner = unpad.update(dec.update(ct) + dec.finalize()) + unpad.finalize()
        self.recv_seq += 1
        self.last_positions = self._positions(self.recv_dir, seq)
        return self.machine.process(inner, self.last_positions)
