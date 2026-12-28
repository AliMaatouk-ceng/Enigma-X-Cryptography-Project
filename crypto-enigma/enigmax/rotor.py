"""Enigma-style rotor machine over the 256 byte values (educational layer)."""
import hashlib

class _Stream:
    """Deterministic pseudo-random numbers from a seed (SHA-256 in counter mode)."""
    def __init__(self, seed):
        self.seed, self.counter, self.buf = seed, 0, b""
    def byte(self):
        if not self.buf:
            self.buf = hashlib.sha256(self.seed + self.counter.to_bytes(8, "big")).digest()
            self.counter += 1
        b, self.buf = self.buf[0], self.buf[1:]
        return b
    def below(self, n):                      # n <= 256, no modulo bias
        limit = 256 - 256 % n
        while True:
            b = self.byte()
            if b < limit:
                return b % n
    def shuffle(self):
        a = list(range(256))
        for i in range(255, 0, -1):
            j = self.below(i + 1)
            a[i], a[j] = a[j], a[i]
        return a

def _pairs(order, count):
    table = list(range(256))
    for i in range(count):
        a, b = order[2 * i], order[2 * i + 1]
        table[a], table[b] = b, a
    return table

class RotorMachine:
    def __init__(self, seed):
        s = _Stream(seed)
        self.rotors = [s.shuffle() for _ in range(3)]
        self.inverses = [[w.index(i) for i in range(256)] for w in self.rotors]
        self.notches = [s.byte() for _ in range(3)]
        self.reflector = _pairs(s.shuffle(), 128)     # no fixed points
        self.plugboard = _pairs(s.shuffle(), 20)

    def _step(self, pos):
        left, middle, right = 0, 1, 2
        at_middle = pos[middle] == self.notches[middle]
        at_right = pos[right] == self.notches[right]
        if at_middle:                                 # includes the double step
            pos[left] = (pos[left] + 1) % 256
        if at_middle or at_right:
            pos[middle] = (pos[middle] + 1) % 256
        pos[right] = (pos[right] + 1) % 256

    def process(self, data, positions):
        """Encrypts and decrypts: the same call does both."""
        pos, out = list(positions), bytearray()
        for c in data:
            self._step(pos)
            c = self.plugboard[c]
            for i in (2, 1, 0):
                c = (self.rotors[i][(c + pos[i]) % 256] - pos[i]) % 256
            c = self.reflector[c]
            for i in (0, 1, 2):
                c = (self.inverses[i][(c + pos[i]) % 256] - pos[i]) % 256
            out.append(self.plugboard[c])
        return bytes(out)
