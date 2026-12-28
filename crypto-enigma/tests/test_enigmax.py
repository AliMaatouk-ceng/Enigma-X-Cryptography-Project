import unittest, os
from enigmax import rsa, dh
from enigmax.numtheory import is_probable_prime, inverse
from enigmax.rotor import RotorMachine
from enigmax.handshake import Client, Server

A, B, M = rsa.generate(), rsa.generate(), rsa.generate()

def pair(server=B, client=A):
    c, s = Client(client[1], B[0]), Server(server[1], A[0])
    m3, cs = c.finish(s.reply(c.hello()))
    return cs, s.confirm(m3)

class NumberTheory(unittest.TestCase):
    def test_primality_and_inverse(self):
        self.assertTrue(is_probable_prime(2**127 - 1))
        self.assertFalse(is_probable_prime(561))          # Carmichael number
        self.assertEqual(inverse(17, 3120), 2753)

    def test_dh_group_and_agreement(self):
        self.assertTrue(is_probable_prime(dh.P, 5) and is_probable_prime(dh.Q, 5))
        (x, X), (y, Y) = dh.keypair(), dh.keypair()
        self.assertEqual(dh.shared(x, Y), dh.shared(y, X))
        for bad in (0, 1, dh.P - 1, dh.P):
            self.assertRaises(ValueError, dh.shared, x, bad)

class RSA(unittest.TestCase):
    def test_signature(self):
        sig = rsa.sign(A[1], b"msg")
        self.assertTrue(rsa.verify(A[0], b"msg", sig))
        self.assertFalse(rsa.verify(A[0], b"msG", sig))
        self.assertFalse(rsa.verify(B[0], b"msg", sig))

    def test_encapsulation(self):
        c, k = rsa.encapsulate(B[0])
        self.assertEqual(rsa.decapsulate(B[1], c), k)

class Rotor(unittest.TestCase):
    def test_reciprocal_and_no_fixed_points(self):
        m, data = RotorMachine(b"s" * 32), os.urandom(5000)
        out = m.process(data, [1, 2, 3])
        self.assertEqual(m.process(out, [1, 2, 3]), data)
        self.assertTrue(all(a != b for a, b in zip(data, out)))

    def test_rotors_advance_and_seed_matters(self):
        a = RotorMachine(b"a").process(b"A" * 200, [0, 0, 0])
        self.assertGreater(len(set(a)), 100)
        self.assertNotEqual(a, RotorMachine(b"b").process(b"A" * 200, [0, 0, 0]))

class Protocol(unittest.TestCase):
    def setUp(self):
        self.a, self.b = pair()

    def test_round_trip_both_directions(self):
        for i in range(20):
            msg = os.urandom(i * 7)
            self.assertEqual(self.b.open(self.a.seal(msg)), msg)
            self.assertEqual(self.a.open(self.b.seal(msg)), msg)

    def test_same_message_differs(self):
        self.assertNotEqual(self.a.seal(b"x"), self.a.seal(b"x"))

    def test_tamper(self):
        r = bytearray(self.a.seal(b"hi"))
        for i in (0, 10, 30, len(r) - 1):
            bad = bytearray(r)
            bad[i] ^= 1
            self.assertRaises(ValueError, self.b.open, bytes(bad))

    def test_replay(self):
        r = self.a.seal(b"hi")
        self.b.open(r)
        self.assertRaises(ValueError, self.b.open, r)

    def test_reflection(self):
        self.assertRaises(ValueError, self.a.open, self.a.seal(b"hi"))

    def test_other_session(self):
        _, b2 = pair()
        self.assertRaises(ValueError, b2.open, self.a.seal(b"hi"))

    def test_impostor_server(self):
        self.assertRaises(ValueError, pair, server=M)

    def test_impostor_client(self):
        self.assertRaises(ValueError, pair, client=M)

if __name__ == "__main__":
    unittest.main()
