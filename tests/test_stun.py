import unittest
import stun as s


class Codec(unittest.TestCase):
    def test_wire(self):
        a = ('172.30.77.2', 49170)
        self.assertEqual(s.address(s.xor_address(a)), a)
        data = s.make(1, [(0x8001,b'raw')])
        self.assertEqual(s.parse(data)[2][0x8001], b'raw')
        for bad in (data[:-1], data[:4]+bytes(4)+data[8:], b'',
                    data[:22]+b'\x00\x08'+data[24:], s.make(1, [(0x3333,b'')])):
            self.assertRaises(s.Invalid, s.parse, bad)

    def test_correlation_integrity(self):
        req = s.make(3)
        reply = s.make(0x103, [], b'key', req[8:20])
        self.assertEqual(s.response(reply, req, b'key')[0], 0)
        self.assertRaises(s.Invalid, s.response, reply, req, b'wrong')
        self.assertRaises(s.Invalid, s.response, reply, s.make(3), b'key')
        self.assertRaises(s.Invalid, s.response, reply, s.make(4, tid=req[8:20]), b'key')
