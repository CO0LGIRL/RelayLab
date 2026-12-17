import unittest
from types import SimpleNamespace
import stun as s
import echo

peer = ('172.30.77.2', 49170)


def incoming(body):
    return s.make(s.DATA, [(s.PEER,s.xor_address(peer)), (s.BODY,body)])


class Payload(unittest.TestCase):
    def test_duplicates(self):
        old = echo.payload(1,1,64)
        data = echo.payload(1,2,64)
        items = iter([incoming(old), incoming(data)])
        client = SimpleNamespace(peer=peer, recv=lambda _:next(items))
        event = {'duplicate':0}
        seen = {old[:12]}
        self.assertEqual(echo.receive(client,data,seen,event,1), data)
        self.assertEqual(event['duplicate'],1)
        self.assertIn(data[:12],seen)

    def test_mismatch_and_id(self):
        data = echo.payload(1,2,512)
        for bad in (data[:-1], data[:12]+bytes(500), echo.payload(2,2,512)):
            c = SimpleNamespace(peer=peer,recv=lambda _:incoming(bad))
            event = {}
            self.assertIsNone(echo.receive(c,data,set(),event,1))
            self.assertEqual(event['status'],'mismatch')

    def test_wrong_peer(self):
        self.assertRaises(s.Invalid,echo.extract,incoming(b'body'),('172.30.77.2',49171))
        self.assertRaises(s.Invalid,echo.payload,1,1,513)
