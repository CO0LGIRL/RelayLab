import socket
import unittest
from unittest.mock import Mock, patch

import lab
import stun as s
import echo


class Limits(unittest.TestCase):
    def test_limit(self):
        for rate in [0,21]:
            self.assertRaises(s.Invalid,lab.Limit,rate)
        sock = Mock()
        sock.getpeername.return_value = ('192.0.2.1',3478)
        lim = lab.Limit(20)
        self.assertRaises(s.Invalid,lim.send,sock,b'x')
        sock.getpeername.return_value = lab.SERVER
        self.assertRaises(s.Invalid,lim.send,sock,bytes(1201))
        lim.ops = 900
        self.assertRaises(lab.Stop,lim.send,sock,b'x')
        lim.clean = True
        lim.deletes = 100
        self.assertRaises(lab.Stop,lim.send,sock,b'x')
        sock.send.assert_not_called()

    def test_deadline(self):
        lim = lab.Limit(5)
        lim.end = lab.clock()-1
        self.assertRaises(lab.Stop,lim.check)
        lim.end = lab.clock()+10
        lim.stopped = True
        self.assertRaises(lab.Stop,lim.check)

    def test_cleanup_lost(self):
        c = Mock(pending=True,log={'lifetime':600})
        c.refresh.side_effect = TimeoutError()
        lab.cleanup([c], lab.Limit(5))
        self.assertTrue(c.log['cleanup_unconfirmed'])
        c.sock.close.assert_called_once()

    def test_auth(self):
        c = object.__new__(lab.Client)
        c.key = None
        c.password = b'test'
        c.log = {'events':[]}
        challenge = {s.REALM:b'relaylab',s.NONCE:b'fresh'}
        c.exchange = Mock(side_effect=[(401,challenge),(0,{})])
        c.request(s.ALLOC,[])
        x,y = c.exchange.call_args_list
        self.assertNotEqual(x.args[1][8:20],y.args[1][8:20])
        self.assertIn(s.USER,s.parse(y.args[1],c.key)[2])
        c.exchange = Mock(side_effect=[(438,challenge),(438,challenge)])
        self.assertRaises(s.Invalid,c.request,s.REFRESH,[])
        self.assertEqual(c.exchange.call_count,2)
        c.exchange = Mock(return_value=(300,{}))
        self.assertRaises(s.Invalid,c.request,s.ALLOC,[])
        self.assertEqual(c.exchange.call_count,1)
        c.exchange = Mock(return_value=(437,{}))
        c.refresh(0)
        self.assertFalse(c.pending)

    def test_retransmit(self):
        c = object.__new__(lab.Client)
        c.limit = Mock()
        c.limit.send.return_value = 0
        c.sock = Mock()
        c.recv = Mock(side_effect=TimeoutError())
        packet=s.make(s.BIND)
        self.assertRaises(TimeoutError,c.exchange,s.BIND,packet,None)
        self.assertEqual([x.args[1] for x in c.limit.send.call_args_list],[packet]*3)

    def test_no_permission(self):
        c,d = Mock(relay=('172.30.77.2',49170)),Mock(relay=('172.30.77.2',49171))
        c.request.side_effect = s.Invalid('403')
        self.assertRaises(s.Invalid,echo.permit,c,d)
        c.request.assert_called_once_with(s.PERMIT,[(s.PEER,s.xor_address(d.relay))])
        c.limit.send.assert_not_called()

    @patch('echo.send',return_value=0)
    def test_timeout_and_no_loop(self, send):
        b = Mock()
        b.recv.side_effect=TimeoutError()
        events=[]
        echo.exchange(Mock(),b,1,1,256,events)
        self.assertEqual(events[0]['status'],'timeout')
        self.assertEqual(send.call_count,1)
