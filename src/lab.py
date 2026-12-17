import argparse
import json
import os
import signal
import socket
import time

import stun as s
import echo

VERSION = 'v0.2'
SERVER = ('172.30.77.2', 3478)
LOCAL = '172.30.77.3'
clock = time.monotonic


class Stop(Exception):
    pass


class Limit:
    def __init__(self, rate):
        s.check(1 <= rate <= 20, 'rate')
        self.rate = rate
        self.start = self.next = clock()
        self.end = self.start + 60
        self.stopped = False
        self.clean = False
        self.sent = self.ops = self.deletes = 0
        self.times = []

    def check(self):
        if clock() >= self.end:
            raise Stop('deadline')
        if not self.clean and self.stopped:
            raise Stop('cancelled')

    def send(self, sock, msg):
        s.check(len(msg) <= 1200 and sock.getpeername() == SERVER, 'target or size')
        self.check()
        if self.sent >= 1000 or (not self.clean and self.ops >= 900):
            raise Stop('budget')
        if self.clean and self.deletes >= 100:
            raise Stop('cleanup_budget')
        while clock() < self.next:
            time.sleep(max(0, min(.025, self.next-clock())))
            self.check()
        self.check()
        sock.send(msg)
        now = clock()
        self.times.append(now)
        self.next = now + 1/self.rate
        self.sent += 1
        self.ops += int(not self.clean)
        self.deletes += int(self.clean)
        return now


def challenge(attrs):
    s.check(attrs.get(s.REALM) == b'relaylab' and attrs.get(s.NONCE), 'challenge')
    return attrs[s.NONCE]


class Client:
    def __init__(self, limit, password, used):
        self.limit, self.password = limit, password
        self.key = self.nonce = self.relay = None
        self.pending = False
        self.seen = set()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for port in range(38000, 38050):
            if port not in used:
                try:
                    self.sock.bind((LOCAL, port))
                except OSError:
                    continue
                used.add(port)
                break
        else:
            self.sock.close()
            raise Stop('ports')
        self.sock.connect(SERVER)
        self.log = dict(source_port=port, events=[], invalid=0)

    def recv(self, until):
        while True:
            self.limit.check()
            left = until - clock()
            if left <= 0:
                raise TimeoutError('timeout')
            self.sock.settimeout(min(.1, left))
            try:
                data, peer = self.sock.recvfrom(1201)
            except socket.timeout:
                continue
            if peer == SERVER and len(data) <= 1200:
                return data
            self.log['invalid'] += 1

    def request(self, method, attrs, deleting=False):
        for attempt in range(2):
            signed = self.key if method != s.BIND else None
            auth = [(s.USER, b'student'), (s.REALM, b'relaylab'),
                    (s.NONCE, self.nonce)] if signed else []
            msg = s.make(method, attrs + auth, signed)
            code, reply = self.exchange(method, msg, signed)
            self.log['events'].append(dict(method=method, tid=msg[8:20].hex(), code=code))
            if code == 0 or (deleting and code == 437):
                return reply if code == 0 else {s.LIFE:s.uint(0)}
            if code == 438 and signed and not attempt:
                self.nonce = challenge(reply)
                continue
            if code == 401 and not signed and method == s.ALLOC:
                self.nonce = challenge(reply)
                self.key = s.key_for(b'student', b'relaylab', self.password)
                continue
            raise s.Invalid('TURN error %d' % code)
        raise s.Invalid('retry limit')

    def exchange(self, method, msg, key):
        for rto in (.5, 1.0, 2.0):
            sent = self.limit.send(self.sock, msg)
            if method == s.ALLOC and key:
                self.pending = True
            try:
                while True:
                    data = self.recv(sent + rto)
                    if data[8:20] != msg[8:20]:
                        self.log['invalid'] += 1
                        continue
                    return s.response(data, msg, key)
            except TimeoutError:
                pass
        raise TimeoutError('STUN timeout')

    def allocate(self):
        bind = self.request(s.BIND, [])
        self.log['mapped'] = s.address(bind[s.MAPPED])
        s.check(self.log['mapped'] == self.sock.getsockname(), 'mapped')
        args = [(s.TRANSPORT, s.uint(17 << 24))]
        res = self.request(s.ALLOC, args)
        s.check(self.key and self.pending, 'unauthenticated')
        self.relay = s.address(res[s.RELAY])
        self.log.update(relay=self.relay, lifetime=s.number(res[s.LIFE]))
        s.check(self.relay[0] == SERVER[0] and 49160 <= self.relay[1] <= 49209
                and self.log['lifetime'] > 0, 'relay')
        s.check(s.address(res[s.MAPPED]) == self.sock.getsockname(), 'mapped')

    def refresh(self, lifetime):
        result = self.request(s.REFRESH, [(s.LIFE, s.uint(lifetime))], lifetime == 0)
        actual = s.number(result[s.LIFE])
        s.check(bool(actual) == bool(lifetime), 'lifetime')
        self.log['refresh' if lifetime else 'delete'] = actual
        if not lifetime:
            self.pending = False


def cleanup(clients, limit):
    limit.clean = True
    limit.end = min(limit.start + 110, clock()+10)
    for client in clients:
        try:
            if client.pending:
                client.refresh(0)
        except (Stop, ValueError, OSError, KeyError):
            client.log['cleanup_unconfirmed'] = True
        finally:
            client.sock.close()


def run(args, password):
    limit = Limit(args.rate)
    signal.signal(signal.SIGINT, lambda *_: setattr(limit, 'stopped', True))
    signal.signal(signal.SIGTERM, lambda *_: setattr(limit, 'stopped', True))
    events = []
    clients = []
    error = None
    try:
        used = set()
        for i in range(2):
            clients.append(Client(limit, password, used))
            clients[-1].allocate()
        a, b = clients
        s.check(a.relay != b.relay, 'same relay')
        echo.permit(a,b)
        echo.permit(b,a)
        for seq in range(1,11):
            echo.exchange(a,b,1,seq,256,events)
    except (Stop, ValueError, OSError, KeyError) as exc:
        error = str(exc)
    finally:
        cleanup(clients, limit)
    ok = not error and all(e["status"]=="verified" for e in events) and all(not c.pending for c in clients)
    return dict(ok=ok, echo=events, error=error, clients=[c.log for c in clients], sent=limit.sent)


def main():
    parser = argparse.ArgumentParser(description='RelayLab: isolated coturn only')
    parser.add_argument('--rate', type=int, default=5, choices=range(1,21))
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--version', action='version', version=VERSION)
    args = parser.parse_args()
    if args.dry_run:
        print(json.dumps(dict(version=VERSION, server=SERVER, clients=2, rate=args.rate)))
        return 0
    secret = os.environ.get('LAB_SECRET')
    if not secret:
        parser.error('Run sh lab.sh up and sh lab.sh run in the lab')
    result = run(args, secret.encode())
    print(json.dumps(result))
    return int(not result['ok'])
