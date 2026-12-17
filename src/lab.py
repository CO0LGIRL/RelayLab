import argparse
import fcntl
import math
import sys
import json
import os
import signal
import socket
import time

import stun as s
import echo

VERSION = 'v1.0'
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
        self.cleanup_left = 10.0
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
        self.next = now + 1/self.rate + .0001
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
        # A previous process may have just sent Refresh(0) on its last port.
        # The process lock in main serializes this cursor inside the CLI container.
        with open('/tmp/relaylab.port', 'a+') as cursor:
            cursor.seek(0)
            start = int(cursor.read().strip() or 38000)
            cursor.seek(0)
            cursor.truncate()
            cursor.write(str(38000 + (start-38000+1) % 8000))
        for index in range(50):
            port = 38000 + (start-38000+index) % 8000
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
    started = clock()
    limit.end = min(limit.start + 110, started + limit.cleanup_left)
    for client in clients:
        try:
            if client.pending:
                client.refresh(0)
        except (Stop, ValueError, OSError, KeyError):
            client.log['cleanup_unconfirmed'] = True
        finally:
            client.sock.close()
    limit.cleanup_left = max(0, limit.cleanup_left - (clock()-started))


PROFILES = {'warm': (1,1), 'smoke': (2,3), 'ten': (1,10),
            'stable': (1,50), 'churn': (10,5), 'stop': (10,5)}


def summarize(report, limit):
    rows = report['cycles']
    clients = [c for row in rows for c in row['clients']]
    events = [e for row in rows for e in row['echo']]
    latencies = sorted(e['rtt_ms'] for e in events if e['status'] == 'verified')
    n = len(latencies)
    total = clock() - limit.start
    sent = limit.sent
    window = limit.times[-1] - limit.start + 1/limit.rate if sent else 0
    size = report['size']
    m = dict(cycles_started=len(rows), echo_sent=len(events), echo_verified=n,
             echo_duplicate=sum(e['duplicate'] for e in events),
             bytes_sent=len(events)*size, bytes_verified=n*size,
             verified_rate=n/len(events) if events else None,
             allocated_total=sum('relay' in c for c in clients),
             deleted_confirmed=sum(c.get('delete') == 0 for c in clients),
             refreshed=sum(c.get('refresh',0) > 0 for c in clients),
             cleanup_unconfirmed=sum(c.get('cleanup_unconfirmed',False) for c in clients),
             active_peak=max((sum('relay' in c for c in r['clients']) for r in rows),default=0),
             invalid=sum(c['invalid'] for c in clients),
             sent_datagrams=sent, cleanup_datagrams=limit.deletes,
             observation_s=round(total,6), send_window_s=round(window,6),
             rate=round(sent/window,4) if sent else 0, goodput_Bps=round(n*size/total,2),
             min_gap_ms=round(min((b-a for a,b in zip(limit.times,limit.times[1:])),default=0)*1000,3),
             n=n, p50_ms=latencies[math.ceil(.5*n)-1] if n else None,
             p95_ms=latencies[math.ceil(.95*n)-1] if n else None)
    for status in ('success','failed','cancelled'):
        m['cycles_'+status] = sum(row['status']==status for row in rows)
    for status in ('mismatch','timeout','cancelled'):
        m['echo_'+status] = sum(e['status']==status for e in events)
    m['client_outstanding'] = sum('relay' in c and c.get('delete') != 0 for c in clients)
    report.update(metrics=m, ok=m['cycles_success']==PROFILES[report['profile']][0]
                  and not m['cleanup_unconfirmed'] and not limit.stopped)
    return report


def run(args, password):
    limit = Limit(args.rate)
    signal.signal(signal.SIGINT, lambda *_: setattr(limit, 'stopped', True))
    signal.signal(signal.SIGTERM, lambda *_: setattr(limit, 'stopped', True))
    used = set()
    report = dict(version=VERSION, server=SERVER, profile=args.profile, rate_limit=args.rate,
                  size=args.size, cycles=[], stop='complete')
    count, samples = PROFILES[args.profile]
    for cycle in range(1, count+1):
        limit.clean = False
        limit.end = limit.start+60
        clients = []
        row = dict(cycle=cycle, echo=[], status='failed')
        report['cycles'].append(row)
        t = clock()
        try:
            limit.check()
            for _ in range(2):
                clients.append(Client(limit, password, used))
                clients[-1].allocate()
            a,b = clients
            echo.permit(a,b)
            echo.permit(b,a)
            row['setup_ms'] = round((clock()-t)*1000,3)
            for seq in range(1,samples+1):
                echo.exchange(a,b,cycle,seq,args.size,row['echo'])
                if args.profile == 'stop' and seq == 2:
                    signal.raise_signal(signal.SIGINT)
                    limit.check()
                if seq == (samples+1)//2:
                    for client in clients:
                        client.refresh(300)
            if all(e['status']=='verified' for e in row['echo']):
                row['status']='success'
        except Stop as exc:
            row['status']='cancelled'
            report['stop']=str(exc)
        except (ValueError, KeyError, OSError) as exc:
            row['error']=str(exc)
        finally:
            t = clock()
            cleanup(clients, limit)
            row['cleanup_ms'] = round((clock()-t)*1000,3)
            row['clients'] = [c.log for c in clients]
        if any(c.pending for c in clients):
            report['stop']='cleanup_unconfirmed'
            row['status']='failed'
        elif limit.stopped:
            report['stop']='cancelled'
            row['status']='cancelled'
        elif row['status']=='failed':
            report['stop']='failed'
        if report['stop']!='complete':
            break
    return summarize(report, limit)


def main():
    parser = argparse.ArgumentParser(description='RelayLab: isolated coturn only')
    parser.add_argument('--profile', choices=PROFILES, default='churn')
    parser.add_argument('--rate', type=int, default=5, choices=range(1,21))
    parser.add_argument('--size', type=int, default=256, help='64 to 512 bytes')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--version', action='version', version=VERSION)
    args = parser.parse_args()
    if not 64 <= args.size <= 512:
        parser.error('size outside 64..512')
    if args.dry_run:
        print(json.dumps(dict(version=VERSION, server=SERVER, clients=2,
                              profile=args.profile, plan=PROFILES[args.profile],
                              size=args.size, rate=args.rate)))
        return 0
    secret = os.environ.get('LAB_SECRET')
    if not secret or not os.path.exists('/.dockerenv') or not os.environ.get('RELAYLAB_COMPOSE'):
        parser.error('Use sh lab.sh up and sh lab.sh run in the lab')
    with open('/tmp/relaylab.lock','w') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error('already running')
        result = run(args, secret.encode())
    print(json.dumps(result, indent=2))
    m = result['metrics']
    print(f"{args.profile}: {result['stop']}, cycles {m['cycles_success']}/{m['cycles_started']}, "
          f"echo {m['echo_verified']}/{m['echo_sent']}, {m['bytes_verified']} B, "
          f"p95 {m['p95_ms']} ms, {m['rate']} pkt/s, active peak {m['active_peak']}, "
          f"cleanup unconfirmed {m['cleanup_unconfirmed']}", file=sys.stderr)
    return 0 if result['ok'] else (130 if result['stop']=='cancelled' else 1)

