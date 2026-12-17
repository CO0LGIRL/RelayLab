"""Send/Data indications. B is a one-shot responder for an expected ID."""
import hashlib
import secrets
import struct
import time

import stun as s


def permit(client, other):
    s.check(client.relay and other.relay and client.relay != other.relay, 'pair')
    client.request(s.PERMIT, [(s.PEER, s.xor_address(other.relay))])
    client.peer = other.relay


def payload(cycle, seq, size):
    s.check(64 <= size <= 512, 'payload size')
    return struct.pack('!4sII', b'RLQ1', cycle, seq) + secrets.token_bytes(size-12)


def send(client, data):
    msg = s.make(s.SEND, [(s.PEER, s.xor_address(client.peer)), (s.BODY, data)])
    return client.limit.send(client.sock, msg)


def extract(packet, peer):
    method, _, attrs = s.parse(packet)
    s.check(method == s.DATA and s.BODY in attrs and s.PEER in attrs, 'data')
    s.check(s.address(attrs[s.PEER]) == peer, 'peer')
    return attrs[s.BODY]


def receive(client, expected, seen, event, until):
    while True:
        try:
            raw = client.recv(until)
            data = extract(raw, client.peer)
        except s.Invalid:
            client.log['invalid'] += 1
            continue
        if data[:12] in seen:
            event['duplicate'] += 1
            continue
        if data != expected:
            event['status'] = 'mismatch'
            return None
        seen.add(data[:12])
        return data


def exchange(a, b, cycle, seq, size, events):
    data = payload(cycle, seq, size)
    event = dict(id=data[:12].hex(), sha256=hashlib.sha256(data).hexdigest(),
                 size=size, status='cancelled', duplicate=0)
    start = send(a, data)
    events.append(event)
    try:
        received = receive(b, data, b.seen, event, start+1.5)
        if received is None:
            return
        sent = send(b, received)
        event['returned_by_b'] = True
        if receive(a, data, a.seen, event, sent+1.5) is not None:
            event.update(status='verified', rtt_ms=round((time.monotonic()-start)*1000, 3))
    except TimeoutError:
        event['status'] = 'timeout'
