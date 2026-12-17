"""Small, strict IPv4 subset of RFC 8489 and RFC 8656."""
import hashlib
import hmac
import secrets
import socket
import struct
import zlib

COOKIE = 0x2112A442
BIND, ALLOC, REFRESH, PERMIT = 1, 3, 4, 8
SEND, DATA = 0x16, 0x17
USER, MI, ERROR, LIFE, PEER, BODY = 6, 8, 9, 13, 18, 19
REALM, NONCE, RELAY, TRANSPORT, MAPPED, FP = 20, 21, 22, 25, 32, 0x8028
REQUIRED = {1, USER, MI, ERROR, 10, LIFE, PEER, BODY, REALM, NONCE,
            RELAY, TRANSPORT, MAPPED, 0x1B, 0x8000}


class Invalid(ValueError):
    pass


def check(ok, label):
    if not ok:
        raise Invalid(label)


def uint(n):
    return struct.pack('!I', n)


def number(b):
    check(len(b) == 4, 'uint')
    return int.from_bytes(b, 'big')


def xor_address(address):
    ip, port = address
    return struct.pack('!HHI', 1, port ^ (COOKIE >> 16),
                       number(socket.inet_aton(ip)) ^ COOKIE)


def address(raw):
    check(len(raw) == 8 and raw[:2] == b'\x00\x01', 'IPv4')
    _, port, ip = struct.unpack('!HHI', raw)
    return socket.inet_ntoa(uint(ip ^ COOKIE)), port ^ (COOKIE >> 16)


def key_for(user, realm, password):
    return hashlib.md5(b':'.join([user, realm, password])).digest()


def make(kind, attrs=(), key=None, tid=None):
    tid = tid if tid is not None else secrets.token_bytes(12)
    check(len(tid) == 12, 'transaction ID')
    body = b''.join(struct.pack('!HH', k, len(v)) + v + bytes(-len(v) % 4)
                    for k, v in attrs)
    size = len(body) + (24 if key else 0)
    msg = struct.pack('!HHI', kind, size, COOKIE) + tid + body
    if key:
        msg += struct.pack('!HH', MI, 20) + hmac.digest(key, msg, 'sha1')
    return msg


def parse(packet, key=None):
    check(20 <= len(packet) <= 1200, 'size')
    kind, length, cookie = struct.unpack_from('!HHI', packet)
    check(kind < 0x4000 and cookie == COOKIE and length % 4 == 0
          and length + 20 == len(packet), 'header')
    attrs = {}
    pos = 20
    while pos < len(packet):
        k, size = struct.unpack_from('!HH', packet, pos)
        end = pos + 4 + size
        check(end <= len(packet), 'TLV')
        check(k >= 0x8000 or k in REQUIRED, 'unknown required')
        check(k not in attrs and (MI not in attrs or k == FP), 'attribute order')
        v = packet[pos+4:end]
        if k == MI:
            check(size == 20, 'integrity size')
            if key:
                signed = packet[:2] + struct.pack('!H', end-20) + packet[4:pos]
                check(hmac.compare_digest(v, hmac.digest(key, signed, 'sha1')), 'integrity')
        if k == FP:
            check(end == len(packet) and number(v) == zlib.crc32(packet[:pos]) ^ 0x5354554e, 'CRC')
        attrs[k] = v
        pos = end + (-size % 4)
    check(not key or MI in attrs, 'missing integrity')
    return kind, packet[8:20], attrs


def response(packet, request, key=None):
    kind, tid, attrs = parse(packet, key)
    method = int.from_bytes(request[:2], 'big')
    check(tid == request[8:20] and kind in (method | 0x100, method | 0x110), 'correlation')
    if kind == method | 0x110:
        e = attrs.get(ERROR, b'')
        check(len(e) >= 4 and 3 <= e[2] <= 6 and e[3] < 100, 'error code')
        return e[2]*100 + e[3], attrs
    check(ERROR not in attrs, 'unexpected error')
    return 0, attrs
