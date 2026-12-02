#!/usr/bin/env python3
# d115: independent reference of the SAE station/AP exchange (IEEE 802.11-2020
# 12.4, group 19, hunting-and-pecking) with plain Python integers, used to
# produce and check the known-answer vectors of tests/test_sae.c.  Shares no
# code with core/iwm_sae.c or core/iwm_ecc.c.
import hashlib, hmac, struct

P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
R = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b

def inv(x): return pow(x, -1, P)

def add(a, b):
    if a is None: return b
    if b is None: return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2:
        if (y1 + y2) % P == 0: return None
        l = (3 * x1 * x1 - 3) * inv(2 * y1) % P
    else:
        l = (y2 - y1) * inv(x2 - x1) % P
    x3 = (l * l - x1 - x2) % P
    return (x3, (l * (x1 - x3) - y1) % P)

def mul(k, pt):
    acc = None
    while k:
        if k & 1: acc = add(acc, pt)
        pt = add(pt, pt)
        k >>= 1
    return acc

def kdf(key, label, ctx, bits):
    out = b''
    i = 1
    while len(out) * 8 < bits:
        out += hmac.new(key, struct.pack('<H', i) + label + ctx + struct.pack('<H', bits), hashlib.sha256).digest()
        i += 1
    return out[:bits // 8]

def i2b(v): return v.to_bytes(32, 'big')

def hnp(pwd, mac_a, mac_b):
    addrs = max(mac_a, mac_b) + min(mac_a, mac_b)
    for counter in range(1, 256):
        seed = hmac.new(addrs, pwd + bytes([counter]), hashlib.sha256).digest()
        x = int.from_bytes(kdf(seed, b'SAE Hunting and Pecking', i2b(P), 256), 'big')
        if x >= P: continue
        f = (x ** 3 - 3 * x + B) % P
        y = pow(f, (P + 1) // 4, P)
        if y * y % P != f: continue
        if (y & 1) != (seed[-1] & 1): y = P - y
        return (x, y)
    raise ValueError('no pwe')

class Sae:
    def __init__(self, pwd, own, peer, rnd, mask):
        self.own, self.peer, self.rnd = own, peer, rnd
        self.pwe = hnp(pwd, own, peer)
        self.scalar = (rnd + mask) % R
        mp = mul(mask, self.pwe)
        self.elem = (mp[0], (P - mp[1]) % P)
        self.send_confirm = 0
    def commit_body(self):
        return struct.pack('<HHHH', 3, 1, 0, 19) + i2b(self.scalar) + i2b(self.elem[0]) + i2b(self.elem[1])
    def process(self, pscalar, pelem):
        self.pscalar, self.pelem = pscalar, pelem
        t = add(mul(pscalar, self.pwe), pelem)
        k = mul(self.rnd, t)
        keyseed = hmac.new(b'\0' * 32, i2b(k[0]), hashlib.sha256).digest()
        val = (self.scalar + pscalar) % R
        keys = kdf(keyseed, b'SAE KCK and PMK', i2b(val), 512)
        self.kck, self.pmk, self.pmkid = keys[:32], keys[32:], i2b(val)[:16]
    def cn(self, sc, s1, e1, s2, e2):
        return hmac.new(self.kck, struct.pack('<H', sc) + i2b(s1) + i2b(e1[0]) + i2b(e1[1]) + i2b(s2) + i2b(e2[0]) + i2b(e2[1]), hashlib.sha256).digest()
    def confirm_body(self):
        self.send_confirm += 1
        return struct.pack('<HHHH', 3, 2, 0, self.send_confirm) + self.cn(self.send_confirm, self.scalar, self.elem, self.pscalar, self.pelem)
    def check_confirm(self, body):
        sc = struct.unpack('<H', body[6:8])[0]
        return hmac.compare_digest(body[8:40], self.cn(sc, self.pscalar, self.pelem, self.scalar, self.elem))

def self_test():
    a = bytes.fromhex('d43b04c30474'); b = bytes.fromhex('1cd1e07a3540')
    sta = Sae(b'correct horse', a, b, 0x1234567890abcdef % R, 0xfedcba0987654321 % R)
    ap = Sae(b'correct horse', b, a, 0x1111111111111111 % R, 0x2222222222222222 % R)
    assert sta.pwe == ap.pwe
    sta.process(ap.scalar, ap.elem); ap.process(sta.scalar, sta.elem)
    assert sta.pmk == ap.pmk and sta.kck == ap.kck and sta.pmkid == ap.pmkid
    assert ap.check_confirm(sta.confirm_body()) and sta.check_confirm(ap.confirm_body())
    return True

if __name__ == '__main__':
    print('sae_ref self test', self_test())
