#!/usr/bin/env python3
# Print selected TLV capability bits from an iwlwifi .ucode file.
import struct, sys

CAPA_NAMES = {43: "TLC_OFFLOAD"}

path = sys.argv[1]
data = open(path, "rb").read()
zero, magic = struct.unpack_from("<II", data, 0)
if zero != 0 or magic != 0x0a4c5749:
    sys.exit("not a TLV ucode file")
off = 8 + 64 + 4 + 4 + 8
capa = {}
while off + 8 <= len(data):
    t, l = struct.unpack_from("<II", data, off)
    off += 8
    body = data[off:off + l]
    if t == 30 and l >= 8:                 # IWL_UCODE_TLV_ENABLED_CAPABILITIES
        idx, bits = struct.unpack_from("<II", body, 0)
        capa[idx] = capa.get(idx, 0) | bits
    off += (l + 3) & ~3
for n, name in CAPA_NAMES.items():
    idx, bit = divmod(n, 32)
    on = bool(capa.get(idx, 0) & (1 << bit))
    print(f"capa {n} {name}: {'SET' if on else 'clear'}")
print("capa words:", {k: hex(v) for k, v in sorted(capa.items())})

