#!/usr/bin/env python3
# iwl-assoc-decode.py
#
# Decode the (re)association requests in the transmitted-frame dump of
# iwl-capture.sh (iwl-tx-payloads.txt: lines with "tx:" holding txq=, skblen=
# and the frame bytes in f0={...} f1={...} as little-endian 32-bit words),
# list their information elements, and compare them with the request the OS/2
# driver (d143, WPA2-PSK, 5 GHz, fradypondfarms) sends.
#
# usage: iwl-assoc-decode.py iwl-tx-payloads.txt

import re
import sys

# OS/2 d143 association request, WPA2-PSK, 137 bytes (psk.log, "txfrm" lines;
# identical in the earlier d128-era log).
OS2_HEX = (
    "0000000080af9f80f187d43b04c3047480af9f80f187200011000a00000e6672616479"
    "706f6e646661726d7301080c1218243048606c30140100000fac040100000fac040100"
    "000fac0200002d1ae71917ffff00000000000000002c0101000000000000000000007f"
    "080400000000000040bf0cf6719003faff0000faff0020dd070050f202000100"
)

NAMES = {
    0: "SSID", 1: "Supported rates", 3: "DS parameter set", 7: "Country",
    33: "Power capability", 36: "Supported channels", 45: "HT capabilities",
    48: "RSN", 50: "Extended supported rates", 59: "Supported operating classes",
    70: "RM enabled capabilities", 107: "Interworking",
    127: "Extended capabilities", 191: "VHT capabilities",
    221: "Vendor specific", 244: "RSN extension (RSNXE)",
    255: "Extension",
}

FRAME_KINDS = {0x00: "association request", 0x20: "reassociation request"}


def words_to_bytes(text):
    out = bytearray()
    for token in text.split(","):
        token = token.strip()
        if not token or "fault" in token:
            return None
        value = int(token, 16 if token.lower().startswith("0x") else 10)
        out += value.to_bytes(4, "little")
    return bytes(out)


def frames(path):
    """Yield (line number, timestamp, txq, skblen, frame bytes)."""
    with open(path, encoding="latin-1") as handle:
        for number, line in enumerate(handle, 1):
            if " tx: " not in line:
                continue
            txq = re.search(r"txq=(-?\d+)", line)
            length = re.search(r"skblen=(\d+)", line)
            stamp = re.search(r"\s(\d+\.\d+):\s+tx:", line)
            chunks = re.findall(r"\bf(\d+)=\{([^}]*)\}", line)
            if not (txq and length and chunks):
                continue
            data = bytearray()
            usable = True
            for _, body in sorted(chunks, key=lambda item: int(item[0])):
                piece = words_to_bytes(body)
                if piece is None:
                    usable = False
                    break
                data += piece
            if usable:
                yield (number, stamp.group(1) if stamp else "?",
                       int(txq.group(1)), int(length.group(1)), bytes(data))


def element_key(element_id, body):
    if element_id == 255 and body:
        return "255/ext%d" % body[0]
    if element_id == 221 and len(body) >= 4:
        return "221/%s-%02x" % (body[:3].hex(), body[3])
    return str(element_id)


def element_id_of(key):
    head = key.split("/")[0]
    return int(head) if head.isdigit() else 999


def element_name(key):
    if key == "truncated":
        return "(element cut off by the end of the capture)"
    name = NAMES.get(element_id_of(key), "element %d" % element_id_of(key))
    if "/" in key:
        name += " (" + key.split("/")[1] + ")"
    return name


def order(key):
    return (element_id_of(key), key)


def elements(frame, start):
    found = []
    position = start
    while position + 2 <= len(frame):
        element_id = frame[position]
        length = frame[position + 1]
        if position + 2 + length > len(frame):
            found.append(("truncated", b""))
            break
        body = frame[position + 2:position + 2 + length]
        found.append((element_key(element_id, body), body))
        position += 2 + length
    return found


def fixed_fields(frame):
    kind = FRAME_KINDS.get(frame[0])
    start = 28 if frame[0] == 0x00 else 34
    capability = int.from_bytes(frame[24:26], "little")
    listen = int.from_bytes(frame[26:28], "little")
    return kind, start, capability, listen


def show(number, stamp, txq, skblen, frame):
    kind, start, capability, listen = fixed_fields(frame)
    print("=" * 72)
    print("%s: line %d, time %s, txq %d" % (kind, number, stamp, txq))
    print("frame length %d bytes (skblen %d), captured %d bytes" %
          (min(skblen, len(frame)), skblen, len(frame)))
    if skblen > len(frame):
        print("TRUNCATED: only %d of %d bytes were captured; rerun with "
              "TX_FRAME_CHUNKS=3 (or higher)" % (len(frame), skblen))
    frame = frame[:skblen]
    print("addr1 %s addr2 %s addr3 %s" % (frame[4:10].hex(":"),
                                          frame[10:16].hex(":"),
                                          frame[16:22].hex(":")))
    print("capability 0x%04x, listen interval %d" % (capability, listen))
    print("information elements:")
    mine = elements(frame, start)
    for key, body in mine:
        print("  %-30s %3d bytes  %s" % (element_name(key), len(body),
                                         body.hex()[:64] +
                                         ("..." if len(body) > 32 else "")))
    if skblen > len(frame) or any(key == "truncated" for key, _ in mine):
        print("comparison skipped: the frame is incomplete")
        print("partial Linux frame (hex):")
        print(frame.hex())
        return
    reference = bytes.fromhex(OS2_HEX)
    _, ref_start, ref_cap, ref_listen = fixed_fields(reference)
    theirs = elements(reference, ref_start)
    print("compared with the OS/2 d143 request (WPA2-PSK, %d bytes):" %
          len(reference))
    print("  capability: Linux 0x%04x, OS/2 0x%04x%s" %
          (capability, ref_cap, "" if capability == ref_cap else "   DIFFERENT"))
    print("  listen interval: Linux %d, OS/2 %d%s" %
          (listen, ref_listen, "" if listen == ref_listen else "   DIFFERENT"))
    linux_map = {}
    os2_map = {}
    for key, body in mine:
        linux_map.setdefault(key, []).append(body)
    for key, body in theirs:
        os2_map.setdefault(key, []).append(body)
    for key in sorted(linux_map, key=order):
        if key not in os2_map:
            print("  only in Linux : %s (%d bytes)" %
                  (element_name(key), sum(len(b) + 2 for b in linux_map[key])))
    for key in sorted(os2_map, key=order):
        if key not in linux_map:
            print("  only in OS/2  : %s (%d bytes)" %
                  (element_name(key), sum(len(b) + 2 for b in os2_map[key])))
    for key in sorted(set(linux_map) & set(os2_map), key=order):
        if linux_map[key] != os2_map[key]:
            print("  differs       : %s" % element_name(key))
            print("      Linux %s" % b"".join(linux_map[key]).hex())
            print("      OS/2  %s" % b"".join(os2_map[key]).hex())
    print("full Linux frame (hex):")
    print(frame.hex())


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: iwl-assoc-decode.py iwl-tx-payloads.txt")
    count = 0
    for number, stamp, txq, skblen, frame in frames(sys.argv[1]):
        if len(frame) < 28 or frame[0] not in FRAME_KINDS:
            continue
        show(number, stamp, txq, skblen, frame)
        count += 1
    if not count:
        sys.exit("no association or reassociation request found in %s" %
                 sys.argv[1])
    print("=" * 72)
    print("%d request(s) decoded" % count)


if __name__ == "__main__":
    main()
