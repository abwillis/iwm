#!/usr/bin/env python3
# iwl-addba-decode.py
#
# List the block-ack management frames (ADDBA request, ADDBA response, DELBA)
# in the transmitted-frame dump of iwl-capture.sh (iwl-tx-payloads.txt: lines
# with "tx:" holding txq=, skblen= and the frame bytes in f0={...} f1={...} as
# little-endian 32-bit words, starting at the first byte of the 802.11 frame).
# A frame with the Protected bit (hardware crypto) carries 8 bytes of CCMP
# header space after the 24-byte header; the body follows it in plain text.
#
# usage: iwl-addba-decode.py iwl-tx-payloads.txt

import re
import sys

# What the OS/2 driver sends (iwm_assoc_build_addba_request, d144 test:
# TID 0, immediate block ack, A-MSDU bit set, buffer size 64).  The timeout
# is not checked against the source.
OS2 = {"amsdu": 1, "immediate": 1, "tid": 0, "buffer": 64}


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


def le16(b, o):
    return b[o] | (b[o + 1] << 8)


def params(value):
    return {"amsdu": value & 1, "immediate": (value >> 1) & 1,
            "tid": (value >> 2) & 0xf, "buffer": (value >> 6) & 0x3ff}


def describe(p):
    return "A-MSDU %d, %s, TID %d, buffer %d" % (
        p["amsdu"], "immediate" if p["immediate"] else "delayed", p["tid"],
        p["buffer"])


def show(number, stamp, txq, skblen, frame):
    protected = bool(frame[1] & 0x40)
    body = 32 if protected else 24
    print("=" * 72)
    print("line %d, time %s, txq %d, skblen %d, %s" %
          (number, stamp, txq, skblen,
           "protected (8 bytes CCMP space skipped)" if protected
           else "not protected"))
    print("addr1 %s addr2 %s addr3 %s, sequence control 0x%04x" %
          (frame[4:10].hex(":"), frame[10:16].hex(":"), frame[16:22].hex(":"),
           le16(frame, 22)))
    if skblen < body + 4 or len(frame) < body + 4:
        print("frame too short for a block-ack action: skblen %d, %d bytes "
              "captured" % (skblen, len(frame)))
        print(frame[:min(skblen, len(frame))].hex())
        return False
    category, action = frame[body], frame[body + 1]
    print("category %d action %d" % (category, action))
    if action == 0:
        p = params(le16(frame, body + 3))
        print("ADDBA request : dialog %d, parameters 0x%04x = %s" %
              (frame[body + 2], le16(frame, body + 3), describe(p)))
        print("                timeout 0x%04x, starting sequence 0x%04x "
              "(SN %d, fragment %d)" %
              (le16(frame, body + 5), le16(frame, body + 7),
               le16(frame, body + 7) >> 4, le16(frame, body + 7) & 15))
        for key in ("amsdu", "immediate", "tid", "buffer"):
            if p[key] != OS2[key]:
                print("  differs from OS/2: %s Linux %d, OS/2 %d" %
                      (key, p[key], OS2[key]))
        if all(p[key] == OS2[key] for key in OS2):
            print("  parameters equal the OS/2 request (timeout not compared)")
    elif action == 1:
        p = params(le16(frame, body + 5))
        print("ADDBA response: dialog %d, status %d, parameters 0x%04x = %s, "
              "timeout 0x%04x" % (frame[body + 2], le16(frame, body + 3),
                                  le16(frame, body + 5), describe(p),
                                  le16(frame, body + 7)))
    elif action == 2:
        p = le16(frame, body + 2)
        print("DELBA         : TID %d, initiator %d, reason %d" %
              ((p >> 12) & 15, (p >> 11) & 1, le16(frame, body + 4)))
    else:
        print("block-ack action %d (not decoded)" % action)
    print("frame bytes (hex):")
    print(frame[:min(skblen, len(frame))].hex())
    return True


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: iwl-addba-decode.py iwl-tx-payloads.txt")
    count = 0
    other = 0
    short = 0
    for number, stamp, txq, skblen, frame in frames(sys.argv[1]):
        if len(frame) < 26 or (frame[0] & 0xfc) != 0xd0:
            continue                       # not a management action frame
        body = 32 if frame[1] & 0x40 else 24
        if len(frame) > body and frame[body] == 3:
            if show(number, stamp, txq, skblen, frame):
                count += 1
            else:
                short += 1
        else:
            other += 1
    if not count and not short:
        sys.exit("no block-ack action frame found in %s (%d other action "
                 "frames); the body is only in the capture when the frame "
                 "dump is on (iwl-capture.sh, TX_FRAME_CHUNKS)" %
                 (sys.argv[1], other))
    print("=" * 72)
    print("%d block-ack frame(s) decoded, %d too short, %d other action "
          "frame(s) skipped" % (count, short, other))


if __name__ == "__main__":
    main()
