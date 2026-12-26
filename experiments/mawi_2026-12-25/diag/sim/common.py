"""Reading of classic captures, shared by both rule sets. frames(m) gives (time in microseconds, start of IP header, end of frame), tcp4(m, i, end) the fields of one IPv4 TCP packet or None."""
import struct
def frames(m):
    assert bytes(m[:4]) == b"\xd4\xc3\xb2\xa1"; link = struct.unpack("<I", m[20:24])[0] & 0xFFFF; assert link in (1, 113), link
    rec = struct.Struct("<IIII"); pos, end = 24, len(m); l2 = 14 if link == 1 else 16
    while pos + 16 <= end:
        s, u, cap, _ = rec.unpack_from(m, pos); d = pos + 16; pos = d + cap
        if pos > end: return
        yield s * 10**6 + u, d + l2, pos
H = struct.Struct("!HHIIBBH")
def tcp4(m, i, end):      # AFTER THE RESULT, a diagnosis and no prediction: a packet of which the capture holds less than its IP length is skipped
    return None if i + (m[i + 2] << 8 | m[i + 3]) > end else _tcp4(m, i, end)
def _tcp4(m, i, end):
    """source, destination, source port, destination port, seq, ack, header length, flags, window, ttl, ip id, ip length, ip header length, offset of the TCP header"""
    if i + 40 > end or m[i - 2:i] != b"\x08\x00" or m[i] >> 4 != 4 or m[i + 9] != 6: return None
    h = (m[i] & 15) * 4; j = i + h
    if (m[i + 6] << 8 | m[i + 7]) & 0x1FFF or j + 20 > end: return None                # later fragments are not modeled
    sp, dp, sq, ak, off, fl, win = H.unpack_from(m, j)
    return bytes(m[i + 12:i + 16]), bytes(m[i + 16:i + 20]), sp, dp, sq, ak, (off >> 4) * 4, fl, win, m[i + 8], m[i + 4] << 8 | m[i + 5], m[i + 2] << 8 | m[i + 3], h, j
