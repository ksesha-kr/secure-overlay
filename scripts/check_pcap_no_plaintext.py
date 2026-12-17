from pathlib import Path
import struct, sys


def check(path, marker):
    data = Path(path).read_bytes()
    if data[:4] != bytes.fromhex("d4c3b2a1") or len(data) < 24 or not marker:
        raise ValueError("invalid pcap or marker")
    offset = 24
    streams = {}
    count = 0
    while offset < len(data):
        _, _, n, orig = struct.unpack_from("<IIII", data, offset)
        offset += 16
        if n != orig or offset + n > len(data) or n < 54:
            raise ValueError("truncated packet")
        p = data[offset : offset + n]
        offset += n
        if p[12:14] != b"\x08\x00" or p[23] != 6:
            continue
        t = 14 + (p[14] & 15) * 4
        payload = p[t + (p[t + 12] >> 4) * 4 :]
        if payload:
            count += 1
            streams.setdefault(p[26:34] + p[t : t + 4], []).append(
                (int.from_bytes(p[t + 4 : t + 8], "big"), payload)
            )
    if (
        not count
        or marker in data
        or any(
            marker in b"".join(v for _, v in sorted(set(parts)))
            for parts in streams.values()
        )
    ):
        raise ValueError("empty capture or exposed marker")
    return count


if __name__ == "__main__":
    print("TCP payload packets checked:", check(sys.argv[1], sys.argv[2].encode()))
