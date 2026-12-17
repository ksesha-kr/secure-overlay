import asyncio, hashlib, re, secrets
from pathlib import Path
import cbor2

MAGIC = b"\x00SOF1"
BLOCK = 48 * 1024
LIMIT = 16 * 1024 * 1024


def packets(name, data, limit=LIMIT):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", name) or len(data) > limit:
        raise ValueError("invalid filename or size")
    uid = secrets.token_bytes(16)
    count = (len(data) + BLOCK - 1) // BLOCK
    yield MAGIC + cbor2.dumps(
        [uid, -1, name, len(data), hashlib.sha256(data).digest(), count]
    )
    for i in range(count):
        yield MAGIC + cbor2.dumps([uid, i, data[i * BLOCK : (i + 1) * BLOCK]])


class Receiver:
    def __init__(self, root, timeout=30, limit=LIMIT):
        self.root = Path(root)
        self.timeout = timeout
        self.limit = limit
        self.pending = {}

    def accept(self, sender, body):
        uid, i, *fields = cbor2.loads(body[len(MAGIC) :])
        if not isinstance(uid, bytes) or len(uid) != 16 or type(i) != int:
            raise ValueError("invalid id")
        key = (sender, uid)
        if i == -1:
            name, size, digest, count = fields
            if (
                not isinstance(name, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", name)
                or type(size) != int
                or not 0 <= size <= self.limit
                or type(count) != int
                or count != (size + BLOCK - 1) // BLOCK
                or not isinstance(digest, bytes)
                or len(digest) != 32
                or key in self.pending
                or len(self.pending) >= 4
            ):
                raise ValueError("invalid metadata or capacity")
            buf = bytearray()
        else:
            name, size, digest, count, buf, timer = self.pending[key]
            (block,) = fields
            if (
                not isinstance(block, bytes)
                or i * BLOCK != len(buf)
                or len(block) != min(BLOCK, size - len(buf))
            ):
                raise ValueError("duplicate or malformed block")
            timer.cancel()
            del self.pending[key]
            buf.extend(block)
        if len(buf) < size:
            timer = asyncio.get_running_loop().call_later(
                self.timeout, self.pending.pop, key, None
            )
            self.pending[key] = (name, size, digest, count, buf, timer)
            return
        if hashlib.sha256(buf).digest() != digest:
            raise ValueError("checksum")
        self.root.mkdir(parents=True, exist_ok=True)
        dest = self.root / name
        with dest.open("xb") as f:
            try:
                f.write(buf)
                f.flush()
            except OSError:
                dest.unlink(missing_ok=True)
                raise
        return dest
