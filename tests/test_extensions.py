import asyncio
import pytest
from overlay.files import Receiver, packets, BLOCK
from overlay.framing import Frame, read_frame, MSG_PING
from overlay.pool import Profile


async def test_hundred_frames():
    frames = [
        Frame(1, MSG_PING, 0, i.to_bytes(16, "big"), bytes(i * 11)) for i in range(100)
    ]
    raw = b"".join(f.encode() for f in frames)
    reader = asyncio.StreamReader()

    async def feed():
        for i in range(0, len(raw), 127):
            reader.feed_data(raw[i : i + 127])
            await asyncio.sleep(0)
        reader.feed_eof()

    task = asyncio.create_task(feed())
    for frame in frames:
        assert await read_frame(reader) == frame
    await task


@pytest.mark.parametrize("bad", ["../a", "/tmp/file", "a/b", "a\\b", "..", ""])
def test_name(bad):
    with pytest.raises(ValueError):
        list(packets(bad, b""))


async def test_file(tmp_path):
    r = Receiver(tmp_path, timeout=0.01)
    data = b"Q" * (BLOCK + 1)
    meta, one, two = packets("a.bin", data)
    r.accept(b"a", meta)
    r.accept(b"a", one)
    with pytest.raises(ValueError):
        r.accept(b"a", one)
    assert r.accept(b"a", two).read_bytes() == data
    r.accept(b"a", meta)
    await asyncio.sleep(0.03)
    assert not r.pending
    with pytest.raises(KeyError):
        r.accept(b"a", one)
    with pytest.raises(ValueError):
        list(packets("large", data, 10))
    meta, block = packets("b", b"x")
    r.accept(b"a", meta)
    with pytest.raises(ValueError):
        r.accept(b"a", block[:-1] + b"y")
    assert not (tmp_path / "b").exists()
    r.accept(b"a", next(packets("empty", b"")))
    assert (tmp_path / "empty").read_bytes() == b""


def test_profile():
    p = Profile("127.0.0.0/24")
    p.observe(True, 5)
    initial = p.score()
    p.observe(False, 10)
    assert p.score() < initial and p.streak == 1
    p.observe(True, 3)
    assert p.streak == 0 and p.successes == 2 and p.failures == 1


def test_limits_from_mapping():
    from overlay.config import Config

    cfg = Config.from_mapping(dict(pool_size=4, max_file_bytes=128, lookup_timeout_s=1))
    assert (cfg.pool_size, cfg.max_file_bytes, cfg.lookup_timeout_s) == (4, 128, 1)
    with pytest.raises(ValueError):
        Config.from_mapping(dict(pool_size=0))
    with pytest.raises(ValueError):
        Config.from_mapping(dict(ttl_default=120, republish_interval=100))


async def test_reject_duplicate_file_destination(tmp_path):
    r = Receiver(tmp_path)
    (tmp_path / "old").write_bytes(b"original")
    with pytest.raises(FileExistsError):
        r.accept(b"a", next(packets("old", b"")))
    assert (tmp_path / "old").read_bytes() == b"original"
