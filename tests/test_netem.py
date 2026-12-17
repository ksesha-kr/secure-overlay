from pathlib import Path
import json
import pytest
from scripts.lab import check_links
from scripts.analyze_netem import summarize


def test_desktop_interfaces():
    links = [
        dict(ifname="lo", flags=["UP", "LOOPBACK"]),
        dict(ifname="gre0", flags=["NOARP"]),
    ]
    check_links(links)
    with pytest.raises(RuntimeError):
        check_links(links + [dict(ifname="eth0", flags=["UP"])])
    with pytest.raises(RuntimeError):
        check_links([])


def test_mac_run():
    raw = json.loads(Path("results/netem/lab.json").read_text())
    first, baseline, delay = summarize(raw)
    assert [first[1], baseline[1], delay[1]] == [1, 5, 5]
    assert baseline[4] == pytest.approx(3.1837166)
    assert delay[4] == pytest.approx(57.5351332)
    assert len(raw["routes"]) == 3 and all(
        len(set(route)) == 5 for route in raw["routes"]
    )
    raw["samples"][1]["id"] = raw["samples"][0]["id"]
    with pytest.raises(ValueError):
        summarize(raw)
    raw["samples"].pop()
    with pytest.raises(ValueError):
        summarize(raw)


@pytest.mark.parametrize("secure", [False, True])
async def test_rpc_rejects_mismatched_response(tmp_path, secure, monkeypatch):
    from overlay.node import Node
    from overlay.config import Config
    from overlay.framing import FrameError, Frame, MSG_PONG, write_frame
    from overlay.secure_channel import SecureChannel

    node = Node(
        Config(
            state_dir=tmp_path,
            listen_host="127.0.0.1",
            listen_port=0,
            require_secure_channel=secure,
        )
    )

    async def wrong(frame, channel):
        response = Frame(1, MSG_PONG, 0, bytes(x ^ 255 for x in frame.request_id), b"")
        if isinstance(channel, SecureChannel):
            await channel.send(response)
        else:
            await write_frame(channel, response)

    monkeypatch.setattr(node.transport, "_dispatch", wrong)
    await node.start()
    try:
        port = node.transport._server.sockets[0].getsockname()[1]
        with pytest.raises(FrameError, match="request id mismatch"):
            await node.transport.send_ping("127.0.0.1", port)
    finally:
        await node.stop()
