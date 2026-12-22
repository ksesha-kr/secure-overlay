import asyncio, time, sys, shlex, logging, subprocess, socket, json, os, struct, tempfile, secrets
from pathlib import Path
from dataclasses import replace
from contextlib import asynccontextmanager
from demo_cli import Demo, ROOT, nid, ms, verify, Config, Node, Pool
from overlay.records import record_key_alias
from overlay.crypto import ake
from overlay.messages import TunnelData
from overlay.framing import Frame, FrameError, MAX_FRAME_PAYLOAD
from analyze_netem import summarize

HELP = """info | ids | lookup [goal|missing|N07|hex|127.0.0.1:порт] [alpha] [timeout]
store [ключ] [R] [позиции 1,2 или all или 0] [TTL] | read ключ
route [3..6] | send фраза | replay | fail позиция | receiver | restart
size байты | bind [N07|hex] | seed [цель] | timeout секунды [Nxx]
join [127.0.0.1:0] | reset [k] [R] [alpha] [цель Nxx]
ttl [120..300] [ключ] | check | data | version | quit"""


def version():
    for args in [
        ["rev-parse", "HEAD"],
        ["tag", "--points-at", "HEAD"],
        ["status", "--short", "-uno"],
    ]:
        p = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
        print(p.stdout.strip() or ("нет" if args[0] == "tag" else p.stderr.strip()))


def data():
    f = ROOT / "results/netem/run2/lab.json"
    samples = json.loads(f.read_text())
    print(f.relative_to(ROOT), "→ scripts/analyze_netem.py • summarize")
    for x in samples["samples"]:
        print(x["phase"], x["ms"], x["id"][:8])
    _, a, b = summarize(samples)
    print(
        "Первая отправка исключена: %.3f → %.3f мс, ×%.3f" % (a[4], b[4], b[4] / a[4])
    )


def scan(path, marker, port):
    raw = Path(path).read_bytes()
    verify(
        len(raw) >= 24 and raw[:4] == bytes.fromhex("d4c3b2a1"),
        "Нужен обычный pcap tcpdump (-w), не pcapng",
    )
    offset = {1: 14, 0: 4, 108: 4, 12: 0, 101: 0, 113: 16, 276: 20}.get(
        struct.unpack_from("<I", raw, 20)[0] & 0xFFFF
    )
    verify(offset is not None, "Неизвестный тип канала pcap")
    streams = {}
    i = 24
    n = 0
    while i < len(raw):
        _, _, l, orig = struct.unpack_from("<IIII", raw, i)
        i += 16
        verify(l == orig and i + l <= len(raw), "Неполный пакет")
        p = raw[i + offset : i + l]
        i += l
        if len(p) < 40 or p[0] >> 4 != 4 or p[9] != 6:
            continue
        t = (p[0] & 15) * 4
        if port not in struct.unpack_from("!HH", p, t):
            continue
        body = p[t + 4 * (p[t + 12] >> 4) :]
        if body:
            n += 1
            streams.setdefault(p[12:20] + p[t : t + 4], set()).add(
                (int.from_bytes(p[t + 4 : t + 8], "big"), body)
            )
    verify(n and marker, "Нет TCP-данных на этом порту или пустой маркер")
    found = any(marker in b"".join(v for _, v in sorted(s)) for s in streams.values())
    print("TCP с данными:", n, "порт", port, "фраза открытым текстом:", found)
    return found


@asynccontextmanager
async def stopped(nodes):
    down = []
    try:
        for v in nodes:
            await v.stop()
            down.append(v)
        yield
    finally:
        for v in down:
            await v.start()


class Lab(Demo):
    async def boot(self, k="4", r="3", alpha="3", target="auto"):
        base = Config(
            state_dir=Path("."),
            k_bucket_size=int(k),
            replication_factor=int(r),
            alpha=int(alpha),
            tunnel_ttl_s=1800,
            refresh_interval=1800,
        )
        goal = None if target == "auto" else int(target.upper().removeprefix("N"))
        verify(goal is None or 1 <= goal <= 20, "Цель N01..N20")
        await self.close()
        t = time.perf_counter()
        self.base = base
        self.tmp = tempfile.TemporaryDirectory()
        self.pool = self.frame = self.cap = None
        for i in range(20):
            await self.add("127.0.0.1:0", False)
        for v in self.nodes:
            await v.bootstrap()
        self.ids = {nid(v): v for v in self.nodes}
        options = [
            (a, b)
            for a in self.nodes[1:]
            for b in reversed(self.nodes)
            if a != b
            and (not goal or self.index(b) == goal)
            and not a.routing_table.get(nid(b))
        ]
        if not options:
            goal = goal or 20
            b = self.nodes[goal - 1]
            options = [(a, b) for a in self.nodes[1:] if a != b]
        verify(options, "Нет пары для поиска. Выполни reset с меньшим k")
        self.a, self.b = max(
            options, key=lambda pair: pair[0].routing_table.contact_count()
        )
        print("Старт, мс:", ms(t))

        self.info()

    async def add(self, address="127.0.0.1:0", live=True):
        host, p = address.rsplit(":", 1)
        verify(host == "127.0.0.1", "Только локальный стенд 127.0.0.1")
        with socket.socket() as sock:
            sock.bind((host, int(p)))
            port = sock.getsockname()[1]
        cfg = replace(
            self.base,
            listen_host=host,
            listen_port=port,
            state_dir=Path(self.tmp.name) / str(len(self.nodes)),
            bootstrap_peers=[dict(host=host, port=self.nodes[0].config.listen_port)]
            if self.nodes
            else [],
        )
        v = Node(cfg)
        await v.start()
        self.nodes.append(v)
        if live:
            self.ids[nid(v)] = v
            await v.bootstrap()
            print(
                self.label(v),
                nid(v).hex(),
                host,
                port,
                "контактов",
                v.routing_table.contact_count(),
            )

    def label(self, v):
        return "N%02d" % self.index(v)

    def info(self):
        a, b = self.a, self.b
        table = a.routing_table
        print(
            "N",
            len(self.nodes),
            "k",
            a.config.k_bucket_size,
            "α",
            a.config.alpha,
            "R",
            b.config.replication_factor,
            "от",
            self.label(a),
            "к",
            self.label(b),
            nid(b).hex(),
        )
        print(
            "Контактов",
            table.contact_count(),
            "цель известна:",
            bool(table.get(nid(b))),
        )
        for i, bucket in enumerate(table.buckets):
            if len(bucket):
                print(
                    "bucket",
                    i,
                    *[self.label(self.ids[c.node_id]) for c in bucket.contacts],
                )

    def target(self, s):
        if s == "goal":
            return nid(self.b)
        if s == "missing":
            return bytes(32)
        if ":" in s:
            for v in self.nodes:
                if s == f"127.0.0.1:{v.config.listen_port}":
                    return nid(v)
            raise ValueError("Адрес вне стенда")
        if len(s) == 64:
            return bytes.fromhex(s)
        i = int(s.upper().removeprefix("N"))
        verify(1 <= i <= len(self.nodes), "Неверный номер")
        return nid(self.nodes[i - 1])

    async def look(self, target="goal", alpha=None, timeout=None):
        a = self.a
        key = self.target(target)
        cfg = a.config
        a.config = replace(
            cfg,
            alpha=int(alpha or cfg.alpha),
            lookup_timeout_s=float(timeout or cfg.lookup_timeout_s),
        )
        try:
            print(
                "FIND_NODE",
                key.hex(),
                "α",
                a.config.alpha,
                "тайм-аут",
                a.config.lookup_timeout_s,
            )
            t = time.perf_counter()
            contacts = await a.find_node(key)
            s = a.last_lookup
            with (self.folder / "initiator.log").open("a") as f:
                print(self.label(a), vars(s), file=f)
            print(
                "Раунды",
                s.queried_by_iteration,
                "RPC",
                s.rpc_count,
                "тайм-ауты",
                s.timeouts,
                "ошибки",
                s.errors,
            )
            print(
                "Точное совпадение:",
                any(c.node_id == key for c in contacts),
                "мс",
                ms(t),
            )
        finally:
            a.config = cfg

    async def read(self, key, reader=None):
        keyid = record_key_alias(key)
        if reader is None:
            for v in self.nodes:
                if v != self.b and not await v.storage.get(keyid):
                    reader = v
                    break
        verify(
            reader and not await reader.storage.get(keyid), "Нет независимого читателя"
        )
        rec = await reader.resolve_alias(key)
        if rec:
            rec.validate()
        print(
            self.label(reader),
            "FIND_VALUE",
            key,
            "подпись верна, версия" if rec else "запись не получена",
            rec.sequence_number if rec else "",
            rec.addresses if rec else "",
        )

    async def store(self, key="ks", r=None, stop="1", ttl="240"):
        b = self.b
        cfg = b.config
        keyid = record_key_alias(key)
        verify(120 <= int(ttl) <= 300, "TTL допускается от 120 до 300 с")
        b.config = replace(cfg, replication_factor=int(r or cfg.replication_factor))
        try:
            ok = await b.publish_alias(key, int(ttl))
        finally:
            b.config = cfg
        seq = b._seq
        holders = []
        readers = []
        for v in self.nodes:
            if v == b:
                continue
            rec = await v.storage.get(keyid)
            if rec and rec.sequence_number == seq:
                holders.append(v)
            elif not rec:
                readers.append(v)
        print(
            "STORE",
            key,
            keyid.hex(),
            "кворум",
            ok,
            "версия",
            seq,
            "копии",
            list(map(self.label, holders)),
        )
        verify(ok and readers, "Нет кворума или читателя. Попробуй новый ключ")
        idx = (
            list(range(1, len(holders) + 1))
            if stop == "all"
            else ([] if stop == "0" else [int(x) for x in stop.split(",")])
        )
        verify(all(1 <= i <= len(holders) for i in idx), "Позиция вне списка копий")
        down = [holders[i - 1] for i in sorted(set(idx))]
        reader = max(readers, key=lambda v: v.routing_table.contact_count())
        async with stopped(down):
            print("Отключены", list(map(self.label, down)), "владелец остаётся онлайн")
            await self.read(key, reader)
        print("Хранители снова онлайн")

    async def route(self, n="3"):
        n = int(n)
        verify(3 <= n <= 6, "Допустимо 3–6 посредников")
        verify(await self.b.publish_own_record(), "Нет кворума адресной записи")
        await self.a.find_node(nid(self.b))
        self.pool = Pool(self.a, nid(self.b))
        self.frame = self.cap = None
        await self.pool.measure()
        await self.pool.prepare(relays=n)
        self.n = n
        for i, path in enumerate(self.routes()):
            print("Резерв" if i else "ACTIVE", path)
        port = self.nodes[self.routes()[0][1] - 1].config.listen_port
        self.port = port
        self.pcap = self.folder / f"{port}-{secrets.token_hex(3)}.pcap"
        interface = "lo0" if sys.platform == "darwin" else "lo"
        print(
            f"sudo tcpdump -i {interface} -n -s 0 -U -w - 'tcp port {port} and host 127.0.0.1' > {self.pcap.relative_to(ROOT)}"
        )

    async def send(self, *words):
        self.cap = None
        phrase = " ".join(words) or "KS-Overlay-42"
        if not self.pool or not self.pool.paths:
            await self.route()
        tm = self.a.tunnel_manager
        old = tm._send_data_along_route
        self.frame = None

        async def capture(tunnel, data, timeout):
            if data.direction == "app":
                self.frame = (tunnel, data)
            return await old(tunnel, data, timeout)

        tm._send_data_along_route = capture
        try:
            res = await self.deliver(phrase)
        finally:
            tm._send_data_along_route = old
        self.cap = (
            phrase.encode()
            if self.nodes[self.routes()[0][1] - 1].config.listen_port == self.port
            else None
        )
        print(
            "ACK + inbox:",
            phrase[:80],
            len(phrase.encode()),
            "байт, id",
            res["mid"],
            "мс",
            res["ms"],
        )

    async def fail(self, i="2"):
        if not self.pool or not self.pool.paths:
            await self.route()
        verify(self.pool.paths, "Сначала route")
        path = self.pool.paths[0]
        before = self.routes()[0]
        i = int(i)
        verify(1 <= i < len(before) - 1, "Выбери позицию посредника")
        victim = self.nodes[before[i] - 1]
        print(path.state.name, before, "выключаю", self.label(victim))
        async with stopped([victim]):
            res = await self.deliver((self.cap or b"KS-Overlay-42").decode())
            print(
                path.state.name,
                "→",
                self.pool.paths[0].state.name,
                self.routes()[0],
                "новый id",
                res["mid"],
                "ACK + inbox",
                res["ms"],
                "мс",
            )
            verify(
                path.state.name == "DEGRADED"
                and self.index(victim) not in self.routes()[0],
                "Переход не подтвержден",
            )
            print("Событие", self.pool.events[-1])
            await self.pool.measure()
            await self.pool.prepare(relays=self.n)
        print("Узел возвращён, путей", len(self.pool.paths))
        self.frame = None
        self.cap = None

    async def restart(self):
        if not self.frame:
            await self.send()
        old = self.frame[1].encrypted_payload
        b = self.b
        idx = self.index(b) - 1
        await b.stop()
        fresh = Node(b.config)
        fresh._seq = b._seq
        await fresh.start()
        self.b = self.nodes[idx] = self.ids[nid(b)] = fresh
        verify(nid(fresh) == nid(b), "Ключ изменился")
        await fresh.bootstrap()
        await self.route()
        await self.send("Новая сессия")
        tunnel, data = self.frame
        self.frame = (tunnel, TunnelData(data.tunnel_id, "app", old))
        print("Новый туннель, старая зашифрованная нагрузка:", await self.replay())

    async def run(self, cmd, *args):
        if cmd == "version":
            version()
        elif cmd == "help":
            print(HELP)
        elif cmd == "info":
            self.info()
        elif cmd == "data":
            data()
        elif cmd == "ids":
            for v in self.nodes:
                print(self.label(v), f"127.0.0.1:{v.config.listen_port}", nid(v).hex())
        elif cmd == "check":
            verify(
                self.cap and self.pcap.exists(),
                "Сначала route, захват, send и Ctrl+C в окне tcpdump",
            )
            scan(self.pcap, self.cap, self.port)
        elif cmd == "replay":
            verify(self.frame, "Сначала send")
            print("Повтор отклонён, новых доставок 0", await self.replay())
        elif cmd == "receiver":
            await self.route()
            async with stopped([self.b]):
                try:
                    await self.pool.send(b"offline", timeout=2)
                except Exception as e:
                    print(
                        "Доставка не подтверждена:",
                        type(e).__name__,
                        e,
                        "событий",
                        len(self.pool.events),
                    )
                else:
                    raise RuntimeError("Неожиданный ACK")
            self.pool = None
            print("Получатель снова онлайн")
        elif cmd == "size":
            n = int(args[0])
            verify(0 < n <= 200000, "1..200000 байт")
            try:
                Frame(1, 0x50, 0, bytes(16), b"x" * n).encode()
                print("Тело без обёрток допустимо", n)
            except FrameError as e:
                print("Лимит кадра", MAX_FRAME_PAYLOAD, e)
            try:
                await self.send("x" * n)
            except Exception as e:
                print("Передача не завершена", type(e).__name__, str(e)[:140])
        elif cmd == "bind":
            ident = self.target(args[0] if args else "goal")
            other = next(v for v in self.nodes if nid(v) != ident)
            _, hello = ake.initiator_start(other.identity)
            hello["node_id"] = ident
            try:
                ake.responder_receive_init(self.b.identity, hello)
            except ake.AKEError as e:
                print("Проверка HELLO_INIT отклонила несоответствие:", e)
            else:
                raise RuntimeError("Принят чужой ключ")
        elif cmd in ("seed", "timeout"):
            v = (
                self.nodes[0]
                if cmd == "seed"
                else self.ids[self.target(args[1])]
                if len(args) > 1
                else self.ids[self.a.routing_table.all_contacts()[0].node_id]
            )
            verify(v != self.a, "Нельзя остановить инициатора")
            print("Останавливаю", self.label(v))
            async with stopped([v]):
                if cmd == "seed":
                    await self.look(*args)
                else:
                    await self.look(self.label(v), timeout=args[0])
            print("Узел возвращён")
        elif cmd == "ttl":
            ttl = int(args[0]) if args else 120
            key = args[1] if len(args) > 1 else secrets.token_hex(4)
            await self.store(key, None, "0", ttl)
            print("Через", ttl + 1, "с выполни read", key, "без reset")
        else:
            methods = {
                "lookup": self.look,
                "store": self.store,
                "read": self.read,
                "route": self.route,
                "send": self.send,
                "fail": self.fail,
                "restart": self.restart,
                "join": self.add,
                "reset": self.boot,
            }
            verify(cmd in methods, "Введи help")
            await methods[cmd](*args)


async def main():
    os.chdir(ROOT)
    os.umask(0o077)
    (ROOT / "runs").mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="def-", dir=ROOT / "runs"))
    logging.basicConfig(filename=folder / "node.log", level=logging.INFO)
    lab = Lab()
    lab.folder = folder
    (folder / "initiator.log").touch()
    print("tail -f", (folder / "initiator.log").relative_to(ROOT))
    version()
    try:
        await lab.boot()
        if len(sys.argv) > 1:
            for command in sys.argv[1:]:
                await lab.run(*shlex.split(command))
            return
        print(HELP)
        while True:
            try:
                line = await asyncio.to_thread(input, "overlay> ")
                words = shlex.split(line)
                if not words:
                    continue
                if words[0] == "quit":
                    break
                await lab.run(*words)
            except EOFError:
                break
            except Exception as e:
                print("Проверка:", type(e).__name__, e)
    finally:
        await lab.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
