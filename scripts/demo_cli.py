import asyncio, json, hashlib, logging, secrets, socket, sys, tempfile, time, argparse, subprocess
from pathlib import Path
from datetime import datetime, timezone
from statistics import mean


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
if sys.version_info < (3, 11):
    sys.exit("Нужен Python 3.11 или новее. Рекомендуется Python 3.12.")
if not (ROOT / "src/overlay/node.py").exists():
    sys.exit("Помести demo_cli.py в папку scripts проекта secure-overlay.")
try:
    from overlay.node import Node
except ModuleNotFoundError as e:
    sys.exit(
        f"Нет модуля {e.name}. В корне проекта выполни python -m pip install -r requirements.txt"
    )
from overlay.config import Config
from overlay.pool import Pool
from overlay.records import record_key_node


def nid(n):
    return n.identity.node_id


def verify(condition, msg):
    if not condition:
        raise RuntimeError(msg)


def ms(t):
    return round((time.perf_counter() - t) * 1000, 2)


class Demo:
    def __init__(self):
        self.nodes = []
        self.events = []
        self.tmp = None

    async def close(self):
        for v in self.nodes:
            await v.stop()
        if self.tmp:
            self.tmp.cleanup()
        self.nodes = []
        self.events = []

    def index(self, v):
        return self.nodes.index(v) + 1

    def routes(self):
        return [
            [self.index(self.ids[h.node_id]) for h in p.route.hops]
            for p in self.pool.paths
        ]

    async def start(self):
        if self.tmp is not None:
            await self.close()
        self.tmp = tempfile.TemporaryDirectory()
        self.out = (
            ROOT / "runs" / datetime.now(timezone.utc).strftime("demo-%Y%m%d-%H%M%S-%f")
        )
        self.out.mkdir(parents=True)
        ports = []
        for i in range(20):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            ports.append(s)
        nums = [s.getsockname()[1] for s in ports]
        for s in ports:
            s.close()
        for i, port in enumerate(nums):
            cfg = Config(
                state_dir=Path(self.tmp.name) / str(i),
                listen_host="127.0.0.1",
                listen_port=port,
                bootstrap_peers=[] if not i else [dict(host="127.0.0.1", port=nums[0])],
                tunnel_ttl_s=1800,
                refresh_interval=1800,
            )
            v = Node(cfg)
            self.nodes.append(v)
            await v.start()
        self.ids = {nid(v): v for v in self.nodes}
        for v in self.nodes:
            await v.bootstrap()
        self.a = max(
            (n for n in self.nodes if n.routing_table.contact_count() < 19),
            key=lambda n: n.routing_table.contact_count(),
        )
        a = self.a
        known = [
            self.index(self.ids[c.node_id]) for c in a.routing_table.all_contacts()
        ]
        self.b = next(
            v for v in reversed(self.nodes) if v != a and self.index(v) not in known
        )
        try:
            version = subprocess.check_output(
                ["git", "rev-parse", "--short", "HEAD"],
                cwd=ROOT,
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()
        except (OSError, subprocess.CalledProcessError):
            version = None
        return dict(
            a=self.index(a),
            b=self.index(self.b),
            known=known,
            ports=nums,
            ids=[i.hex() for i in self.ids],
            version=version,
            started=datetime.now(timezone.utc).isoformat(),
            folder=str(self.out.relative_to(ROOT)),
            config={k: v for k, v in vars(a.config).items() if k != "state_dir"},
        )

    async def lookup(self):
        a, b = self.a, self.b
        verify(
            not a.routing_table.get(nid(b)), "Адрес уже известен. Перезапустите стенд."
        )
        t = time.perf_counter()
        found = await a.find_node(nid(b))
        s = a.last_lookup
        verify(
            any(c.node_id == nid(b) for c in found) and s.iterations >= 2,
            "Цель не найдена через посредника",
        )
        labels = {k.hex()[:16]: self.index(v) for k, v in self.ids.items()}
        return dict(
            rounds=[[labels[x] for x in row] for row in s.queried_by_iteration],
            rpc=s.rpc_count,
            ms=ms(t),
        )

    async def replica(self):
        b = self.b
        key = record_key_node(nid(b))
        verify(await b.publish_own_record(), "Нет кворума STORE")
        holders = [v for v in self.nodes if v != b and await v.storage.get(key)]
        verify(len(holders) >= 3, "Меньше трёх удалённых копий")
        victim = next(v for v in holders if v != self.a)
        reader = next(
            v
            for v in self.nodes
            if v not in holders + [b, self.a] and v.routing_table.contact_count() >= 4
        )
        verify(await reader.storage.get(key) is None, "Запись уже в кэше")
        await victim.stop()
        try:
            rec = await reader.resolve(nid(b))
            verify(rec and rec.node_id == nid(b), "FIND_VALUE не вернул запись")
            rec.validate()
        finally:
            await victim.start()
        return dict(
            holders=list(map(self.index, holders)),
            victim=self.index(victim),
            reader=self.index(reader),
            seq=rec.sequence_number,
        )

    async def deliver(self, text):
        start = time.perf_counter()
        mid = await self.pool.send(text.encode())
        msg = await asyncio.wait_for(self.b.tunnel_manager.inbox.get(), 3)
        verify(
            msg.body == text.encode()
            and msg.message_id == mid
            and msg.sender_node_id == nid(self.a),
            "Ошибка проверки доставки",
        )
        return dict(mid=mid.hex(), text=msg.body.decode(), ms=ms(start))

    async def message(self, text):
        self.pool = Pool(self.a, nid(self.b))
        await self.pool.measure()
        await self.pool.prepare()
        manager = self.a.tunnel_manager
        send = manager._send_data_along_route

        async def capture(tunnel, data, timeout):
            if data.direction == "app":
                self.frame = (tunnel, data)
            return await send(tunnel, data, timeout)

        manager._send_data_along_route = capture
        try:
            result = await self.deliver(text)
        finally:
            manager._send_data_along_route = send
        return dict(
            **result,
            routes=self.routes(),
            cipher=self.frame[1].encrypted_payload.hex()[:48],
        )

    async def replay(self):
        ack = await self.a.tunnel_manager._send_data_along_route(*self.frame, timeout=5)
        verify(
            ack
            and not ack.success
            and ack.reason.startswith("decrypt:")
            and self.b.tunnel_manager.inbox.empty(),
            "Отклонение повтора не подтверждено",
        )
        return dict(reason=ack.reason)

    async def outage(self, relay):
        old = self.routes()[0]
        verify(relay in old[1:-1], "Выберите узел активного туннеля")
        await self.nodes[relay - 1].stop()
        result = await self.deliver("Связь восстановлена")
        verify(
            self.pool.events and relay not in self.routes()[0],
            "Резервный путь не подтверждён",
        )
        await self.pool.replenish()
        return dict(
            **result,
            old=old,
            relay=relay,
            routes=self.routes(),
            events=list(self.pool.events),
        )

    async def file(self):
        data = secrets.token_bytes(128 * 1024)
        name = "demo.bin"
        self.b.tunnel_manager.files.root = self.out / "received"
        (self.out / name).write_bytes(data)
        t = time.perf_counter()
        await self.pool.send_file(name, data)
        received = (self.out / "received" / name).read_bytes()
        verify(data == received, "Файлы отличаются")
        return dict(
            routes=self.routes(),
            ms=ms(t),
            source=hashlib.sha256(data).hexdigest(),
            received=hashlib.sha256(received).hexdigest(),
            size=len(data),
        )


def label(n):
    return f"N{n:02d}"


def route(path):
    return " -> ".join(map(label, path))


def clean(s):
    return "".join(c for c in s if c.isprintable())[:100].strip()


async def ask(prompt):
    print(prompt, end="", flush=True)
    loop = asyncio.get_running_loop()
    future = loop.create_future()

    def read():
        loop.remove_reader(sys.stdin)
        future.set_result(sys.stdin.readline())

    loop.add_reader(sys.stdin, read)
    try:
        answer = await future
        if not answer:
            raise EOFError
        return clean(answer)
    finally:
        loop.remove_reader(sys.stdin)


def evidence():
    data = {}
    for folder in ["netem/run2", "control"]:
        p = ROOT / "results" / folder / "control.pcap"
        if p.is_file():
            from check_pcap_no_plaintext import check

            count = check(p, b"OVERLAY-CONTROL-49327")
            print(f"  {p.relative_to(ROOT)}")
            print(f"  TCP-пакетов с данными: {count}. Открытый маркер не найден.")
            data["pcap"] = dict(path=str(p.relative_to(ROOT)), packets=count)
            break
    if not data:
        print("  Архивный pcap отсутствует. Проверка пропущена.")
    for folder in ["netem/run2", "netem"]:
        p = ROOT / "results" / folder / "lab.json"
        if not p.is_file():
            continue
        raw = json.loads(p.read_text(encoding="utf-8"))
        verify(raw["mode"] == "netem", "Неверный тип опыта")
        print(f"  {p.relative_to(ROOT)}")
        print("  Первая отправка исключена. Время с подтверждением, мс:")
        means = []
        for phase, name in [("baseline", "Без задержки"), ("delay_2ms", "netem +2 мс")]:
            values = [q["ms"] for q in raw["samples"] if q["phase"] == phase]
            verify(bool(values), "Нет данных " + phase)
            means.append(mean(values))
            print(f"  {name:13} " + "  ".join(f"{x:.2f}" for x in values))
        print(
            f"  Среднее: {means[0]:.2f} -> {means[1]:.2f} мс. Рост в {means[1] / means[0]:.2f} раза."
        )
        data["netem"] = dict(path=str(p.relative_to(ROOT)), means=means)
        break
    if "netem" not in data:
        print("  Архив netem отсутствует. Сравнение пропущено.")
    return data


async def main():
    parser = argparse.ArgumentParser(
        description="Демонстрация Secure Overlay в терминале"
    )
    parser.add_argument("--auto", action="store_true", help="без пауз и вопросов")
    parser.add_argument("--message", help="текст для передачи")
    parser.add_argument(
        "--relay",
        type=int,
        choices=(1, 2, 3),
        help="позиция ретранслятора на активном пути",
    )
    args = parser.parse_args()
    auto = args.auto or not sys.stdin.isatty()
    logging.disable(logging.WARNING)
    demo = Demo()

    async def section(i, title):
        if i > 1 and not auto:
            await ask("\n[Enter] Далее — " + title + "   ")
        print(f"\n[{i}/8] {title}\n" + "─" * 60, flush=True)

    async def run(name, func, *params):
        async with asyncio.timeout(90):
            data = await func(*params)
        demo.events.append(dict(stage=name, **data))
        (demo.out / "log.json").write_text(
            json.dumps(demo.events, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return data

    print("SECURE OVERLAY  /  Живая демонстрация TCP на Linux")
    if not auto:
        print("Enter — продолжить или принять предложенный вариант. Ctrl+C — выход.")
    try:
        await section(1, "Запуск сети")
        print(
            "  Запускаю 20 серверов на 127.0.0.1. Начальная схема — звезда.", flush=True
        )
        s = await run("network", demo.start)
        a, b = label(s["a"]), label(s["b"])
        print("  [OK] 20 узлов  |  k = 4  |  α = 3  |  R = 3")
        if s["version"]:
            print("  Git HEAD:", s["version"])
        print(f"  Отправитель {a}. В таблице {len(s['known'])} из 19 контактов.")
        print("  " + " ".join(map(label, s["known"])))
        print(f"  Цель {b} отсутствует в таблице. NodeID: {s['ids'][s['b'] - 1][:16]}…")
        await section(2, "Поиск адресата в Kademlia")
        d = await run("lookup", demo.lookup)
        for k, r in enumerate(d["rounds"], 1):
            print(f"  FIND_NODE · раунд {k}: " + ", ".join(map(label, r)))
        print(
            f"  [OK] Найден {b} на порту {s['ports'][s['b'] - 1]}. RPC: {d['rpc']}. {d['ms']} мс."
        )
        await section(3, "Чтение записи после отказа хранителя")
        d = await run("replicas", demo.replica)
        print("  STORE · удалённые копии:", ", ".join(map(label, d["holders"])))
        print(
            f"  Остановлен {label(d['victim'])}. Узел {label(d['reader'])} запросил запись без кэша."
        )
        print(
            f"  [OK] FIND_VALUE · версия {d['seq']}, подпись верна. Хранитель запущен снова."
        )
        await section(4, "Защищённое сообщение через три ретранслятора")
        text = args.message or (
            "" if auto else await ask("  Текст [Привет, комиссия!]: ")
        )
        d = await run("message", demo.message, clean(text) or "Привет, комиссия!")
        for title, path in zip(["Активный", "Резерв 1", "Резерв 2"], d["routes"]):
            print(f"  {title}   {route(path)}")
        print("  Фрагмент шифротекста:", d["cipher"][:32] + "…")
        print(f"  [OK] {b} получил «{d['text']}». ACK за {d['ms']} мс.")
        print("  ID сообщения:", d["mid"])
        await section(5, "Защита от повтора")
        await run("replay", demo.replay)
        print("  [OK] Тот же шифротекст отклонён. Повторных доставок: 0.")
        await section(6, "Остановка активного ретранслятора")
        path = demo.routes()[0]
        print("  До отказа:  " + route(path))
        print(
            "  Позиции:    "
            + "   ".join(f"{j} = {label(n)}" for j, n in enumerate(path[1:-1], 1))
        )
        choice = str(args.relay or 1)
        if not args.relay and not auto:
            while True:
                choice = await ask("  Какую позицию отключить? 1, 2 или 3 [1]: ") or "1"
                if choice in ("1", "2", "3"):
                    break
                print("  Введи номер позиции от 1 до 3.")
        relay = path[int(choice)]
        print(f"  Останавливаю {label(relay)} и отправляю новое сообщение…", flush=True)
        d = await run("outage", demo.outage, relay)
        print("  После:      " + route(d["routes"][0]))
        print(f"  [OK] {b} получил «{d['text']}» за {d['ms']} мс.")
        print(f"  Туннелей после пополнения пула: {len(d['routes'])}.")
        await section(7, "Передача файла после отказа")
        d = await run("file", demo.file)
        print("  SHA-256 исходного и полученного файла:")
        print("  " + d["source"] + "\n  " + d["received"])
        print(f"  [OK] Совпадают все {d['size']} байт. Время: {d['ms']} мс.")
        await section(8, "Архивные данные · pcap и netem на Mac")
        data = evidence()
        demo.events.append(dict(stage="archive", **data))
        (demo.out / "log.json").write_text(
            json.dumps(demo.events, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print("\n[OK] Живые проверки завершены. Журнал и оба файла:")
        print("  " + str(demo.out.relative_to(ROOT)))
    finally:
        await demo.close()
        print("\nСерверы остановлены.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, EOFError):
        print("Показ прерван.")
        sys.exit(130)
    except Exception as exc:
        sys.exit(f"[ОШИБКА] {type(exc).__name__}: {exc}")
