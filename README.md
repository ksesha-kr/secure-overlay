# Secure Overlay

Учебная P2P-сеть на Python. Узлы находят друг друга через Kademlia DHT и передают зашифрованные сообщения и файлы через три ретранслятора.

## Установка

Нужен Python 3.12. Выполни команды из папки проекта.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,report]" -c requirements.txt
```

## Быстрая проверка

```bash
python -m pytest -q
python scripts/demo.py --text "Привет!"
python scripts/demo.py --file README.md
```

## Эксперименты

Полный запуск поднимает сеть из 20 узлов и проверяет четыре схемы подключения. Результаты и графики сохраняются в новой папке внутри `runs/`.

```bash
python scripts/accept.py
```

[Результаты](results/) · [Запуск netem в Docker](USERGUIDE.md) · [Архитектура](ARCHITECTURE.md) · [Протокол](PROTOCOL.md)
