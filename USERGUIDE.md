# Руководство

Выполните установку по README. Используйте один терминал с активной виртуальной средой. Ни одна команда не требует ключей пользователя.

## Приложение

```bash
python scripts/demo.py --strategy ranked --text "Защита курсовой"
python scripts/demo.py --strategy random --file README.md
```

Демонстрация поднимает 12 локальных узлов на портах 19600–19611, печатает маршруты в виде последовательностей портов и закрывает серверы. Для текста отображаются идентификатор и результат чтения у адресата. Для файла выводятся путь в новом подкаталоге runs и SHA-256. Допустимо до 16 МиБ. Имя длиной до 120 символов начинается с латинской буквы или цифры, далее допустимы также точки, дефисы и подчёркивания. Содержимое передаётся как байты. Не отправляйте приватные файлы. Запускайте только на своей машине.

## Воспроизведение

```bash
python scripts/experiment.py --schemes star --repeat 1 --out runs/one
python scripts/analyze.py runs/one
python scripts/experiment.py --dht-only --schemes ring tree --repeat 1
python scripts/analyze.py results/main
python scripts/check_pcap_no_plaintext.py results/control/control.pcap OVERLAY-CONTROL-49327
```

Для повторного запуска укажите новое имя каталога или опустите --out. Краткая серия годится для показа. Проверка полного объёма требует четырёх схем и пяти повторений. Для проверки конкретной полной серии в Linux или macOS выполните `OVERLAY_RESULTS=runs/имя python -m pytest -q`. Без переменной тесты читают results/main. Папка analysis содержит summary.csv, buckets.csv и PNG. Пропущенный p95 для n меньше 20 предусмотрен методикой. Если серия оборвалась, последний JSON может быть неполным. Сохраните его для диагностики и запустите новую серию.

## Контейнеры

Для основной серии достаточно Python. Альтернативный запуск с Docker Compose v2

```bash
docker compose build experiment
docker compose run --rm experiment
```

Свежие файлы появятся в runs. Для анализа выполните на хосте `python scripts/analyze.py runs/имя`. Сборка требует доступа контейнеров к PyPI, для lab также к Debian. При ошибке доверия к центру сертификации используйте штатную настройку доверенных сертификатов своей организации.

Отдельный Linux-стенд использует только loopback контейнера и временные сетевые изменения внутри него. Compose изолирует сеть через network_mode none. Не применяйте настройки к сети хоста.

```bash
docker compose build lab
docker compose run --rm lab python scripts/lab.py runs/restricted restricted
python scripts/check_pcap_no_plaintext.py runs/restricted/control.pcap OVERLAY-CONTROL-49327
docker compose run --rm lab python scripts/lab.py runs/delay netem
```

В restricted ядро делает адрес первого ретранслятора недоступным. Сравните routes, blocked_ip, events и samples в lab.json. В netem после пяти базовых передач устанавливается задержка 2 мс на выходе lo, затем выполняются пять повторных передач. Ошибка «Specified qdisc kind is unknown» означает отсутствие поддержки ядра. Такой прогон не является результатом. Завершение контейнера удаляет его сетевую конфигурацию. Запись pcap охватывает первую доставку до изменения сети.

## Публикация

Публикуйте содержимое папки secure-overlay, включая .github и .gitignore. При использовании Git с историей клонируйте приложенный bundle по инструкции из комплекта. Перед отправкой проверьте `git status` и адрес своего пустого репозитория в `git remote -v`. В архиве отсутствуют виртуальные окружения, приватные ключи и персональные данные для титульного листа. Заполните ФИО, группу, вуз и руководителя по требованиям кафедры.

## Настройки и зависимости

Основной сценарий использует config/base.yaml и файлы star, ring, tree, multi_seed. В base.yaml задаются k, α, R, базовый порт, таймеры, срок записи, число ретрансляторов, размер пула, предел файла и время ожидания блока. Значения для приёмки заданы по умолчанию. Сценарий специально использует loopback и временное хранилище. Измените значения только для отдельной исследовательской серии. Проверки полного набора ориентированы на параметры курсовой.

Если контейнеру недоступен PyPI, на Linux x86_64 с Python 3.12 можно заранее подготовить пакеты на хосте и затем повторить сборку.

```bash
python -m pip download --only-binary=:all: -r requirements.txt -d wheelhouse
docker compose build experiment
```

Dockerfile использует локальные пакеты при наличии wheelhouse. Они должны соответствовать архитектуре контейнера и версии Python. На macOS и Windows для контейнера нужны именно Linux-колёса. В Git эта папка не включается. Базовый образ на стенде — python:3.12-slim, digest sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016. Основной образ был проверен с локальными пакетами. Контрольный опыт restricted выполнялся в изолированном контейнере с тем же Python, подключёнными зависимостями и утилитой ip. Сборка дополнительного образа lab через apt в этой среде не подтверждена.

## Обработка netem

Сохранённый опыт на Mac пересчитывается командой `python scripts/analyze_netem.py results/netem`. Сценарий читает lab.json и формирует summary.csv и delay.png рядом с ним. Первая передача учитывается отдельно. Новую серию можно выполнить из корня проекта в Docker Desktop.

```bash
docker compose build lab
docker compose run --rm lab python scripts/lab.py runs/delay2 netem
python scripts/analyze_netem.py runs/delay2
```

Выберите свободное имя, если runs/delay2 уже существует. Проверьте поля revision, started, config, seed и netem_delay_ms. Для публикации сохраните результаты новой серии в отдельном подкаталоге results. Не заменяйте ими первоначальный опыт. Каталог runs исключён из Git.
