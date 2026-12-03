# Runbook: узел aeza (62.60.231.137) — установка и проверка панели

> **Текущий путь установки (02.12.2026):** production bootstrap переведён на нативные Rust-службы
> и поддерживает Ubuntu 24.04 amd64 / GLIBC 2.39. Актуальная процедура сборки release-архива,
> передачи `.tar.gz` и `.sha256` на VPS и запуска `sudo env AWG_PANEL_RELEASE_ARCHIVE=... ./bootstrap.sh`
> описана в §29. Разделы ниже сохраняют историю предыдущих Python/Docker-развёртываний и ручных
> операций; их команды не являются инструкцией для текущей native-установки. Исторический дневник
> не переписывался.

**Актуальны §11–§27** (§14 — MTProxyL в режиме Reanimator и Zapret2 на 443, §15 — деплой подписи
хост-агента, §16 — клиент `dimm1` и прокол с секретами, §17 — запрет удалять последнего клиента, §18 —
снос интеграции MTProxyMax, всё с 08.11.2026, §19 — смоук write-циклов на живом узле, §20 — полная
переустановка узла с нуля через `bootstrap.sh`, §21 — почему Amnezia отказывала в раздельном
туннелировании, §22 — пароль установщика в выводе и обязательная замена при первом входе, §23–§24 —
финальный тест публичного пути и интерактивный опрос адресов, §25 — живой прогон на свежем 24.04,
§26 — опрос ничего не угадывает, §27 — публичное описание перенесено в `docs/`):
06.11.2026 сервер был переустановлен (Ubuntu 22.04.5, свои порты, своя сеть
юнитов), и всё, что ниже §11, описывает уже не его. §0–§10 оставлены как история предыдущего состояния
(24.04, `ListenPort 1234`, панель на `5500`, `ens3`, legacy-миграция) — цифры портов, имён интерфейсов
и путей оттуда в текущий узел переносить нельзя.

Документ для ручного выполнения на узле. По умолчанию я работаю с этим сервером **только на чтение**, и
команды ниже написаны под состояние узла, замеренное 05.11.2026 (см. `plan.md`), с проверкой на каждом
шаге. Исключение — разделы, где запись была согласована и выполнена зондами: §12 (доставка кода панели),
§13 (установка `telemt` и включение MTProto), §14 (файлы MTProxyL, режим Reanimator, Zapret2), §15
(деплой подписи хост-агента), §16 (разбор изменений оператора на узле), §17 (деплой запрета удалять
последнего клиента) и §18 (снос интеграции MTProxyMax: шесть файлов, ключ в
`/etc/awg-panel/agent.conf` и рестарт хост-агента). §19 — не деплой кода, а прогон write-циклов на уже
боевом коде: тестовые сущности создавались и удалялись, базовое состояние после прогона зафиксировано.
В них прямо сказано, что именно изменилось и чем это измерено; всё остальное — рецепт, а не отчёт.
§20 — рецепт особого рода: написанный 08.11.2026 `bootstrap.sh` на узле ещё не исполнялся (проверен
только `bash -n` и инварианты из `tests/test_bootstrap.py`), и первым реальным прогоном будет сама
переустановка.

Узловые факты, на которые опирается runbook: Ubuntu 24.04.5, `/usr/bin/awg` = amneziawg-tools
v3.1.20260812 (с `addconf`/`syncconf`), интерфейс `awg0` = `10.66.0.1/24`, `ListenPort 1234/udp`,
основной конфиг `/etc/amnezia/amneziawg/awg0.conf` (0600 root), внешний адрес на `ens3`,
ufw активен, `fail2ban` 1.0.2 установлен и **выключен**, чужие службы занимают `:8080` и `:5000`,
`mtg :1111` не трогаем.

Панель на узле **уже работает**: контейнер `awg-panel-panel-1` (`awg-panel:local`) с пробросом
`0.0.0.0:5500 → 5000`, служба `awg-panel-agent.service` активна с 30.10.2026, в `awg0.conf` лежит
legacy-блок `# panel-peer:LeezOk…:test` (`10.66.0.2`) и такая же строка в БД.

---

## 0. Цена изменений

- привязка станет `127.0.0.1` (доступ только через SSH-туннель) — существая закладка на
  `http://62.60.231.137:5500` перестанет открываться;
- `test`-peer будет вынесен из `awg0.conf` в отдельный файл, рядом останется timestamped-копия конфига;
- появятся четыре systemd-юнита (агент, применение drop-in'ов, бэкап-таймер) и ключ шифрования бэкапов.

Дешёвый откат описан в шаге 7 — без него на узел не заходить.

## 1. Снятие состояния (только чтение)

```bash
ssh aeza
cat /etc/os-release | head -2
awg --version
awg show awg0 listen-port public-key
ls -l /etc/amnezia/amneziawg/
grep -n 'panel-peer' /etc/amnezia/amneziawg/awg0.conf
docker ps --format '{{.Names}}\t{{.Ports}}'
ss -ltnp | grep -E ':(5500|5000|8080|1111)\b'
ufw status numbered
systemctl is-enabled awg-quick@awg0; systemctl is-active awg-panel-agent
ls -ld /opt/awg-panel /opt/awg-panel/data /etc/awg-panel 2>/dev/null
```

Ожидание: `awg0` отвечает, в конфиге ровно один `# panel-peer:`-блок, контейнер на `0.0.0.0:5500`,
агент активен. `install.sh` требует Ubuntu 24.04 и `amd64` — если узел переставлен, дальше не идём.

## 2. Резервные копии до изменений

```bash
ts=$(date -u +%Y%m%d-%H%M%S)
install -d -m 700 /root/awg-panel-pre-$ts
cp -a /etc/amnezia/amneziawg/awg0.conf /root/awg-panel-pre-$ts/
cp -a /etc/awg-panel                   /root/awg-panel-pre-$ts/ 2>/dev/null || true
cp -a /opt/awg-panel/.env              /root/awg-panel-pre-$ts/ 2>/dev/null || true
cp -a /opt/awg-panel/data/panel.sqlite3 /root/awg-panel-pre-$ts/ 2>/dev/null || true
ls -l /root/awg-panel-pre-$ts/
```

Проверка: в `/root/awg-panel-pre-$ts/` лежат `awg0.conf` и `panel.sqlite3`. Без `panel.sqlite3`
восстановить список пользователей нечем. Копия `.env` — единственное место, где останется текущий
пароль администратора: установщик вычёркивает `ADMIN_PASSWORD` из рабочего файла после первого успешного
старта.

## 3. Доставка кода и установка

Репозиторий пока без remote, поэтому копируем дерево с рабочей машины (альтернатива — `git clone` после
того, как репозиторий будет опубликован):

```bash
# с Windows-машины
scp -r /h/Work/claude/project/proxy aeza:/root/awg-panel-src
# на узле
cd /root/awg-panel-src && bash -n install.sh && sudo ./install.sh
```

Не заменяйте `install.sh` ручным `cp agent.py` + `docker compose up`: только скрипт обновляет
`/etc/systemd/system/awg-panel-agent.service` и делает `daemon-reload`. Без этого новый агент стартует
в CLI-режиме, сервис висит `inactive`, а панель теряет данные узла — разбор и лечение в §9.

Что делает скрипт и как это проверить:

```bash
ls -l /usr/local/lib/awg-panel/           # agent.py и backup.py, режим 0700
ls -l /etc/awg-panel/                     # agent.conf (0600) + backup.key (0600)
ls -ld /etc/amnezia/amneziawg/panel-peers # 0700
systemctl status awg-panel-agent --no-pager
systemctl list-timers awg-panel-backup.timer --no-pager
docker ps --format '{{.Names}}\t{{.Ports}}'
curl -sS http://127.0.0.1:$(sed -n 's/^PANEL_PORT=//p' /opt/awg-panel/.env)/healthz
```

Ожидание: `{"status":"ok"}`, контейнер слушает `127.0.0.1:<порт>`, сокет `/run/awg-panel/agent.sock` с
группой `10001` и режимом `0660`:

```bash
ss -lx | grep awg-panel; stat -c '%a %U:%G %n' /run/awg-panel/agent.sock
```

Если `.env` уже существовал (на aeza — да), `install.sh` сохраняет `PANEL_PORT=5500` и не пишет
`PANEL_BIND`. compose по умолчанию поднимает `127.0.0.1:5500`, то есть публичная привязка снимается
автоматически. Проверить:

```bash
grep -c PANEL_BIND /opt/awg-panel/.env
ss -ltnp | grep ':5500'
```

Ключ бэкапов нужно **сразу** унести с узла, иначе архивы не восстановить:

```bash
scp aeza:/etc/awg-panel/backup.key /h/Work/secrets/awg-panel-backup.key.aeza
```

## 4. Миграция legacy-peer

```bash
sudo /usr/bin/python3 /usr/local/lib/awg-panel/agent.py --migrate
```

Ожидаемый JSON: `{"migrated":["test"],"backup":"/etc/amnezia/amneziawg/awg0.conf.bak.<stamp>"}`.
Дальше:

```bash
grep -c 'panel-peer' /etc/amnezia/amneziawg/awg0.conf        # должно быть 0
cat /etc/amnezia/amneziawg/panel-peers/test.conf
awg show awg0 allowed-ips                                     # 10.66.0.2/32 обязана остаться
sudo /usr/bin/python3 /usr/local/lib/awg-panel/agent.py        # status: available/peers/managed
```

Точка, где нужна именно ваша проверка глазами: `awg show awg0 allowed-ips` содержит `10.66.0.2` **без**
повтора `--apply`. Если peer пропал — восстановить конфиг из `/etc/amnezia/amneziawg/awg0.conf.bak.<stamp>`
и остановиться.

## 5. Проверка панели и профиля

```bash
# с рабочей машины
ssh -L 5500:127.0.0.1:5500 aeza
# затем http://127.0.0.1:5500 , вход: ADMIN_LOGIN из /opt/awg-panel/.env,
# пароль — из копии .env в /root/awg-panel-pre-$ts/ (установщик вычищает ADMIN_PASSWORD из рабочего .env)
```

Что смотреть:

1. Дашборд: `AMNEZIAWG = ОБНАРУЖЕН`, `ИНТЕРФЕЙС awg0 / UDP 1234`, `PEER В РАНТАЙМЕ` ≥ 1,
   карточка `МТПРОКСИМАКС = НЕ НАСТРОЕН` (на aeza прокси нет — это норма), `FAIL2BAN = ОСТАНОВЛЕН`.
   Устарело: с 08.11.2026 карточки `МТПРОКСИМАКС` в панели нет совсем, интеграция снесена (§18).
2. Создать пользователя `smoke-1` → скачанный `.conf` обязан содержать `Jc/Jmin/Jmax/S1/S2/H1..H4`
   из `awg0.conf` и `Endpoint = 62.60.231.137:1234`; **импорт в клиент AmneziaVPN/AmneziaWG на телефоне**
   и фактический трафик — это единственная настоящая проверка, машинными тестами она не покрыта.
3. Выключить `smoke-1` → в `panel-peers/` появится `smoke-1.conf.disabled`, адрес перестанет отдаваться
   новым пользователям. Включить → имя файла вернётся.
4. Удалить `smoke-1` → файл, строка в БД и peer в `awg show awg0 peers` исчезают.
5. «Службы узла»: версия `amneziawg-tools`, `peer в рантайме` совпадает с `awg show awg0 peers`,
   блок FAIL2BAN после `apt-get install fail2ban` показывает jail `sshd` со счётчиками и списком
   забаненных адресов; при остановленном сервисе — «Сервис остановлен», при удалённом пакете —
   «Пакета нет на узле».
6. «Бэкапы»: после `sudo systemctl start awg-panel-backup.service` в списке появляется архив
   `*.tar.gz.enc` с размером и датой; предупреждений «БД НЕ НАЙДЕНА» и «Файл ключа отсутствует»
   быть не должно.
   «Настройки»: интерфейс, сеть и шлюз, путь до drop-in'ов, адрес из `ENDPOINT_DEV`
   (`62.60.231.137`) и параметры бэкапа — ровно те, что лежат в `/etc/awg-panel/agent.conf`.
7. Перезагрузка (только по вашему решению; `mtg` и чужие службы должны пережить её штатно):   `sudo systemctl restart awg-panel-peers.service` — дешевле, но полный тест: после `reboot`
   `awg show awg0 allowed-ips` обязана показать активных peer'ов из `panel-peers/`, а отключённые — нет.

## 6. Fail2ban и закрытие лишнего порта

Включать jail только после того, как в `ignoreip` вписан ваш реальный egress-адрес (проверить
`curl -s https://api.ipify.org` с машины, с которой ходите по ssh). Бан по умолчанию `1h` с эскалацией до
`24h` — при неверном `ignoreip` вы потеряете доступ к серверу, а не только к панели.

```bash
sudo ./install.sh --with-fail2ban     # или вручную:
# sudo cp host-agent/fail2ban/jail.d/awg-panel-sshd.conf /etc/fail2ban/jail.d/
# sudoedit /etc/fail2ban/jail.d/awg-panel-sshd.conf   # + свой IP в ignoreip
# sudo systemctl enable --now fail2ban && sudo fail2ban-client status sshd
```

Уборка (порт наружу больше не нужен, каталоги на узле были 0777):

```bash
ufw status numbered                    # правило 5500/tcp — удалить: ufw delete <номер>
chmod 755 /opt/awg-panel && chmod 700 /opt/awg-panel/data
chown 10001:10001 /opt/awg-panel/data
```

## 7. Откат

```bash
sudo docker ps -a --filter name=awg-panel --format '{{.Names}}'
sudo cp /root/awg-panel-pre-$ts/awg0.conf /etc/amnezia/amneziawg/awg0.conf
sudo rm -rf /etc/amnezia/amneziawg/panel-peers
sudo systemctl disable --now awg-panel-peers.service awg-panel-backup.timer
sudo cp /root/awg-panel-pre-$ts/panel.sqlite3 /opt/awg-panel/data/panel.sqlite3
sudo chown 10001:10001 /opt/awg-panel/data/panel.sqlite3
sudo systemctl restart awg-panel-agent && sudo docker restart awg-panel-panel-1
awg syncconf awg0 /etc/amnezia/amneziawg/awg0.conf   # вернуть peer'а, если он пропал
```

Этот путь оставляет новый код в `/usr/local/lib/awg-panel` — если нужна и точная прежняя сборка,
перед установкой сохраните и её (`cp -a /usr/local/lib/awg-panel /root/awg-panel-pre-$ts/lib`).

## 8. Что осталось непроверенным

На момент написания runbook (05.11). Пункты 2 и 3 закрыты прогонами 06.11 — см. §10.

- импорт выдаваемого `.conf` живым клиентом и факт прохода трафика — только руками (шаг 5.2);
- поведение `awg addconf` при повторном применении того же ключа — проверено 06.11 на живом peer'е;
- восстановление бэкапа на узле (расшифровка + `tar`) — проверено 06.11 на первом архиве.

## 9. Что фактически задеплоено 05.11.2026 (21:53–21:57 CET)

Обновлены веб-слой и хост-агент; `--migrate`, jail Fail2ban и таймер бэкапа НЕ запускались.

- Резервные копии: `/root/awg-panel-pre-20261105-215350/` (`.env`, `awg0.conf`, старый `agent.py`,
  `code.tar.gz`) и образ `awg-panel:rollback-20261105-215350`.
- Код перенесён архивом `tar | ssh` в `/opt/awg-panel` (на рабочей машине `rsync` отсутствует),
  `PANEL_BIND=0.0.0.0` дописан в `.env` — панель остаётся публичной по решению оператора.
- `docker compose build --no-cache` + `up -d`: контейнер теперь стартует как `uvicorn app.asgi:app`
  (старый образ запускал `app.main:app`), `read_only`, `cap_drop ALL`, uid 10001.
- Проверка на месте: `/healthz` 200, `/services` `/backups` `/settings` → 303 (маршруты есть),
  `/settings/password` → 404 (маршрут удалён). Из контейнера (uid 10001) через сокет получены
  `status/proxy/fail2ban/settings/backups`: `available=true`, `peers=1`, `managed=0`, `disabled=0`,
  версия `amneziawg-tools v3.1.20260812`, порт 1234; секретов (`PrivateKey`, `HeaderProtectionKey`)
  в ответах нет.

Ловушка, в которую попали на ручном деплое: юнит `/etc/systemd/system/awg-panel-agent.service`
остался от октябрьской сборки и звал `agent.py` **без** `--serve`. Новый агент в этом режиме печатает
JSON статуса и завершается с кодом 0, поэтому сервис висел в `inactive (dead)`, а панель работала
без данных узла. Лечится копированием юнита из репозитория + `systemctl daemon-reload` + рестарт;
`install.sh` делает это сам (строки 111–117), то есть провал — именно следствие ручного деплоя.

## 10. Дополнение узла 06.11.2026 (06:31–06:40 CET): миграция, применение при загрузке, бэкапы, Fail2ban

- `/etc/awg-panel/agent.conf` создан из `agent.conf.example` (0600), агент перезапущен — значения
  совпали с фактическими (awg0, `10.66.0.0/24`, `10.66.0.1`, `ens3`), раздел «Настройки» больше
  не опирается на молчаливые defaults.
- `awg-panel-peers.service` включён (`enabled`, symlink в `multi-user.target.wants`). До этого
  `systemctl enable` падал: в файле юнита не было секции `[Install]` — исправлено в репозитории,
  добавлен тест `test_every_enabled_unit_can_be_enabled`, который сверяет список `systemctl enable`
  из `install.sh` с наличием `[Install]/WantedBy` в каждом юните.
- `agent.py --migrate`: legacy-peer `test` (`10.66.0.2`) переехал в `panel-peers/test.conf` (0600),
  `awg0.conf` перезаписан без `[Peer]`, резервная копия — `awg0.conf.bak.20261106-053329`.
  Рантайм не менялся ни до, ни после (`awg show awg0 allowed-ips` = одна строка), `status` теперь
  отдаёт `managed=1`.
- Идемпотентность `awg addconf` измерена на живом узле: два прогона `agent.py --apply` подряд —
  по-прежнему 1 peer и 1 строка `AllowedIPs`. Пункт «не проверимо» из README снят.
- Бэкапы: `/etc/awg-panel/backup.key` (0600, `openssl rand -hex 32`), `/var/backups/awg-panel` (0700),
  юниты `awg-panel-backup.service/.timer` установлены, таймер включён (следующее срабатывание
  07.11 03:30 CET). Первый архив `awg-panel-20261106-053430.tar.gz.enc` (2720 Б) расшифрован
  независимым скриптом: состав — `agent.conf`, `awg0.conf`, `panel-peers/test.conf`, `panel.sqlite3`;
  `PRAGMA integrity_check` = ok, в снапшоте одна строка `vpn_user` (`test`, active, 10.66.0.2).
  Приватный ключ сервера на диск при проверке не выписывался — из архива доставался только дамп БД.
- Fail2ban: `jail.d/awg-panel-sshd.conf` + `/etc/fail2ban/jail.local` с
  `ignoreip = 127.0.0.1/8 ::1 <egress-адрес оператора>` (взят из `SSH_CLIENT` живой сессии; в
  репозиторий он не попадает — узловый файл остаётся на сервере). Сервис `enabled + active`, за первую
  минуту jail сам забанил сканера из сети провайдера. Управление проверено на TEST-NET:
  `set sshd banip 203.0.113.5` → адрес появился
  в `nft set inet f2b-table addr-set-sshd`, `unbanip` → пропал. SSH с рабочей машины проходил и во время
  бана, и после.

Баг, найденный только живым прогоном (тесты его не видели): разбор списка jail'ов брал все слова из
вывода `fail2ban-client status`, кроме `Status:`. Реальный вывод — дерево

```
Status
|- Number of jail:   1
`- Jail list:   sshd
```

поэтому в разделе «Службы узла» агент выдавал 10 мусорных jail'ов (`Status`, `|-`, `Number`, `1`,
`` ` `-``, `Jail`, `list:` и т.д.) вместо одного `sshd`. Исправлено на `JAIL_LIST`-регулярку по строке
`Jail list:`, фейковый runner в тестах переписан на настоящий формат вывода.

Что остаётся непроверенным после этого шага:
- применение drop-in'ов после реальной перезагрузки узла (юнит включён, порядок `After=awg-quick@awg0`
  задан, но `reboot` я не выполнял — решение за оператором);
- импорт выдаваемого `.conf` живым клиентом и факт прохода трафика (шаг 5.2);
- защита самого порта панели: jail закрывает только `ssh`, от брутфорса на 5500 работает лишь
  внутренний лимитер 5/15 мин.

## 11. Узел переустановлен: 06.11.2026, актуальный протокол

§0–§10 — история про прошлое состояние узла (Ubuntu 24.04, `ListenPort 1234`, панель на `0.0.0.0:5500`,
`ens3`, legacy-миграция). Сервер переустановлен, всё перечисленное там недействительно; ниже — факты и
порядок действий для текущего. Решения оператора, зафиксированные до начала работ: остаться на
**Ubuntu 22.04**, транспорт панели — **Plain HTTP**, `dimma` — **обычный shell без sudo**, fail2ban
покрывает **SSH + панель + Hysteria2**, перезагрузка — **по явному согласию** (выполнена один раз,
06.11 в 13:52 UTC).

### 11.1 Состояние узла (снято 06.11.2026, только чтение)

| Проверено | Значение |
| --- | --- |
| ОС / ядро / арх | Ubuntu 22.04.5 LTS, `5.15.0-203-generic`, x86_64; hostname `grandiose-cherri.aeza.network` |
| Внешний адрес | `enp0s3` = `62.60.231.137/32` (+ `2a12:5940:b117::2/48`) |
| Пакеты AWG | `amneziawg-tools 1.0.20210914~202608130145`, `amneziawg-dkms 1.0.0~202609061402`, модуль `AmneziaWG 3.1.20260812` |
| Модуль ядра | грузится с `module verification failed ... tainting kernel` — норма для неподписанного DKMS, на работу не влияет |
| Интерфейс | `awg0` = `10.66.0.1/24`, `ListenPort = 42511`, `MTU = 1280`, `RandomTrailers = on`, `Jc = 6`, `Jmin 50 / Jmax 1000`, `S1..S4 = 81 100 127 125`, `H1..H4 = 1 2 3 4` |
| Основной конфиг | `/etc/amnezia/amneziawg/awg0.conf` (каталог `0700 root`), drop-in'ы в `panel-peers/` |
| Forwarding | `ip_forward=1`, MASQUERADE `10.66.0.0/24 → enp0s3` (счётчики в `nft ruleset`) |
| Панель | контейнер `awg-panel-panel-1` = `awg-panel:local`, `0.0.0.0:44090→5000`, статус `healthy` |
| Hysteria2 | `hysteria-server` (enabled+active), `/etc/hysteria/config.yaml` `listen: :43522`, `obfs: salamander`, `auth.type: http` → `http://127.0.0.1:44090/authenticate` |
| Fail2ban | **v0.11.2**, enabled+active, jail'ы `sshd, awg-panel, awg-hy2, recidive` |
| Снаружи слушает | ровно `tcp/22`, `tcp/44090`, `udp/42511`, `udp/43522` (остальное — `127.0.0.53`) |
| ufw | `Status: inactive` |
| `dimma` | uid/gid 1000, группа только своя, sudo — нет; `PasswordAuthentication yes` (значение по умолчанию, явно в `sshd_config` не переопределено), `PermitRootLogin yes`, `MaxAuthTries 6` |
| БД панели | `/opt/awg-panel/data/panel.sqlite3` = `0640`, таблицы `administrator, hysteria_user, login_attempt, vpn_user`; `vpn_user` = 0 строк, `panel-peers/` пуст |
| Python / OpenSSL на узле | 3.10.12 / 3.0.2 |

### 11.2 Порядок установки на чистую систему

```bash
# 0) база
apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y full-upgrade
apt-get install -y linux-headers-generic dkms build-essential python3 openssl iptables fail2ban \
  ca-certificates curl uidmap make
reboot   # только по явному согласию оператора: нужно свежее ядро под DKMS
# проверка после: uname -r && modprobe amneziawg && lsmod | grep amneziawg

# 1) AmneziaWG: amneziawg + amneziawg-dkms из PPA, конфиг с ListenPort/MTU/Jc/H*/S*/HPK/RandomTrailers,
#    затем (порядок важен — см. ловушку 2)
systemctl enable --now awg-quick@awg0
awg show awg0 listen-port            # 42511

# 2) панель: код в /opt/awg-panel + установщик одним прогоном
PANEL_PORT=44090 ADMIN_LOGIN=dimma ADMIN_PASSWORD='<из головы оператора>' sudo -E ./install.sh --expose-firewall
# 22.04 разрешён установщиком явно: в install.sh проверка VERSION_ID =~ ^(22\.04|24\.04)$

# 3) Hysteria2: бинарь в /usr/local/bin, /etc/hysteria/config.yaml (0600) + self-signed сертификат
#    с IP SAN = 62.60.231.137, юнит hysteria-server, systemd enable --now

# 4) fail2ban: ./install.sh --with-fail2ban, затем СВОИ адреса в /etc/fail2ban/jail.d/awg-panel.local —
#    этот файл установщик не трогает и при переустановке узла он теряется:
#      [DEFAULT]
#      operator_ip = 62.60.231.137 188.116.156.214
#    (адрес узла нужен, чтобы не ломать собственную авторизацию Hysteria2; второй — адрес клиента)
fail2ban-client status sshd
fail2ban-client get awg-panel maxretry   # 2: бан на второй неудаче (11.10)
```

Проверка результата после каждого шага — раздел «как перепроверить» (11.4). Значения секретов
(`PrivateKey`, `PresharedKey`, `HeaderProtectionKey`, пароли) в вывод зондов не попадают: печатать
надо имена полей и длину, а не содержимое — `HeaderProtectionKey` в `awg0.conf` открывается
обычным `cat`.

### 11.3 Ловушки этого узла

1. **`/run/awg-panel` обязан появлять tmpfiles, а не процесс.** Юнит агента идёт с
   `ProtectSystem=strict` и `ReadWritePaths=/run/awg-panel`; bind-монтирование несуществующего пути
   обрывает старт до запуска Python — `status=226/NAMESPACE`,
   `Failed to set up mount namespacing: /run/systemd/unit-root/run/awg-panel: No such file or directory`.
   На узле это произошло **13 раз** (журнал `-u awg-panel-agent` за сутки): каталог создавал не агент,
   а Docker при монтировании `/run/awg-panel` в контейнер. Пока агент успевал перезапуститься
   (`Restart=on-failure`, `RestartSec=2`) — сервис в итоге активен, но при загрузке пяти падений за
   10 секунд хватает, чтобы упереться в `DefaultStartLimitBurst=5` и остаться `failed` до ручного
   `systemctl start` = панель без хост-адаптера. Починено: `/etc/tmpfiles.d/awg-panel.conf` со
   строкой `d /run/awg-panel 0755 root root -`, ставится `install.sh` и вызывается
   `systemd-tmpfiles --create` до `daemon-reload`; `systemd-tmpfiles-setup` входит в `sysinit.target`,
   то есть гарантированно раньше `multi-user.target`, куда установлен агент.
   `mkdir` внутри агента (агент его делает) от этой ошибки не спасает.
2. **Сначала конфиг — потом `enable awg-quick@awg0`.** Инстанс шаблона включается симлинком; если
   включить его до появления `awg0.conf`, на загрузке он падает, а журнал загрузки не покажет ничего
   внятного. На этом узле симлинк появился в 13:59:11 (уже после ручного `awg-quick up`), поэтому
   загрузка 13:52 интерфейс не поднимала — и это единственная причина, по которой пункт «поведение
   после reboot» до сих пор не закрыт наблюдением.
3. **Не поднимать интерфейс руками.** `awg-quick up awg0` при уже существующем `awg0` даёт
   `awg-quick: 'awg0' already exists` и exit 1. Так `awg-quick@awg0` висит `failed`, хотя всё
   работает: `awg-panel-peers.service` объявлен `Wants=`, а не `Requires=`, и каждый ручный
   `systemctl restart awg-panel-peers` тащит за собой безуспешную попытку старта. Чистое состояние:
   `systemctl reset-failed awg-quick@awg0` и дальше только через systemd.
4. **Опубликованный порт Docker не видно в `INPUT`.** Пакет на `62.60.231.137:44090` идёт
   `PREROUTING(DNAT) → FORWARD`, поэтому баны в `INPUT` его не касаются. Действующие прыжки:
   `DOCKER-USER -j f2b-panel` и `DOCKER-USER -j f2b-recidive-docker`.
5. **`172.18.0.1` в `ignoreip` — обязателен.** Собственные запросы узла к своему опубликованному порту
   приходят с docker-моста; их бан сломал бы авторизацию Hysteria2 на всём узле. Базовый набор
   (`127.0.0.0/8`, `172.18.0.0/16`, `10.66.0.0/24`) уже в `jail.d/awg-panel.conf`.
6. **Авторизация Hysteria2 обязана идти на loopback.** После правки источника доверия (см. README,
   раздел про `/authenticate`) вызов извне на `44090` даёт `403`, поэтому в `config.yaml`
   должно остаться `url: http://127.0.0.1:44090/authenticate`, а не публичный адрес.
7. **Клиентский YAML Hysteria2 — ключ `server:`, а не `address:`.** Ссылка панели без
   `insecure=1&pinSHA256=…&sni=…&obfs=salamander&obfs-password=…` не заработает: сертификат
   self-signed с IP SAN.
8. **`curl -L` на редирект панели.** `303` + `Location` клиент повторяет как `GET`; попытка
   «проследовать» за `POST /login` превращается в артефакт проверки, а не в ошибку панели. Для
   прогонов — `curl -i` без `-L` и смотреть код.
9. **`ip route get 62.60.231.137` отвечает `dev lo`.** Локальный трафик к собственному адресу не идёт
   через `enp0s3`, поэтому захват `tcpdump -i enp0s3` покажет ноль пакетов при исправной доставке.
   Проверять надо `tcpdump -i any`.
10. **`ss -tulnpW`** — ключ `-W` в `ss` из 22.04 отсутствует; `sqlite3` в базе не установлен
    (только `python3 -c "import sqlite3"`).
11. **`/var/backups/awg-panel`** — та же природа ошибки, что и в пункте 1: сервис бэкапа живёт с
    `ProtectSystem=strict`, создать каталог изнутри не может, пока его нет — таймер активен, архивов
    ноль. Создаёт `install.sh`.
12. **fail2ban здесь версии 0.11.2, а не 1.x.** Приоритет у `jail.d/*.local` (файл
    `awg-panel.local` — под адрес оператора, `install.sh` его не трогает), префикс действий — `f2b-`,
    а `iptables` — обёртка над `nf_tables`, так что баны видны и в `iptables -S`, и в `nft list ruleset`.

### 11.4 Как перепроверить

```bash
# ровно четыре сокета наружу
ss -tulnp | grep -vE '127\.0\.0\.1|\[::1\]'
# агент не падал на namespace
journalctl -u awg-panel-agent --since "-24h" --no-pager | grep -c '226/NAMESPACE'
# порядок юнитов и состояние загрузки
systemctl is-enabled awg-quick@awg0 awg-panel-agent awg-panel-peers awg-panel-backup.timer hysteria-server fail2ban
systemctl status awg-quick@awg0 --no-pager | head -5     # failed здесь = артефакт ручного запуска
# панель и адаптер
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:44090/healthz
fail2ban-client status; fail2ban-client status awg-panel
# доставка UDP снаружи (на узле, окно 45 с)
tcpdump -i any -nn -c 20 'udp and (port 42511 or port 43522)'
# рукопожатие AWG из isolated netns против живого awg0 и ping через туннель
hysteria ping -y -c <число> 62.60.231.137:43522 --fast
```

Скрипты прогонов лежали в `.probe/` (git-игнор): `s11-facts*.sh`, `s11-rundir.sh`, `s11-bootorder.sh`,
`s5-junkcheck.sh`, `s5-live-handshake.sh`, `s5-hy2proof.sh`, `s5-extsweep.sh`, `s4-banproof*.sh`.

### 11.5 Изменения в репозитории, сделанные по этим замерам

- `host-agent/awg-panel.tmpfiles` + `install.sh`: каталог сокета создаётся при загрузке (ловушка 1);
  в тестах — `test_run_dir_of_agent_socket_is_created_before_units_start`, который сверяет все
  `/run/…` из `ReadWritePaths` юнита с декларацией tmpfiles и с установкой файла в `install.sh`.
- `install.sh`: `install -d -m 700 /var/backups/awg-panel` (ловушка 11) и доведение файла БД до `0640`.
- `app/hy2.py`, `app/main.py`: `/authenticate` принимает `addr` только от локального источника.
- `install.sh`: разрешён `VERSION_ID` 22.04 (комментарий — DKMS-модуль уже собран под это ядро).
- `host-agent/fail2ban/jail.d/awg-panel.conf`: `maxretry` в `[DEFAULT]` → `2` по новой политике
  оператора (§11.10), тест `test_ban_ladder_allows_two_failures_then_thirty_minutes` держит лестницу.
- `host-agent/agent.py`, `app/main.py`, `templates/services.html`, `static/styles.css`: ручной
  ban/unban одного адреса из панели (§11.11) — операция `f2b`, маршрут `POST /fail2ban`, список
  забаненных с кнопками разбана и форма ручного бана.

Итоговый прогон — `92 passed` (`tests/test_agent.py` 39, `tests/test_app.py` 34,
`tests/test_hy2.py` 14, `tests/test_backup.py` 5); на момент §11.10 было `85`, после §11.11 — `91`.

### 11.6 Решение, оставленное оператору: ufw

Сейчас `ufw` выключен, политика `INPUT` — `ACCEPT`, и фильтруют только цепочки fail2ban. Набор
внешних сокетов при этом ровно целевой (11.1), так что дыры «забыли закрыть» нет. Если включать,
цена такая: поверх Docker `ufw` не покрывает проброшенные порты (см. ловушку 4), поэтому нужны
дополнительные правила в `DOCKER-USER`; править их надо до включения `ufw`, иначе первое же
`ufw enable` пересоберёт цепочки и рискует отрезать SSH вместе с авторизацией Hysteria2. Практический
смысл включения — только запрет новых слушателей в будущем, а не защита текущих четырёх портов.

### 11.7 Что осталось непроверенным

- Реальное поведение после перезагрузки **с уже установленной панелью**: механизм ошибки из ловушки 1
  устранён декларативно и проверен на месте (каталог есть, агент активен, панель `healthy`), но саму
  загрузку с `reboot` я не выполнял — на 13:52 панели ещё не было.
- Импорт выдаваемого `.conf` клиентом AmneziaVPN на устройстве абонента и подключение Hysteria2 через
  провайдера абонента — **закрыто тем же вечером 06.11.2026**, подробности в 11.8.
- Внешний вид панели на узких экранах (браузерный прогон вьюпорта не дал).

### 11.8 Живой клиент из интернета: чем закрывается пункт про непроверенное

Замеры сняты на узле, клиент — с домашней сети оператора (внешний адрес у обоих туннелей один и тот
же, в логах не печатается).

AmneziaWG, peer `12`, созданный панелью:

| Что | Значение |
| --- | --- |
| `awg show awg0 endpoints` | клиентский адрес, порт из естественной UDP-сессии |
| `awg show awg0 latest-handshakes` | 19:31:58 UTC при замере в 19:33:27 — то есть свежий rekey, а не кэш |
| `awg show awg0 allowed-ips` | `10.66.0.2/32` |
| `ping -I awg0 10.66.0.2` с узла | `3/3`, RTT 31,3/32,4/34,1 мс |
| дельта `transfer` за 8 с | +264 103 байта принято, +5 576 665 отдано |
| накоплено на интерфейсе (`ip -s link show awg0`) | 236 482 794 / 1 563 402 596 байта, 925 686 / 1 109 832 пакета, `errors` и `dropped` — 0 |

Дельта счётчиков — принципиальная часть проверки: `latest-handshakes` одно значение имеет и у
брошенного туннеля, а растущий `transfer` при нулевых `dropped` означает, что трафик идёт прямо сейчас.

Hysteria2, клиент `13`:

- в аудите панели (`/var/log/awg-panel/audit.log`) — три `HY2_AUTH_OK ip=<клиент> user=13` на
  18:43:54, 18:45:46, 18:47:12; две записи `user=s3test` — это прогоны с самого узла из 11.4;
- в журнале `hysteria-server` за те же сессии — проксирование реальных TCP-потоков (youtube,
  chatgpt, protonmail, whatsapp, google), завершение `client disconnected` в 19:11:41 без ошибок
  аутентификации;
- `fail2ban-client status awg-hy2`: `Total failed` 12, `Total banned` 7, `Currently banned` 0. В
  аудите при этом 14 записей `HY2_AUTH_FAIL`: 6 — мои пробы с `185.48.251.203`, 3 — адрес
  `203.0.113.9` из теста подставного `addr`, 2 — прогоны с самого узла (`172.18.0.1` и
  `62.60.231.137`, оба в `ignoreip`, поэтому jail их не посчитал — отсюда 12 против 14), и 3 — мой же
  прогон `/authenticate` с `puch_lich` (`103.85.115.50`, один из трёх адресов проверки из README).

Практический вывод для оператора: оба профиля из панели рабочие, а `AWG`-клиент, который 6.11 в
19:16 и 19:18 UTC падал с `backendFailure errorCode 1` (таймаут 30 с в логе `AmneziaVPN.log`), после
отключения второго VPN-клиента подключился и держит туннель. На устройстве одновременно живёт ровно
один туннель — при «включено» втором клиенте первый не получит рукопожатия, и это не дефект узла.

### 11.9 Первая реальная нагрузка на fail2ban (5 ч 48 мин жизни узла, счётчики на 19:40 UTC)

Счётчики jail'ов — уже не полигоны, а живой интернет:

| Jail | Событий | Банов | Сейчас под баном |
| --- | --- | --- | --- |
| `sshd` | 75 | 62 | 0 (все `bantime=1800` истекли) |
| `awg-panel` | 2 | 2 | 0 |
| `awg-hy2` | 12 | 7 | 0 |
| `recidive` | 60 | 24 | 21 адресов с `bantime=-1` |

- По `tcp/22` за вечер прошло 75 неудачных входов; каждый, кто успел двумя событиями в сутки,
  ушёл в `recidive` и получил DROP по всем портам навсегда — на момент замера так закрыто 21 адрес.
- Три неверных пароля к `/authenticate` в 16:12:09–16:12:14 пришли с `103.85.115.50` — это `puch_lich`,
  один из трёх адресов, с которых я сам проверял доставку UDP (README, раздел «Пользователи
  Hysteria2»), а не атака. Jail всё равно отработал честно: бан + вечный бан `recidive`, снято моей же
  `fail2ban-client unban --all` в 16:12:58.
- Баны переживают перезапуск сервиса: на старте 20:24:40 fail2ban восстановил из
  `/var/lib/fail2ban/fail2ban.sqlite3` 23 записи `Restore Ban`, из них 22 — вечные `recidive`
  (`dbpurgeage = 1d`). То есть `systemctl restart fail2ban` не обнуляет защиту; до этого рестарта
  список `recidive` был 21 адрес, стал 22 — за вечер туда пришёл ещё один сканер.
- Цена прежней `maxretry = 1` стала видна на операторе: одна опечатка в пароле панели
  (`FAILED_LOGIN user=dimma` в 18:37:50) = 30 минут без доступа, и её сняли только ручным разбаном.
  В `/etc/fail2ban/jail.d/awg-panel.local` сейчас `operator_ip = 62.60.231.137 188.116.156.214` —
  адрес узла и адрес живого VPN-клиента; адрес, с которого оператор входил в веб-панель
  (`213.59.113.152`), в списке нет: с него по-прежнему нужны две опечатки в пределах часа, чтобы
  получить 30 минут без доступа.

### 11.10 Лестница банов изменена по требованию оператора (06.11.2026, 20:24 UTC)

Формулировка оператора: «сделай 2 попытки перед уходом в первый бан». Правка — `maxretry = 1` → `2`
в `[DEFAULT]` файла `host-agent/fail2ban/jail.d/awg-panel.conf`. Ставится тем же путём, что и
установка (`install.sh --with-fail2ban` дописывает сверху маркер `# managed by awg-panel`); на живом
узле файл обновлён вручную и сервис перезапущен, откат — `/root/awg-panel.conf.bak-202439`.

Новая лестница и чем она подтверждена:

| Шаг | Ожидаемое поведение | Замер с `serbia_Puch` (`185.48.251.203`, вне белого списка) |
| --- | --- | --- |
| 1-я неверная попытка | бан НЕ срабатывает | `POST /login` → `401`; `awg-panel`: `Currently failed 1`, `Currently banned 0` |
| 2-я неверная попытка | бан 1800 с | `POST /login` → `401`, затем в журнале `[awg-panel] Ban 185.48.251.203` (20:25:37) |
| 3-е обращение | трафик не проходит | `GET /login` → `000` (правило в `DOCKER-USER`) |
| разбан | доступ возвращается | `fail2ban-client set awg-panel unbanip 185.48.251.203` → `GET /login` → `200` |

Эффективные значения после рестарта: `sshd`, `awg-panel`, `awg-hy2` — `maxretry=2`, `bantime=1800`,
`findtime=3600`; `recidive` — `maxretry=2`, `bantime=-1`, `findtime=86400`; `ignoreip` панели по-прежнему
включает `127.0.0.0/8`, `::1`, `172.18.0.0/16`, `10.66.0.0/24`, `62.60.231.137` и `188.116.156.214`.

Что это стоит и чего оператору ждать:

- Вечный бан теперь требует ДВУХ состоявшихся банов, то есть четырёх неверных попыток в сутках
  (`recidive` считает строки `Ban` в `/var/log/fail2ban.log`, а не сами фейлы). Исходное «вторая
  неудача — навсегда» в этой схеме недостижимо: между первым и вечным баном обязательно висит
  30-минутный.
- Та же правка дошла до `sshd`: сканеру теперь нужно два неверных входа на часовой бан вместо одного,
  а до `recidive` — на два больше. Вечером 06.11 на `tcp/22` пришлось ~75 фейлов: сколько из них
  были одиночными и теперь не забанятся — станет видно только через сутки по `Total banned`,
  при том что `recidive` продолжает копить всех, кто банится повторно.
- Внутренний лимитер панели (`5` фейлов на `15` минут по IP) не менялся и теперь срабатывает позже
  fail2ban, то есть остаётся запасным слоем для случаев, когда jail почему-то не поднялся.
- Машиной закреплено новым тестом `test_ban_ladder_allows_two_failures_then_thirty_minutes`
  (`tests/test_agent.py`), на тот момент `85 passed`.

### 11.11 Ручной ban/unban из веб-панели (06.11.2026, 20:53–20:57 UTC)

Запрос оператора: «делаем узкий вариант: список забаненных IP, разбанить и забанить вручную». Узкий —
значит ровно `fail2ban-client set <jail> banip|unbanip <один адрес>` и ничего больше: остановку
jail'а, `reload` и правку `maxretry` панель не предоставляет.

Что добавлено:

- `host-agent/agent.py` — операция `f2b`. Имя jail'а сверяется со списком, который вернул сам
  fail2ban (`JAIL_PATTERN` + сравнение с `status`), адрес проходит `ipaddress.ip_address`, поэтому
  маска `/32`, CIDR, пустая строка и чужое имя в argv не попадают.
- `app/main.py` — `POST /fail2ban` с проверкой CSRF (`400` на чужой токен) и белым списком действий
  (`404` на всё, кроме `ban|unban`, причём до агента такой запрос не идёт). Каждое действие — строка
  в аудит (`F2B_BAN`/`F2B_UNBAN` с `jail`, `target`, `result`), ошибка агента показывается flash'ем на
  `/services`.
- `templates/services.html` — в таблице jail'ов у каждого забаненного адреса своя кнопка «Разбанить»
  с подтверждением, ниже — форма ручного бана (выбор jail'а + адрес + две кнопки).
- Тесты: `test_f2b_sends_only_fail2ban_set_arguments`, `test_f2b_rejects_names_and_addresses_it_cannot_trust`,
  `test_f2b_refuses_a_service_that_is_not_running` на стороне агента и три теста маршрута в
  `tests/test_app.py`. Прогон на тот момент — `91 passed` (агент 39, приложение 33, hy2 14, бэкап 5);
  добавление сворачиваемого списка (§11.11, уточнение 07.11) подняло его до `92`.

Деплой на живой узел: файлы сравниванием `md5` (бэкапы — `/root/s12-backup/*.bak-205311`), затем
`systemctl restart awg-panel-agent` и `docker compose up -d --build`. Сборка — 4 с, `healthz` снова
`200` со 3-й попытки (≈2 с паузы), баны за время рестарта не потеряны: `recidive` — было 22, стало 22,
jail'ов по-прежнему четыре.

Замер из браузера-скрипта с адреса `185.48.251.203` (не в белом списке, вход по правильному паролю):

| Действие | Ответ панели | Что ответил fail2ban |
| --- | --- | --- |
| `POST /fail2ban action=ban jail=awg-hy2 ip=192.0.2.77` | `303 → /services`, flash «…забанен в jail awg-hy2, всего в бане 1» | `Currently banned 1` — агент перечитал его у fail2ban сразу после `set … banip` |
| `POST /fail2ban` с чужим CSRF | `400` | вызова агента не было |
| `POST /fail2ban action=stop` | `404` | вызова агента не было |
| `ip=192.0.2.78/32` | `303` + flash с текстом ошибки агента | `result=error` в аудите, бана нет |
| `POST /fail2ban action=unban ip=192.0.2.77` | `303`, flash «Бан по … снят» | `Currently banned 0`, `Total banned 1` |

Тем же вечером тот же путь проверен на уровне пакетов — вызов через сокет агента
(`.probe/s12-socket.sh`, адрес `192.0.2.99`, до и после сверка с `iptables-save`):

```
до:            banned=0, правил=0
ban     ->     {"banned": 1, "banned_ips": ["192.0.2.99"]}
               -A f2b-hy2 -s 192.0.2.99/32 -j DROP
bad jail ->    unknown jail 'nope'; known: awg-hy2, awg-panel, recidive, sshd
cidr     ->    '192.0.2.99/24' is not a single IP address
unban   ->     {"banned": 0, "banned_ips": []}, правил=0
```

То есть панель не рисует бан у себя в голове: правило появляется и исчезает ровно за командой
`fail2ban-client set`.

Вёрстку нового блока проверяли на живом HTML (страница и стили сохранены с узла, открыты в браузере
в iframe фиксированной ширины; скриншот в этом окружении недоступен, поэтому измеряли прямоугольники):

| Ширина | Блок FAIL2BAN | Строка «адрес + Разбанить» | Форма ручного бана |
| --- | --- | --- | --- |
| 1280 | 917 px (`inspection wide`) | одна строка: `code` и `button` на одном y | одна строка: jail, адрес, две кнопки (все `bottom` = 1723) |
| 380 | 475 px, документ 539 px | адрес и кнопка в две строки | колонкой |

Без `wide` (базовые 750 px) на 1280 каждый адрес и его кнопка вставали в две строки — колонка была
слишком узкой, поэтому блок стал шире. Горизонтальный скролл
(`overflow-x` на обёртке таблицы) пробовали и убрали: таблица и так сжимается до ширины колонки,
обёртка ничего не меняла.

**Уточнение 07.11.2026, 06:40 UTC — список вынесен из строки таблицы.** За ночь `recidive` вырос с 22
до 36 адресов, и строка jail'а в основном окне растягивалась на 1164 px. Теперь в колонке
«Список забаненных» лежит `<details class="banlist">` с `<summary>Показать (N)</summary>`: свёрнуто —
39 px строки, раскрыто — весь список с кнопками «Разбанить» внутри. `wide` оставлен: в раскрытом виде
он держит адрес и кнопку на одной строке. Замер на живой странице (iframe 1280/380 px):

| Ширина | Свёрнутая строка | Раскрытая строка | Таблица |
| --- | --- | --- | --- |
| 1280 | 39 px | 1164 px | 830 px |
| 380 | 46 px | 2861 px | 425 px |

Живой прогон (`POST /fail2ban` с `192.0.2.123`): до бана блока нет (в jail'е 0 адресов, в колонке
`—`), после бана адрес появляется ровно внутри `<details>` и больше нигде в строке, summary —
`Показать (1)`, после разбана блок снова исчезает. Закреплено тестом
`test_banned_list_opens_behind_disclosure_not_in_the_row`, прогон — `92 passed`.

Узкий экран (380 px) остаётся тесным, и причина не в банах: `.console` — grid с
`min-width: auto` по умолчанию, поэтому колонка не может стать уже min-content своего содержимого, а
в min-content попадает и таблица jail'ов, и карточка `AMNEZIAWG` с длинной строкой
`amneziawg-tools v3.1.20260812 - …` в `.metrics`. Лечится двумя строками (`min-width: 0` на
`section.content` и `overflow-wrap` на `.metrics strong`), но правку не делали: это поведение всей
консоли, а не раздела банов, и оно было таким до этого захода.

Побочный эффект, о котором нужно помнить: `banip` пишет в `/var/log/fail2ban.log` ровно ту же строку
`Ban`, что и автоматический бан, а `recidive` считает именно её. В замере видно
`[recidive] Found 192.0.2.77 - 2026-11-06 20:54:17`. То есть два ручных бана одного адреса в сутках —
это уже «повторное событие» и вечный DROP по всем портам; ручной бан не является безобидной
заметкой на полях. Второе следствие: `unbanip` обнуляет счётчик неудач адреса, поэтому после разбана
брутфорс начинается с нуля — это и объясняет текст подтверждения в форме.

## 12. «Кто в сети»: Traffic Stats API и дельта rx (07.11.2026, 09:34–09:40 UTC)

Запрос оператора — показывать не `status = active` из БД, а фактическую подключённость. Что для этого
включено на узле и в каком порядке.

### 12.1 Что изменено на узле

- `/etc/hysteria/config.yaml` — добавлен блок (файл был 0600 root, остался 0600):
  ```yaml
  trafficStats:
    listen: 127.0.0.1:9999
    secret: '<64 hex, сгенерирован на узле openssl rand -hex 32>'
  ```
  Порт смотрит **только** на loopback: через этот API можно рвать чужие соединения (`POST /kick`) и
  читать структуру потоков (`GET /dump/streams`).
- `/etc/awg-panel/agent.conf` — те же два значения как `HYSTERIA_STATS_URL=http://127.0.0.1:9999` и
  `HYSTERIA_STATS_SECRET=<тот же секрет>`. Секрет нигде не печатался: генерация и подстановка — внутри
  скрипта на узле, заголовок для `curl` передавался через `--config <mktemp 0600>`, а не argv.
- Код панели и агента обновлён (`app/presence.py` — новый файл), контейнер пересобран.
- Копии до правки: `/root/s16-backup-20261107-093539/` (`config.yaml`, `agent.conf`) и
  `/root/s16-backup/*.bak-<HHMMSS>` для всех десяти перенесённых файлов.

### 12.2 Ловушка: сначала agent.py, потом agent.conf

`load_config` отвергает незнакомые ключи (`agent.conf: unknown key 'HYSTERIA_STATS_URL'`) и завершается
кодом 1. Поэтому правка `agent.conf` **до** деплоя нового `agent.py` отправляет сервис в crash-loop:
за 13 секунд он накопил 4 перезапуска (`restart counter is at 4`), а `DefaultStartLimitBurst=5` — это
`failed` до ручного вмешательства. Лечение и порядок:

```bash
systemctl reset-failed awg-panel-agent && systemctl restart awg-panel-agent   # только после нового agent.py
```

Правильная последовательность для любых новых ключей: положить новый `agent.py` → `reset-failed` →
править `agent.conf` → рестарт. Откат, если что-то пошло не так:

```bash
cp -a /root/s16-backup-20261107-093539/config.yaml /etc/hysteria/config.yaml
cp -a /root/s16-backup-20261107-093539/agent.conf  /etc/awg-panel/agent.conf
systemctl restart hysteria-server awg-panel-agent
```

Сам скрипт включения делает откат автоматически: если `hysteria-server` не стал `active` после рестарта,
`config.yaml` возвращается из копии и рестарт повторяется.

### 12.3 Замеры после включения

```
слушатель:            LISTEN 127.0.0.1:9999 users:(("hysteria",pid=79598,fd=6))
без секрета:          401
с секретом /online:   200, тело {}  (2 байта)
с секретом /traffic:  200, тело {}
агент через сокет:    peers -> 1 peer (endpoint 188.116.156.214:49204, handshake_at 1793996402, rx 319182316, tx 3198020731)
                      hy2_stats -> {"configured": true, "online": {}, "traffic": {}, "error": null}
панель (из контейнера): AWG 12 = НЕТ В СЕТИ · «рукопожатие 13 ч назад · клиент 188.116.156.214:49204 · ↓ 3 ГБ · ↑ 304,4 МБ»
                        HY2 13 = НЕТ В СЕТИ · «нет соединений»
healthz: 200, юниты active, секретов в ответах нет (проверка на 64-hex токен в JSON)
```

Пустой `/online` при `configured: true` — это не «источник молчит», а честное «ноль соединений»:
после рестарта `hysteria-server` карта памяти пуста, и ни один клиент к 09:39 UTC не переподключился.
Второе следствие рестарта: активные QUIC-сессии были брошены (это было согласовано заранее).

### 12.4 Что осталось неотвеченным

- Живой ли туннель AmneziaWG при пустом трафике — окно с нулём отправленных байт получить не удалось,
  но вердикт больше не висит на дельте. Замер 07.11.2026 10:26–10:30 UTC, peer `12` (клиент
  `188.116.156.214:61030`): 20 проб `awg show awg0 dump` с шагом 10 с — рукопожатие обновлялось примерно
  раз в 120 с (максимальный возраст за прогон 113 с при `HANDSHAKE_TTL = 180`), принятые байты двигались
  в 19 интервалах из 19, наименьшая дельта 35 686 байт за 10 с. Вердикт панели по этим же снимкам —
  `В СЕТИ | рукопожатие 33 с назад`. Та же проба в 10:17 UTC с выключенным клиентом: рукопожатие
  50 266 с, `rx` и `tx` стоят оба окна, вердикт `НЕТ В СЕТИ` — различие измеримо. Оговорка: ноль
  отправленных байт наблюдать не пришлось ни одного интервала, поэтому случай «поднят и молчит»
  остаётся выводом из механики rekey, а не замером; если он даст «НЕТ В СЕТИ», правится одним числом
  (`HANDSHAKE_TTL` 180 → 240 в `app/presence.py`), и без замера его не двигали.
- `127.0.0.1:9999` ничем не закрыт кроме loopback-привязки: `ufw` выключен, и любой процесс на узле
  с правами root видит этот API. Альтернативы (unix-сокет) hysteria2 не поддерживает.
- Просроченные и отключённые клиенты Hysteria2 из `/online` не исчезают мгновенно: правило панели
  считает только `active` строки БД, поэтому карточка «в сети» у отключённого пользователя не
  появляется, но соединение на сервере ещё живёт до переподключения (см. §11.11 про `disable`).

### 12.5 Живой клиент: AWG поднят, Hysteria2 сброшен (07.11.2026, 10:26–10:30 UTC)

Одно устройство переключилось с Hysteria2 на AmneziaWG — редкий случай, когда оба источника показывают
противоположное и можно сверить правило с фактом.

```
awg show awg0 dump, 3 пробы (0 / +35 / +70 с):
  peer E3y2UO…, endpoint 188.116.156.214:61030, keepalive_ядро=off
  rx 322268915 → 322768559 → 323115606   (дельты 499 644 / 347 047)
  tx 3215221357 → 3221690631 → 3225927582 (дельты 6 469 274 / 4 236 951)
  возраст handshake 96 → 11 → 46 с
ip -s link show awg0: RX 323117997/1140056 пакетов, TX 3225931069/2299521, errors 0, dropped 0
hy2_stats -> online {} | traffic {"13": {"tx": 539544, "rx": 2867062}}
вердикт панели: AWG 12 (active) = В СЕТИ · «рукопожатие 33 с назад · клиент 188.116.156.214:61030 · ↓ 3 ГБ · ↑ 312,9 МБ»
                HY2 13 (active) = НЕТ В СЕТИ · «нет соединений»
```

Что из этого следует для правил:

- `latest handshake` в ядре обновляется только на сообщение рукопожатия. Две соседние пробы это показывают
  напрямую: между `+35` и `+70` с `rx` вырос на 347 047 байт, а timestamp за это время не обновился ни разу
  (возраст вырос с 11 до 46 с — ровно на длительность интервала) — значит пакеты данных его не двигают,
  и порог по рукопожатию без второго признака был бы неправ.
- Карта `/online` опустела, а `/traffic` осталась с counters клиента `13`: бейдж читает `online`,
  а не `traffic`, поэтому «нет соединений» — верно, и «↑ 2,7 МБ» не превращается в признак жизни.
- `keepalive_ядро = off` — норма: `PersistentKeepalive` стоит на клиенте, сервер его не шлёт.
- За 3 минуты журнала hysteria с упоминанием клиентов — 0 строк: устройство с того же адреса
  (`188.116.156.214`) держит ровно один туннель, так что «второй протокол молчит» здесь не сбой API.

## 13. MTProto: установка `telemt` и проверка раздела (выполнено на aeza 07.11.2026)

Раздел панели был готов и покрыт тестами с поддельным Control API; 07.11.2026 он прогнан на живом
узле. Ниже — и порядок действий, и то, что он показал: три утверждения этой же документации
оказались неверными, и они исправлены по месту (§13.3, §13.4, §13.7). Единственное, что до сих пор
не проверено, — поведение раздела при настоящем подключении клиента с телефона (§13.9).

### 13.1 Что нужно решить оператору до установки

- **Подменный домен** (`tls_domain`) — решён 07.11.2026: **`www.bing.com`**. Тот же фронт уже
  используется Hysteria2 на этом узле (`sni=www.bing.com` на `udp/43522`), так что наружу узел
  выглядит одинаково для обоих протоколов, и Microsoft-домен не выделяется среди прочего трафика.
  Домен кладётся в ee-ссылку HEX-ом и участвует в SNI-маскировании; при последующей смене панель
  оставляет прежний домен в пуле `tls_domains`, поэтому стартовые ссылки не сгорают — пул обязан
  состоять из живых доменов, но кэш TLS-профилей для нового домена движок добывает сам (§13.7).
- **Порт** — `tcp/443` (решение принято). Проверяется, что он действительно свободен (§13.2).
  Проверено 07.11.2026: до установки движка на узле слушал только `0.0.0.0:44090` (docker-proxy),
  443 и 9091 были пусты; после — `Test-NetConnection 62.60.231.137 -Port 443` с локальной машины
  дал `TcpTestSucceeded : True`.
- **Токен Control API** — генерируется на узле, печатать его не нужно: он должен попасть в
  `auth_header` конфига движка и в `MTPROTO_API_TOKEN` точно в одном виде, целиком как значение
  заголовка `Authorization`, то есть с префиксом `Bearer `.

### 13.2 Снятие состояния (только чтение)

```bash
ssh aeza
fail2ban-client status sshd          # перед любыми попытками входа; 1 неудачный пароль = бан 30 мин
ss -lntp | grep -E ':443\b|:9091\b'  # оба должны быть пустыми
ip -br addr show enp0s3              # 62.60.231.137/32 — это то, что пойдёт в public_host
df -h /opt /var/log                  # бинарник + кэш TLS-профилей
telemt --version 2>/dev/null; systemctl status telemt 2>&1 | head -5   # движок должен отсутствовать
```

Снимок 07.11.2026 перед установкой: `ss` показал единственный листенер `0.0.0.0:44090`;
`enp0s3` = `62.60.231.137/32` + `2a12:5940:b117::2/48`; RAM 3912 MB всего / 3180 доступно;
диск 6,2/9,8 GB (64 %); `telemt` — ни бинарника, ни юнита. Отдельно проверено, что на узле лежит
код **до** MTProto-этапа: `grep -c mtproto host-agent/agent.py` = 0 и `templates/mtproto.html`
отсутствует — поэтому доставлять код (§12.2) нужно первым шагом, иначе раздел останется «не
настроен», а агент с незнакомыми ключами `MTPROTO_*` уйдёт в crash-loop.

Из практики этого дня: один `ssh` запрос за прогонку оборвался `Connection timed out` при живых
TCP-портах и `Currently banned: 2` в jail `sshd` (наш адрес не забанен) — это пролёт канала, а не
бан; повторная попытка прошла.

### 13.3 Установка бинарника и службы

```bash
cd /usr/local/src && mkdir -p telemt && cd telemt
# VERSION пинним и записываем в этот документ, а не берём latest вслепую.
# 07.11.2026 взят 3.5.16 (последний релиз на момент установки), проверка sidecar-хеша обязательна:
# e6f46b2f3becf29bfd555cec8a059e429f7c082c1af402499b3a7940cf8ebd34  telemt-x86_64-linux-gnu.tar.gz
V=3.5.16; A="telemt-$(uname -m)-linux-gnu.tar.gz"
curl -fsSL --proto '=https' -o "$A"         "https://github.com/telemt/telemt/releases/download/$V/$A"
curl -fsSL --proto '=https' -o "$A.sha256"  "https://github.com/telemt/telemt/releases/download/$V/$A.sha256"
sha256sum -c "$A.sha256" && tar -xzf "$A"
install -m 755 telemt /bin/telemt
/bin/telemt --version                        # telemt 3.5.16

useradd -d /opt/telemt -m -r -U telemt
install -d -m 755 -o telemt -g telemt /etc/telemt
install -m 640 /root/awg-panel-src/host-agent/telemt/telemt.toml /etc/telemt/telemt.toml
chown telemt:telemt /etc/telemt/telemt.toml
install -m 644 /root/awg-panel-src/host-agent/telemt/telemt.service /etc/systemd/system/telemt.service
systemctl daemon-reload
```

**Ловушка права доступа: мало «каталог доступен на запись», файл тоже обязан принадлежать
движку.** Control API меняет `telemt.toml` атомарной записью — `tmp` + `rename` в том же каталоге,
плюс advisory `flock` на боковом `.lock`. Юнит телемта работает без `CAP_CHOWN` (в
`CapabilityBoundingSet` только `CAP_NET_ADMIN` и `CAP_NET_BIND_SERVICE`), поэтому при владельце
`root:telemt` движок не может переписать файл и отвечает на запрос панели так, как это было
замечено 07.11.2026:

```
telemt отверг запрос: internal_error: failed to write config: Operation not permitted (os error 1)
```

Клиент при этом в список не попадает, а `POST /v1/users` уже прошёл половину пути — то есть ошибка
тихая для глаза и заметная только в ответе API. `install -m 640 -o root -g telemt` из QUICK.ru.md
так делать нельзя: нужен `chown telemt:telemt` на сам файл (после этого движок переписывает конфиг,
сохраняя `telemt:telemt 640`, а рядом лежит `telemt.toml.lock` с `0600`). Проверка без секретов:

```bash
ls -l /etc/telemt/                       # и telemt.toml, и каталог — telemt:telemt
sudo -u telemt touch /etc/telemt/.w && sudo rm -f /etc/telemt/.w
```

**Вторая ловушка: движок не стартует без клиентов.** Вопрос из прежней редакции этого документа
(«пустая `[access.users]` — это действительно нуль клиентов?») закрыт наоборот: пустая таблица —
это **ошибка конфигурации**, а не пустой прокси. Телемт печатает

```
[telemt] Invalid config: Config error: No users configured
```

и уходит с `status=1/FAILURE`; под `Restart=on-failure` юнит крутится в цикле (на узле счётчик
рестартов дошёл до 6, прежде чем это заметили). Проверено 07.11.2026 и отдельно: **пустая строка в
качестве секрета даёт ровно то же сообщение** — движок отсекает негодные записи до валидации
списка, так что placeholder из артефакта не превращается в «открытый прокси с угадываемым
секретом», он просто не даёт движку подняться.

Поэтому в `host-agent/telemt/telemt.toml` теперь осознанный `bootstrap = ""`, а на узле его
секрет заполняется тем же скриптом, что и токен:

```bash
sed -i "s|^bootstrap = .*|bootstrap = \"$(openssl rand -hex 16)\"|" /etc/telemt/telemt.toml
```

Дальше панель создаёт настоящих клиентов, а `bootstrap` удаляется через раздел — движок не даёт
удалить последнего клиента, так что инвариант «в конфиге всегда есть хоть один пользователь, и
движок после reboot стартует» держится сам (§13.4).

**Токен в конфиге** правится на узле, а не в репозитории (`tls_domain = "www.bing.com"` и
`public_host` уже зашиты в артефакт). Секрет не должен попасть ни в вывод, ни в историю команд —
генерация и подстановка в оба файла делаются одним скриптом на узле (приём тот же, что в §12.1):

```bash
umask 077
TOKEN="Bearer $(openssl rand -hex 32)"
sed -i "s|^auth_header = .*|auth_header = \"${TOKEN}\"|" /etc/telemt/telemt.toml
sed -i -e "s|^MTPROTO_API_URL=.*|MTPROTO_API_URL=http://127.0.0.1:9091|" \
       -e "s|^MTPROTO_API_TOKEN=.*|MTPROTO_API_TOKEN=${TOKEN}|" \
       -e "s|^MTPROTO_SERVICE=.*|MTPROTO_SERVICE=telemt|" /etc/awg-panel/agent.conf
sed -i "s|^bootstrap = .*|bootstrap = \"$(openssl rand -hex 16)\"|" /etc/telemt/telemt.toml
chown telemt:telemt /etc/telemt/telemt.toml; chmod 640 /etc/telemt/telemt.toml; chmod 600 /etc/awg-panel/agent.conf
unset TOKEN
# Проверка «значение встало» — только по именам ключей, без значений:
sed -n 's/^\(auth_header\) = .*/\1=<set>/p' /etc/telemt/telemt.toml
sed -n 's/^\(MTPROTO_API_TOKEN\)=.*/\1=<set>/p'   /etc/awg-panel/agent.conf
```

Никаких `grep auth_header` и `grep -c 'Bearer '` с выводом строк: `auth_header` — это и есть
полный заголовок `Authorization`, одно неосторожное отображение строки раскрывает токен (07.11.2026
так вышло на узле, и токен был немедленно заменён на новый — `sed` по обоим конфигам + рестарт
`telemt` и `awg-panel-agent`; старый отпечаток больше не встречается ни в конфигах, ни в логе
установки). Отдельно `grep -c 'Bearer '` по файлу движка возвращает **2**, а не 1: слово есть и в
поясняющем комментарии над ключом, так что счётчиком строк этот вопрос не проверяется вовсе.

`MTPROTO_*` до этого шага в `agent.conf` может не быть вовсе (файл установлен из более старого
example) — тогда ключи дописываются, а не правятся:

```bash
grep -q '^MTPROTO_API_URL=' /etc/awg-panel/agent.conf ||
  printf '\nMTPROTO_API_URL=\nMTPROTO_API_TOKEN=\nMTPROTO_SERVICE=telemt\n' >> /etc/awg-panel/agent.conf
```

### 13.4 Проверка движка до панели

В §13.3 токен живёт только до `unset TOKEN` — дальше значение берут из конфигов, и именно так его и
нужно передавать в `curl`: через временный config-файл с `0600`, а не аргументом командной строки
(`-H "Authorization: $TOKEN"` засветил бы секрет в `/proc/<pid>/cmdline`).

```bash
systemctl enable --now telemt
systemctl is-active telemt
ss -lntp | grep -E ':443\b|:9091\b'     # 443 наружу, 9091 строго 127.0.0.1
journalctl -u telemt --no-pager -n 40   # без ошибок чтения конфига; слушатель поднялся
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9091/v1/system/info          # 401
CFG=$(mktemp); chmod 600 "$CFG"
printf 'header = "Authorization: %s"\n' \
       "$(sed -n 's/^auth_header = "\(.*\)"$/\1/p' /etc/telemt/telemt.toml)" > "$CFG"
curl -s -K "$CFG" http://127.0.0.1:9091/v1/system/info | head -c 400                   # 200, version
rm -f "$CFG"
```

`401` без заголовка обязателен: если `auth_header` остался пустой строкой, движок не сверяет
значение вовсе, и любой процесс на узле получает право добавлять и удалять клиентов. Пустой
`auth_header` — это «авторизации нет», а не «токен не задан». На aeza 07.11.2026 получилось ровно
так, как нужно: `401` без заголовка, `200` с заголовком, в ответе `version = 3.5.16`,
`config_path = /etc/telemt/telemt.toml`, `config_hash` совпадает с `revision` из тех же ответов
API — то есть оптимистичная блокировка по `If-Match` считается с того же состояния, что видит
панель.

Проверка списка клиентов (`GET /v1/users`) закрыла вопрос, который прежняя редакция оставляла
открытым: при заполненном `bootstrap` ответ — массив из одной записи; при пустой таблице движок
до ответа не доходит, он не стартует (§13.3). `UserInfo` в ответе содержит `links`, но **не
содержит** поля `secret`: секрет появляется только в ответе создания и `rotate-secret`, и панель
никогда не печатает ссылки в консоль (в ee-ссылке секрет зашит целиком).

Отдельно проверено и зафиксировано живым узлом поведение, которое раньше было только в описании
кода ошибки: попытка удалить последнего клиента отдаёт

```
telemt отверг запрос: last_user_forbidden: Cannot delete the last configured user
```

Это и есть та защита, которая делает `bootstrap` безопасным: пока в списке есть хоть один клиент,
движок после перезапуска стартует, а «опустить прокси до нуля» через панель невозможно.

### 13.5 Включение в панели — порядок тот же, что в §12.2

1. доставить код панели (`agent.py` с MTProto-операциями **до** конфига; старый агент новые ключи
   просто игнорирует, и раздел молча останется «не настроен»);
2. `/etc/awg-panel/agent.conf`: `MTPROTO_API_URL=http://127.0.0.1:9091`,
   `MTPROTO_API_TOKEN=Bearer <токен>`, `MTPROTO_SERVICE=telemt`;
3. `systemctl restart awg-panel-agent.service` — ловушка из §11.3: рестарт панели не перезапускает
   агента, и `docker restart awg-panel` не обновит `agent.py`;
4. `curl -s http://127.0.0.1:44090/healthz` и раздел `/mtproto` через SSH-туннель.

Отдельная проверка, что секрет не утёк в HTML: `MTPROTO_API_TOKEN` не должен встречаться ни в одном
ответе раздела (в карточке настроек показывается только «задан/не задан»).

Как это выглядело 07.11.2026 по шагам. Доставка: содержимое репозитория копируется **внутрь**
`/root/awg-panel-src` (перечислением `app host-agent templates static tests docs install.sh …`), а
не командой `scp -r proxy aeza:/root/awg-panel-src` — второй вариант создаёт вложенный
`/root/awg-panel-src/proxy`, и `install.sh` оттуда работает с другим деревом. Из Windows `scp`
тащит за собой uid/gid Cygwin, поэтому после-copy — `chown -R root:root /root/awg-panel-src`.
Контроль целостности: `md5sum` на `host-agent/agent.py`, `app/main.py` и `install.sh` совпал с
локальным байт-в-байт. Установка: `bash -n install.sh` → `sudo ./install.sh`; образ пересобрался,
контейнер пересоздался, `healthz` стал `200` со второй попытки (`curl: (56) Recv failure` пару раз
— это старт uvicorn, а не сбой), `.env` не тронут: панель осталась на `0.0.0.0:44090` с логином
`dimma`, и `ADMIN_PASSWORD` из `.env` установленщик вычистил, как и обязан.

После этого: `grep -c mtproto /usr/local/lib/awg-panel/agent.py` = 34, `mtproto.html` есть и в
доставленном дереве, и внутри контейнера (`docker exec awg-panel-panel-1 ls /app/templates`), роуты
зарегистрированы (`/mtproto`, `/mtproto/domain`, `/mtproto/pool`, `/mtproto/{name}/qr`,
`/mtproto/{name}/{action}`), а `GET /mtproto` без сессии отвечает `303` на `/login` — то есть
раздел существует и под замком, как и задумано.

Проверить связку «агент → движок», не имея под рукой пароля администратора, можно напрямую через
сокет агента (это ровно тот вызов, который делает веб-слой):

```bash
python3 - <<'PY'
import json, socket
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(15); s.connect("/run/awg-panel/agent.sock")
    s.sendall(json.dumps({"operation": "mtproto"}).encode())
    d = json.loads(s.recv(65536).decode())
print({k: d[k] for k in ("configured", "reachable", "state", "version", "error")})
print("censorship:", d["censorship"])
for u in d["users"]:
    # ссылки не печатаем: ee-ссылка содержит секрет клиента
    print("client:", u["name"], u["enabled"], u["connections"], len(u["links"]["tls"]))
PY
```

На узле ответ был: `configured=True, reachable=True, state=active, version=3.5.16, error=None`,
`censorship.tls_domain=www.bing.com`, `tls_domains=[]`.

### 13.6 Живая проверка раздела и один измеримый замер

```bash
# после того как клиент создан кнопкой в разделе (или curl'ом ниже), 443 должен принимать MTProto
ss -lntp | grep ':443\b'
# список движка без ссылок в терминал: поля username и current_connections
CFG=$(mktemp); chmod 600 "$CFG"
printf 'header = "Authorization: %s"\n' \
       "$(sed -n 's/^auth_header = "\(.*\)"$/\1/p' /etc/telemt/telemt.toml)" > "$CFG"
curl -s -K "$CFG" http://127.0.0.1:9091/v1/users \
  | python3 -c 'import json,sys; [print(r["username"], r["current_connections"], r["enabled"]) for r in json.load(sys.stdin)["data"]]'
rm -f "$CFG"
```

Что измерено 07.11.2026. Клиент `dima-mt-1` создан через сокет агента (тот же вызов, что и кнопка
«Создать» в разделе): `POST /v1/users` принят, движок сам сгенерировал секрет, переписал
`/etc/telemt/telemt.toml` (владелец `telemt:telemt` сохранился) и вернул ссылку. ee-ссылка
разобрана без печати секрета:

```
server = 62.60.231.137 | port = 443 | длина secret = 58 hex | hex("www.bing.com") внутри = True
```

58 = 32 hex самого секрета + 26 hex домена (13 символов × 2) — ровно та структура, из-за которой
панель держит прежний домен в пуле. Режимов ссылок у клиента один: `tls` (ee), `secure`/`classic`
пустые, как и задано в `[general.modes]`.

Замер онлайна **без подключённого устройства** (это и есть честный ноль, а не отсутствие данных):
два снимка операции `mt_stats` с интервалом 13 с → `connections = 0`, `unique_ips = 0`,
`octets = 0`, `in_runtime = true`. Движок считает клиента живым в рантайме, но соединений нет —
панель на этом состоянии обязана показывать «НЕТ СИГНАЛОВ», а не «В СЕТИ».

Внешняя доступность порта: `Test-NetConnection 62.60.231.137 -Port 443` с локальной машины —
`TcpTestSucceeded : True` (до установки движка тот же тест был False, потому что на 443 никто не
слушал).

**Замерено вечером 07.11.2026 на настоящем подключении.** Telegram-клиент оператора поднял туннель
по ee-ссылке клиента `dimma`, и тот же код раздела, что и в вебе (`Presence` через сокет агента из
контейнера, снимок `mt_stats`), выдал:

```
mt_configured: True | errors: {}
dimma:     conns=3 octets=7682344 ips=['188.116.156.214'] | badge=В СЕТИ     | 3 соединения · клиент 188.116.156.214 · трафик 7,3 МБ
dima-mt-1: conns=0 octets=0       ips=[]                   | badge=НЕТ В СЕТИ | нет соединений
нет в движке -> badge=НЕ В РАНТАЙМЕ | клиента нет в конфиге движка
```

То есть ветка `current_connections > 0` подтверждена живым клиентом, а не моком: движок посчитал
три соединения и адрес клиента, панель покрасила чип в «В СЕТИ» и показала эти же числа в detail.
Пустое имя и имя, которого нет в конфиге движка, не съехали в «НЕТ В СЕТИ» — это по-прежнему
отдельный verdict `absent`, что и требовалось. Проверка была только чтением: соединения никто не
перезапускал, конфигурацию не трогали.

Единственное, что оставалось незакрытым из приёма, — глазами в браузере: как выглядят ссылки, QR и
форма домена на живом рендере раздела.

### 13.6.1 Визуальный приём: снимок живой страницы и одна найденная ложь в шапке

Раздел сняли живым рендером без рук оператора: скрипт `.probe/s18-mt-dump.tmpl` заходит в панель
**с loopback на самом узле** (`http://127.0.0.1:44090`, один POST `/login`), забирает `/mtproto`, `/`,
`/services`, инлайнит `styles.css`, маскирует секреты и отдаёт HTML наружу base64. Локально файл лежит
в `.probe/out/mtproto-live.html` (gitignored) и открывается в браузере — это и есть приём страницы:
только GET, ни одной записи в движок.

Что показал снимок 07.11.2026 в 20:56 UTC:

- метрики: `ДВИЖОК 3.5.16 · юнит telemt · active · аптайм 3721 с`, `КЛИЕНТОВ В КОНФИГЕ 2 · включено 2
  · сейчас на связи 1`, `ПОДМЕННЫЙ ДОМЕН www.bing.com · в пуле прежних 0 · SNI без маски drop · маска вкл`;
- карточка `dimma`: чип `В СЕТИ` (класс `presence-online`) и detail «5 соединений · клиент
  188.116.156.214 · трафик 20 МБ»; `dima-mt-1`: `НЕТ В СЕТИ` · «нет соединений». Между двумя прогонами
  движок пересчитал соединения сам (3 → 5) — панель ничего не кэширует;
- QR-эндпоинты отдают настоящий PNG: `GET /mtproto/dima-mt-1/qr?domain=www.bing.com` → 1115 байт,
  `GET /mtproto/dimma/qr?domain=www.bing.com` → 1187 байт, `content-type: image/png`. Сами картинки
  остаются на узле и удаляются вместе с рабочим каталогом зонда: в QR зашит секрет ссылки;
- форм 10, у всех 10 `csrf_token` (создание, три действия × 2 клиента, домен, пул); `MTPROTO_API_TOKEN`
  и `auth_header` в HTML не встречаются.

**Ложь, которую увидели только глазами.** В шапке раздел рисовал `● БЕЗ ХОСТ-АГЕНТА`, хотя агент как
раз ответил — именно он принёс список клиентов. Причина: `templates/layout.html` завязывал подпись на
`interface` (имя WG-интерфейса), а разделы без AmneziaWG (`/mtproto`, `/backups`, `/config`) передают
`interface: None`. В браузере это читается как «панель не видит узел» прямо над живыми данными.
Исправлено: `host_note()` в `app/main.py` различает три случая — «ХОСТ: агент отвечает», «ХОСТ: агент
не ответил» (сентинел `host-side adapter …` из `app/awg.py`) и «хост-агент здесь не опрашивался» для
страницы конфига; два новых теста, прогон `208 passed`. На узле правка развёрнута в §15, там же живой
приём по всем разделённым страницам.

**Ловушка маскировки, зафиксированная дорого.** Первый вариант зонда вырезал секрет по схеме
`tg://proxy=<hex>`, а живая ee-ссылка — `tg://proxy?server=62.60.231.137&port=443&secret=ee<hex>`,
поэтому не сработали ни маскировка, ни детектор: проверка собственным regex сообщила «чисто» и
пропустила открытые ссылки. Детектор обязан искать **значение по ключу** (`secret=[0-9a-f]{24,}`), а
не форму ссылки. Оба снятых файла перезаписаны замаскированными, в репозиторий секреты не попали, но
ссылки `dimma` и `dima-mt-1` засветились в рабочем выводе — ротация секрета кнопкой «Новый секрет»
для `dimma` (живой клиент, 20 МБ трафика) была бы разумной гигиеной. Решение за оператором: ротация
рвёт действующую ссылку, и её надо перевыпустить в Telegram.

### 13.7 Смена подменного домена: как это выглядит на живом движке

`tls_domain`, `tls_domains` и `unknown_sni_action` не применяются горячей перезагрузкой — панель
просит `PATCH /v1/config?reload=drain&timeout_secs=30`, то есть новую генерацию при 30 секундах
жизни сессий старой. Прежняя редакция этого пункта утверждала, что подготовка новой генерации
**падает без заранее закэшированного TLS-профиля**. 07.11.2026 это проверено и **опровергнуто**:
профиль движок добывает сам, по ходу подготовки генерации.

Что показала прогонка (панельные операции, не руки оператора):

- `www.bing.com` → `example.com` с `keep_previous=1`: патч принят, `reload_id = 1`,
  `target_generation = 2`, `mode = drain`, `failure_policy = keep_new`, состояние после 2 секунд
  ожидания агента — `preparing`; терминальный `succeeded` наступил через **11 с**
  (`requested_at 1794081407` → `finished_at 1794081418`). В `/opt/telemt/tlsfront` за это время
  появился `example.com.json` (99 977 байт) рядом с уже лежавшим `www.bing.com.json`.
- сразу второй вызов той же операции в момент подготовки → `reload_in_progress: Reload 1 is already
  in progress`. Движок не держит две перегрузки одновременно, и панель честно показывает ошибку, а
  не «применено»: `revision` при этом не меняется.
- возврат на `www.bing.com` с `keep_previous=0` → `reload_id = 2`, `target_generation = 3`, и через
  4 с раздел уже отдаёт `tls_domain = www.bing.com`, `tls_domains = []`. Пул пустеет целиком — это
  и есть смысл флажка: без него старые ee-ссылки на прежний домен перестают приниматься.
- патч, равный действующему конфигу (тот же домен), **не** создаёт генерацию: движок отвечает
  `runtime_reload_required = false` и `reload_id = null`. Раньше это выглядело в панели как
  «перегрузка ещё идёт» навсегда; теперь у такого ответа своё состояние `unchanged` и текст
  «движок не стал поднимать новую генерацию: в конфиге ничего не изменилось» — поведение покрыто
  тестами `test_mtproto_domain_no_op_patch_is_not_reported_as_a_running_reload` и
  `test_domain_flash_says_nothing_changed_when_the_engine_skipped_reload`.

Что остаётся практически полезным:

- живой домен в пуле (`tls_domains`) никто не чистит сам — форма «Пул прежних доменов» в разделе
  обязана перечислять только те домены, на которые ещё висят выданные ссылки;
- `ls -l /opt/telemt/tlsfront` и `openssl s_client -connect <домен>:443 -servername <домен> -brief`
  по-прежнему отвечают на вопрос «почему у нового домена ничего не выходит из-под маски», только
  теперь это про внешнюю доступность домена, а не про кэш движка;
- кэш лежит в `tls_front_dir` (по умолчанию `tlsfront` относительно `/opt/telemt`), файл на профиль
  примерно 100 KB — на диске в 9,8 GB это ничто, но чистить его руками не нужно: движок
  перезаписывает записи сам.

### 13.8 Откат

```bash
systemctl disable --now telemt                     # 443 освобождается, клиентам панель пишет ошибку API
# в agent.conf обнулить MTPROTO_API_URL, затем:
systemctl restart awg-panel-agent.service
```

Раздел после этого снова отдаёт «не настроен» и не делает ни одного HTTP-запроса — это поведение
покрыто тестом, а не надеждой. `awg-panel-agent`, `hysteria-server` и `awg0` откат MTProto не
задевает. На aeza откат не выполнялся: движок оставлен включённым (`systemctl is-enabled telemt` =
`enabled`, юнит в `multi-user.target.wants`).

### 13.9 Что проверено и что осталось непроверенным

Проверено живым узлом 07.11.2026 (то, что раньше было только в описании API):

- формы ответов совпали с `API.md`: `GET /v1/users` — массив `UserInfo` без поля `secret`;
  `POST /v1/users` — `CreateUserResponse` с `secret` и `links`; `DELETE` — `{username, in_runtime,
  revision}`; `enable`/`disable` — `UserInfo`; `system/info` — `version`, `config_path`,
  `config_hash`, `uptime_seconds`.
- `last_user_forbidden` с текстом `Cannot delete the last configured user` — именно так это и
  увидит оператор в flash-сообщении раздела (панель добавляет префикс `telemt отверг запрос:`).
- `reload=drain` без живых сессий клиентов: перегрузка занимает ~11 с и проходит `preparing →
  succeeded`; вторая генерация на этом VPS не заметна по памяти — `free -m` до и после показала
  427 MB used / 3180 MB available, 3912 MB всего.
- харденлинг `telemt.service` (`ProtectSystem=strict` + `ReadWritePaths=/etc/telemt /opt/telemt`)
  движку не мешает: никаких `226/NAMESPACE` или `EROFS`, пишет и конфиг, и `tlsfront`. Условие
  работоспособности — владение файлом конфига самим движком (§13.3), а не права на каталог.
- `current_connections` на настоящем подключении: 3 соединения у клиента `dimma`, адрес клиента и
  трафик в detail, бейдж «В СЕТИ» из того же кода, что отдаёт раздел (§13.6). Клиент без
  подключений остался «НЕТ В СЕТИ», а имени вне конфига движка — «НЕ В РАНТАЙМЕ».

Не проверено:

- как быстро чип гаснет после того, как Telegram-клиент действительно закроет туннель — замер
  делался на подъёме, а не на спаде (`current_connections` считает движок, так что правка здесь
  не нужна, но цифру `STALE_AFTER` стоило бы подтвердить);- `unknown_sni_action` в режимах, отличных от `drop` (на узле стоит `drop`, менять не требовалось);
- квоты, `expiration_rfc3339` и `max_unique_ips` — панель их показывает, но ни одного клиента с
  выставленным ограничением на узле ещё не создавалось.






### 13.10 Как в этот раз потеряли доступ и как отличить бан от сбоя

Вечером 07.11.2026 `tcp/22` на aeza перестал отвечать с домашнего адреса ровно после того, как для
проверки был послан `ssh -o PreferredAuthentications=none` — то есть соединение, которое sshd
регистрацирует как попытку входа без методов. `maxretry = 2` в jail'е `sshd` (§12, эффективные значения после рестарта jail'ов)
означает, что такие зонды — не безобидная диагностика: они считаются фейлами наравне с неверным
паролем. Панель при этом продолжала отвечать, поэтому вывод «узел лежит» был бы неверным.

Диагностика, которая разделила гипотезы за один шаг (всё только на чтение):

```bash
# панель отвечает по HTTP — значит узел жив, проблема в маршруте до 22
curl -s -o /dev/null -w "%{http_code}\n" -m 12 http://62.60.231.137:44090/login
# порты с другой машины (не с забаненного адреса) — 22 открыт ⇒ блокировка адресная
timeout 60 ssh -o ConnectTimeout=15 osnovnoy 'for p in 22 44090 443; do
  (timeout 5 bash -c "</dev/tcp/62.60.231.137/$p") 2>/dev/null && echo "aeza:$p ОТКРЫТ" || echo "aeza:$p фильтруется"; done'
```

Что из этого следует для следующих прогонов: никаких `PreferredAuthentications=none`, никаких
`ssh -v` «просто посмотреть методы» и никакого `https://` на `44090` (панель говорит по чистому HTTP,
а TLS-handshake даёт `curl: (35)` и `000` за 0,07 с — это не бан, а неправильная схема). Если доступ
потерян, сначала `curl` на панель и проверка портов с `osnovnoy`, и только потом вывод про fail2ban:
`bantime = 1800` проходит сам, а `recidive` с `bantime = -1` — нет, и снимать его пришлось бы с
другого адреса (`fail2ban-client set recidive unbanip <адрес>`), чего без явного согласия оператора
делать не нужно.

## 14. MTProxyL в режиме Reanimator: host-level обход поверх нашего `telemt` (08.11.2026, 05:08–05:12 UTC)

Решение оператора, принятое до начала работ: применять MTProxyL (`github.com/Liafanx/MTProxyL`, v1.7.19,
свежий коммит 06.11.2026) **только как набор host-фиксов** — режим Reanimator плюс Zapret2 MTProto fix.
Его веб-панель и телеграм-бот не ставятся. Причина одна: собственного MTProto-обхода на уровне TCP у
нашего стека нет, а на другом узле (`213.59.113.152`) связка `MTProxyL + zapret2` работает в проде.

Срез только на чтение перед началом (07.11.2026 21:12 UTC): MTProxyL на aeza нет ни следа —
`/opt/mtproxyl`, `/usr/local/bin/mtproxyl`, `/etc/mtproxyl-panel`, таблицы `inet mtproxyl_limit` и
`ip MTProtoL` отсутствуют, `nfqws` не запущен, из nft только `nat`/`filter`/`raw`. `telemt` 3.5.16
бинарником (`User=telemt`, `ExecStart=/bin/telemt /etc/telemt/telemt.toml`), `[server.api] enabled,
listen = "127.0.0.1:9091", whitelist = ["127.0.0.1/32", "::1/128"]`, порт 443, панель 44090,
`awg0` 42511/udp, Hysteria2 43522/udp. Свободно 3,4 ГБ, `raw.githubusercontent.com` отвечает за 0,17 с.
Отдельная находка этого среза: **порты 8080 и 1111 теперь свободны** — `diary-sync-queue` и `mtg` ушли
вместе с переустановкой 06.11, и прежний запрет «не трогать 8080» к текущему узлу отношения не имеет.

### 14.1 Ловушка номер один: дефолт мастера — Manager, а не Reanimator

`install.sh` скачивает скрипты и в конце делает `exec /usr/local/bin/mtproxyl`, то есть открывает
интерактивный мастер. Первый шаг мастера — выбор режима, и там `[1] Manager` стоит по умолчанию, а
неинтерактивный режим (`MTPROXYL_NONINTERACTIVE=true`, пустой stdin, `read_choice` возвращает дефолт)
означает **Manager**: MTProxyL начал бы ставить свой telemt и отбирать 443. У установки аргументами тот
же капкан — README прямо пишет, что аргументами ставится только менеджер.

Выход, проверенный на узле: аргументы после `--` уходят в `mtproxyl install`, а `install --help` печатает
справку и выходит, ничего не устанавливая. То есть файлы менеджера ставятся, мастер не запускается:

```bash
curl -fsSL -o /tmp/mtproxyl-install.sh https://raw.githubusercontent.com/Liafanx/MTProxyL/main/install.sh
sha256sum /tmp/mtproxyl-install.sh        # 0aff3ee572b2b66c38278630bf395d6361fe9257e9d469938d431f4e90c48c0b
bash /tmp/mtproxyl-install.sh -- --help    # файлы в /opt/mtproxyl, мастера нет
```

Дальше режим переключается отдельной командой, а не мастером. `MTPROXYL_ASSUME_YES=1` отвечает «yes» на
каждый `read_line` — ставить его можно только там, где прочитана ветка кода целиком. Для `mode reanimator`
он подтверждает сам переход (плюс `_dispose_own_container`, который срабатывает лишь когда у менеджера
есть свой контейнер — при чистой установке его нет):

```bash
MTPROXYL_ASSUME_YES=1 mtproxyl mode reanimator
```

Итог шага: `MTPROXYL_MODE='reanimator'`, `DETECTED_MODE='local'`,
`DETECTED_CONFIG_PATH='/etc/telemt/telemt.toml'`, `PROXY_PORT='443'`, а `mtproxyl engine status` говорит
«Установлен: v3.5.16, бинарник /bin/telemt». Движок при этом не тронут: `NRestarts` 0 → 0,
`sha256sum /etc/telemt/telemt.toml`
(`88c9f4085a61029dfa72520799f161770c7824f2824ee4faff103f1812fe4b7f`) до и после совпал, список слушающих
портов сошёлся построчно, `GET /v1/users` отдаёт тех же двух клиентов, `/login` панели — 200. На диске
появились только `/opt/mtproxyl` (3,0 МБ, 60 файлов `lib/`), симлинк `/usr/local/bin/mtproxyl`,
`/etc/profile.d/mtproxyl.sh` (алиас на `sudo`, для root не действует) и два файла состояния менеджера.

### 14.2 Что реально делает Zapret2 и чем он отвечает за обход

`MTPROXYL_ASSUME_YES=1 mtproxyl nft zapret2` берёт готовый бинарь из релиза `bol-van/zapret2` (v1.0.5.2,
сборки не было) и поднимает host-level машину:

- `/opt/mtproxyl-zapret2/bin/nfqws2 @/etc/mtproxyl-zapret2/mtproto.conf` — служба
  `mtproxyl-zapret2.service`, `enabled` и `active`, работает от `uid=65534`;
- фильтр ровно `--filter-tcp=443` (порт цели), `--qnum 200`, `--fwmark=0x40000000`,
  `--payload-disable=all`, `--lua-desync=lets_resend`, `--new`, Lua `mtproto.lua`;
- nft-таблица `ip MTProtoL`: в `postrouting` правило
  `meta mark & 0x40000000 == 0x00000000 tcp sport 443 ... queue flags bypass to 200`, а перед ним
  `oifname "awg0" accept` — интерфейс туннеля установщик нашёл сам и вынес из очереди;
- `/etc/sysctl.d/99-mtproxyl-zapret2.conf` с `net.ipv4.tcp_tw_reuse = 1` (было 2; прежнее значение
  MTProxyL хранит у себя и возвращает при `zapret2-rm`). `rmem_max` 16 МБ и `bbr` на этом узле были и до
  этого — шаг 14.2 их не добавлял.

Отдельно про `win ACK` — именно на этом связка тихо ломается. После записи конфига MTProxyL сам считает
гранулярность окна: `rmem_max` 16 МБ → `wscale` 9 → шаг 512 байт; при `win ACK = 10` реальное окно 5120
байт, что не меньше порога 1400, и дробление ClientHello невозможно. Установщик предложил и применил
`win ACK: 10 → 2` (реальное окно 1024 байта). Если после установки этого не произошло, а
`mtproxyl nft zapret2-wscale` молчит — обхода по факту нет, даже с запущенным nfqws2.

### 14.3 Живые замеры после включения

Очередь работает, а не висит мёртвая: счётчик правила по sport 443 — 83 пакета через 91 с после старта,
151 пакетов к 05:10:29, затем 151 → 158 за 12-секундное окно; `received` в
`/proc/net/netfilter/nfnetlink_queue` — 181 → 328 → 343. Через nfqws2 идут реальные данные, а не скан-SYN.

Наш стек не изменился: `telemt` активен, `NRestarts` 0, sha конфига прежний, пользователей 2, панель
`/login` 200, `ss -lun` показывает `0.0.0.0:42511` и `*:43522`, `awg-panel-agent` и `hysteria-server`
активны. Сквозная проверка раздела из контейнера (`.probe/s17-mt-live.sh`): `mt_configured: True`, ошибок
нет, `dimma` — `badge=В СЕТИ`, `conns=3`, трафик 48 МБ, клиент `188.116.156.214`, то есть живой
Telegram-клиент из домашней сети сидит через 443 уже под manipulated-путём; `dima-mt-1` — `НЕТ В СЕТИ`,
несуществующее имя и пустая строка — `НЕ В РАНТАЙМЕ`.

Наружный контроль сделан третьей машиной, потому что петлевой тест ничего не доказывает, а домашний выход
может идти через собственный туннель. Зонд с `osnovnoy` (185.109.21.99) на `62.60.231.137:443`: TCP
connect 0,02 с, TLS 1.3 handshake с `server_hostname=www.bing.com` 0,44 с, сертификат 1928 байт, ответ на
GET — 2845 байта, `HTTP/1.1 200 OK`. Маска на 443 продолжает отдавать настоящий контент, и десинк
серверных пакетов её не сломал. Тот же зонд без SNI получил `SSL: TLSV1_ALERT_INTERNAL_ERROR` — это
собственное поведение `telemt` при `unknown_sni_action`; специально не проверялось, изменилась ли реакция
до/после, потому что до установки узел без SNI не зондировался.

### 14.4 Правила совместного проживания и откат

- Пользователи, секреты и ссылки MTProto — только в разделе `/mtproto` нашей панели. У Reanimator есть
  пункт «Пользователи цели»: он пишет в тот же `/etc/telemt/telemt.toml` и, если API цели не подтвердил
  состав, перезапускает службу. Два писателя допустимы, две точки управления — нет.
- Не переключать режим в Manager и не включать Selfmask: Selfmask ставит nginx/caddy на 443 и увозит
  движок на приватные listener'ы, что ломает и `MTPROTO_PORT=443`, и маску, выбранную оператором.
- SYN-лимитер с включённым Zapret2 не вешать — MTProxyL снимает его сам при установке, одновременно они
  не работают.
- Проверку «доступность из России» (`mtproxyl availability check`) не запускали: она отправляет адрес и
  порт прокси стороннему сервису Globalping (квота 250 проверок без токена). Это решение оператора, а не
  техническая необходимость.
- Откат по шагам: `mtproxyl nft zapret2-rm` возвращает `tcp_tw_reuse`, снимает nft-таблицу и службу;
  `mtproxyl uninstall` убирает сам менеджер. `telemt.toml`, юнит и секреты ни тот, ни другой не трогает.
  Снимки для ручной сверки: `/root/pre-mtproxyl-nft.txt`, `/root/pre-zapret2-nft.txt`,
  `/root/pre-zapret2-iptables.txt`, `/root/pre-zapret2-sysctl.txt`, `/root/telemt.toml.bak.*`. Прогоны:
  `.probe/s20-mtproxyl-files.sh`, `.probe/s21-zapret2.sh`, `.probe/s22-mtproxyl-rollback.sh`,
  `.probe/s23-probe-from-osnovnoy.sh`, `.probe/s24-queue-counters.sh`, `.probe/s26-avail.sh`.

Незакрытым остаётся ровно одно: **улучшение ли это, а не починка**. MTProto на 443 работал и до Zapret2,
поэтому измеримого «было заблокировано — стало доступно» здесь нет; есть запас живучести при эскалации DPI
и та же рецептура, что на втором узле. Сравнение «до/после» по русским сетям требует либо
`availability check` (сторонний сервис), либо клиента из провайдера, где блокировка уже есть, — и того, и
другого на этом прогоне не было.

## 15. Деплой правки подписи хост-агента (08.11.2026, 10:33 UTC)

Правка из `72fc343` (`host_note()` + одна строка в шапке) до этого шага жила только в репозитории: §13.6.1
фиксировал её как «появится после следующего деплоя». Здесь — сам деплой и приём на живых страницах.

### 15.1 Сверка до записи: отличались ровно два файла

`/opt/awg-panel` на узле — не git-checkout, а развёрнутые файлы, поэтому сверяли хешами (`.probe/s27-pre-deploy.sh`,
только чтение). Совпали: `app/presence.py` `19d748b8…`, `templates/mtproto.html` `0717c756…`,
`templates/backups.html` `d9887ba3…`, `templates/config.html` `03ed3782…`, `static/styles.css` `56e6debe…`,
`host-agent/agent.py` `7150ec92…`. Отличались ровно те два, что менял коммит:

| файл | было на узле | стало (репо) |
|---|---|---|
| `app/main.py` | `3b8b8592d8a81263d2888e7c9427bb24` | `8405a2df643afa1b42242062ec5f27dd` |
| `templates/layout.html` | `9ec48686ed06d2a5c06454b2575e823b` | `149003a6e43ef3b6a4e1e5d1805791d7` |

Отдельно проверено, что хеш внутри контейнера совпадает с хешем на хосте, а `stat` показывает разные
device/inode (`45 263829` против `64514 181950`) → код лежит **в слое образа**, а не в bind-монтировании:
`docker-compose.yml` монтирует только `./data`, `/var/log/awg-panel` и `/run/awg-panel:ro`. Значит
`docker cp` или перезапуск без `--build` дали бы старый HTML — нужна пересборка.

### 15.2 Запись и пересборка

Файла два, поэтому доставка та же, что в §13: base64-heredoc прямо по путям с бэкапом перед записью
(`.probe/mk-push27.py` → `.probe/s27-push.sh`), бэкапы в `/root/s27-backup/{main.py,layout.html}.bak-103311`,
контроль `md5sum` после записи.

Пересборка (`docker compose up -d --build`) безопасна без сети: `Dockerfile` сначала `COPY requirements.txt`
и `pip install`, а зависимости не менялись → слой кэширован, новыми становятся только `COPY app`,
`COPY templates`, `COPY static`. Тег `awg-panel:local`, `restart: unless-stopped`, `read_only: true`.
Тайминг: `Container Recreated → Started`, через 5 с `health: starting`, `healthz` = 200.

### 15.3 Приём на живых страницах

Вход — одним POST с `127.0.0.1` на самом узле (`.probe/s27-live.sh`, `s27b-live.sh`), поэтому jail
`awg-panel` адреса не видит; при неудаче зонд выходит без повторов. Итог по всем страницам с общей шапкой:

| путь | подпись в шапке |
|---|---|
| `/`, `/services`, `/users` | `● ХОСТ: awg0` (как и раньше — интерфейс там есть) |
| `/mtproto` | `● ХОСТ: агент отвечает` |
| `/backups` | `● ХОСТ: агент отвечает` |
| `/users/config` | `● хост-агент здесь не опрашивался` |

Строка `БЕЗ ХОСТ-АГЕНТА` не встречается ни на одной странице. Раздел MTProto при этом не изменился в
смысле данных: счётчики строк совпали со снимком §13.6.1 (`В СЕТИ` 3, `НЕТ В СЕТИ` 1, `НЕ В РАНТАЙМЕ` 0).
Единственная несостыковка — `presence-online` было 2 на прежнем снимке и 1 на этом: прежний зонд
вставлял `styles.css` прямо в HTML, и класс попадал в подсчёт ещё и из CSS-правил. В сыром HTML карточка
одна, то есть регрессии нет. `MTPROTO_API_TOKEN`/`auth_header` в выдаче не появились.

Важная деталь про путь: страница конфига — это `/users/config` (шаблон `config.html`), а не `/config`;
первый прогон получил на `/config` законный 404 и чуть не был записан как «подпись не проверена».

### 15.4 Что не тронуто, кроме панели

Замерено в том же прогоне (`s27-rebuild.sh`): `telemt` `NRestarts 0 → 0`, `sha256 /etc/telemt/telemt.toml`
прежний `88c9f408…`, `tcp/443` LISTEN, `udp/42511` и `udp/43522` UNCONN, `mtproxyl-zapret2` active,
nft-таблица `MTProtoL` — те же 12 строк с `counter`. Хост-агент не перезапускался: запрос `peers` через
`/run/awg-panel/agent.sock` отвечает ключами `['error', 'interface', 'peers']` без ошибки уже в новом
контейнере. В журнале панели только штатный startup uvicorn, без traceback'ов.

Два наблюдения, сделанных попутно и **не** требующих действий:

- Первая попытка `ssh` на :22 поймала `Connection timed out`, а в тот же момент `/dev/tcp` на 443 и 44090
  отвечали открытыми. Повтор через несколько секунд прошёл сразу. Это не бан: бан у `sshd` выносил бы и
  22-й порт надолго, а не на одну попытку. Повторов «до пробоя» не делал.
- `awg-quick@awg0` висит `ActiveState=failed` при `enabled` и при живом `awg0` (`UP`, `10.66.0.1/24`,
  порт 42511 слушает, 20 строк в `awg show awg0`). Журнал за текущую загрузку показывает ту же причину,
  что описана выше в разделе про ловушки: `awg-quick: 'awg0' already exists` → exit 1, то есть артефакт
  ручного подъёма интерфейса, а не поломка туннеля. Конфиги на месте: `/etc/amnezia/amneziawg/awg0.conf`
  плюс каталог `panel-peers` (в `/etc/wireguard` их нет — AmneziaWG живёт в своём пути). Сценарий
  «что будет после реальной перезагрузки» остаётся непроверенным ровно как в §13.9: перезагрузку узла
  не делали.

### 15.5 Откат

Вернуть два файла из `/root/s27-backup` и пересобрать: `cp -a /root/s27-backup/*.bak-103311 …` по путям,
затем `cd /opt/awg-panel && docker compose up -d --build`. Откат не затрагивает ни `telemt`, ни Zapret2, ни
агента: образ пересобирается из тех же трёх `COPY`-слоёв.

## 16. Что изменил оператор в 14:06 UTC и один дорогой прокол зонда (08.11.2026)

Ответ «сделал» ничего не уточнял, поэтому состояние сверяли по факту, а не по догадке. Изменилась
конфигурация движка: `sha256 /etc/telemt/telemt.toml` с `88c9f408…` (значение §12–§15) на
`129130c766911d339b68754a23b01c348b11e300cea524b1c176c0b61e180ae2`, `mtime 14:06:32 UTC`.

### 16.1 Разбор по строкам — и почему он безопасен

Сравнивали не значения, а хеши строк текущего конфига и снапшота `/root/telemt.toml.bak.20261108-050829`
(`.probe/s29d-hash.sh`):

| клиент | в старом конфиге | вывод |
|---|---|---|
| `dimm1` | 0 строк | **новый** клиент |
| `dimma` | 1 строка, хеш строки совпал с текущей | секрет **не** менялся |

Отсюда: удалён `dima-mt-1` (тот, что был «НЕТ В СЕТИ»), создан `dimm1`, `dimma` не тронут — то есть
рекомендованная ротация секрета `dimma` сделана не была. Набор ключей конфига при этом тот же: `diff`
по именам ключей показал только замену ярлыка `dima-mt-1` → `dimm1`.

Перезапуска движка не было: `NRestarts 0`, `ExecMainStartTimestamp` остался `Sat 2026-11-07 19:54:26 UTC`
при изменённом в 14:06 конфиге — панельное изменение ушло через Control API и горячую генерацию, как и
описано в §13.7.

### 16.2 Живое состояние раздела после правки

Снимок текста страницы через loopback (`s30b-text.sh`, ссылки маскируются до печати):
`Снимок узла в 14:16:44`, `В СЕТИ: 1 ИЗ 2`, `ДВИЖОК 3.5.16 · active · аптайм 66139.0 с`,
`КЛИЕНТОВ В КОНФИГЕ 2 · включено 2 · сейчас на связи 1`, `ПОДМЕННЫЙ ДОМЕН www.bing.com · в пуле прежних 0`.

- `dimm1`: `ВКЛЮЧЕН`, чип `В СЕТИ`, detail «12 соединений · клиент 185.48.251.203 · трафик 10,6 МБ»,
  `1 адрес(ов)`;
- `dimma`: `ВКЛЮЧЕН`, `0 адрес(ов)` — то есть «нет соединений», карточка с прежним бейджем;
- подпись шапки на `/mtproto` — `● ХОСТ: агент отвечает`, как после деплоя §15.

Это первый замер бейджа на реально нагруженном клиенте (12 соединений вместо 3 в §13.6), и он же
подтверждает формулировку раздела: `current_connections` считает движок, панель только показывает.

### 16.3 Прокол: зонд напечатал живые секреты обоих клиентов

Первый вариант разбора (`s29c-struct.sh`) маскировал значения **по имени ключа** — `secret`, `token`,
`password`. В `[access.users]` так не работает:

```toml
[access.users]
dimm1 = "<16-байтовый секрет в hex>"
dimma = "<то же>"
```

имя ключа — это логин клиента, а секрет лежит в значении. Маскировщик не сработал, и обе живые ссылки
утекли в рабочий транскрипт этой сессии. Проверено и зафиксировано: ни в одном файле репозитория
(`grep -rl` по обоим значениям — пусто), ни в истории git (`git log --all -S` — пусто); `.probe/` в
`.gitignore`, зонды наружу печатали только хеши и длины. Утечка ограничена самим транскриптом.

**Правило для любых будущих зондов по этому файлу:** в `[access.users]` любое значение считается
секретом по умолчанию; маскировать по форме (`[0-9a-f]{32}`), а не по имени ключа, и перед печатью
прогонять собственную проверку. Это ровно та же ловушка, что уже была записана в §13.6.1 про ee-ссылку
(маскировать по схеме ссылки бесполезно, надо по значению), только теперь на стороне конфига.

**Что из этого следует.** Секрет `dimma` надо было ротировать и раньше, теперь к нему добавился `dimm1`
с 12 активными соединениями. Ротация рвёт действующую ссылку, её надо перевыпускать клиенту, — решение
оператора, автоматом я её не делаю. Кнопка в разделе одна: «Новый секрет».

По итогам этого же журнала выяснилось, что `dimma` удалён в 14:31:50 (то есть ротация всё-таки стала
удалением), а `dimm1` пережил попытку удаления в 14:32:32/14:32:41/14:32:48 — три строки
`MT_USER_DELETE … result=error` за 16 секунд. Это и есть тема следующего раздела.

## 17. Деплой запрета удалять последнего клиента (08.11.2026, 14:43–14:48 UTC)

Проблема, которую закрыли: движок не даёт удалить последнего пользователя (`409 last_user_forbidden`),
но панель предлагала кнопку «Удалить» в любой карточке и показывала оператору голый код отказа. Оператор
выбрал scope «запрет в UI и русский текст»: кнопка не предлагается, пока клиент один, а отказы движка
переводятся. Код и тесты — коммит `6ee90e5`, здесь только развертка и приём.

### 17.1 Хешы до и после доставки

| файл | на узле до (§15-состояние) | в репозитории (`6ee90e5`) | после push |
|---|---|---|---|
| `app/main.py` | `8405a2df643afa1b42242062ec5f27dd` | `e76eff35dfaf710196c44a5859c6040c` | совпал |
| `templates/mtproto.html` | `0717c756b081e51d8f5d62b1488aa585` | `b8eb9fac0940b745a99c661392c8ed2a` | совпал |
| `templates/layout.html` | `149003a6e43ef3b6a4e1e5d1805791d7` | не менялся | не менялся |

Доставка — `.probe/mk-push32.py` → `s32-push.sh` (бэкапы в `/root/s32-backup/main.py.bak-144448`,
`mtproto.html.bak-144448`), сверка `.probe/s32d-verify.sh`.

**Мелкий прокол генератора, зафиксированный честно:** в push-скрипт я добавил проверку
`python3 -c "import ast; ast.parse(...)"` для каждого файла, и она приложилась и к шаблону. Шаблон
записан и совпал по md5, а `ast.parse` на `{% block title %}` закономерно упал с
`SyntaxError: invalid character '·'`, и `set -eu` оборвал скрипт. То есть состояние на узле было
корректным, падал только контроль качества самого скрипта. Вывод: проверку AST надо применять только к
`.py`, а для шаблонов — `{% if %}`-баланс или просто живой рендер.

### 17.2 Пересборка контейнера и что осталось нетронутым

`cd /opt/awg-panel && docker compose up -d --build` (прогон `s32-rebuild.sh`): слой `pip` не пересобирался
(`requirements.txt` не менялся), контейнер `Recreated → Started`, через 6 с — `Up (healthy)`.

| проверялось | результат |
|---|---|
| md5 внутри образа | `e76eff35…`, `b8eb9fac…`, `149003a6…` — то же, что на хосте |
| маркеры нового кода в образе | `def mt_failure_note` — 1, `users\|length > 1` — 1 |
| `healthz` | 200 |
| `telemt` | `NRestarts 0 → 0`, старт остался `Sat 2026-11-07 19:54:26 UTC` |
| `/etc/telemt/telemt.toml` | `sha256 f6301e2cef57190e73360616a5f51fa58e4ea5caf28a08bfc5efda959051ffd7` до и после (mtime 14:34:49 — изменение оператора, не наше) |
| порты | `tcp/443` LISTEN, `udp/42511` и `udp/43522` UNCONN |
| Zapret2/MTProxyL | `mtproxyl-zapret2` active, 12 строк с `counter` в `nft ip MTProtoL` |
| хост-агент | не перезапускался, `peers` через сокет отвечает без ошибки |
| журнал контейнера | строк `traceback/error/exception` за 60 с — нет |

`amneziawg-quick@awg0` снова `inactive` — тот же не-вопрос из §15.4, порт 42511 слушается и туннель живёт.

### 17.3 Приём по живой странице

Вход с `127.0.0.1` на самом узле, одна попытка (`s32-live.sh`, пересчёт карточек — `s32e-live2.sh`).
К моменту проверки в конфиге оставался ровно один клиент, так что гейт активен и попал в кадр:

- карточка одна — `dima`, статус `ВКЛЮЧЕН`, чип `presence-online` «В СЕТИ», detail
  «7 соединений · клиент 185.48.251.203 · трафик 684,8 КБ»: туннель оператора пережил пересборку;
- кнопки в `row-actions`: **«Отключить», «Новый секрет»**; форм `…/delete` во всём разделе — **0**;
- подсказка на месте дословно: «Удалить нельзя: это последний клиент, а без записей в конфиге движок не
  стартует после перезагрузки. Доступно «Отключить» или «Новый секрет».»;
- подпись шапки: `/mtproto` и `/backups` — `● ХОСТ: агент отвечает`, `/` — `● ХОСТ: awg0`,
  `/users/config` — `● хост-агент здесь не опрашивался`;
- `MTPROTO_API_TOKEN`/`auth_header` в HTML не появились.

Русский текст отказа проверен действием, которое ничего не может изменить: «Новый секрет» для имени,
которого в движке нет (`s32ghost`). В flash ушло ровно то, что задумано —
`Движок не выполнил замену секрета клиента s32ghost: telemt отверг запрос: not_found: User not found`,
а не голый код. В аудите — одна строка `MT_USER_ROTATE … result=error`, конфиг побайтно тот же
(`f6301e2c…`).

Две осознанные границы приёма:

- **Отказ `last_user_forbidden` живьём не вызывали.** Это ровно то действие, которое нельзя испытывать на
  боевом узле: если бы движок вдруг не отказал, панель осталась бы без единственного клиента и без
  записей в конфиге, а `telemt` без них не стартует после перезагрузки (§13.4). Достаточно того, что отказ
  уже трижды случился сегодня руками оператора (14:32:32/41/48) и что путь `код → перевод → flash`
  подтверждён предыдущим абзацем.
- **Ветку «два клиента → кнопка «Удалить» возвращается» живьём не проверяли**, потому что это лишний
  живой секрет на боевом узле вне согласованного плана. Закрыта тестами
  (`test_deleting_the_last_client_is_not_offered_as_a_button`,
  `test_deleting_is_offered_while_clients_are_not_alone`), 211 зелёных. Проверить самому — 20 секунд:
  создать второго клиента, посмотреть что кнопка появилась, удалить созданного.

### 17.4 Откат

`cp -a /root/s32-backup/main.py.bak-144448 /opt/awg-panel/app/main.py` и
`cp -a /root/s32-backup/mtproto.html.bak-144448 /opt/awg-panel/templates/mtproto.html`, затем
`cd /opt/awg-panel && docker compose up -d --build`. Как и в §15.5, откат не задевает ни `telemt`, ни
Zapret2, ни хост-агента.

## 18. Деплой сноса MTProxyMax (08.11.2026, 15:38–15:44 UTC)

Повод измерен, а не придуман: на «Обзоре» висела карточка `МТПРОКСИМАКС / НЕ НАСТРОЕН / PROXY_STATUS_URL
пуст в agent.conf`, и панели нечем её наполнить — `/opt/mtproxymax` на aeza нет, `PROXY_STATUS_URL` в
боевом конфиге был пустой строкой (`/etc/awg-panel/agent.conf:14`). Оператор выбрал «снести совсем»:
операция `proxy` в хост-агенте, ключ `PROXY_STATUS_URL`, карточка на «Обзоре», блок на «Службах», строка
в «Настройках», тесты и упоминания в README/plan. Код и тесты — коммит `d8df242` (211 зелёных); здесь
только развёртка, потому что она дороже кода.

### 18.1 Почему порядок шагов не произвольный

Хост-агент читает конфиг строго: любая строка, чей ключ отсутствует в `DEFAULTS`, — это
`AgentError("<путь>: unknown key '<ключ>'")` (`host-agent/agent.py:147-149`), и сервис не поднимается.
Значит, если просто доставить новый `agent.py` с вырезанным `PROXY_STATUS_URL`, агент упадёт на
собственном боевом `/etc/awg-panel/agent.conf`, где эта строка всё ещё лежит, — и панель потеряет все
хост-операции разом, включая MTProto и Fail2ban. Отсюда последовательность: сначала код, затем бэкап
конфига, затем вычёркивание ключа, затем офлайн-проверка «новый агент читает новый конфиг» **до**
рестарта сервиса, и только потом рестарт и пересборка контейнера.

### 18.2 Хешы: узел до, репозиторий после

| файл | на узле до | после push (и внутри нового образа) |
|---|---|---|
| `app/main.py` | `e76eff35dfaf710196c44a5859c6040c` (§17) | `89bb564e3da6466785d453df4be12487` |
| `templates/dashboard.html` | `267c4c0a56bc7c66183943f12209e29a` | `0efc8b0629713489bcefa0330c8ace5d` |
| `templates/services.html` | `bfd022e5a379c99ec1e959567cc9debe` | `f84621b194b14332d2923088a93517db` |
| `templates/settings.html` | `406469ec7fafe50adbcbdfe120327642` | `1fc07d68a00aee105b0aa0b075ced6c4` |
| `host-agent/agent.py` (обе копии: `/opt/awg-panel/…` и `/usr/local/lib/awg-panel/…`) | `7150ec926c7ad9df3eb777ef851b1e6d` | `dcde14c542d48cc01e8c4c863b8879eb` |
| `host-agent/agent.conf.example` | `3579025b3998e5a4cae15d8ed29b3ead` | `3cf1c307d2e6066d3ecfbe3df390105c` |

Все шесть совпали по md5 на узле и внутри образа (сверка `s33-push.sh` → `s33d-agent-switch.sh`, бэкапы
в `/root/s33-backup/`: `main.py.bak-153817`, `dashboard.html.bak-153817`, `services.html.bak-153817`,
`settings.html.bak-153817`, `agent.py.bak-153817`, `agent.py.2.bak-153817`,
`agent.conf.example.bak-153817`, `agent.conf.bak-153911`). Права на исполняемом агенте после доставки
не изменились — `-rwx------ root:root`, как требует §15.

### 18.3 Единственная запись вне кода: ключ в `/etc/awg-panel/agent.conf`

Это осознанная правка боевого конфига 0600 root, поэтому отдельным пунктом. `PROXY_STATUS_URL` вырезан
по имени ключа (`agent.conf.bak-153911` снят до правки); после — 0 строк с этим ключом и 28 ключей
всего, остальные значения не тронуты. Офлайн-проверка до рестарта:

```
конфиг прочитан: интерфейс=awg0 сокет=/run/awg-panel/agent.sock
поля proxy_status_url больше нет: True
```

Затем `systemctl restart awg-panel-agent` — `active`, `NRestarts: 0`, `MainPID 169839`, старт
`15:39:12 UTC`; в журнале только корректные `Deactivated → Started`. Ответы по сокету после рестарта:
`status` 7 ключей, `settings` 23 ключа (в них `proxy_status_url` **нет**, `mtproto_api_url` есть),
`mtproto` 10 ключей, `error` ни в одном. Старый вызов честно умер: `{'error': "unsupported operation
'proxy'"}` — именно это и надо, панель больше не просит то, чего на узле нет.

### 18.4 Пересборка контейнера и что осталось нетронутым

`cd /opt/awg-panel && docker compose up -d --build` (прогон `s33e-rebuild.sh`): `Recreated → Started`,
`Up (healthy)`, создан `2026-11-08T15:41:48Z`, `RestartCount 0`, `healthz` 200, за 90 с в журнале
контейнера строк `traceback|exception` нет.

| проверялось | до → после |
|---|---|
| md5 шести файлов внутри образа | совпали с узлом (таблица §18.2) |
| упоминания `mtproxymax` в образе | `app/main.py` — 0, `templates/` — 0 файлов |
| `telemt` | `NRestarts 0 → 0`, старт остался `Sat 2026-11-07 19:54:26 UTC` |
| `/etc/telemt/telemt.toml` | `sha256 f6301e2cef57190e73360616a5f51fa5…` до и после |
| порты | `tcp/443` LISTEN, `udp/42511` и `udp/43522` UNCONN |
| Zapret2/MTProxyL | `mtproxyl-zapret2` active, 12 строк с `counter` в `nft ip MTProtoL` |
| хост-агент | `active` до и после (перезапущен в §18.3, не в этой пересборке) |
| `hysteria-server` | active до и после |

### 18.5 Приём по живым страницам и живому туннелю

Вход с `127.0.0.1` на самом узле, одна попытка (`s33f-live.sh`), только чтение:

| страница | ответ | блоки `<article>` | упоминания `MTProxyMax`/`МТПРОКСИМАКС`/`PROXY_STATUS_URL` |
|---|---|---|---|
| `/` | 200 | 7 | нет |
| `/services` | 200 | 4 | нет |
| `/settings` | 200 | 2 | нет |
| `/mtproto` | 200 | 6 | нет |

Карточки на «Обзоре» теперь: `AMNEZIAWG`, `ИНТЕРФЕЙС`, `PEER В РАНТАЙМЕ`, `В СЕТИ СЕЙЧАС`,
`MTPROTO / TELEMT`, `FAIL2BAN` — ряд замкнулся, пустого места под удалённой карточкой не осталось. В
«Настройках» 11 строк, `MTProto · Control API` на месте и показывает `http://127.0.0.1:9091`. Раздел
MTProto не пострадал от соседнего сноса: карточка клиента одна, форм удаления ноль, подсказка «Удалить
нельзя: это последний клиент…» на месте (§17).

Сквозная проверка живого клиента через сокет агента из нового контейнера (`s33g-online.sh`, секреты
маскируются по форме значения): `dima` — `enabled=True`, **7 соединений**, трафик 3 902 360 байт
(≈3,7 МБ против 684,8 КБ в §17.3 — туннель оператора пережил и рестарт агента, и пересборку образа),
клиент `185.48.251.203`, бейдж `В СЕТИ`, подменный домен `www.bing.com`. Ошибок опроса нет.

### 18.6 Откат

Откатывает обе записи сразу, иначе агент не стартует (§18.1):

```bash
cd /root/s33-backup
cp -a main.py.bak-153817 /opt/awg-panel/app/main.py
cp -a dashboard.html.bak-153817 /opt/awg-panel/templates/dashboard.html
cp -a services.html.bak-153817 /opt/awg-panel/templates/services.html
cp -a settings.html.bak-153817 /opt/awg-panel/templates/settings.html
cp -a agent.py.bak-153817 /opt/awg-panel/host-agent/agent.py
cp -a agent.py.2.bak-153817 /usr/local/lib/awg-panel/agent.py
cp -a agent.conf.example.bak-153817 /opt/awg-panel/host-agent/agent.conf.example
cp -a agent.conf.bak-153911 /etc/awg-panel/agent.conf     # без этого — unknown key и мёртвый агент
systemctl restart awg-panel-agent && cd /opt/awg-panel && docker compose up -d --build
```

Ни `telemt`, ни Zapret2, ни `awg0` ни в прямом, ни в обратном направлении не задеваются.

### 18.7 Что осталось упоминанием, а не кодом

Исторические строки в документации сохранены намеренно: §2 (строка 158) описывает снимок узла 05.11, где
карточка ещё существовала, а `plan.md:22` и `plan.md:37` фиксируют, что интеграция снесена 08.11.2026. Кодовых
упоминаний не осталось: `grep -rnE 'MTProxyMax|PROXY_STATUS_URL|МТПРОКСИМАКС' app/ templates/ host-agent/`
— пусто, в тестах эти слова встречаются только в утверждениях «не должно быть».

## 19. Смоук write-циклов на проде (08.11.2026, 16:05–16:28 UTC)

Зачем: после §17–§18 панель менялась дважды за день, а machine-тесты (211 зелёных) проверяют панель на
подставном хосте. Живой узел за день видел только чтение. Прогон = чек-лист §1, но выполненный машинным
зондом: создание → проверка выдаваемого конфига → выключить → включить → удалить, для трёх протоколов.
Команда: `.probe/smoke1-readonly.sh` (читает), `.probe/smoke4a-preflight.sh`, `.probe/smoke4-write.sh`
(пишет и убирает), `.probe/smoke4b-cleanup.sh` (уборка после упавшего захода).

### 19.1 Что показал read-only прогон

| проверялось | результат |
|---|---|
| 7 разделов панели (`/`, `/users`, `/services`, `/settings`, `/backups`, `/mtproto`, `/users/config`) | все 200, `Traceback`/`Internal Server Error` — 0 |
| операции агента `status/peers/settings/mtproto/mt_stats/fail2ban/hysteria/backups` | 8 из 8 без `error`, `proxy_status_url` в `settings` отсутствует (§18 подтверждён живьём) |
| живой MTProto | `dima` enabled, в рантайме, 7–8 соединений, ~3,7→4,7 МБ трафика |
| бэкапы | 3 архива в `/var/backups/awg-panel`, таймер отработал `success` 03:34:02, ключ 0600 |
| база | `vpn_user` 1 active, `hysteria_user` 1 active, неуспешных входов за день 0 |
| journal | контейнер и агент — 0 ошибок; `telemt` — 0 `ERROR`, только `WARN` idle-timeout |
| права | `agent.py` `-rwx------ root:root`, `agent.conf` `-rw-------`, `telemt.toml` `0640 telemt:telemt` |
| стек | `tcp/443` LISTEN, `udp/42511`/`udp/43522` UNCONN, 12 счётчиков `nft ip MTProtoL` |

Отдельная находка, не дефект, а цена: **`telemt` пишет ~200 строк INFO в минуту** (6 111 строк за 30 минут:
`RPC handshake OK`, `ME key derivation parameters`, `ME writer replacement committed`). На диске 9,8 ГБ с
69 % занятого это единственный источник быстрого роста логов на узле. Решение — понизить уровень (`RUST_LOG`
или эквивалент в юните), но это правка боевого юнита, поэтому не сделана без спроса.

### 19.2 Write-циклы: результат

Все три цикла прошли (`ИТОГ: ПРОЙДЕН`), имя теста — `smoke5awg` / `smoke5mt` / `smoke5hy`.

- **AWG peer.** Создание через `POST /users` → редирект на `/users/config`, peer сразу в рантайме
  (`awg show awg0`: 1 → 2), файл `smoke5awg.conf` в `PEERS_DIR`, адрес из пула `10.66.0.3` (живой peer
  оператора — `10.66.0.2`, не тронут). Выдаваемый `.conf` сверен с живым интерфейсом: `Jc`, `S1..S4` и
  `HeaderProtectionKey` совпали побайтно, `RandomTrailers on` = `random trailers: on`, `MTU = 1280`,
  `Endpoint …:42511`. `disable` → файл стал `.conf.disabled`, peer ушёл из рантайма, статус в БД
  `disabled`; `enable` → всё вернулось; `delete` → файл, строка БД и peer исчезли, `awg0.conf` побайтно не
  менялся (sha256 `bbe48d03…` до и после) — drop-in-модель работает как заявлено.
- **MTProto.** `POST /mtproto` создал клиента, движок применил его к рантайму, и **при двух клиентах кнопка
  «Удалить» вернулась обеим карточкам** — это ровно та граница §17.3, которую тогда закрыли только тестами.
  Цикл `disable → enable → rotate → delete` прошёл без отказа; `dima` за весь цикл сохранил 7 соединений и
  тот же секрет (проверка по sha префикса, значение не печаталось). После удаления `telemt.toml`
  **побайтно вернулся к снимку §18** (`f6301e2c…`, mtime 16:27:42), права `0640 telemt:telemt`, секции
  `[access.users]` и `[access.user_enabled]` по одной, форм удаления снова ноль и подсказка про последнего
  клиента на месте.
- **Hysteria2.** `POST /hysteria` → строка в БД, ссылка в списке, `disable/enable` меняют статус, `rotate`
  реально выдал новый пароль (сравнение по хешу), `delete` убрал строку; счётчик `hysteria_user` вернулся
  к 1, `hysteria-server` не перезапускался (`NRestarts 0`), ссылка оператора в списке не изменилась.

Базовое состояние после прогона: `PEERS_DIR` = `.lock` + `12.conf`, `vpn_user` = 1 (`12`), `hysteria_user` =
1 (`13`), клиенты движка = [`dima`], peer в рантайме = 1, у живого AWG-peer оператора handshake не
обновлялся (3 ч 5 мин, тот же объём 1,78/6,35 ГиБ) — цикл его не потревожил. Остатков тестовых имён нет
ни в `telemt.toml`, ни в `awg0.conf`, ни в `data/`. Побочный эффект: прогон трижды запускал
`awg-panel-backup.service` для точек отката, архивов стало 3 → 6 (retention 7, места это не ест).

### 19.3 Чему научились именно зонды (протокол, а не панель)

Два падения первых заходов были вызваны моими ожиданиями, а не панелью. Оба дорогого стоят и для будущих прогонов:

1. **`csrf` со страницы входа после логина недействителен.** `POST /login` при успехе делает
   `session.clear()` и выдаёт новый токен (`app/main.py:259-260`) — это защита от фиксации сессии, так и
   надо. Правильный зонд: логин → `GET /users` → забрать `name="csrf_token" value="…"` оттуда → обновлять
   его после каждого POST. Первый заход на токене со страницы входа получил `400 Invalid request`.
2. **flash панели — это `<p class="error">` и для успеха, и для отказа** (`templates/layout.html:26`,
   `flash()` пишет в `request.session["flash"]`). Значит «проверь, что flash пуст» — неверное утверждение
   для MTProto-действий, где успех обязан сообщить («Клиент … создан и добавлен в конфиг движка.»).
   Проверять надо совпадение текста, а не отсутствие блока. Побочное наблюдение к панели: сообщение об
   успехе окрашивается стилем ошибки — визуально это красный блок; решение за оператором, правку не вносил.
3. Мелочи амнезиа-конфига: ключ называется **`HeaderProtectionKey`**, а не `HPK`; `awg show awg0` печатает
   его как `header protection key` — сравнивать надо эти две формы, а не искать `HPK`.

### 19.4 Чего смоук НЕ доказал

- **Данные по тестовому peer не ходили.** `.conf` создан, применён и удалён — но с ним никто не
  подключался с телефона, так что «туннель реально поднимается с выдаваемого конфига» по-прежнему
  проверяется только руками (это же утверждение §1, шаг 2).
- **Последнего живого клиента не удаляли.** `dima` остался единственным и нетронутым: ветка отказа
  `409 last_user_forbidden` по-прежнему закрыта тестами и историей рук оператора (§16), а не этим прогоном.
- **Узел не перезагружался**: состояние юнитов панели после реального reboot — всё ещё открытый вопрос.
- Отдельно и честно: read-only зонд `.probe/smoke2-diag.sh` печатал контекст найденных длинных строк и
  вместе с ними **живой пароль Hysteria2** в рабочий лог (MTProto-секрет `dima` — только фрагмент, 12 hex).
  Ротацию оператор делает сам; в документации значений нет, и повторять такой формат проверки нельзя —
  маскировать надо всё поле, а не только найденное совпадение.


## 20. Полная переустановка узла с нуля: `bootstrap.sh` (рецепт, 08.11.2026)

Постановка от оператора: «я изначально рассчитывал, что всё это будет как-то просто настраиваться,
например копируется и запускается скрипт с гита». До этого раздела так и не было. `install.sh` закрывает
только панель: Docker, код в `/opt/awg-panel`, хост-агент с юнитами, `agent.conf` из примера, ключ бэкапов
и файлы jail'ов. Интерфейс AmneziaWG, сервер Hysteria2, движок `telemt` и host-level обход MTProxyL
настраивались руками — §11, §13, §14. На голой Ubuntu панель поднялась бы здоровой и проверенной
`/healthz`, но без единого прокси: в репозитории не было ни шаблона интерфейса, ни конфига Hysteria2, ни
их systemd-юнитов, ни записанных версий чужих бинарников.

Решения оператора, зафиксированные под этот раздел: секреты и клиенты — **полностью с нуля** (ничего не
восстанавливаем из бэкапов, все ссылки перевыпускаются); формат — **скрипт плюс инструкция**;
предварительный прогон в изолированном контейнере — **не делать**, первый реальный прогон на
переустановленном сервере с разбором отказов по ходу; ufw — **как сейчас, выключен** (фильтруют только
цепочки fail2ban и nft-таблица `MTProtoL`).

### 20.1 Цена «полностью с нуля» — её надо принять до переустановки

| Что | Почему теряется безвозвратно |
| --- | --- |
| ee-ссылки MTProto | секреты клиентов живут в `[access.users]` самого движка; новый узел = новый движок = новые секреты. Каждому абоненту Telegram ссылку выдаём заново. Живой `dima` (7 соединений, 151+ пакетов в очереди на 08.11.2026) отвалится в момент переустановки. |
| ссылки Hysteria2 | пароли абонентов — в БД панели, obfs-пароль и сертификат — новые. `pinSHA256` в ссылке меняется вместе с сертификатом: self-signed генерируется заново, клиент обязан принять новый пин (`insecure=1`). |
| профили AmneziaWG | новый `PrivateKey` интерфейса, новый `HeaderProtectionKey`, новые `S1..S4` → все ранее выданные `.conf` невалидны, выдаём из панели заново. |
| старые бэкапы | `/var/backups/awg-panel/*.enc` без старого `/etc/awg-panel/backup.key` нечитаемы (AES-256-CBC, PBKDF2 200000). Ключ держат ВНЕ узла — и до переустановки стоит убедиться, что копия есть. |
| доступ к панели | `ADMIN_PASSWORD` генерируется заново (в файл, не в вывод), `SESSION_SECRET` новый → все активные сессии сброшены. Аудит-лог в `/var/log/awg-panel` в бэкап не входит и теряется. |
| не теряется | адрес узла и все порты: 22, 44090, 443, 42511/udp, 43522/udp закреплены параметрами `bootstrap.sh`, домен маски — `www.bing.com`. |

Отдельно про то, как сохранять ссылки: ee-ссылка и ссылка Hysteria2 — это секреты в чистом виде. Их кладут
в менеджер паролей или в файл 0600 на третьей машине, а не в рабочий лог, не в терминал агента и не в
переписку: §19.4 уже описывает случай, когда read-only зонд напечатал живой пароль Hysteria2 именно потому,
что печатал контекст найденного совпадения.

### 20.2 Что добавлено в репозиторий

- `bootstrap.sh` (режим файла 0755, LF) — семь этапов, у каждого своя проверка состояния; режимы
  `--check`, `--stage <этап>`, `--skip <этап>`, `--force-config`.
- `host-agent/amneziawg/awg0.conf.example` — шаблон серверного интерфейса. Неключевые строки отсюда панель
  копирует в выдаваемые клиентские профили (`host-agent/agent.py:307`, `interface_section`), поэтому
  вычеркнуть из шаблона `S3` или `HeaderProtectionKey` — значит молча выдать профиль, с которым туннель не
  поднимется.
- `host-agent/hysteria/config.yaml.example` и `host-agent/hysteria/hysteria-server.service` — сервер
  Hysteria2: авторизация строго на `http://127.0.0.1:44090/authenticate`, obfs `salamander`, masquerade на
  `https://www.bing.com/`, `trafficStats` на `127.0.0.1:9999` (без него раздел «Кто в сети» не знает, кто
  соединён).
- `host-agent/fail2ban/jail.d/awg-panel.local.example` — staging для адресов оператора: `awg-panel.conf`
  перезаписывает `install.sh`, а `.local` имеет приоритет и никто его не трогает.
- Пиннинг чужого кода (снято с рабочего узла 06–08.11.2026): `telemt` 3.5.16 (`e6f46b2f…`), Hysteria2
  v2.13.0 (`907ba8c9…`), установщик MTProxyL (`0aff3ee5…`), отпечаток ключа PPA Amnezia
  `75C9DD72C799870E310542E24166F2C257290828`. Не совпало — скрипт останавливается и не запускает
  непроверенный код от root.
- `tests/test_bootstrap.py` — 20 инвариантов текста и шаблонов: парность `stage_*` и `verify_*`, хеши-пины,
  каждая sed-подстановка реально находит строку в шаблоне, шаблоны без секретов, полный блок обфускации
  попадает в профиль (тот же `interface_section`), пределы `S1..S4`, `--force-config` и `.bak` перед
  перезаписью, запрет `reboot`, `ufw enable` и правок `sshd_config`, гейт `OPERATOR_IPS`, loopback для auth
  и stats, разбор `--skip` и `--stage`, exec-бит и LF.

### 20.3 Запуск

Сначала — pre-flight вне узла: egress-адрес оператора (`curl -s https://ifconfig.co` с домашнего
соединения, того, с которого вы заходите в панель и по ssh), копии `backup.key` и списка абонентов, и
уверенность, что таблица 20.1 принята.

```bash
# чистая Ubuntu 22.04 или 24.04, amd64, root
apt-get update && apt-get install -y git curl
git clone https://github.com/dimmaust/web_panel.git /root/awg-panel-src
cd /root/awg-panel-src
sudo ./bootstrap.sh                                # в терминале: адрес для ignoreip скрипт спросит сам
OPERATOR_IPS=203.0.113.10 sudo -E ./bootstrap.sh    # без терминала (pipe, CI) — единственная дорога
```

`git clone` приватного репозитория с голого узла требует учётных данных — на прогоне 09.11 он честно
упёрся в `fatal: could not read Username`. Рабочий путь без токена — бандл с машины, где репозиторий уже
есть (проверено: 300 КБ вместо клонирования всего history и единственный сетевой заход на узел):

```bash
# с рабочей машины; адрес узла — свой
git bundle create /tmp/web_panel.bundle main
scp /tmp/web_panel.bundle root@62.60.231.137:/root/
ssh root@62.60.231.137 'git clone -b main /root/web_panel.bundle /root/awg-panel-src && \
  git -C /root/awg-panel-src remote set-url origin https://github.com/dimmaust/web_panel.git'
```

Обратной дороги нет: с узла, построенного из бандла, `git push` не работает (в бандле нет объектов за
пределом ветки, а учётных данных всё равно нет), поэтому узел — только потребитель кода.

`OPERATOR_IPS` в терминале можно не передавать: этап `fail2ban` сам спрашивает у узла, откуда к нему
подключаются (`ifconfig.co/ip` → `ifconfig.me/ip` → `api.ipify.org`, отвечает первый, кто вернул голый
IPv4; запрос с `--max-time 8`, чтобы непрошедший зонд не подвесил прогон), показывает адрес и спрашивает,
внести ли его в `ignoreip`. Затем по одному на строку собирают остальные адреса — домашний, рабочий, CIDR
подсети; пустая строка заканчивает опрос, а ответ на первый вопрос принимает и `y`, и `н`, и Enter. Если
egress определить не удалось, вопроса про него нет — только ручной список. Уже переданное значение опрос
пропускает: спрашивать не о чем.

`-E` обязателен именно для не-терминального захода: без него `sudo` не передаёт `OPERATOR_IPS`, а спросить
вне tty негде — `read` вернул бы EOF, и этап ушёл бы в бан-политику без белого списка. Поэтому на не-
терминальном stdin (`ssh -T` без pty, CI, `curl | bash`) скрипт останавливается с текстом, как передать
адрес явно. Он остановится, а не поставит узел, на котором первая опечатка пароля = бан на 30 минут.
Формат тоже проверяется: `OPERATOR_IPS` принимает только IPv4 и CIDR, потому что
подсказку с угловыми скобками из документации вставляют в команду буквально — а такая запись в
`ignoreip` ничего не запрещает, она просто ничего не игнорирует.

Параметры узла переопределяются окружением, значения по умолчанию — это и есть текущий aeza:
`PANEL_PORT=44090`, `ADMIN_LOGIN=dimma`, `AWG_IF=awg0`, `AWG_PORT=42511`, `AWG_NET=10.66.0.0/24`,
`AWG_GW=10.66.0.1`, `HY2_PORT=43522`, `HY2_STATS_PORT=9999`, `TELEMT_PORT=443`,
`TELEMT_API=127.0.0.1:9091`, `TLS_DOMAIN=www.bing.com`. `UPLINK` и `PUBLIC_HOST` определяются сами — по
дефолтному маршруту и его IPv4 (на aeza адрес висит на `/32` с обходом через шлюза провайдера, так что
после переустановки значение стоит посмотреть в строке `узел … на …` в начале прогона). Привязка панели
всегда `0.0.0.0`: `install.sh` вызывается с `--expose-firewall` по решению оператора про прямой
HTTP-доступ, и ufw при этом остаётся выключен.

Секреты никуда не печатаются и лежат: пароль администратора — `/root/awg-panel-secrets/admin-password.txt`
(0600), секрет Traffic Stats — рядом в `hy2-stats-secret` (0600) и в `agent.conf`, `auth_header` движка —
только в `/etc/telemt/telemt.toml` и в `agent.conf`, ключи AWG — только в
`/etc/amnezia/amneziawg/awg0.conf` (0600).

### 20.4 Этапы и чем подтверждается каждый

| Этап | Что делает | Что проверяет после себя |
| --- | --- | --- |
| `base` | `apt-get update` и `full-upgrade`, заголовки ядра под RUNNING-ядро, `dkms`, `build-essential` и `make`, `openssl`, `ca-certificates`, `curl`, `gnupg`, `iptables`, `fail2ban`, `uidmap`, `git`, `python3` (им читается JSON из Launchpad API), Docker из пакетов Ubuntu (`docker.io` плюс `docker-compose-v2`), sysctl: форвардинг IPv4 и IPv6, `rmem_max` и `wmem_max` 16 МБ | заголовки доступны, `ip_forward = 1`, `iptables` и `fail2ban-client` на месте, `docker info` отвечает |
| `awg` | PPA Amnezia только после сверки отпечатка ключа из Launchpad API, затем `amneziawg-dkms` и `amneziawg-tools`; `/etc/modules-load.d/amneziawg.conf`; конфиг AWG 3.1 с `HeaderProtectionKey`, одинаковыми `S1..S4` (12–20), `ContentPaddingAddition`, диапазонами таймеров, `RandomTrailers` и `DisableCookies`; порядок — сначала конфиг, потом юнит `awg-quick@awg0` (start; при `--force-config` — restart) и `enable` | модуль в `/sys/module`, интерфейс поднят, адрес на нём, слушает udp/42511, `awg show` подтверждает `random trailers: on` и `disable cookies: on`, NAT на месте, юнит включён, конфиг 0600 |
| `panel` | `install.sh --expose-firewall` из клона, затем в `agent.conf`: `INTERFACE`, `INTERFACE_CONFIG`, `PEERS_DIR`, `NETWORK`, `GATEWAY_ADDRESS`, `ENDPOINT_DEV`, `PUBLIC_ENDPOINT`, и рестарт агента | контейнер healthy, `/healthz` 200, `/login` 200, агент активен, сокет есть, tmpfiles-декларация на месте, peers-юнит и бэкап-таймер включены, БД не world-readable, `backup.key` 0600, агент не падал на 226/NAMESPACE |
| `hysteria` | бинарник v2.13.0 по sha256; self-signed сертификат с `subjectAltName=IP:<адрес>`; `config.yaml` из шаблона с новым obfs-паролем и секретом stats; юнит; в `agent.conf` — `HYSTERIA_CONFIG`, `HYSTERIA_CERT`, `HYSTERIA_SERVICE`, `HYSTERIA_SNI`, `HYSTERIA_STATS_URL`, `HYSTERIA_STATS_SECRET` | служба активна и включена, слушает udp/43522 (порт дожидаются), `config.yaml` 0600, авторизация строго на loopback, `/online` отвечает 200 |
| `telemt` | бинарник 3.5.16 по sha256, пользователь `telemt`, `telemt.toml` из шаблона (свой `auth_header`, служебный клиент `bootstrap`, `listen` Control API, `public_host` и `public_port`, `tls_domain`), и **`chown telemt:telemt`** (§13.3: при чужом владельце API отвечает `internal_error`), юнит, `MTPROTO_API_URL`, `MTPROTO_API_TOKEN`, `MTPROTO_SERVICE` | версия, юнит активен, `NRestarts` не больше 2, слушает tcp/443 (`waits`), владелец конфига, API на loopback (`waits_addr`), `GET /v1/users` 200, в журнале нет `Invalid config` |
| `mtproxyl` | установщик по sha256, запуск **только** так: `bash … -- --help` (без разделителя открылся бы мастер, где по умолчанию Manager, §14.1), затем `mode reanimator` и `nft zapret2` | режим Reanimator, цель — `/etc/telemt/telemt.toml`, служба `mtproxyl-zapret2` активна, nft-таблица `MTProtoL` есть, `awg0` выведен из очереди, `tcp_tw_reuse = 1`, движок после Zapret2 не перезапускался |
| `fail2ban` | отказ при пустом или не-IP `OPERATOR_IPS` (плейсхолдер из подсказки не пройдёт), затем `install.sh --with-fail2ban --expose-firewall` с `ADMIN_LOGIN`/`PANEL_PORT` и `awg-panel.local` с адресами оператора плюс адресом узла | fail2ban активен, jail'а четыре (`sshd`, `awg-panel`, `awg-hy2`, `recidive`), `maxretry = 2`, адрес узла в ignoreip, бан панели живёт в цепочке `DOCKER-USER` |

Порядок не случаен: `panel` обязан предшествовать `hysteria` (URL авторизации должен на что-то указывать),
`hysteria` и `telemt` — предшествовать `mtproxyl` (Zapret2 трогает 443 и `tcp_tw_reuse`), а `fail2ban`
идёт последним: включать лестницу банов имеет смысл только когда известны адреса оператора.

Три вещи скрипт делает иначе, чем «просто поставь всё»:
- DKMS собирается под **загруженное** ядро. Если `full-upgrade` поднял новое, `modprobe amneziawg` не
  найдёт модуль — этап `awg` остановится с текстом «перезагрузитесь (только по согласию оператора) и
  продолжите `--stage awg`». Сам `reboot` скрипт не выполняет никогда.
- В движке первым появляется служебный клиент `bootstrap`, и этап прямо предупреждает: без хоть одного
  пользователя `telemt` не поднимется после перезагрузки (§13.3 и гейт последнего клиента в панели).
  Правильный порядок: создать настоящего клиента в разделе «MTProto», проверить ссылку, затем удалить
  `bootstrap`.
- `--check` можно запускать когда угодно: узел он не меняет, печатает только имена ключей `agent.conf`,
  счётчик очереди Zapret2, свободный диск, число архивов бэкапов и список реально слушающих портов.

### 20.5 Чек-лист полной проверки

1. `sudo ./bootstrap.sh --check` — «ИТОГ: все проверки пройдены». Каждый `[FAIL]` и `[ВНИМ]` разобрать до
   того, как узел считается сданным; `[ВНИМ]` не блокирует этап, но это те места, где проверка косвенная.
2. `ss -tulnp` наружу: ровно `tcp/22`, `tcp/44090` (docker-proxy), `tcp/443` (telemt), `udp/42511` (awg0),
   `udp/43522` (hysteria). Лишнего не появилось: ни `:8080`, ни `:1111`, ни второго сервиса на 443.
3. Девять юнитов — `awg-quick@awg0`, `awg-panel-agent`, `awg-panel-peers`, `awg-panel-backup.timer`,
   `docker`, `hysteria-server`, `telemt`, `mtproxyl-zapret2`, `fail2ban`: `is-active` = active,
   `is-enabled` = enabled, `NRestarts` = 0.
4. Панель: `/healthz` и `/login` в 200, вход под логином из `admin-password.txt`, разделы «Кто в сети»,
   AmneziaWG, Hysteria2 и «MTProto» открываются без красных блоков.
5. Профиль AmneziaWG руками — это единственный способ закрыть §19.4: создать клиента, скачать `.conf`,
   подключиться с телефона, в панели бейдж «в сети», в `awg show awg0` peer с handshake не старше пары
   минут; затем удалить и убедиться, что peer пропал и из рантайма, и из `PEERS_DIR`. Имя поля в `.conf` —
   `HeaderProtectionKey`, а не `HPK` (§19.3).
6. MTProto: создать клиента → ee-ссылка → подключиться Telegram'ом → `GET /v1/users` (значение
   `Authorization` из `agent.conf`, подавать через `--config`, чтобы токен не попал в argv) показывает
   `current_connections` больше нуля; проверить, что последнего клиента панель не даёт удалить; после этого
   удалить `bootstrap`.
7. Hysteria2: создать абонента → ссылка с новым `pinSHA256` (сертификат перевыпущен) → подключиться →
   Presence показывает онлайн и трафик; отдельно `127.0.0.1:9999/online` с секретом из `agent.conf`.
8. Обход: дельта счётчика правила `tcp sport 443` за 12 с при живом трафике (дельта, а не «кэш
   handshakes»), `sysctl -n net.ipv4.tcp_tw_reuse` = 1, `mtproxyl status` = Reanimator с целью на наш
   конфиг, и вручную `mtproxyl nft zapret2-wscale`: при `rmem_max` 16 МБ окно обязано быть пересчитано
   (`win ACK` 2, §14.2). Эту проверку `--check` не делает — формат вывода команды не замерен, выдумывать
   его нельзя.
9. Наружный контроль третьей машиной (не с узла и не с домашнего выхода, который сам идёт через туннель),
   так же, как в §14.3: TLS 1.3 handshake к 443 с SNI `www.bing.com` → настоящий ответ маски, а не пустой
   разрыв; `44090/login` доступен; UDP `42511` и `43522` не отваливаются в timeout.
10. fail2ban: `fail2ban-client get awg-panel ignoreip` содержит egress оператора и адрес узла;
    `iptables -S DOCKER-USER` содержит `f2b-panel`, `iptables -S INPUT` — цепочки sshd и hy2. Живыми
    логинами бан не проверять: `maxretry = 2` значит три опечатки = бан 22 на 30 минут, а зонды методов
    (`ssh -v`, `PreferredAuthentications=none`) банят адрес сразу.
11. Reboot-тест (по согласию оператора; закрывает открытый вопрос §19.4): после загрузки снова `--check`,
    `awg0` поднят и MASQUERADE на месте (PostUp исполняется при подъёме интерфейса), очередь Zapret2
    считает, списки banned пусты, у `awg-panel-backup.timer` есть следующий запуск. Пройден 09.11:
    `--check` = «все проверки пройдены» (55 `[OK]`), девять юнитов `enabled`+`active`, `awg0` с адресом,
    `MASQUERADE -s 10.66.0.0/24 -o enp0s3` на месте, `tcp_tw_reuse = 1`, lua читается от `nobody`,
    `win ACK = 2` на холодную (п. 8 отработал без ручного вмешательства). Две поправки к ожиданию.
    Списки banned пусты только у `awg-panel` и `awg-hy2`: jail `sshd` вернул из своей БД пять сканеров, и
    это штатное поведение fail2ban, а не недосмотр. Архивов бэкапа ноль, и это тоже не поломка —
    `LastTriggerUSec` у таймера равняется моменту его собственного запуска, а первое срабатывание ожидается только
    в 03:30+рандомизация, так что п. 12 остаётся за оператором. Найден этим пунктом переход
    `DOCKER-USER → f2b-panel`, пропавший из-за порядка старта, — §20.6.
12. Бэкапы: `systemctl start awg-panel-backup.service` руками, архив появился в `/var/backups/awg-panel`,
    и НОВЫЙ `/etc/awg-panel/backup.key` скопирован вне узла — иначе через месяц мы получим ровно то, что
    описано в 20.1 про старые архивы.
13. Хозяйственное: `df -h /` (08.11.2026 на aeza около 70 % из 9,8 ГБ было занято) и объём журнала движка —
    `journalctl -u telemt --since -1h | wc -l`. INFO-лог при живом трафике даёт ~200 строк в минуту
    (§19.1), и это единственная находка прогонов, которая сама по себе стоит места на диске.

### 20.6 Прерванный прогон, откат и чего скрипт не делает

- Продолжение после сбоя — `sudo ./bootstrap.sh --stage <этап>`; если пакеты уже стоят, время экономит
  `--skip base`. Этапы идемпотентны: уже скачанный бинарник нужной версии не качается снова, уже поднятый
  `awg0` не поднимается вторым `awg-quick up` (это дало бы `exit 1` и failed-юнит, §11.3.3), а `--check`
  всегда показывает, что именно не так, не меняя узел.
- `--force-config` пересоздаёт узловые конфиги (`awg0.conf`, `config.yaml`, `telemt.toml`, сертификат).
  Без него существующий непустой файл остаётся как есть, а при явной пересборке старая версия уходит в
  `.bak-<дата>`. То есть повторный прогон не может незаметно сменить секреты.
- Проверка `контейнер healthy` именно ждёт статус, а не читает его один раз. В `Dockerfile` стоит
  `HEALTHCHECK --interval=30s --start-period=10s --retries=3`, а `install.sh` выходит сразу, как только
  `/healthz` ответил 200, — в эту секунду `docker ps` ещё показывает `(health: starting)`. На первом
  реальном прогоне (09.11) именно это остановило этап `panel` при полностью живой панели. Сейчас ждёт
  `panel_is_healthy` (до 60 с); если и он истёк — смотреть `docker inspect -f '{{.State.Health}}'` и
  `docker logs awg-panel-panel-1`, потом `sudo ./bootstrap.sh --stage panel`.
- Строки `curl: (52) Empty reply from server` и `curl: (56) Recv failure: Connection reset by peer` в
  выводе `install.sh` — не падение приложения: опубликованный порт принимает соединение `docker-proxy`
  раньше, чем `uvicorn` поднимает обработчик. Это нормальный шум первых секунд, `wait_for_panel` по
  своей логике их перешагивает.
- `local bin=… dir=… conf=$dir/config.yaml` не работает: bash раскрывает **все** слова команды до
  присваиваний, а при `set -u` обращение к ещё не созданной локальной переменной — это `unbound
  variable` и мгновенный выход из этапа. Так `hysteria` падал на первом живом прогоне (09.11), не
  дойдя до скачивания бинарника. `local` теперь разбит на строки, и тест следит, чтобы ни одна
  строка `local` не ссылалась на переменную со своей же строки.
- Проверка порта сразу после `systemctl restart` — та же гонка, только наоборот: юнит уже `active`,
  listener ещё не поднят, одиночный `ss` даёт ложное «не слушает» (`telemt` tcp/443 на 09.11).
  Прослушиватели теперь ждутся через `waits`/`waits_addr`, а не замеряются один раз.
- Подсказку вида `OPERATOR_IPS='…'` с угловатым текстом вместо адреса вставляют в команду буквально.
  Такая запись в `ignoreip` не запрещает бан — она просто ничего не игнорирует, и оператор с
  `maxretry = 2` банит сам себя. Теперь значение проверяется на формат IPv4/CIDR, а в примерах
  документации стоит резервный адрес `203.0.113.10`, который нельзя спутать с живым. Проверка помогает
  только новым прогонам: то, что уже записано в `/etc/fail2ban/jail.d/awg-panel.local`, правится руками
  (`sed` по строке `operator_ip` и `systemctl restart fail2ban`, который заодно снимает активные баны).
- Обратная кавычка внутри двойных кавычек — не пунктуация, а command substitution:
  `warn "если \`mtproxyl nft zapret2-wscale\` молчит…"` выполнял эту команду посреди собственной строки и
  вставлял её вывод в текст. В логе 09.11 предупреждение этапа `mtproxyl` выглядит как обрывок «если …
  молчит», а между его половинками — блок «Проверка TCP буфера / wscale». Строка переведена на одинарные
  кавычки; тест не пропускает backticks внутри двойных.
- Четыре провала `mtproxyl` в `--check` (служба zapret2, `nft-таблица MTProtoL`, интерфейс вне очереди,
  `tcp_tw_reuse = 1`) — не четыре поломки, а одна: при неудачном `zapret2_start` upstream вызывает
  `zapret2_cleanup_failed_install` и стирает юнит, NFT-таблицу и sysctl-файл, поэтому проверкам нечего
  находить. Причина этого отказа — наша же `umask 077`: скрипт выставляет её в самом начале (она нужна
  приватному логу и секретам), а этап `mtproxyl` запускал MTProxyL в ней же. Отсюда `/opt/mtproxyl-zapret2`
  с правами `0700` и lua-файлы `0600`, а `nfqws2` после `--uid=65534` читает их уже от `nobody`:
  `LUA file '/opt/mtproxyl-zapret2/lua/zapret-lib.lua' … not accessible` → `I drop my privileges and do not
  run Lua as root` → `exit 1`. Вызовы MTProxyL обёрнуты в `( umask 022 )`, права уже созданного дерева
  чинятся до установки, а `verify_mtproxyl` проверяет читаемость lua именно от имени `nobody` — у root
  читается любое, и эта проверка была единственной, способной назвать причину по имени.
- Бан оператора собственным узлом — не гипотеза, а факт 09.11: в `jail.d/awg-panel.local` осталась
  угловатая подсказка вместо адреса, одна неудачная авторизация с домашнего адреса (вместе с предыдущей —
  `maxretry = 2`) сняла доступ. Проверка `адрес узла в ignoreip панели` этого не касается: jail `sshd`
  наследует `ignoreip` из `[DEFAULT]`, и к адресу оператора он слеп. Добавлена проверка
  `оператор <адрес> в ignoreip sshd`; адрес — из `curl -4 https://ifconfig.co` на машине оператора.
- Перезагрузка узла (09.11, 13:25 UTC) добавила проверку `бан панели живёт в DOCKER-USER` в список тех,
  что молча проходят, пока до них не дотронешься. systemd поднимает `fail2ban` раньше `docker`: на aeza
  `mtproxyl-zapret2`/`fail2ban` активны в 13:25:29, а dockerd — только в 13:25:34. К моменту `actionstart`
  цепочки `DOCKER-USER` ещё нет, поэтому `iptables -N f2b-panel` проходит, а `-I DOCKER-USER -j f2b-panel`
  падает: jail поднят, `fail2ban-client status awg-panel` красивый, а пакет до `:44090` проходит мимо
  цепочки с банами. До перезагрузки этот же рестарт fail2ban при уже работающем docker переход ставил, и
  проверка была зелёной — то есть она проверяла случайность. Правка в трёх местах: `install.sh` пишет
  drop-in `/etc/systemd/system/fail2ban.service.d/after-docker.conf` (`After=docker.service`, без
  `Requires`, чтобы падение docker не уносил fail2ban) и делает `daemon-reload`; `verify_fail2ban` кроме
  перехода смотрит ещё и на порядок старта. Приёмка на 24.04 (fail2ban 1.1.0): переход удалён вручную,
  `fail2ban-client set awg-panel banip 198.51.100.1` вернул его сам, `unbanip` оставил `f2b-panel` чистой,
  пять банов jail `sshd` пережили рестарт.
- Тот же эксперимент на 22.04 (09.11) **не прошёл**, и причина оказалась в версии движка. Fail2Ban 0.11.2
  вызывает `actioncheck` перед каждым баном; при его неуспехе пишет `Invariant check failed. Trying to
  restore a sane environment`, повторная проверка падает снова — и бан отменяется, не доходя до
  `actionban`. Jail при этом показывает `Currently banned: 1`, а в `f2b-panel` остаётся только `RETURN`:
  доставлять переход строкой в `actionban` на этом движке бесполезно. Починка переехала в `actioncheck` —
  `-C DOCKER-USER -j f2b-<name> 2>/dev/null || -I …`, то есть проверка, которая чинит то, что проверяет;
  если ставить переход не во что (DOCKER-USER ещё нет), она вернёт ошибку и бан не состоится — молча
  банить в цепочку, куда никто не заходит, хуже. Перемерка после правки: переход снят, `banip` вернул и
  переход, и правило `REJECT --reject-with icmp-port-unreachable`, в журнале на этот бан ноль строк
  `Invariant`, `unban` оставил цепочку чистой.
- Попутно из той же перемерки: `iptables -S f2b-hy2` на 22.04 отвечает `chain 'f2b-hy2' in table 'filter'
  is incompatible, use 'nft' tool`. Встроенные действия fail2ban 0.11.2 работают через iptables-legacy, а
  наше — через nft, потому что именно там живёт `DOCKER-USER`. Обе цепочки реально обрабатываются, но при
  разборе банов это путает: hy2-баны видно только в `iptables-legacy`, панельные — только в
  `iptables`/`nft`.
- `БД панели не читается всеми` из проверок `panel` бесполезна ровно до первого девственного узла — и на
  переустановленной 22.04 (09.11) она остановила первый же прогон. `install.sh` применял
  `chmod 640` в `install_host_side()`, то есть **до** `compose up -d --build`: файла `panel.sqlite3` в этот
  момент ещё нет, `find` не находит ничего, а контейнер создаёт базу при своём umask 022 → `0644`, и в ней
  пароли Hysteria2 открытым текстом. На 24.04 та же проверка была зелёной только потому, что `install.sh` к
  тому моменту запускался повторно и застал готовый файл. Права теперь задаёт сам создатель: `db.connect()`
  делает `touch(0o600)` до `sqlite3.connect`, и на узле это проверено при umask 022 — `0o600`; уже созданные
  до правки базы по-прежнему ровняет прежний `chmod` в `install.sh`. Первая версия правки — `umask: "0027"` у
  сервиса в `docker-compose.yml` — убила установку целиком: `validating /opt/awg-panel/docker-compose.yml:
  services.panel additional properties 'umask' not allowed` на Compose `2.40.3+ds1-0ubuntu1~22.04.1`.
  Свойство убрано, а тест запрещает ему вернуться.
- `chmod 640` в том же месте был не ужесточением, а дырой: группа на файле — primary gid контейнера
  (`panel` = 999 в образе), а на узле 999 занят первой системной группой, которая успела родиться
  раньше. На переустановленной 24.04 (10.11) `stat` показал `640 10001:999`, а 999 — это
  `systemd-journal`: база с хешем пароля администратора и паролями Hysteria2 читалась группой, к
  панели не относящейся. Group-бит снаружи образа бесполезен (базу читает только её владелец),
  поэтому `install.sh` теперь ровняет `600`, а проверка этапа `panel` переименована в
  `БД панели читается только владельцем` и требует ровно `600`.
- Откат по частям: `mtproxyl nft zapret2-rm`, затем `mtproxyl uninstall` (движок, конфиг и секреты не
  трогает, §14.4); `systemctl disable --now hysteria-server` или `telemt`; панель — `docker compose down` в
  `/opt/awg-panel`. Отката самой переустановки ОС нет, и «вернуть старые ссылки» тоже нет: они не
  восстанавливаются, а перевыпускаются.
- Скрипт никогда: не перезагружает узел, не включает и не меняет ufw, не пишет в `sshd_config`
  (`PasswordAuthentication yes` на aeza — нужная оператору дверь), не удаляет чужие конфиги, не запускает
  `mtproxyl availability check` (она уводит адрес и порт прокси третьему сервису), не переводит MTProxyL в
  Manager и не включает Selfmask, не вешает SYN-лимитер рядом с Zapret2, не печатает секреты.
- Про апгрейды, а не переустановку: `/opt/awg-panel` на узле — не git-клон, туда исторически доставляют
  файлы push'ем и пересобирают контейнер (`docker compose up -d --build`). Этап `panel` копирует код из
  клона через `install.sh`, поэтому для планового обновления рабочего узла `bootstrap.sh` не нужен.

### 20.7 Чего этот раздел не доказывает

Первый реальный прогон (09.11, переустановленный узел) дошёл только до `verify_panel`: `base` и `awg`
прошли своими проверками, `install.sh` завершил установку панели, а саму проверку `healthy` уронила
гонка из §20.6. Второй прогон в тот же вечер прошёл этапы по отдельности: `hysteria`, `telemt` и
`fail2ban` закрыты своими проверками, а оператор принял живые подключения AmneziaWG, Hysteria2 и MTProto;
в `--check` остались только четыре провала Zapret2, и все четыре закрылись одной правкой `umask` (§20.6) —
после `sudo ./bootstrap.sh --stage mtproxyl` узел впервые дал «ИТОГ: все проверки пройдены». Узел оказался
на **Ubuntu 24.04.5** (ядро 6.8.0-48-generic), а не на 22.04, под которую писался раздел, — и это закрывает
главный вопрос §20: `base`, `awg`, `panel`, `hysteria`, `telemt` и `fail2ban` прошли на 24.04 своими
проверками, так что имена пакетов, DKMS-модуль и systemd-юнит AmneziaWG больше не гипотеза.

Перезагрузка 09.11 (13:25 UTC, отдельно от прогона) сняла ещё один пункт списка: `--check` после старта
вновь дал «все проверки пройдены» (55 `[OK]`), а девять юнитов — `docker`, `awg-quick@awg0`,
`awg-panel-agent`, `awg-panel-peers`, `awg-panel-backup.timer`, `hysteria-server`, `telemt`,
`mtproxyl-zapret2`, `fail2ban` — оказались `enabled` и `active`, контейнер панели с
`restart=unless-stopped`, listener'ы на 22/443/42511/43522/44090, `tcp_tw_reuse = 1`, lua читается от
`nobody`, `NRestarts=0` у Zapret2, а `mtproxyl nft zapret2-wscale` на холодную показывает `win ACK = 2` и
«реальное окно (1024 байт) < 1400 — дробление работает»: пересчёт пережил перезагрузку. Побочный факт:
после reboot ядро стало **6.8.0-149-generic** — обновления переустановки держались в GRUB по умолчанию, а
работало то, с которым узел впервые стартовал. Эту перезагрузку и нельзя считать частью прогона: `--check`
поднимал узел руками, а не один `bootstrap.sh` подряд, поэтому полного одиночного прогона
`base → fail2ban` без пауз по-прежнему нет.

Вечером того же 09.11 узел был переустановлен ещё раз и вернулся на **Ubuntu 22.04.5** (ядро
5.15.0-124-generic) — ровно на ту ОС, под которую раздел писался, так что главный вопрос §20 закрыт на
обеих ветках. Одиночный прогон `sudo OPERATOR_IPS=… ./bootstrap.sh` без `--stage` и без пауз дал три захода:

- 17:34 — остановлен этапом `panel` на проверке `БД панели не читается всеми` (`0644`, причина и правка —
  §20.6);
- 17:59 — остановлен тем же этапом ещё раньше: `install.sh` не прошёл валидацию compose-файла из-за
  `umask` у сервиса, то есть первая версия правки ломала установку сильнее, чем чинила;
- 18:12 — «ИТОГ: все проверки пройдены»: 112 `[OK]`, 0 `[FAIL]`, два предупреждения (оба штатные —
  подтверждение перехода MTProxyL в Reanimator и «найдены туннели: awg0»), код выхода 0, весь прогон
  уложился в минуту с небольшим.

Девственными в зелёном заходе были `panel` (каталог `/opt/awg-panel` перед стартом был унесён с узла, и
база в нём создана заново кодом `db.connect`), `hysteria`, `telemt`, `mtproxyl` и `fail2ban`. `base` и `awg`
в этом заходе — повторные: пакеты и DKMS-модуль уже стояли после 17:34, а `awg0.conf` этап нашёл готовым
и не тронул («пересоздание: --force-config»). То есть зелёный **одиночный** прогон есть, но «всё семь
этапов на абсолютно голой системе одним заходом» — нет, и для этого нужна ещё одна переустановка.

Замеры с узла сразу после зелёного прогона: девять юнитов (`docker`, `awg-quick@awg0`, `awg-panel-agent`,
`awg-panel-peers`, `awg-panel-backup.timer`, `hysteria-server`, `telemt`, `mtproxyl-zapret2`, `fail2ban`)
`enabled` и `active`, контейнер панели `(healthy)`, четыре jail'а (`sshd`, `awg-panel`, `awg-hy2`,
`recidive`) и переход `DOCKER-USER -j f2b-panel` на месте, `mtproxyl nft zapret2-wscale` даёт `win ACK = 2`
и «реальное окно (1024 байт) < 1400 — дробление работает», `NRestarts=0` у Zapret2, база панели `0640`,
владелец — uid контейнера, слушают 22/443/44090 по tcp и 42511/43522 по udp, `nft-таблица ip MTProtoL` с двумя
`queue flags bypass`, 3.4G свободно из 9.8G. Вечерний `sudo ./bootstrap.sh --check` на этом же узле — снова
«ИТОГ: все проверки пройдены». Счётчик очереди через несколько минут — 6 пакетов; абонентов на
узле ещё нет, поэтому про «обход работает» ни ноль, ни шесть не говорят ничего.

Что осталось недоказанным после reboot, лежит вне скрипта: приём клиентом после перезагрузки (AmneziaWG,
Hysteria2 и MTProto нужно подтвердить с телефона; счётчик `oifname "awg0"` на момент замера — 0 пакетов,
то есть к WG никто ещё не подключился), и сам обход по факту, а не по счётчику: через правило
`tcp sport 443 … queue flags bypass` прошло 211 пакетов, но «DPI не рвёт сессию» без живого
Telegram-клиента не проверяется. Под вопросом остаётся то, что зависит не от нас: переживут ли пины sha256
следующее изменение upstream (релизы `telemt` 3.5.16 и Hysteria2 v2.13.0 сошлись с хешами 09.11 — это
сверка на дату, а не гарантия; не совпадёт — скрипт остановится, и это защита, а не баг, но обходить её
придётся руками и осознанно). Тесты держат инварианты текста и шаблонов, а не поведение bash: они
поймают разъезд скрипта с шаблонами и с кодом агента, но не поймают,
что `awg genkey` в новой версии называется иначе.

Ещё две вещи здесь — мой выбор, а не замер с узла. Тип ключа self-signed сертификата Hysteria2
(`rsa:3072`: прежний сертификат был выпущен до нас, и его параметры нигде не зафиксированы; для клиента
важен только `pinSHA256`), и `SubjectAltName=IP:<адрес>` вместо DNS-имени — из требования §11 про то, что
ссылка без `insecure=1&pinSHA256` с IP-сертификатом не работает.

Параметры узла взяты из read-only среза 08.11.2026 (`.probe/inv1.sh`, вывод маскировался по форме, без
значений секретов). Если после переустановки хостер даст другой интерфейс или адрес, это переопределяется
`UPLINK` и `PUBLIC_HOST`; всё остальное — порты, сеть `10.66.0.0/24`, домен маски — закреплено значениями
по умолчанию, и менять их надо до запуска, а не после.

Открытые вопросы, не связанные с кодом, переносятся как есть: улучшение ли Zapret2 по сравнению с «до»
(нет замеренной блокировки, §14.4), ротация пароля Hysteria2 («я сам», решение оператора) и оформление
success-сообщений панели в красном блоке ошибок (§19.3, правку не вносил).

### 20.8 Тест 2 и Тест 3 на этом же узле: write-циклы по трём протоколам и одна плановая перезагрузка (09.11.2026)

После зелёного одиночного прогона (§20.7) оператор согласовал три проверки подряд; на этой главе — вторая
и третья. Обе шли только через реальные пути системы: HTTP-формы панели, сокет агента, Control API `telemt`
и `bootstrap.sh --check`; ничего не подкручивалось напрямую в обход кода.

**Тест 2 — write-циклы на новой БД** (`.probe/t3-write-cycles.sh`, финальный прогон: 91 `[OK]`, 0 `[FAIL]`).
Сценарий и что он закрыл:

- **гейт `must_change`.** Пока в БД стоит `must_change = 1`, все шесть разделов (`/`, `/users`, `/mtproto`,
  `/backups`, `/settings`, `/services`) отвечают `303` на `/password`, а `POST /users` под гейтом не создаёт
  peer — то есть middleware из `app/main.py` блокирует не только выдачу страниц, но и записи. Смена пароля
  через `POST /password` гейт снимает, и ровно этот же набор путей начинает отдаваться.
- **AmneziaWG.** Создание клиента формой → запись в БД, дельта `awg show awg0 peers`, файл drop-in'а в
  `PEERS_DIR`; выдаваемый профиль разобран по структуре (значения скрыты на выводе): ровно один
  `PrivateKey`, `AllowedIPs = 0.0.0.0/0, ::/0`, `Endpoint = <адрес узла>:42511`, `PersistentKeepalive = 25`,
  `HeaderProtectionKey` — имя ключа именно такое, `HPK` в конфиге не существует. Отключение переименовывает
  drop-in в `.conf.disabled`, включение возвращает, удаление убирает файл и peer из движка.
- **Hysteria2.** Пароль генерируется панелью (20 символов), ссылка в выдаче по схеме `hysteria2://`
  (не `hy2://` — на этом сломался первый счётчик), контракт `auth.type=http` подтверждён живым
  `POST /authenticate`: `{"ok":true,"id":…}` для активного клиента, `ok:false` после отключения, и после
  «Обновить пароль» старый пароль отвергается, новый принимается. `last_used_at` по факту запроса
  движком панели пишется.
- **MTProto.** Гейт последнего клиента проверен с обеих сторон: при одном клиенте форма удаления в
  карточке отсутствует и показывается подсказка «Удалить нельзя: это последний клиент»; после добавления
  второго клиента форма появляется, подсказка уходит; после удаления — возвращаются и подсказка, и
  исходное состояние движка. Состояние клиента читается не из БД, а из Control API `telemt`
  (`enabled`, `in_runtime`) — список лежит в поле `data`, а не `users`.
- **Откат.** Все тестовые строки удалены, движок вернулся к служебному `bootstrap`, `/root/t3-*` убраны,
  `must_change` оставлен `1`, файл пароля администратора не тронут.

Ошибки в этом тесте были только на стороне прогона, ни одна не оказалась ошибкой панели: `urlencode`
требует список кортежей, а не списков (питон 3.12 на этом падает); here-string дописывал `\n` к паролю в
JSON-теле `/authenticate` и давал четыре ложных провала; греп по `hy2://` не находил `hysteria2://`;
`mt_state` читал не то поле конверта; и отдельная ловушка — `GET /login` уже авторизованной сессией
редиректит на `/` и не отдаёт поля csrf, поэтому повторный вход без чистки cookie-файла упирался в `400`.
Перед запуском на узле эти конструкции были проверены офлайн-гарнесом `.probe/t3-local-selfcheck.sh`.

Одна правка стоила временной недоступности панели: в блоке отката хеш считался от **нового** пароля, а не
от исходного из файла, и пароль из `/root/awg-panel-secrets/admin-password.txt` перестал подходить
(`POST /login` → `401`, одна запись `FAILED_LOGIN` в аудите; бана не случилось, потому что источник
`172.18.0.1` входит в `ignoreip`). Восстановлено `.probe/t3-fix-admin-password.sh`: хеш пересчитан от
значения из файла, `must_change` снова `1`, вход проверен (`303 /password`), прогон повторён целиком до
нуля провалов. Строка отката в скрипте исправлена, и рядом оставлен комментарий, почему хеш берётся от
исходного пароля.

**Тест 3 — одна плановая перезагрузка 22.04-узла и `--check` после старта.** Команда на reboot ушла
в 19:39:20 UTC, узел вернулся с `boot: 19:39:35`, первый же ssh-зонд в 19:41:01 прошёл успешно. До
перезагрузки и после — снимок состояния (`.probe/t4-reboot.sh`, `.probe/t4-post-boot.sh`,
`.probe/t4b-gaps.sh`, `.probe/t4d-awg-paths.sh`), все три шага после reboot работали только на чтение.

- Девять юнитов (`docker`, `awg-quick@awg0`, `awg-panel-agent`, `awg-panel-peers`,
  `awg-panel-backup.timer`, `hysteria-server`, `telemt`, `mtproxyl-zapret2`, `fail2ban`) — `enabled` и
  `active` без единого ручного рестарта; контейнер панели `(healthy)`, `/healthz` и `/login` — `200`;
  слушают 22/443/42511/43522/44090.
- **Главный вопрос §20.6 закрыт на холодной загрузке:** `docker` стартовал в 19:39:48, `fail2ban` — в
  19:39:50, drop-in `after-docker.conf` на месте, переход `DOCKER-USER -j f2b-panel` ровно один, в логе
  `fail2ban` за эту загрузку ноль строк `error/traceback/Failed to ban`, а в jail'ах `awg-panel` и
  `awg-hy2` — `Currently failed: 0`, `Currently banned: 0`. То есть панель сама не забанила docker-мост и
  не потеряла переход: правка порядка старта работает именно тогда, когда никто ничего не перезапускал.
- Побочный, но полезный факт: баны переживают reboot — после старта `sshd` держит 4 адреса, `recidive` 5,
  при этом `Currently failed: 0`; счётчики берутся из `/var/lib/fail2ban/fail2ban.sqlite3`.
- Обход: `mtproxyl-zapret2` `NRestarts = 0`, правило `tcp sport 443 … queue flags bypass` в таблице
  `ip MTProtoL` на месте, `mtproxyl nft zapret2-wscale` даёт расчётный `wscale 9`, `win ACK = 2` и
  «реальное окно (1024 байт) < 1400 — дробление работает». Lua-инициализация, как показала проверка,
  подключается не из юнита, а из `/etc/mtproxyl-zapret2/mtproto.conf` тремя строками `--lua-init=`
  (`zapret-lib.lua`, `zapret-antidpi.lua`, `mtproto.lua` в `/opt/mtproxyl-zapret2/lua/`, `0644 root`,
  каталог `0755`) — от `nobody` читаются, что и подтверждено отдельно.
- Стек: `tcp_tw_reuse = 1`, `ip_forward = 1`, `awg0` поднялся с `10.66.0.1/24`, `wg-quick` своим `PostUp`
  добавил `-A POSTROUTING -s 10.66.0.0/24 -o enp0s3 -j MASQUERADE` (в первом зонде я искал строку «awg0» в
  nat-цепочке и не нашёл — правило ищется по подсети, это моя ошибка счёта, не отсутствие NAT).
- Данные теста 2 не пережили перезагрузку в том смысле, в каком должны: строк `vpn_user`/`hysteria_user` —
  `0`/`0`, `must_change` по-прежнему `1`, база `0640` с владельцем-uid контейнера, файл пароля `0600`,
  каталог drop-in'ов пуст.
- `sudo OPERATOR_IPS=… ./bootstrap.sh --check` на уже загруженном узле — **«ИТОГ: все проверки пройдены»**,
  отдельных `[FAIL]`/`[WARN]` в выдаче не было.

Чего тест 3 не доказывает, честно перечислить. Счётчик очереди после старта — **0 пакетов**: узел живёт
без абонентов, и ноль здесь не говорит ни «обход работает», ни «не работает»; для этого нужен живой
Telegram-клиент. Приём конфигураций клиентом (AmneziaWG, Hysteria2, MTProto) по-прежнему за оператором с
телефона — `peers` на `awg0` после reboot ноль, handshake'ей нет. Первый архив бэкапа ещё не создан:
таймер `enabled` и `active`, но `OnCalendar=*-*-* 03:30:00` с `Persistent=true`, то есть сработает ближайшей
ночью, а `backup.key` на узле есть и наружу пока не скопирован. И service-юнит бэкапа показывает
`static inactive` — это норма для таймера без `[Install]`, но проверить, что сам прогон бэкапа завершится
успешно, можно только дождавшись 03:30 UTC.

Изменился и список того, что тест 2 закрыл из прежних «недоказано»: выдача профиля и ссылки, контракт
`/authenticate`, гейт последнего клиента и гейт `must_change` теперь подтверждены на живой установке, а не
только в юнит-тестах. Открытым остаётся ровно то, что требует клиента или времени: приём с телефона,
фактический обход DPI и ночной бэкап-архив.

---

## 21. Раздельное туннелирование в Amnezia: почему узел «не поддерживает» (08.11.2026)

**Симптом.** В приложении Amnezia на подключении с нашего узла переключатель раздельного туннелирования по
сайтам не включается: при открытии страницы появляется «Сервер по умолчанию не поддерживает раздельное
туннелирование», и страница остаётся неактивной. Формулировка сообщения про сервер не означает, что узел
чего-то не может: проверка делается целиком на клиенте и только по тексту конфига.

### 21.1 Где именно отказ

`client/ui/qml/Pages2/PageSettingsSplitTunneling.qml:27-37` — страница отключается (`pageEnabled = false`)
и печатает это уведомление, если `ServersUiController.isDefaultServerDefaultContainerHasSplitTunneling`
равно `true`. Значение для AWG считается здесь же, в
`client/ui/controllers/serversUiController.cpp:231-259`:

```cpp
bool hasSplitTunneling = !allowedIps.isEmpty() && !allowedIps.contains("0.0.0.0/0");
if (!hasSplitTunneling && !nativeConfig.isEmpty()) {
    hasSplitTunneling = nativeConfig.contains("AllowedIPs")
        && !nativeConfig.contains("AllowedIPs = 0.0.0.0/0, ::/0");
}
```

Переменная названа `hasSplitTunneling`, но смысл у неё обратный блокировке: «в этом конфиге уже прописаны
несъёмные маршруты, мои настройки туннелирования противоречат им». Ключ к разблокировке — совпадение
подстроки `AllowedIPs = 0.0.0.0/0, ::/0`, той самой строки, которая стоит в собственных шаблонах Amnezia
(`client/server_scripts/awg/template.conf` и `wireguard/template.conf`).

Наш профиль (до правки — `host-agent/agent.py:452`) выдавал `AllowedIPs = 0.0.0.0/0`: маршрут по умолчанию
полный, но без IPv6, подстрока не совпадает → клиент считает, что конфиг живёт по своей схеме маршрутизации,
и закрывает страницу. То есть утверждение оператора «это так не должно быть» верно: дело не в возможностях
узла, а в одной строке, которую генерирует панель.

### 21.2 Правка и почему она безопасна для узла

Одна строка в `host-agent/agent.py`: `[Peer]`-блок выдаваемого профиля теперь
`AllowedIPs = 0.0.0.0/0, ::/0` — ровно как у Amnezia. Регресс в
`tests/test_agent.py::test_generated_profile_keeps_amnezia_split_tunneling_available`: тест собирает список
маршрутов из конфига, повторяет обе ветки процитированной эвристики и требует, чтобы блокировка не
срабатывала, — если строка снова разъедется с шаблоном Amnezia, тест красный.

На узле не меняется ничего. В `awg0.conf` и в drop-in'ах `PEERS_DIR` маршрут клиента — это
`AllowedIPs = 10.66.0.N/32` (как читать peer-файл, знают regex'ы `agent.py:86-89`), и правка его не
задевает, поэтому инвариант побайтности из §19 сохраняется. Выданный абоненту профиль нигде не хранится:
он собирается только в `create()` и уходит в сессию (`app/main.py:520`, отдача —
`/users/config/download|qr`), в схеме `vpn_user` колонки под конфиг нет. Значит пересборки `awg0`,
перестройки контейнера панели и миграции БД правка не требует: код держит хост-агент, он собирает профиль
при каждом `create`, — достаточно заменить его файл и перезапустить `awg-panel-agent` (§21.5).

### 21.3 Кого это касается

Профиль выдаётся один раз, перегенерации для AWG нет: операций у пира три — `create`, `enable`/`disable`,
`delete` (`rotate` есть только у MTProto). Поэтому у клиентов, установленных старым профилем, страница
останется закрытой до перевыпуска: создать нового клиента, поставить его, удалить старого. Новым абонентам
и всем, кто будет поставлен после переустановки по §20, правка достаётся автоматически.

Что именно разблокируется, тоже видно в коде клиента: `client/vpnConnection.cpp:208-238`
(`#ifdef AMNEZIA_DESKTOP`) для режимов «кроме сайтов» и «только сайты» резолвит список доменов сам и
добавляет полученные маршруты через `routeAddList` — серверного участия не требуется. На десктопе.
Мобильные клиенты этим путём не идут, и поведение на Android/iOS я не проверял.

### 21.4 Цена и чего не доказано

`::/0` означает, что IPv6 клиента уходит в туннель. На узле IPv6 нет: `Address = 10.66.0.1/24` в шаблоне
интерфейса и MASQUERADE в `PostUp` — это `iptables`, без `ip6tables`. Штатная сборка Amnezia в том же
положении: её AWG-контейнер делает MASQUERADE только для IPv4
(`client/server_scripts/awg/start.sh:25-26`), а в клиентском
шаблоне `::/0` стоит. То есть поведение совпадает с «как у Amnezia по умолчанию»: IPv6-адреса через
туннель перестанут открыться, IPv4 продолжит работать как работал, и утечки IPv6 мимо туннеля больше не
будет.

Не доказано ничем живым — ни подключение с перевыпущенным профилем (handshake), ни фактическая реакция
IPv6-only сайтов на aeza, ни поведение на мобильных клиентах. Как и §20, этот раздел написан по коду
клиента (ветка `dev`, снимок 08.11.2026), а не по замеру с узла: версия Amnezia, в которой эвристика
выглядит именно так, не сверена с тем, что стоит на телефоне или десктопе оператора.

### 21.5 Деплой правки на узел (08.11.2026, 18:59 UTC)

Пересборка контейнера панели для этого не нужна: текст профиля собирает хост-агент, а он на узле лежит
дважды — `/opt/awg-panel/host-agent/agent.py` (0755, копия репозитория) и
`/usr/local/lib/awg-panel/agent.py` (0700, именно его исполняет юнит:
`ExecStart=/usr/bin/python3 /usr/local/lib/awg-panel/agent.py --serve`; тот же файл читает
`awg-panel-peers` с `--apply`). Доставлен один файл в оба места: md5 на месте
`343a12d3f43abc9200c62957af4ed19a` вместо `dcde14c542d48cc01e8c4c863b8879eb`, бэкапы в `/root/s35-backup`,
права сохранены, потому что запись шла редиректом в существующие файлы.

Приём: `ast.parse` зелёный в обоих местах, в рабочем файле строка 454 — `AllowedIPs = 0.0.0.0/0, ::/0`,
рестарт агента `MainPID 169839 → 183932` при `NRestarts 0`, сокет на месте, `healthz` 200, журнал чистый.
Единственный управляемый peer и до, и после рестарта показывает `latest-handshakes = 0` и
`transfer 0 0`: рвать было нечего, но это же честно означает, что живой AWG-сессии на узле сейчас нет —
тот же сюжет, что и с «нет handshake» после переустановки 06.11.

Чего прогон не подтвердил: что Amnezia разблокирует страницу после импорта перевыпущенного профиля. Это
проверяет оператор: создать нового клиента, импортировать его (старое подключение на устройстве удалить,
иначе там остаётся текст со старой строкой).

## §22. Дефолтный пароль в выводе и обязательная замена при первом входе (08.11.2026)

Просили два: чтобы сгенерированный пароль установщика было видно, и чтобы первый вход в веб-консоль
не оставил его действовать. Сделано в коде панели и в обоих установщиках; на узел ещё не доставлено.

### 22.1 Как удерживается «заменить обязательно»

- `app/db.py`: у `administrator` появилась колонка `must_change INTEGER NOT NULL DEFAULT 1 CHECK
  (must_change IN (0, 1))`. `initialize()` при вставке первой учётки пишет `must_change = 1`; если
  колонки в живой таблице нет — `ALTER TABLE administrator ADD COLUMN must_change INTEGER NOT NULL
  DEFAULT 0`, то есть узел, где пароль выбирали до правки, обмена не требует (его пароль выбирал не
  установщик, и «дефолтный» к нему неприменим).
- `app/main.py`: вход читает `must_change` и кладёт в сессию `force_password`; `apply_password_change()`
  — единственная точка, которая меняет хеш (минимум 12 символов, проверка текущего, отказ совпасть с
  текущим) и снимает флаг; после неё сессия сбрасывается, `POST /settings` и новый `POST /password`
  зовут её обе.
- Гейт — `@app.middleware("http") force_password_change`: пока в сессии стоит `force_password`, все пути
  кроме `/password`, `/static*`, `/logout` и `/favicon.ico` отдают 303 на `/password`. Блокируются и POST,
  поэтому создать клиента с незаменённым паролем нельзя — ни до узла, ни до БД запрос не доходит.
- `templates/password.html` — та же форма, что в «Настройках», но без остальной панели; ссылка «вернуться
  к обзору» показывается только когда флаг уже снят.

### 22.2 Грабля порядка middleware

`app.add_middleware(...)` вставляет запись в НАЧАЛО списка `user_middleware`, а стек строится от первого
элемента наружу — то есть последний зарегистрированный оказывается самым внешним. Первая версия ставила
гейт после `SessionMiddleware` и падала на каждом запросе (`AssertionError: SessionMiddleware not present`),
потому что `request.session` ещё не заполнен. Правильно: регистрировать гейт ДО вызова `add_middleware`,
тогда он окажется внутри и сессию увидит. Проверка — `test_healthz_and_login_page`, которая ходит в
`/healthz` без сессии вообще.

### 22.3 Что печатают установщики

- `bootstrap.sh`: новый хелпер `secret()` печатает без `tee`, только в терминал этого запуска. Если
  `admin-password.txt` создан этим прогоном, наружу уходят две строки — сам пароль и адрес входа с
  напоминанием, что панель потребует его заменить. Если файл уже был (повторный запуск, `--stage panel`),
  не печатается ничего: пароль остаётся только в файле 0600. `/var/log/awg-panel-bootstrap.log` секрета
  не содержит — за это отвечает `test_secrets_leave_the_script_only_through_files_and_environment`.
- `install.sh`: сгенерированный пароль и раньше печатался в stdout (`printf 'Administrator password: …'`),
  к нему добавлена строка `The first login to the panel will require replacing this password`. Если
  `ADMIN_PASSWORD` передан окружением, вывод по-прежнему не показывает его значение.

Цена вывода: пароль попадает в историю терминала оператора, а при перенаправлении (`./bootstrap.sh > out`)
или записи сессии — в файл, который он выберет сам. В логи узла (`/var/log/awg-panel-*.log`, 0600) он не
пишется ни в одном из режимов.

### 22.4 Проверено

Тесты: `235 passed` — добавлены `test_first_login_blocks_every_section_until_password_is_replaced`
(все разделы и POST → 303 на `/password`, агент не вызван, `vpn_user` пуст, после смены — `/` и флаг 0 в
БД), `test_forced_change_refuses_to_reuse_the_installer_password`, `test_upgraded_node_does_not_demand_a_password_change`
(рукой собранная таблица без колонки → логин ведёт сразу на `/`). `signed_in_client` теперь проходит весь
ритуал (вход → смена → повторный вход), поэтому остальные тесты работают с уже заменённым паролем.
`bash -n` зелёный на обоих скриптах.

Чего прогон не подтвердил: живой браузерный проход (первый вход → экран смены → разделы), миграцию на
настоящем `/opt/awg-panel/data/panel.sqlite3` и вывод `bootstrap.sh` на реальном узле. Правка касается
только кода панели и установщиков — хост-агент, конфиги прокси и выдаваемые профили не меняются, поэтому
доставка = `docker compose up -d --build` (миграция `ALTER TABLE` случится сама в `initialize()` при
старте контейнера), рестарта агента не требуется.

## §23. Финальный тест публичного пути на переустановленном узле (10.11.2026, 05:03–05:56 UTC)

Задача была проверить не «работает ли панель», а проходит ли установка с нуля по публичному
репозиторию: реальный `git clone`, один прогон `bootstrap.sh` без пауз, перезагрузка и `--check`.

Что получилось на входе: Ubuntu **24.04.1**, ядро 6.8.0-48, 9.8 ГБ диска (7.1 свободно), git и curl
есть, docker и fail2ban нет, остатков прошлой установки нет, `api.github.com` отвечает за 0.3 с.
То есть релиз другой, чем у прогона 09.11 (22.04.5), — и это первый публичный прогон на 24.04.

Первый прогон упал на этапе `base`: `apt full-upgrade` не дотянулся до `perl 5.38.2-3.2ubuntu0.7`
(404 из пула security-зеркала при свежем индексе в `Packages`). Это рассинхрон зеркала, а не кода:
повторный `apt-get update` + `full-upgrade` дали rc=0, и тот же URL начал отвечать 200. Побочный
эффект починки — на диск встал новый kernel 6.8.0-149, поэтому до прогона узел перезагрузили (по
согласию оператора), чтобы DKMS собирал модуль под то ядро, в которое узел и загрузится.

Одиночный прогон шести этапов (`base awg panel hysteria telemt fail2ban`) — 6 минут 12 секунд,
**96 OK, 2 WARN, 0 FAIL**, `ИТОГ: все проверки пройдены`. WARN — только про служебного клиента
`bootstrap` в движке. docker 29.1.3, fail2ban 1.0.2, все пять портов слушают, агент и контейнер
подняты с первого прогона.

Write-циклы трёх протоколов через веб UI (`t3` без mtproxyl-юнита) — 0 провалов: гейт `must_change`
закрыт до смены пароля, AWG создание/выкл/вкл/удаление, hy2 ссылка → `/authenticate` ok → ротация →
отказ прежней ссылки, MTProto через Control API с гейтом последнего клиента, откат администратора к
паролю из файла с `must_change=1`. Неудачных входов за тест — 0.

Приёмка нашла один настоящий дефект: `/opt/awg-panel/data/panel.sqlite3` = `640 10001:999`, а gid 999
на этом узле — `systemd-journal`. Разбор и правка — в §20 выше (600 вместо 640), на узле проверено
`--stage panel` после `git pull`: файл стал `600`, контейнер читает базу как владелец, панель healthy.

Функциональные баны на fail2ban 1.0.2 (тест 1 в адаптированной копии): бан `198.51.100.1` в
`awg-panel` вернул в `DOCKER-USER` переход, снятый вручную, `198.51.100.2` в `awg-hy2` дал `DROP` и
переход из `INPUT`, после `unban` в цепочках ноль следов TEST-NET, адрес оператора в правилах не
появился ни разу. Отдельно видно, что sshd-jail на 1.0.2 живёт в `inet f2b-table` (16–17 адресов
ботов), а не в `iptables -S` — это зафиксировано в README.

Перезагрузка после всего: 8 юнитов active+enabled, `fail2ban` стартовал на 2 секунды позже `docker`,
переходы `DOCKER-USER` на месте, панель не забанила себя, `awg0` с `10.66.0.1/24`, архив бэкапа
пережил рестарт, `bootstrap.sh --check` — «все проверки пройдены», провалено наблюдений 0.

Публикация фикса: приватный `a416915`, публичный `36f00b4`. За оператором остаются живые проверки
телефоном (AWG, Hysteria2, ee-ссылка Telegram), копия `backup.key` вне узла, первый ночной архив по
таймеру, первый вход со сменой пароля и удаление служебного клиента `bootstrap` в telemt.

## §24. Установка одной командой: скрипт сам спрашивает адреса и печатает доступ (10.11.2026)

Мотивация от оператора: прогон должен запускаться одним скриптом без предполётной записки адреса в
переменную окружения — и заканчиваться внятным «вот адрес, вот логин, вот пароль, смените его, вот где
его перечитать».

Что добавлено в `bootstrap.sh` (приватный и публичный варианты одинаково):

- `detect_egress()` — спрашивает egress у `ifconfig.co/ip`, `ifconfig.me/ip`, `api.ipify.org` с
  `--max-time 8` и принимает ответ только если это голый IPv4. Первый, кто ответил годно.
- `ask_operator_ips()` — печатает найденный адрес, спрашивает `Добавить его в ignoreip? [Y/n]`
  (согласие = `y`, Enter, отказ = `n`/`н`), затем собирает произвольное число своих адресов по одному на
  строку; пустая строка заканчивает. Найденное только предлагается: прогон с консоли хостера или из CI
  видит адрес хостера, а не оператора.
- опрос включается в `stage_fail2ban` **только когда stdin — терминал**: `[[ -t 0 ]] || abort`. Из
  `ssh -T` без pty `read` вернул бы EOF, список остался бы пустым, и этап ушёл бы в `maxretry = 2` без
  белого списка — ровно тот сценарий, из-за которого оператор улетел в бан 09.11. Не-терминал так же,
  как и раньше, требует явный `OPERATOR_IPS`.
- ответы опроса проходят ту же валидацию формата, что и значение из окружения, — плейсхолдер из
  подсказки не пройдёт.
- `print_access()` в конце полного прогона: адрес панели, логин, пароль, предупреждение про
  `must_change` и путь `sudo cat /root/awg-panel-secrets/admin-password.txt`. Всё через `secret()`, то
  есть в терминал запуска и мимо `$LOG_FILE`.
- `ADMIN_PASSWORD_FRESH` — пароль печатается только если его создал этот прогон. Иначе наружу уходит
  формулировка «тот, что вы задали сами»: печатать содержимое файла, который оператор уже сменил, —
  значит выдать за действующий пароль то, что им не является.

Найденный по ходу дефект: опрос склеивал адреса запятой, а `sed` загонял строку в `operator_ip` как
есть — fail2ban ждёт список через пробел, и `1.2.3.4,5.6.7.8` стал бы одним неверным токеном (то есть
второй адрес не игнорировался бы вообще). Сейчас опрос склеивает пробелами, а значение из окружения
нормализуется `OPERATOR_IPS=${OPERATOR_IPS//,/ }` перед записью `.local`; валидация и `--check`
по-прежнему принимают оба разделителя.

Проверено локально: `.venv/Scripts/python.exe -m pytest -q` — приватный 247 passed (exit 0), публичный
246 passed (exit 0); `bash -n` на обоих скриптах; харнесс `.probe/f23-ask-ips-local.sh` — семь сценариев
(согласие + два своих, отказ от найденного, egress не определился, пустые ответы, EOF посреди опроса,
валидность собранного списка, невалидный egress пойман валидацией). Живой `detect_egress` с домашней
машины — `188.116.156.214` с всех трёх сервисов.

Проверено на узле 10.11 (один заход, `ssh -T` = одна успешная авторизация с адреса из `ignoreip`):

- не-терминальный путь (`OPERATOR_IPS= bootstrap.sh --stage fail2ban < /dev/null`) — rc=1, отказ с
  сообщением про терминал, ни одного вопроса не задано;
- pty-путь (`printf 'n\n\n' | script -qec '… --stage fail2ban'`) — вопрос про egress задан, цикл своих
  адресов работает, пустой ответ остановил этап с `OPERATOR_IPS пуст.`, и до `install.sh` дело не дошло;
- собранный список с живого узла — `62.60.231.137 192.0.2.7 198.51.100.0/24`: валидация проходит,
  разделитель — пробел, запятая из окружения нормализуется (`192.0.2.1,198.51.100.2` → пробелы);
- записей на узле нет: sha256 `awg-panel.local` и `awg-panel.conf`, права, `panel.sqlite3`, хеш пароля,
  переходы `DOCKER-USER` и статусы юнитов до и после совпали, банов панели/Hysteria2 — ноль. Единственная
  запись — несколько строк в `/var/log/awg-panel-bootstrap.log` от `abort` (там не бывает секретов:
  пароль идёт через `secret()` мимо `tee`).

Отдельно про `bootstrap.sh --check` новым кодом: приватная семит этапная версия даёт на этом узле
`ИТОГ: провалено проверок — 7`, и все семь — `verify_mtproxyl` (`команда mtproxyl: нет`,
nft-таблицы `MTProtoL` нет, `tcp_tw_reuse = 2`). Это не регрессия правки: узел 10.11 переустановлен из
публичного репозитория шестью этапами, MTProxyL на него не ставился. Публичный `--check` тем же кодом — rc=0,
47 OK, «все проверки пройдены».

Чего раздел не доказывает: живой полный прогон с настоящим операторским вводом ответов (он означает
пересборку панели и перезапуск fail2ban — только по отдельному решению оператора) и опрос из консоли
хостера, где egress принадлежит хостеру, — там как раз и нужен отказ по `н`.

## §25. Полный прогон на свежем 24.04: что пришлось держать руками и что исправлено (10.11.2026)

Оператор переустановил узел и прогнал `bootstrap.sh` из публичного репозитория от начала до конца:
панель поднялась, временный пароль напечатан, вход в панель есть. Разбор — по двум местам, где прогон
требовал человека, и один из них оказался дефектом конструкции.

**Первое: прогон вообще не стартовал с первой попытки.** Команды были вставлены одним блоком
(`apt-get install -y git curl tmux` → `git clone` → `cd` → `tmux new -s boot` → `./bootstrap.sh`).
`apt` и `git clone` отработали, а последние две команды прочитал терминал, занятый установкой пакетов:
`needrestart` после apt и сам tmux-клиент берут ввод с tty. Доказательство, что скрипт не запускался, а
не упал на первой проверке: `/var/log/awg-panel-bootstrap.log` не существовал (`ls: No such file`),
хотя `prepare_paths` создаёт его до первой проверки, а любая остановка пишет в него строку `ОСТАНОВ:`.
Повторный `tmux new -s boot` дал `duplicate session: boot` — сессия из вставки осталась живой и пустая.
Это не правка кода, а правка запуска: команды по одной, tmux до `apt-get`, и `tmux new -As boot`
(создать или войти в существующую) вместо `tmux new -s boot`. Записано в `docs/install.md` артефакта.

**Второе: опрос предлагал не тот адрес.** Живой прогон на этапе `fail2ban` спросил, внести ли в
`ignoreip` `62.60.231.137` — это адрес узла. Причина в конструкции: `detect_egress()` запускается НА
узле, а `ifconfig.co`, `ifconfig.me` и `api.ipify.org` видят запрос узла и отвечают его адресом.
Оператору пришлось отвечать «н» и вбивать `188.116.156.214` руками — то есть ровно та работа, ради
которой опрос и затевался.

Исправлено: `detect_egress()` удалён, вместо него `operator_peer()` — адрес смотрит у `sshd` (`SSH_CLIENT`,
первое поле; если `sudo` сбросил окружение — `who -m`, пятое поле без скобок и двоеточий), оба значения
проверяются тем же regex голого IPv4, и только потом попадают в список. Вопрос теперь звучит как
«Вы подключены к узлу по SSH с адреса: …» и принимается по Enter. Побочный плюс: с этапа сняты три
внешних HTTPS-запроса с таймаутом по 8 секунд каждый. В консоли хостера SSH-сессии нет, поэтому там
вопроса про найденный адрес нет вовсе — узел не может знать адрес оператора, и список вводится руками.

Третье, найдено по пути и пока только как риск: `stage_base` экспортирует
`DEBIAN_FRONTEND=noninteractive`, но над `needrestart` он не властен — у того свой интерфейс, он пишет в
терминал и ждёт ответа, когда весь вывод apt уже спрятан в `/dev/null`. На этом прогоне он не сработал
(пакетов для перезапуска этапа не было), но на узле с 316 неустановленными обновлениями это висящий без
единой строки прогон. Добавлен `export NEEDRESTART_MODE=a` — запрет спрашивать.

Проверено локально: `.venv/Scripts/python.exe -m pytest -q` — 247 passed (exit 0), `bash -n`; харнесс
`.probe/f23-ask-ips-local.sh` — восемь сценариев OK, включая разбор `SSH_CLIENT` и `who -m` настоящей
`operator_peer` (не заглушкой) и случай «в обеих источниках мусор → пустой результат, а не адрес».
Заодно харнесс починен: в седьмом сценарии заглушка была перекрыта ещё с четвёртого, и проверка
невалидного адреса молча проверяла не то.

Чего раздел не доказывает: живой ответ Enter на новом узле — что адрес оператора попал в `ignoreip`
без ручного ввода. Это и есть следующий тест: `fail2ban-client get sshd ignoreip` сразу после прогона.

Снимок с этого узла после полного прогона (только чтение, `--check` зелёный):

- `fail2ban-client get sshd ignoreip` и `... get awg-panel ignoreip` — одинаковые списки:
  `127.0.0.0/8`, `172.18.0.0/16`, `10.66.0.0/24`, `62.60.231.137`, `::1`, `188.116.156.214`. Адрес
  оператора внутри, jail'ы живые — самоотсечения нет;
- `/var/log/awg-panel-bootstrap.log` — 192 строки `[OK]`, строка 73: `OPERATOR_IPS по опросу:
  62.60.231.137 188.116.156.214`. Это и есть вина старого кода в одной строке: опрос вернул адрес узла,
  домашний адрес оператора добавили руками. Дублирование адреса узла (через опрос и через `PUBLIC_HOST`)
  безвредно — fail2ban показывает его в списке один раз;
- `bootstrap.sh --check` — «ИТОГ: все проверки пройдены», ожидаемые слушатели на месте: tcp/22,
  tcp/44090 (docker-proxy), tcp/443 (telemt), udp/42511 (awg), udp/43522 (hysteria);
- диск: 4.1G свободно из 9.8G (58 % занято), бэкапов: 0 архивов при retention 7 — то есть ни один
  архив ещё не создавался, и `backup.key` (`/etc/awg-panel/backup.key`) не вынесен вне узла. Это две
  открытые позиции приёмки, а не поломка: `awg-panel-backup.timer` сработает в 03:30.

## §26. Опрос адресов больше не привязывается к адресу подключения (10.11.2026)

Постановка оператора: «панель устанавливать могут, подключаясь с разных адресов; нельзя вообще
никакой привязки к адресу». Сегодняшний §25-фикс как раз привязку делал: `operator_peer()` брал
`SSH_CLIENT` (или `who -m`) и предлагал этот адрес в `ignoreip` по Enter. Отменён, потому что
предложенное по умолчанию становится нормой, а норма здесь опасна:

- адрес подключения — это не личность. Молча внесённый в `ignoreip`, он даёт вечный пропуск без банов
  всему, кому этот адрес достанется позже из динамического пула провайдера;
- узел не знает, с каких адресов в него войдут завтра: прогон с одного места не означает владение
  этим местом, а прогон с другого (рабочий ноут, телефон через сотовый, другой VPS) вообще не про то;
- пропускной список — не единственный и не лучший ответ на `maxretry = 2`; он должен быть
  осознанным вводом человека, а побочным эффектом автоопределения.

Итог: `operator_peer()` удалён, `ask_operator_ips()` спрашивает адреса по одному на строку и не
использует никаких источников адреса — ни `SSH_CLIENT`, ни `who -m`, ни внешние сервисы, ни
`PUBLIC_HOST`. Требование непустого списка и `abort` вне терминала остались как были: без белого
списка этап не стартует, и это по-прежнему защита от самоотсечения, а не удобство. `NEEDRESTART_MODE=a`
из §25 остаётся — к привязке отношения не имеет.

Что осталось привязанным к адресу и knowingly: `ignoreip` машинных сетей (`127.0.0.0/8`, `::1`,
docker-мост `172.18.0.0/16`, пул AWG `10.66.0.0/24`) и адрес узла, который добавляет `sed` рядом с
введёнными. Плюс lockout самой панели — см. следующий пункт, он считается по `source_ip`
(`app/main.py:292`) и по этой же претензии ждёт решения: с мобильной CGNAT-сети одного вошедшего
блокирует чужая опечатка,
а атакующему с переподключением не блокирует ничего.

Проверено локально: `bash -n`; харнесс `.probe/f23-ask-ips-local.sh` — семь сценариев OK, нулевой
проверяет, что в тексте опроса нет ни одного источника адреса; `.venv/Scripts/python.exe -m pytest -q`.

## §27. Публичное описание упрощено до одной страницы, плотное — в docs/ (10.11.2026)

Претензия оператора: «надо очень упростить описание в публичном репозитории». Развилки закрыты до
работы: трогать и `README.md`, и About на GitHub; плотное содержимое не выбрасывать, а перенести в
`docs/`; приватный README оставить как есть (рабочий справочник, расхождение текстов двух репо —
осознанное).

Что было: 433 строки публичного `README.md`, 14 разделов — фактически справочник по дизайну, который
читается раньше, чем становится понятно, как поставить узел.

Что стало (`aa87253` в публичном репо):

| файл | строк | что в нём |
| --- | --- | --- |
| `README.md` | 91 | что это, одна команда установки, две вещи, которые скрипт не решает за вас, `install.sh`-вариант, как устроено — тремя абзацами, карта `docs/`, секреты, лицензия |
| `docs/architecture.md` | 153 | слои, модель peer'ов, ссылки Hysteria2, клиенты MTProto, как считается «в сети» |
| `docs/config.md` | 45 | таблица `agent.conf`, `.env`, tmpfiles |
| `docs/interface.md` | 53 | разделы, маршруты, защита входа, `must_change`, подпись в шапке |
| `docs/fail2ban.md` | 77 | лестница, четыре jail'а, `DOCKER-USER` и `actioncheck`, версии iptables/nftables, `/authenticate` |
| `docs/backups.md` | 46 | timer, шифрование, восстановление, права на БД |
| `docs/development.md` | 23 | тесты и раздел «что здесь не проверено» |
| `docs/install.md` | 137 | + §3 «Только панель: `install.sh`» (порт-дефолты, `ADMIN_PASSWORD` из окружения, `ssh -L`), разделы перенумерованы 3→6 |

Факты при переносе не выдумывались. Формулировка «текст кочует дословно» сначала была написана на
глаз и не выдержала проверки: сравнение строк старого README с новыми файлами дало 91 «потерянную»
строку, и оказалось, что это переносы и сокращения, а не исчезнувшее содержимое. Поэтому сделана
сверка по содержимому (см. ниже абзац «Сверка переноса») — она и нашла один настоящий пропуск.
Отдельно проверено, что в новые файлы не попали приватные имена, адреса узлов и упоминания
MTProxyL/Zapret2.

Попутно исправлено то, что мешало описанию быть полезным: команда расшифровки бэкапа в
`docs/backups.md` содержала угловатый плейсхолдер `<_stamp>` в имени файла — тот же класс ошибки, из-за
которого плейсхолдер адреса уже однажды уехал в `ignoreip`. Теперь команда берёт самый свежий архив и
вставляется в терминал как есть, с `sudo` там, где без него не прочитать `backup.key`.

Guard-тест за переносом дописан: `test_operator_ips_is_an_address_not_a_placeholder` сканировал
`bootstrap.sh`, `README.md` и `docs/install.md`. После разбиения документации на темы проверка могла
просто перестать видеть файл с текстом про `OPERATOR_IPS`, поэтому теперь она проходит по
`bootstrap.sh`, `README.md` и **всем** `docs/*.md`.

Сверка переноса (одноразовые скрипты в `.probe/s27/`, в репозиторий не коммитятся) — двумя разными
срезами, потому что проверка «строка old ∈ строки new» для перенесённого текста бесполезна:

- по distinctive-токенам: все **59** чисел (порты, таймауты, `maxretry`, режимы файлов, версии) и
  все **335** идентификаторов и флагов (имена в обратных кавычках плюс `--флаги`) из старого README
  встречаются в новых `README.md` + `docs/*.md` — ноль пропусков;
- по покрытию слов в 213 склеенных предложениях (заголовки, таблицы и блоки кода исключены): после
  первой итерации одно предложение не нашлось вовсе — пропуск опроса при непустом `OPERATOR_IPS` из
  окружения. Поведение в `bootstrap.sh` на месте (опрос запускается только при пустом `OPERATOR_IPS`),
  пропало только предложение о нём. Возвращено в `docs/install.md`, коммит
  `8cf47b8`; после этого предложений с покрытием < 40 % — ноль, а оставшиеся 22 (0.56–0.83) — это
  прочитанные вручную переносы и сокращения, чьё содержимое в файлах есть.

Лицензия проверена отдельно: 93 слова, отличие от старой — только перенос строк и «разрешено» →
«можно».

About на GitHub была пуста — заполнена через `gh repo edit` (одно предложение, про три VPN и
однокомандную установку). Homepage не выставлен: публичной страницы проекта нет.

Проверено: pytest публичного артефакта целиком — 246 passed, 0 failed (283 с; после возврата
предложения в `docs/install.md` — повтор прогона, тоже 246 passed, 279 с); скан markdown на CJK —
совпадений ноль (в ходе правок два CJK-вброса в русские строки были пойманы и сняты, один
успел попасть в сообщение коммита и исправлен `--amend` до push; латинский обловок в тексте
сообщения пойман тем же сканом на втором коммите и исправлен тем же порядком); скан на привязку к
адресам и приватные имена — чисто.

Сознательно не сделано: сокращать приватный `README.md` (решение оператора) и менять что-либо в коде
установщика — описание не влияло на поведение ни в одном из пунктов. В `docs/install.md` тронуты только
новая секция про `install.sh`, перенумерация и одна возвращённая строка про опрос.

## §28. Отдельный раздел Hysteria2, traffic accounting и конфигурация (30.11.2026)

Развёрнуты четыре этапа управления Hysteria2 из приватного проекта. Это первый деплой этих изменений
на aeza; прежний конфиг Hysteria2 не менялся, служба прокси не перезапускалась.

### 28.1 Preflight и резервная копия

До записи проверено по SSH: Ubuntu 24.04.5 amd64; `awg-panel-agent` и `hysteria-server` active;
Hysteria2 `v2.13.0`; `/etc/hysteria/config.yaml` — `0600 root:root`, каталог `0700`; Traffic Stats API
слушает `127.0.0.1:9999`, secret задан; `HYSTERIA_STATS_URL=http://127.0.0.1:9999` и secret присутствуют
в `/etc/awg-panel/agent.conf`. `/online`, `/traffic`, `/dump/streams` до деплоя отвечали HTTP 200.

Нашёлся блокер записи: старый `awg-panel-agent.service` имел `ProtectSystem=strict`, но в
`ReadWritePaths` отсутствовал `/etc/hysteria`. Исправлен только allowlist записи:
`ReadWritePaths=/run/awg-panel /etc/amnezia/amneziawg /etc/hysteria`; глобальный `ProtectSystem=strict`
сохранён.

Резервная копия до деплоя: `/root/awg-panel-stage4-pre-20261130-060733/` — исходные файлы панели
без data, архив host-agent, `agent.conf`, systemd unit, `config.yaml`, `.env`, online SQLite backup.
Старый Docker image сохранён как `awg-panel:rollback-20261130-060733`. SHA-256 исходного архива,
доставленного в `/root/awg-panel-stage4.tar.gz`: `2d530a93ebee59fa0001af4c9870e39c40ed135841d1f1ba98937d1c1e281a44`.

### 28.2 Деплой

Доставлен архив в `/root/awg-panel-stage4-src`, `bash -n install.sh` прошёл. Выполнен штатный
`bash install.sh` без `--with-fail2ban` и без `--expose-firewall`: обновлены host-agent и systemd unit,
установлен `PyYAML 6.0.3` в контейнер, образ `awg-panel:local` пересобран, контейнер пересоздан.
Compose сообщил, что buildx отсутствует, но успешно использовал обычный Docker driver и завершил build.

### 28.3 Проверки после деплоя

- `awg-panel-agent` active, `NRestarts=0`; `ReadWritePaths` содержит `/etc/hysteria`, `ProtectSystem=strict`
  на месте; Unix socket `0660`.
- `awg-panel-panel-1` healthy; `GET /healthz` → `{"status":"ok"}`; `/hysteria` и
  `/hysteria/streams` существуют и без сессии перенаправляют на `/login` (303).
- SHA-256 пяти ключевых файлов на узле совпадает с рабочим деревом: `agent.py`, unit,
  `app/hy2_traffic.py`, `templates/hysteria.html`, `templates/hysteria_streams.html`.
- Через Unix socket host-agent: `hy2_stats` — configured, online 0, traffic entries 1, error отсутствует;
  `hy2_streams` — configured, streams 0, error отсутствует; `hy2_config` — configured, listen `:43522`;
  `settings` возвращает URL stats API и только boolean наличия секрета.
- SQLite migration создала `hy2_traffic_state` и `hy2_traffic_daily`; в `hy2_traffic_state` одна запись
  baseline, `hy2_traffic_daily` пока пустая. Это ожидаемо: первый снимок только фиксирует стартовые
  счётчики; суточная дельта появится при следующем росте `/traffic`.
- Hysteria2 PID остался `39273`, `ActiveEnterTimestamp` не изменился (`2026-11-10 13:44:42 UTC`):
  пользовательские QUIC-сессии деплоем не прерывались. После сборки свободно около 1.1 GiB на `/`
  (89% занято) — запас небольшой, но build завершился.
- За последние 10 минут в журнале host-agent и stdout контейнера не найдено `failed`, `error`,
  `traceback` или `critical`.

### 28.4 Границы приёмки

Не вызывались production `POST /kick` и `hy2_apply_config`: на момент проверки `/online` пуст, а
применение конфигурации перезапустило бы Hysteria2 и разорвало бы активные сессии при их появлении.
`/kick`, backup/restart/rollback и валидация конфигурации покрыты локальными тестами; живой POST и
фактическое применение нового конфига на узле остаются отдельной контролируемой проверкой.

Первоначально аутентифицированный браузерный просмотр оставался ручным шагом: unauthenticated redirect
и локальные тесты шаблонов не доказывали, что операторская сессия действительно открывает страницы.

### 28.5 Авторизованный просмотр и повторная read-only проверка (30.11.2026)

После деплоя оператор подтвердил, что обе страницы открываются в его браузере после входа:

- `http://62.60.231.137:44090/hysteria`;
- `http://62.60.231.137:44090/hysteria/streams`.

Это закрывает проверку доступности обеих страниц в авторизованной сессии. Отдельное подтверждение
каждого элемента интерфейса (QR, карточки, отправка форм и работа фильтра) не получено и не считается
проверенным только по факту открытия страниц.

Повторный read-only контроль узла: `awg-panel-agent` и `hysteria-server` active, `NRestarts=0`,
контейнер панели healthy, `/healthz` — HTTP 200; `ProtectSystem=strict` и allowlist записи
`/etc/hysteria` сохранены. Операции host-agent `hy2_stats`, `hy2_streams`, `hy2_config` вернули
`configured=true` без ошибок; онлайн-клиентов 0, QUIC streams 0. Свободно около 1.1 GiB (89% занято).
Секреты при проверке не выводились.

В локальном дереве добавлены регрессионные тесты: неверный CSRF для disable не меняет состояние
пользователя и не вызывает kick; неверный CSRF для config не вызывает `hy2_apply_config`; QR endpoint
возвращает PNG с `Cache-Control: no-store`. Полный pytest-прогон с исключением одного
Windows-specific интеграционного теста завершился успешно; `git diff --check` прошёл (осталось
предупреждение Git о нормализации CRLF в `templates/layout.html`).

На момент этой записи production write-операции и restart Hysteria2 ещё не проверялись. Последующие
результаты пользовательской проверки записаны в §28.6–§28.7.

### 28.6 Проверка жизненного цикла тестового пользователя (30.11.2026)

После §28.5 оператор самостоятельно выполнил через панель production-проверку временного Hysteria2
пользователя: создал пользователя, отключил его, просмотрел активность и удалил. По сообщению оператора,
все перечисленные операции отработали штатно. Это подтверждает пользовательский сценарий создания,
отключения, просмотра активности и удаления в текущем production-развёртывании.

Ограничения результата: имя тестовой учётной записи и точные значения счётчиков не фиксировались;
на момент §28.6 отдельно не были подтверждены enable, Android-клиент, реальный трафик и отдельный
эффект `hy2_kick`. Эти пункты позднее подтверждены оператором в §28.7. Rotate, применение конфигурации,
restart и rollback Hysteria2 остаются отдельными сценариями.

### 28.7 Дополнительная приёмка по сообщению оператора (30.11.2026)

Оператор дополнительно подтвердил успешную production-проверку следующих сценариев:

- включение ранее отключённого пользователя;
- завершение активной сессии пользователя через `hy2_kick`;
- подключение клиента Android;
- передача реального трафика и его отображение/учёт панелью.

Это пользовательское подтверждение результата, без сохранённого протокола теста и числовой сверки
счётчиков Traffic Stats API. Поэтому факт работоспособности сценариев принят, но точность accounting
по независимому источнику и пограничные случаи (перезапуск процесса, сброс счётчиков, смена суток)
остаются предметом автоматизированных тестов. Смена пароля пользователя (`rotate`) и production-
применение конфигурации Hysteria2 с проверкой restart/rollback пока не подтверждены.

### 28.8 Read-only preflight перед применением конфигурации (30.11.2026, 07:02 UTC)

Повторно снято состояние непосредственно перед оставшимся production-шагом; записей на узел не было:

- `awg-panel-agent` и `hysteria-server` — `active`; `NRestarts` агента — 0;
- PID Hysteria2 — `39273`, `ActiveEnterTimestamp` — `2026-11-10 13:44:42 UTC`;
- `/etc/hysteria/config.yaml` — `0600 root:root`; listen `:43522`, congestion `bbr`, resolver `system`;
  остальные не заданные в YAML параметры читаются панелью как значения по умолчанию;
- host-agent `hy2_stats` и `hy2_streams` — `configured=true`, ошибок нет; на момент замера online 0,
  QUIC streams 0, в traffic map 2 клиентские записи;
- свободно 1.1 GiB на `/` (89% занято).

Применение даже семантически тех же параметров вызовет `systemctl restart hysteria-server`; нулевое
число онлайн-клиентов — только моментальный снимок, а не гарантия отсутствия подключений во время
операции. До согласованного окна production apply не запускался. Предыдущая резервная копия до деплоя
и rollback Docker image из §28.1 сохранены.

### 28.9 Production apply, автоматический rollback и повторный успешный apply (30.11.2026)

Первый вызов `hy2_apply_config` создал backup и перезапустил Hysteria2, но немедленная проверка
Traffic Stats API получила `Connection refused`: systemd уже показывал `active`, а loopback listener
ещё не успел начать принимать соединения. Agent выполнил rollback и повторный restart. Сверка SHA-256
подтвердила, что `/etc/hysteria/config.yaml` побайтно совпал с backup
`config.yaml.20261130-070435-748804841.bak`. После rollback служба и API снова работали.

Это выявило startup race в post-restart health check. В `host-agent/agent.py` добавлены до 10 попыток
проверки `/online` с интервалом 500 ms (максимум около 5 секунд); добавлен тест на две временные
ошибки соединения перед успешным ответом. Файл проверен локальным `py_compile`, доставлен отдельно,
предыдущая версия сохранена в `/root/awg-panel-agent.py.pre-retry-20261130-0705`; агент перезапущен
без перезапуска Hysteria2. `NRestarts=0`, SHA-256 установленного `agent.py` совпадает с рабочим.

Повторный `hy2_apply_config` завершился успешно:

- backup: `/etc/hysteria/config.yaml.20261130-070602-167636488.bak`;
- Hysteria2 active, новый PID `1699135`, `ActiveEnterTimestamp=2026-11-30 07:06:02 UTC`;
- Stats API `/online` и `/dump/streams` доступны через host-agent, ошибок нет;
- `hy2_config` показывает BBR/standard, QUIC 30s/1024 streams, UDP разрешён, resolver system;
- `listen`, HTTP auth, TLS, Salamander obfs, masquerade и `trafficStats` побайтно по структуре YAML
  сохранены относительно исходной конфигурации;
- `/etc/hysteria/config.yaml` остался `0600 root:root`;
- контейнер панели healthy, `GET /healthz` → HTTP 200;
- на момент проверки online 0 и streams 0; traffic map после перезапуска пуст — ожидаемо для
  process-local счётчиков, новый baseline будет установлен следующим polling;
- свободно 1.1 GiB на `/` (89% занято).

Локальный полный pytest после исправления завершился с exit code 0; `git diff --check` прошёл.
Production apply/restart тем самым выполнен. Повторное подключение Android после этого последнего
перезапуска и production-проверка ротации пароля остаются отдельными ручными пунктами приёмки.

### 28.10 Восстановление рабочей конфигурации и повторная клиентская приёмка (30.11.2026, 08:12 UTC)

После успешного §28.9 оператор сообщил о `timeout` в Hiddify 4.1.1 как на новом, так и на ранее
работавшем профиле `china`. Диагностика показала, что UDP-пакеты доходили до узла, Fail2ban не блокировал
клиента, но в части попыток Hysteria2 не завершал установление сессии. Для возврата к последней
известной рабочей конфигурации активный YAML был восстановлен из pre-apply backup
`/etc/hysteria/config.yaml.20261130-070435-748804841.bak`; служба перезапущена. Восстановленный файл
имеет права `0600 root:root`. Текущий файл сохранён в отдельной копии перед заменой.

После восстановления оператор подтвердил:

- старый профиль `china` снова подключается и работает;
- новый пользователь также успешно подключается;
- сайты открываются через туннель;
- ранее подтверждённые create/enable/disable/delete, kick активной сессии и учёт трафика остаются
  подтверждёнными пользовательскими production-проверками.

Read-only контроль 08:11:57 UTC:

- `hysteria-server` и `awg-panel-agent` — active; `NRestarts` агента — 0;
- Hysteria PID `1700868`, запущен `2026-11-30 07:20:41 UTC`;
- `hy2_stats` и `hy2_streams` — `configured=true`, ошибок нет; online-клиент `tes`, одновременно
  присутствует traffic accounting для `china` и `tes`; два QUIC stream;
- panel `/healthz` — HTTP 200;
- `/etc/hysteria/config.yaml` — `0600 root:root`;
- свободно 1.1 GiB на `/` (90% занято).

Причина первоначального сбоя не установлена однозначно. Установлено только, что после возврата к
предыдущей конфигурации и перезапуска старый и новый профили вновь заработали. Поэтому восстановленный
YAML фиксируется как текущая known-good production baseline. Не применять повторно настройки из §28.9
и не менять QUIC/UDP/obfs/TLS без отдельного окна, backup и поэтапной проверки клиентом. Backup и
rollback image из предыдущих разделов не удалять. Смена пароля (`rotate`) остаётся непроверенным
пользовательским production-сценарием.

Локальная регрессионная проверка (30.11.2026): тест `test_rotate_replaces_the_password_of_the_same_name`
подтверждает замену пароля, отказ старого пароля и успешную авторизацию нового; тест
`test_expiry_blocks_auth_and_kicks_existing_hysteria_sessions` подтверждает отключение истёкшего
пользователя, отказ авторизации и вызов `hy2_kick`. Это проверка логики приложения на тестовой БД и
mock host-agent, а не ручная проверка этих двух операций на production.

## 29. Native Rust bootstrap (локальная подготовка 02.12.2026)

Новая production-ветка установки панели и host-agent переведена на Rust. `bootstrap.sh`
больше не вызывает Python/Docker `install.sh` и не устанавливает Docker как зависимость
панели. Сам `install.sh` оставлен в репозитории как legacy-путь и не используется новым
bootstrap. Установка рассчитана на чистый Ubuntu 24.04 amd64; текущий release baseline —
GLIBC 2.39. Ubuntu 22.04 в этом варианте не поддерживается.

VPS не компилирует Rust. На Linux/amd64 build-хосте из корня репозитория выполнить:

```bash
bash scripts/package-rust-production.sh
```

Скрипт сверяет фактический `rustc --version` с точным `channel` из `rust-toolchain.toml`
(это обязательно: системный Cargo без rustup может проигнорировать файл), собирает
`host-agent` и `panel-web`, проверяет ELF architecture и максимальный GLIBC symbol
requirement (не выше 2.39), создаёт `dist/awg-panel-rust-amd64.tar.gz` с
`SHA256SUMS` и отдельный `.sha256` sidecar. Затем создать единый исходный deployment
bundle с уже вложенным release archive:

```bash
bash scripts/package-deployment-source.sh
```

На Aeza передаются `dist/awg-panel-deployment-source.tar.gz` и его `.sha256` sidecar.
На чистом Ubuntu 24.04:

```bash
sudo mkdir -p /opt/awg-panel-src
cd /opt/awg-panel-src
sudo sha256sum -c /root/awg-panel-deployment-source.tar.gz.sha256
sudo tar --no-same-owner -xzf /root/awg-panel-deployment-source.tar.gz
sudo env AWG_PANEL_RELEASE_ARCHIVE=/opt/awg-panel-src/dist/awg-panel-rust-amd64.tar.gz ./bootstrap.sh
```

До обновлений `apt` bootstrap обязательно запрашивает постоянный внешний IP администратора,
затем предлагает добавить дополнительные временные/рабочие IP или CIDR.
Все адреса попадают в Fail2ban `ignoreip` для `sshd`, панели и Hysteria2; текущий `SSH_CLIENT` автоматически не добавляется.
Для неинтерактивного native bootstrap передавайте `OPERATOR_STATIC_IP` и при необходимости `OPERATOR_EXTRA_IPS` (список через пробел или запятую) через `sudo env`.


На каждом запуске этапа `panel`, включая повторный, bootstrap требует архив, проверяет sidecar,
точный список файлов и checksum каждого бинарника, затем обновляет оба файла в `target/release`
из проверенного архива и устанавливает Rust panel/agent в `/usr/local/bin`. Существующие файлы
`target/release` не позволяют пропустить проверку. При вызове production installer передаётся
`INTERFACE=$AWG_IF`, поэтому проверки и peer-apply unit используют выбранный интерфейс AWG.
Порядок этапов сохранён:
`base → awg → panel → hysteria → telemt → mtproxyl → fail2ban`. Hysteria2 и Telemt
проверяются своими этапами после старта панели: Hysteria2 использует её callback
`/authenticate`. Native Fail2ban блокирует panel/Hysteria трафик в INPUT, без DOCKER-USER.

Production paths: `/etc/awg-panel`, `/var/lib/awg-panel`, `/var/log/awg-panel`,
`/var/backups/awg-panel`, socket `/run/awg-panel/agent.sock`. Panel работает от
`awg-panel`; привилегированный agent — root с группой `awg-panel`. Первоначальный пароль
передаётся установщику через файл 0600, удаляется из `panel.env` после успешного старта,
а путь к файлу остаётся в выводе bootstrap. Ранее существующие agent/panel/backup units
другой реализации и старая БД `/opt/awg-panel/data/panel.sqlite3` не заменяются молча.

После всех этапов полный bootstrap запускает `awg-panel-backup.service` и требует
проверенный зашифрованный архив с правами 0600. Backup включает SQLite online snapshot,
AWG interface и peer drop-ins, `agent.conf`, `panel.env`, Hysteria2 config/certificate/key,
Telemt config, а также конфигурацию MTProxyL/Zapret2, если она присутствует. Ключ
`/etc/awg-panel/backup.key` в архив не включается: его необходимо отдельно скопировать
в безопасное внешнее хранилище. Восстановление выполняется с остановленными panel,
agent и затрагиваемыми engine units; после восстановления нужно проверить файлы и
перезапустить соответствующие службы.

**Статус готовности:** локальные тесты installer/bootstrap и systemd units проходят,
но это ещё не доказательство чистой установки и полного восстановления на Aeza. До
переустановки VPS остаётся обязательным disposable rehearsal на Ubuntu 24.04: установка
из release archive, создание backup, перенос архива и ключа, restore на чистом узле,
проверка AWG/Hysteria2/Telemt/MTProxyL/Fail2ban и ручное подключение клиентов. До этого
гейта переустанавливать production Aeza нельзя.
