# Zero-Surface VLESS Self-Reality Appliance & Multi-Exit Cascade Bridge

Автономный кластер **VLESS (XTLS-RPRX-Vision + Reality)** с локальным **Nginx Self-Reality / Zero-Loop Gateway**, многовыходным каскадным мостом **Москва (`mos`) $\rightarrow$ Зарубежные выходы (`exit-ai` + `exit-media-*`)**, консолью управления `vpn-admin` и пассивным мониторингом **Zero-Emission** с Telegram-алертами против детектирования ТСПУ.

**Ключевая документация проекта:**
- Правила безопасности и технические инварианты: [AGENTS.md](./AGENTS.md)
- Требования к клиентским профилям `sing-box` (6 ОС): [SINGBOX_CLIENT_REQUIREMENTS.md](./SINGBOX_CLIENT_REQUIREMENTS.md)
- Пользовательская инструкция по установке клиентов: [docs/CLIENT_SETUP_GUIDE.md](./docs/CLIENT_SETUP_GUIDE.md)
- Архив RCA и исследований DPI: [docs/archive/](./docs/archive/) ([HANDOVER_CONTEXT_2026-11-16.md](./docs/archive/HANDOVER_CONTEXT_2026-11-16.md), [RISK_TRACKING_AND_MITIGATION.md](./docs/archive/RISK_TRACKING_AND_MITIGATION.md))

---

## Архитектура безопасности (Anti-TSPU & AI Isolation)

1. **Zero-Surface (нулевая веб-поверхность)**:
   - Полностью отсутствуют веб-панель управления, FastAPI, SQLite, `/api/*`, `/sub/*`, `/dashboard/*`.
   - Всё управление выполняется исключительно по SSH (`22222/tcp`, только ключи, пользователь `stealth`) через `./script.sh` или локальную консоль `vpn-admin`.
2. **Zero-Loop защита от активного зондирования на мосту в РФ (`--bridge`)**:
   - На московском сервере `dest` в Xray Reality направлен строго на локальный loopback `127.0.0.1:8443` (`marzneshin-nginx` с нейтральным `CN=localhost` и закрытием `444`), а **не** на внешний сайт.
   - Любое активное зондирование `<IP_МОСКВЫ>:443` со стороны ТСПУ замыкается внутри `127.0.0.1` и **не порождает ни одного исходящего пакета** с сетевого интерфейса российского сервера.
3. **Fail-Closed многовыходная маршрутизация и защита AI-аккаунтов**:
   - На московском мосту `routing.domainStrategy = "AsIs"`, выход `direct` (`freedom`) полностью отсутствует — утечка клиентского трафика или DNS в РФ физически невозможна.
   - Каждый пользователь статически привязан к одному `upstream` (`UUID -> exit`, без балансировки и IP-флаппинга): плечо `mos -> Exit` работает через `VLESS + XHTTP + Reality + xmux` (с ограниченным `hMaxReusableSecs`) либо `Vision` (`uTLS=firefox`, `tcpMptcp: false`).
   - Изолированный выход **`ai-isolated`** (`exit-ai`) отделён от **`media`**-выходов (`exit-media-*`) и не допускает размещения профилей `media-selective` / `media-router`.
   - На зарубежных Exit-узлах работает серверный `blackhole` для российских назначений (`domain:ru`, `domain:su`, `domain:xn--p1ai`, `geoip:ru` $\rightarrow$ `block`) без WARP, Tor и WireGuard.
4. **Zero-Emission установка и самодиагностика**:
   - В режиме `--bridge` установщик и `./script.sh self-test` **не отправляют ни одного пакета во внешнюю сеть** (ни `curl`, ни `dig`, ни пробных подключений к Exit-узлам). Свой публичный IPv4 мост определяет локально из таблицы маршрутизации ядра (`ip -4 route get 1.1.1.1`).
   - Обновление Docker-образов на `mos` выполняется сборкой на зарубежном Exit-узле и передачей через `docker save | gzip | ssh mos 'gunzip | sudo docker load'`.

---

## Пошаговая инструкция развёртывания с нуля (Ubuntu 26)

### Этап 1. Настройка DNS (выполняется первым делом)

Домен нужен **обязательно для выходного сервера за рубежом (`<IP_ФРАНКФУРТА>`)**, а для долгоживущего моста в РФ рекомендуется выделить отдельный независимый домен (`--bridge-sni <ДОМЕН_МОСТА> --bridge-acme`, см. [docs/archive/RISK_TRACKING_AND_MITIGATION.md](./docs/archive/RISK_TRACKING_AND_MITIGATION.md)).

1. Откройте панель управления DNS вашего домена (например, `example.com`).
2. Создайте (или обновите) **прямую `A`-запись**:
   - **Имя (Host)**: выделенный поддомен (например, `edge.example.com`)
   - **Тип**: `A`
   - **Значение (IPv4)**: `<IP_ФРАНКФУРТА>`
   - **TTL**: `300` (5 минут) или `Auto`
   - **Проксирование CDN (Cloudflare Orange Cloud)**: **ОБЯЗАТЕЛЬНО ВЫКЛЮЧЕНО (`DNS Only` / серое облако)**
3. **Записи `AAAA` (IPv6)**: если для этого имени есть `AAAA`-запись — **удалите её**, чтобы выпуск сертификата и маршрутизация шли строго по IPv4.
4. Проверьте со своего рабочего компьютера, что DNS обновился:
   ```bash
   dig +short A edge.example.com
   # Должно вернуть строго: <IP_ФРАНКФУРТА>
   ```

---

### Этап 2. Доставка кода и SSH-ключа на серверы (без `git clone` на сервере в РФ)

Чтобы не генерировать обращения к репозиториям с российского сервера под ТСПУ, код передаётся **напрямую с вашего рабочего компьютера по SSH** (`scp`).

Выполните на своём рабочем компьютере:

```bash
# 1. Упаковываем чистый архив проекта (без .git, .venv и кэшей)
cd /path/to/marzneshin
tar --exclude='.git' --exclude='.venv' --exclude='__pycache__' --exclude='.pytest_cache' \
    -czf /tmp/appliance.tar.gz .

# 2. ОБЯЗАТЕЛЬНО: убедитесь, что ваш публичный SSH-ключ установлен на оба сервера ДО запуска script.sh
# (script.sh перенесёт ключ пользователю stealth и отключит вход под root и по паролю)
ssh-copy-id -i ~/.ssh/id_ed25519.pub root@<IP_ФРАНКФУРТА>
ssh-copy-id -i ~/.ssh/id_ed25519.pub root@<IP_МОСКВЫ>

# 3. Копируем архив во Франкфурт и в Москву
scp /tmp/appliance.tar.gz root@<IP_ФРАНКФУРТА>:/root/appliance.tar.gz
scp /tmp/appliance.tar.gz root@<IP_МОСКВЫ>:/root/appliance.tar.gz
```
*(Если вход по SSH настроен под обычным пользователем с `sudo`, копируйте в `/tmp/appliance.tar.gz`).*

---

### Этап 3. Настройка Выходного узла за рубежом (`<IP_ФРАНКФУРТА>`)

Выходной узел настраивается **первым**, так как он генерирует ключи Reality, которые понадобятся для привязки московского моста.

1. **Подключитесь по SSH к выходному серверу** и перейдите в `root`:
   ```bash
   ssh root@<IP_ФРАНКФУРТА>
   # (если вошли под обычным пользователем: sudo -i)
   ```
2. **Распакуйте код в `/opt/marzneshin`**:
   ```bash
   mkdir -p /opt/marzneshin
   tar -xzf /root/appliance.tar.gz -C /opt/marzneshin
   rm -f /root/appliance.tar.gz
   cd /opt/marzneshin
   chmod +x script.sh scripts/self_test.sh
   ```
3. **Проверьте синхронизацию времени (NTP)** (Reality требует точности системных часов в пределах $\le 30$ с):
   ```bash
   timedatectl set-ntp true
   timedatectl status
   ```
4. **Запустите установщик от `root`**:
   ```bash
   ./script.sh --domain edge.example.com --decoy corporate
   ```
   **Что автоматически сделает `script.sh`:**
   - Проверит репутацию доменной зоны (`.com`), свободные порты `80`/`443` и прямое совпадение `A`-записи `edge.example.com` с `<IP_ФРАНКФУРТА>`.
   - Проверит чистоту IP для Google Antigravity (`GL != RU`), OpenAI (`loc != RU`, `warp=off`) и Anthropic API.
   - Установит Docker и Docker Compose (если они ещё не установлены).
   - Настроит ядро (`BBR`, защиту от SYN-штормов, отключит IPv6, пропишет `TCPMSS = 1360` в `iptables` и `/etc/ufw/before.rules`).
   - Сгенерирует ключи в `/var/lib/marzneshin/state.json`, поднимет контейнеры `marzneshin-xray` и `marzneshin-nginx`, выпустит TLS 1.3 сертификат Let's Encrypt для `edge.example.com` и применит его в Nginx.
5. **Скопируйте готовую команду для настройки московского моста**:
   В самом низу вывода в терминале появится строка:
   ```text
   Moscow Cascade Bridge Setup Command (Run on clean Ubuntu 26 RU server):
     sudo ./script.sh --bridge \
       --upstream-ip <IP_ФРАНКФУРТА> \
       --upstream-domain edge.example.com \
       --upstream-uuid <UUID> \
       --upstream-pbk <PUBKEY> \
       --upstream-sid <SHORT_ID> \
       --upstream-transport xhttp \
       --upstream-xhttp-path <64_HEX_PATH> \
       --bridge-sni <DEDICATED_BRIDGE_DOMAIN> --bridge-acme
   ```
   Скопируйте её целиком.

---

### Этап 4. Настройка Каскадного Моста в Москве (`REG.RU`)

1. **Подключитесь по SSH к московскому серверу** и перейдите в `root`:
   ```bash
   ssh root@<IP_МОСКВЫ>
   # (если вошли под обычным пользователем: sudo -i)
   ```
2. **Распакуйте код в `/opt/marzneshin`**:
   ```bash
   mkdir -p /opt/marzneshin
   tar -xzf /root/appliance.tar.gz -C /opt/marzneshin
   rm -f /root/appliance.tar.gz
   cd /opt/marzneshin
   chmod +x script.sh scripts/self_test.sh
   timedatectl set-ntp true
   ```
3. **Запустите скопированную на Этапе 3 команду `--bridge`**:
   ```bash
   ./script.sh --bridge \
     --upstream-ip <IP_ФРАНКФУРТА> \
     --upstream-domain <ДОМЕН_ФРАНКФУРТА> \
     --upstream-uuid <UUID_ИЗ_ФРАНКФУРТА> \
     --upstream-pbk <PUBKEY_ИЗ_ФРАНКФУРТА> \
     --upstream-sid <SHORT_ID_ИЗ_ФРАНКФУРТА> \
     --bridge-sni <ДОМЕН_ФРАНКФУРТА> \
     --bridge-ip <ПУБЛИЧНЫЙ_IP_МОСКВЫ>
   ```
   > [!IMPORTANT]
   > На облачных серверах за NAT (например, REG.RU, где сетевой интерфейс имеет внутренний серый IP вида `192.168.x.x`) **обязательно указывайте `--bridge-ip <ПУБЛИЧНЫЙ_IP_МОСКВЫ>`**, иначе `script.sh` специально остановит установку и попросит передать публичный IP явно.

   **Что автоматически сделает `script.sh` в режиме `--bridge`:**
   - **Zero-Emission**: не выполнит ни одного исходящего HTTP/DNS/TLS-запроса.
   - Сгенерирует **отдельную собственную пару ключей Reality и UUID** для плеча `Ваш клиент -> Москва`.
   - Настроит `marzneshin-xray` в режиме каскадного моста (`dest: "127.0.0.1:8443"`, `outbounds: ["proxy", "block"]`, по умолчанию через `XHTTP + Reality + xmux` при передаче `--upstream-xhttp-path` либо `Vision`, без `direct`), а `marzneshin-nginx` — только на `127.0.0.1:8443` (порт `80` не слушается).
   - Перенесёт SSH на порт **`22222/tcp`**, создаст пользователя **`stealth`** с `sudo` и вашими SSH-ключами, отключит `root`, пароли и `ssh.socket`, а затем закроет порт `22/tcp`.
   - Откроет в `UFW` **только `22222/tcp` (SSH) и `443/tcp` (VLESS Reality)**.
   - Выведет в терминал QR-код и ссылку `vless://...@<IP_МОСКВЫ>:443?...` и сохранит клиентские конфиги в `/root/vpn-credentials/`.

4. **Подключайтесь к серверу далее под `stealth` на порт `22222` и выгружайте профили через `vpn-admin`**:
   После добавления алиаса в `~/.ssh/config` предпочтительно забирать клиентские бандлы через интерактивную консоль `vpn-admin` (пункт `[8] Sync all -> local` — потоковая выгрузка по SSH в `~/vpn-distrib/` с правами `0700/0600` и автогенерацией `README.md`, без временных копий в `/tmp`).

   Генерируемые профили (подробная матрица в [SINGBOX_CLIENT_REQUIREMENTS.md](./SINGBOX_CLIENT_REQUIREMENTS.md)):
   - **`ai-owner` (6 ОС):** `android-singbox*.json`, `ios-singbox*.json`, `throne-windows11*.json`, `macos-singbox*.json`, `linux-singbox*.json`, `openwrt-outbound.json`, `openwrt-singbox.json`, `xray-client.json`, `links.txt`, `bundle-manifest.json`.
   - **`ai-user` (AI/Dev):** `linux-ai-user.json`, `macos-ai-user.json`, `bundle-manifest.json` (без `links.txt`).
   - **`media-selective` (mobile-only):** `android-media-selective.json`, `ios-media-selective.json`, `bundle-manifest.json` (без `links.txt`).
   - **`media-router` (OpenWrt на `media`-выходе):** `openwrt-outbound.json`, `openwrt-singbox.json`, `bundle-manifest.json` (без `links.txt`).

---

## Что происходит с доступом к серверам (SSH и UFW)

После успешной установки оба сервера автоматически переводятся в максимально защищённый SSH-режим:

1. **Пользователь и права (`stealth`)**:
   - Создаётся администратор `stealth` в группе `sudo` с беспарольным `sudo` (`/etc/sudoers.d/90-stealth`), куда переносятся публичные ключи из `/root/.ssh/authorized_keys`.
   - Вход по SSH для `root` (`PermitRootLogin no`) и аутентификация по паролю (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`) отключаются.
   - Разрешён вход только пользователю `stealth` (`AllowUsers stealth`).
2. **Порты SSH и защита Ubuntu 24/26 (`ssh.socket`)**:
   - Юнит `ssh.socket` (который в Ubuntu 24/26 по умолчанию биндится на IPv6 и конфликтует с `disable_ipv6`) отключается, SSH переводится на `ssh.service` строго по IPv4 (`AddressFamily inet`) на порту **`22222/tcp`**.
   - Старый порт **`22/tcp`** удаляется из правил UFW только после подтверждения `ss -4 -tln`, что порт `22222` реально слушается.
3. **Открытые внешние порты**:
   - **Москва (`--bridge`)**: только `22222/tcp` (`LIMIT`) и `443/tcp` (`ALLOW`). Порт `80/tcp` полностью закрыт (и UFW, и внутри Nginx).
   - **Франкфурт (`--domain`)**: `22222/tcp` (`LIMIT`), `80/tcp` (`ALLOW`, для ACME Let's Encrypt) и `443/tcp` (`ALLOW`).
   - Все служебные порты (`127.0.0.1:8443` Nginx fallback, `127.0.0.1:10085` Xray API, `127.0.0.1:10086` XHTTP) привязаны строго к `127.0.0.1`.

---

## Команды повседневного управления (по SSH в `/opt/marzneshin`)

| Команда | Описание |
| :--- | :--- |
| `sudo ./script.sh status` | Показать текущую ссылку `vless://`, QR-код, топологию и пути к профилям в `/root/vpn-credentials/` (без перезаписи конфигов и без перезапуска сервисов). |
| `sudo ./script.sh self-test` | **100% пассивная Zero-Emission самодиагностика**: проверяет локальные конфиги Xray/Nginx, отсутствие лишних открытых портов в `/proc/net/tcp*` и отсутствие запрещённых процессов (`wg`, `warp`, `tor`) **без отправки пакетов в сеть**. |
| `sudo ./script.sh self-test --active-probe` | Активная проверка TLS 1.3 и репутации IP для Google/OpenAI/Anthropic *(выполняется только на выходном узле за рубежом; на мосту автоматически игнорируется)*. |
| `sudo ./script.sh upstream <add\|list\|remove\|migrate> ...` | Управление зарубежными Exit-узлами на мосту `mos` (`ai-isolated` / `media`), просмотр привязок и массовая миграция пользователей между выходами. |
| `sudo ./script.sh user <add\|list\|show\|assign\|disable\|enable\|refresh\|rotate\|remove> ...` | Полный жизненный цикл аккаунтов/роутеров на мосту (`--profile`, `--kind`, `--export-folder`, обратимый карантин `disable/enable`, перегенерация бандла `refresh`, ротация UUID `rotate` с пре-флайт проверкой `xray run -test` и откатом). |
| `sudo ./script.sh stats [--reset]` | Локальный опрос loopback `StatsService` (`127.0.0.1:10085`, таймаут `3s`, `0` логов на диск) на `mos` с опциональным сбросом in-memory счётчиков трафика. |
| `sudo ./script.sh rotate` | Сгенерировать новый `UUID`, ключи Reality и `shortId` для узла, обновить файлы в `/root/vpn-credentials/` и перезапустить `marzneshin-xray`. |
| `sudo ./script.sh decoy <preset\|url>` | Сменить сайт-прикрытие на выходном узле (`corporate`, `blog`, `coming_soon` или `https://...`). |
| `sudo ./script.sh xhttp <on\|off>` | Включить или выключить резервный транспорт `VLESS + XHTTP + TLS` через Nginx на выходном узле. |
| `sudo ./script.sh bridge-transport <vision\|xhttp> [--upstream <name>] [--path <64-hex>] ...` | Переключить магистраль московского моста между `XHTTP + Reality + xmux` и `Vision` (и при необходимости обновить IP/ключи Exit-узла). |

---

## Совместимость Xray / sing-box и регламент безопасных обновлений

### Почему закреплена версия `Xray v26.6.27` в `Dockerfile` и `uTLS=firefox` по умолчанию
Начиная с `Xray-core v26.9.8+`, протокол `REALITY` на сервере стал принудительно требовать постквантовый гибридный обмен ключами `X25519MLKEM768` в `ClientHello` перед `X25519` (а `v26.7.11+` ужесточил проверку `minClientVer`). Актуальные клиенты на ядре `sing-box` (включая `Throne`, `NekoBox`, `sing-box 1.13.x / 1.14.x` — issue `SagerNet/sing-box#4520`) ещё не формируют этот `KeyShare` по стандарту Xray `v26.9.8+`, поэтому более новые сборки `Xray` отбрасывают их `ClientHello` на fallback.

Дополнительно для обхода фильтрации ТСПУ на российских мобильных и домашних провайдерах (где сигнатура `uTLS=chrome` блокируется/обрывается на входе, тогда как `firefox` проходит с включённым `Hev TUN`) профили клиентов и плечо моста по умолчанию используют `uTLS=firefox`.

### Защита от уязвимости MPTCP (`CVE-2026-98432`)
В более свежем `Xray v26.10.31` был отключён приём MPTCP-сокетов по умолчанию (в Go 1.24+ MPTCP включён по умолчанию, а уязвимость затрагивает MPTCP-листенеры ядра Linux). На `Xray v26.6.27` та же защита обеспечивается на уровне **как ядра ОС, так и Xray**:
1. В `/etc/sysctl.d/99-vpn-hardening.conf` принудительно задано `net.mptcp.enabled = 0`.
2. В `DEFAULT_VLESS_SOCKOPT` (`app/xray/config_builder.py`) явно прописано `"tcpMptcp": false`.
3. Регулярно устанавливайте системные обновления ядра Ubuntu (`apt update && apt upgrade`) на обоих серверах.

### Как безопасно проверять совместимость перед обновлением версий
Перед сменой `XRAY_VERSION` в [Dockerfile](./Dockerfile) или зависимостей в [requirements.txt](./requirements.txt) прогоните полный локальный набор автотестов на **`127.0.0.1`** (он не отправляет пакеты к рабочим серверам):

```bash
.venv/bin/python -m pytest tests/ -v
```

Ключевые зафиксированные проверки (всего 73 автотеста):
- [test_cascade_e2e.py](./tests/test_cascade_e2e.py) — пересобирает образ из `Dockerfile` и в изолированной локальной цепочке (`sing-box -> Bridge -> Exit + Nginx`) проверяет реальный Reality-хендшейк (`hs.c.isHandshakeComplete.Load(): true`), многовыходную маршрутизацию и серверный RU-blackhole.
- [test_client_profiles.py](./tests/test_client_profiles.py) — проверяет инварианты всех клиентских JSON (Android, iOS, Windows 11 Throne, macOS, Linux, OpenWrt; `ai-owner`, `ai-user`, `media-selective`, `media-router`), правила `podkop`, блокировку телеметрии/IPv6/QUIC/STUN/`HTTPS`-DNS и отсутствие устаревших полей (`stack`, `store_rdrc`).
- [test_xray_config.py](./tests/test_xray_config.py), [test_bridge_state.py](./tests/test_bridge_state.py), [test_cli_cluster.py](./tests/test_cli_cluster.py) — проверяют инварианты моста (`AsIs`, `Zero-Loop`, `tcpMptcp: false`, отсутствие `freedom`), изоляцию `ai-isolated` vs `media`, `user refresh`/`rotate` и атомарные откаты.
- [test_passive_cluster_watchdog.py](./tests/test_passive_cluster_watchdog.py), [test_alert_telegram.py](./tests/test_alert_telegram.py), [test_vpn_admin.py](./tests/test_vpn_admin.py) — проверяют пассивный мониторинг, триггеры алертов, ограниченный `alerts.log`, stdlib Telegram-хук (скрытие токена, `0` ретраев, запрет на `mos`) и консоль `vpn_admin.py`.


---

## Утилиты рабочей станции (`vpn-admin`, `cluster-watch`, `alert-telegram`)

Все утилиты рабочей станции написаны на **чистом Python stdlib** (без сторонних `pip`-зависимостей), делят один локальный gitignored конфиг `.env` (`chmod 600`, шаблон — [`tools/.env.example`](./tools/.env.example)) и полностью соблюдают **Zero-Emission** на `mos`.

### Интерактивная консоль управления (`tools/vpn_admin.py` / `vpn-admin`)

Унифицирует управление аккаунтами и роутерами (`add`, `disable`, `enable`, `assign`, `refresh`, `rotate`, `remove`), потоковый экспорт бандлов по SSH в `~/vpn-distrib/` (`owner/`, `fam/<user>/`, `routers/<user>/`, `ai-users/<user>/`, права `0700/0600`, автогенерация `README.md`), миграцию `upstream` и пассивную диагностику:

- `[1] Add user/device` — мастер добавления с фильтрацией профилей по роли `upstream` (`ai-isolated` / `media`) и автоматической выгрузкой в `~/vpn-distrib/`.
- `[2] Disable` / `[3] Enable` — обратимый карантин (для защищённых аккаунтов из `MARZNESHIN_PROTECT_USERS` + `owner` требуется ввести имя целиком).
- `[4] Assign upstream` / `[5] Refresh bundle` / `[6] Remove` / `[7] Show details` / `[8] Sync all -> local` / `[9] Rotate UUID` / `[10] Upstreams / Migrate`.
- `[11] Diagnostics`:
  1. `Passive cluster watch (read-only, no reset)` — ручной просмотр без сброса (не ломает окна таймера).
  2. `Passive cluster watch (--reset-stats)` — ручной опрос со сбросом in-memory счётчиков `StatsService` на `mos`.
  3. `Remote passive self-test` — пассивная проверка `sudo ./script.sh self-test` на выбранном узле.
  4. `View recent alerts (alerts.log)` — просмотр последних записей из `~/.cache/marzneshin-watch/alerts.log`.
  5. `Test Telegram alert hook (--test)` — разовая проверка доставки уведомления в Telegram.

```bash
# После автономной установки (см. ниже) — глобально из любой директории:
vpn-admin
vpn-admin --dry-run

# Либо напрямую из репозитория разработки:
python3 tools/vpn_admin.py
```

### Пассивный мониторинг кластера (`tools/cluster_watch.py` / `cluster-watch`)

Безопасная проверка связки `Клиент -> Мост (mos) -> Выходы (exit-*)` без пингов, прозвонов и дисковых логов на серверах:

- **Zero-Emission на `mos`:** все SSH-опросы инициируются строго с рабочей станции; на серверах пишется **0 байт на диск** (снимок предыдущих значений хранится локально в `~/.cache/marzneshin-watch/snapshot.json`).
- **In-memory статистика (только на мосту):** loopback-only `StatsService` (`127.0.0.1:10085`, `statsUserUplink`/`statsUserDownlink` в RAM, `< 100 КБ` на 20 пользователей, `log.access/error/loglevel = "none"`). На зарубежных выходах `StatsService` запрещён.
- **Анти-шторм:** `flock`-блокировка (`watch.lock`), `ConnectTimeout=8s`, таймаут команды `15s`, gRPC `3s`, **0 циклов ретраев** (при недоступности — сразу `[UNREACHABLE]`).
- **Триггеры тревоги и коды возврата (silent-on-OK):**
  - Код `0` — все узлы `[OK]`, `StatsService` доступен, трафик всех пользователей ниже `MARZNESHIN_USER_WARN_GB` (тишина: в `alerts.log` и Telegram ничего не уходит).
  - Код `1` — узел `WARN` или неожиданный `RESTARTED`, трафик любого пользователя `>= MARZNESHIN_USER_WARN_GB` (по умолчанию `15.0 GB`) либо сбой `StatsService`.
  - Код `2` — узел `CRIT` или `UNREACHABLE`.
- **Сохранность данных до сброса:** при любой тревоге очищенный от IPv4/UUID отчёт **сначала** атомарно записывается в ограниченный `~/.cache/marzneshin-watch/alerts.log` (хранит последние 20 инцидентов, `chmod 600`), и только затем вызывается `MARZNESHIN_ALERT_CMD` ([`tools/alert_telegram.py`](./tools/alert_telegram.py): таймаут `10s`, `0` ретраев, обрезка `4096` символов, токен вырезается из любых ошибок, аппаратный запрет запуска на `mos`).

```bash
# Разовая read-only проверка (рекомендуется для ручного контроля при активном таймере)
cluster-watch
# или из репо: python3 tools/cluster_watch.py

# Разовая проверка со сбросом счётчиков трафика в RAM
cluster-watch --reset-stats

# Проверка доставки Telegram-уведомлений
alert-telegram --test

# Показать готовый шаблон systemd --user таймера (ничего не устанавливает)
cluster-watch --print-systemd-example
```

### Автономная глобальная установка на рабочей станции (вне папки разработки)

Чтобы рабочие утилиты и `systemd --user` таймер жили независимо от git-репозитория `~/Development/marzneshin` (не ломались при переключении веток или удалении папки разработки), устанавливайте их в `~/.local/lib/marzneshin/tools/` с глобальными командами в `~/.local/bin/` (без `sudo`):

1. **Первичная автономная установка:**
   ```bash
   mkdir -p ~/.local/lib/marzneshin/tools ~/.local/bin
   chmod 700 ~/.local/lib/marzneshin ~/.local/lib/marzneshin/tools
   touch ~/.local/lib/marzneshin/tools/__init__.py && chmod 600 ~/.local/lib/marzneshin/tools/__init__.py

   cp ~/Development/marzneshin/tools/{cluster_watch,alert_telegram,vpn_admin}.py ~/.local/lib/marzneshin/tools/
   chmod 700 ~/.local/lib/marzneshin/tools/*.py

   cp ~/Development/marzneshin/tools/.env.example ~/.local/lib/marzneshin/tools/.env
   chmod 600 ~/.local/lib/marzneshin/tools/.env

   ln -sf ~/.local/lib/marzneshin/tools/vpn_admin.py ~/.local/bin/vpn-admin
   ln -sf ~/.local/lib/marzneshin/tools/cluster_watch.py ~/.local/bin/cluster-watch
   ln -sf ~/.local/lib/marzneshin/tools/alert_telegram.py ~/.local/bin/alert-telegram
   ```
2. **Заполните `~/.local/lib/marzneshin/tools/.env` (`chmod 600`, вне Git):**
   ```bash
   MARZNESHIN_WATCH_NODES="mos:bridge server-de:exit"
   MARZNESHIN_PROTECT_USERS="owner"
   MARZNESHIN_EXPORT_DIR=~/vpn-distrib
   MARZNESHIN_USER_WARN_GB=15.0
   MARZNESHIN_ALERT_CMD="/home/<ваш_пользователь>/.local/bin/alert-telegram"
   MARZNESHIN_TG_BOT_TOKEN="<токен_бота>"
   MARZNESHIN_TG_CHAT_ID="<chat_id>"
   # Опционально, если на хосте глобальный прокси отключён и Telegram идёт через локальный HTTP-прокси VPN:
   # MARZNESHIN_TG_PROXY="http://proxy.example:8080"
   ```
   Проверьте доставку: `alert-telegram --test`.
3. **Настройте и включите `systemd --user` таймер (`~/.config/systemd/user/`):**
   - `marzneshin-watch.service`: `Wants=network-online.target`, `After=network-online.target`, `Type=oneshot`, `ExecStart=/usr/bin/python3 /home/<ваш_пользователь>/.local/bin/cluster-watch --reset-stats`, `SuccessExitStatus=0 1 2`.
   - `marzneshin-watch.timer`: `OnBootSec=15m`, `OnUnitActiveSec=3h30m`, `RandomizedDelaySec=15m`, `Persistent=true`, `WantedBy=timers.target`.
   ```bash
   systemctl --user daemon-reload
   systemctl --user start marzneshin-watch.service
   journalctl --user -u marzneshin-watch.service -n 30 --no-pager
   systemctl --user enable --now marzneshin-watch.timer
   systemctl --user list-timers marzneshin-watch.timer
   # Проверить, чтобы таймер работал и без активной SSH/GUI-сессии (должно быть Linger=yes):
   loginctl show-user "$USER" -p Linger
   ```
   > **Примечание по SSH в `systemd --user`:** `cluster-watch` подключается неинтерактивно (`BatchMode=yes`). Если SSH-ключ защищён парольной фразой, в user-сессии systemd должен быть доступен `ssh-agent` (`SSH_AUTH_SOCK`).
4. **Обновление установленных скриптов после правок в репозитории (без перезаписи `.env`):**
   ```bash
   cp ~/Development/marzneshin/tools/{cluster_watch,alert_telegram,vpn_admin}.py ~/.local/lib/marzneshin/tools/ && chmod 700 ~/.local/lib/marzneshin/tools/*.py
   ```
5. **Откат расписания (при необходимости):**
   ```bash
   systemctl --user disable --now marzneshin-watch.timer
   rm -f ~/.config/systemd/user/marzneshin-watch.{service,timer}
   systemctl --user daemon-reload
   ```

### Команды на мосту (`mos`)

```bash
# Локальный опрос in-memory счётчиков (timeout 3s, 0 логов на диск)
cd /opt/marzneshin && sudo ./script.sh stats --reset

# Обратимый карантин пользователя (с бэкапом config.json.bak и проверкой xray run -test до перезапуска)
cd /opt/marzneshin && sudo ./script.sh user disable <name>
cd /opt/marzneshin && sudo ./script.sh user enable <name>
```
