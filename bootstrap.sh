#!/usr/bin/env bash
# bootstrap.sh — установка всего стека узла с нуля: AmneziaWG, панель, Hysteria2,
# telemt (MTProto), MTProxyL Reanimator + Zapret2, fail2ban. По этапам, с проверкой
# фактического состояния после каждого.
#
#   Для чистого VPS используйте online entrypoint из GitHub:
#   curl -fsSL https://raw.githubusercontent.com/dimmaust/panel_awg_hysteria2/main/install-online.sh | sudo bash
#   Он скачивает опубликованный checksum-verified bundle из GitHub Releases.
#   Веб-панель всегда доступна напрямую по http://PUBLIC_IP:PANEL_PORT/login; SSH tunnel не используется.
#
#   sudo ./bootstrap.sh --check                 только чтение: отчёт по узлу, конфиги не меняются
#   sudo ./bootstrap.sh --stage telemt          один этап (и его проверка)
#   sudo ./bootstrap.sh --skip mtproxyl         пропустить этап
#   sudo ./bootstrap.sh --force-config          пересоздать узловые конфиги (старые — в .bak)
#
#   Full installs ask for a permanent operator IP (OPERATOR_STATIC_IP) before changing the host.
#   Optional temporary/work IPs are entered separately or supplied as OPERATOR_EXTRA_IPS.
#   Unattended installs must pass OPERATOR_STATIC_IP explicitly; SSH_CLIENT is never trusted implicitly.
#
#   В конце полного прогона печатается блок доступа: адрес панели, логин, пароль (только если он
#   создан этим прогоном), предупреждение обязательной смены и путь, где пароль можно перечитать.
#
# Почему этапами, а не «одной командой и молитвой»: узел ставится на живой IP, и падение
# на третьем шаге не должно означать половину настроенного конфига. Каждый этап идемпотентен
# и заканчивается проверкой состояния, а не кодом возврата apt.
#
# Чего скрипт не делает никогда: не перезагружает узел, не включает ufw, не трогает
# PasswordAuthentication/PermitRootLogin, не удаляет чужие конфиги и не пишет секреты в лог
# (пароль администратора печатается только в терминал прогона).
# Если для DKMS нужна перезагрузка — остановится и скажет, что продолжить после.
set -Eeuo pipefail

SRC_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly HOST_DIR=/etc/awg-panel
readonly AGENT_CONF=$HOST_DIR/agent.conf
readonly SECRETS_DIR=/root/awg-panel-secrets
readonly LOG_FILE=/var/log/awg-panel-bootstrap.log

# ---------------------------------------------------------------- параметры узла
PANEL_PORT=${PANEL_PORT:-44090}
# Public browser access is a hard requirement: never bind the panel to loopback.
readonly PANEL_BIND=0.0.0.0
ADMIN_LOGIN=${ADMIN_LOGIN:-dimma}
AWG_IF=${AWG_IF:-awg0}
AWG_PORT=${AWG_PORT:-42511}
AWG_NET=${AWG_NET:-10.66.0.0/24}
AWG_GW=${AWG_GW:-10.66.0.1}
HY2_PORT=${HY2_PORT:-43522}
HY2_STATS_PORT=${HY2_STATS_PORT:-9999}
TELEMT_PORT=${TELEMT_PORT:-443}
TELEMT_API=${TELEMT_API:-127.0.0.1:9091}
TLS_DOMAIN=${TLS_DOMAIN:-www.bing.com}
OPERATOR_STATIC_IP=${OPERATOR_STATIC_IP:-}
OPERATOR_EXTRA_IPS=${OPERATOR_EXTRA_IPS:-${OPERATOR_IPS:-}}
OPERATOR_IPS=
UPLINK=${UPLINK:-}
PUBLIC_HOST=${PUBLIC_HOST:-}
FORCE_CONFIG=${FORCE_CONFIG:-0}
AWG_PANEL_RELEASE_ARCHIVE=${AWG_PANEL_RELEASE_ARCHIVE:-}
# 1 — пароль администратора создан этим прогоном, поэтому его можно показать наружу. Если пароль
# уже был, печатать его содержимое смысла нет: после смены оно перестало быть паролем.
ADMIN_PASSWORD_FRESH=0

# ---------------------------------------------------------------- пиннинг чужого кода
# Версии и хеши сняты с рабочего узла (aeza, 06–08.11.2026). Менять — только осознанно:
# под этими сборками стоит вся интеграция (см. §13.3 и §14.1 docs/deploy-aeza.md).
readonly TELEMT_VERSION=3.5.16
readonly TELEMT_SHA256=e6f46b2f3becf29bfd555cec8a059e429f7c082c1af402499b3a7940cf8ebd34
readonly HYSTERIA_VERSION=v2.13.0
readonly HYSTERIA_SHA256=907ba8c9693edb104b20582681fb7dc15639d5b64a9cbb616a7b539190a86691
readonly MTPROXYL_VERSION=1.7.19
readonly MTPROXYL_INSTALLER_SHA256=0aff3ee572b2b66c38278630bf395d6361fe9257e9d469938d431f4e90c48c0b
readonly MTPROXYL_ARCHIVE_SHA256=86ec9b8715df0b5ef3492e7a4a4b95c1e43d66940a563339723692cd110e5ac9
readonly AMNEZIA_PPA_FINGERPRINT=75C9DD72C799870E310542E24166F2C257290828

readonly STAGES=(base awg panel hysteria telemt mtproxyl fail2ban)

# ---------------------------------------------------------------- служебное
# umask — состояние процесса, а не запись на узел: он нужен и для tee-лога, который создаётся
# до prepare_paths, если останов случился на проверке root.
umask 077

prepare_paths() {
  # Вызывается после проверки root: --help не должен создавать каталог и лог.
  mkdir -p "$SECRETS_DIR"; chmod 700 "$SECRETS_DIR"
  touch "$LOG_FILE"; chmod 600 "$LOG_FILE"
}

log()  { printf '%s %s\n' "$(date -Is)" "$*" | tee -a "$LOG_FILE"; }
note() { printf '\n== %s ==\n' "$*" | tee -a "$LOG_FILE"; }
pass() { printf '  [OK]   %s\n' "$*" | tee -a "$LOG_FILE"; }
warn() { printf '  [ВНИМ] %s\n' "$*" | tee -a "$LOG_FILE"; }
bail() { printf '  [FAIL] %s\n' "$*" | tee -a "$LOG_FILE"; return 1; }
abort() { log "ОСТАНОВ: $*"; exit 1; }
# secret — печать без tee, только в терминал этого запуска: пароль администратора нужен оператору
# сразу, а в $LOG_FILE его быть не должно (лог 0600, но он переживает перезагрузку в /var/log).
secret() { printf '  >>> %s\n' "$*"; }

CHECK_ONLY=0
CHECK_FAILS=0
ck() { # ck <что проверяем> <проверка...> — в боевом прогоне непройденная проверка останавливает этап
  local what=$1; shift
  if [[ $CHECK_ONLY == 1 ]]; then
    if "$@" >/dev/null 2>&1; then pass "$what"; else CHECK_FAILS=$((CHECK_FAILS + 1)); bail "$what"; fi
  else
    if "$@" >/dev/null 2>&1; then pass "$what"; else abort "проверка не пройдена: $what"; fi
  fi
}
ck_warn() { local what=$1; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else warn "$what"; fi; }

require_root() { [[ $EUID -eq 0 ]] || abort "нужен root: sudo ./bootstrap.sh ..."; }

require_platform() {
  . /etc/os-release
  [[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] ||
    abort "нужен Ubuntu 24.04 (GLIBC 2.39 baseline), здесь ${ID:-?} ${VERSION_ID:-?}"
  [[ $(dpkg --print-architecture) == amd64 ]] || abort "нужен amd64"
}

prepare_system_updates() {
  note "проверка обновлений хостовой ОС"
  export DEBIAN_FRONTEND=noninteractive
  export NEEDRESTART_MODE=a

  apt-get update -y
  local simulation update_count remove_count answer
  simulation=$(apt-get -s full-upgrade) || abort "не удалось проверить доступные обновления apt"
  update_count=$(printf '%s\n' "$simulation" | awk '/^Inst / { count++ } END { print count+0 }')
  remove_count=$(printf '%s\n' "$simulation" | awk '/^Remv / { count++ } END { print count+0 }')

  if (( update_count == 0 && remove_count == 0 )); then
    pass "установленные пакеты актуальны"
    return 0
  fi

  printf '  К обновлению: %s пакетов; к удалению: %s пакетов\n' "$update_count" "$remove_count"
  printf '%s\n' "$simulation" | awk '/^Inst / { print "    обновить: " $2 } /^Remv / { print "    удалить:  " $2 }'
  # The online entrypoint may itself be started through `curl | sudo bash`.
  # Read from the controlling terminal explicitly so the pipeline stdin can
  # never suppress the confirmation prompt or consume an unrelated input.
  if [[ -t 0 ]]; then
    read -r -p "  Установить обновления сейчас? [Y/n]: " answer
  elif { exec 3<>/dev/tty; } 2>/dev/null; then
    printf '  Установить обновления сейчас? [Y/n]: ' >&3
    IFS= read -r answer <&3 || answer=""
    exec 3>&-
  else
    answer=""
    log "/dev/tty unavailable; defaulting to install updates"
  fi

  case "${answer,,}" in
    n|no)
      warn "обновления ОС пропущены по выбору оператора"
      return 0
      ;;
    ""|y|yes)
      apt-get -y full-upgrade
      pass "обновления хостовой ОС установлены"
      ;;
    *)
      abort "неоднозначный ответ '$answer'; повторите запуск и ответьте Y или n"
      ;;
  esac
}

detect_uplink() {
  [[ -n $UPLINK ]] || UPLINK=$(ip route show default | awk '/default/{print $5; exit}')
  [[ -n $UPLINK ]] || abort "не нашёл интерфейс по умолчанию — задайте UPLINK=eth0 и т.п."
  [[ -n $PUBLIC_HOST ]] || PUBLIC_HOST=$(ip -4 -o addr show dev "$UPLINK" | awk '{split($4,a,"/"); print a[1]; exit}')
  [[ -n $PUBLIC_HOST ]] || abort "на $UPLINK нет IPv4 — задайте PUBLIC_HOST=..."
}

# The permanent operator address is explicit input. Never infer it from SSH_CLIENT or the
# current egress address: those identify a connection, not the administrator stable address.
validate_operator_ip() {
  python3 - "$1" <<'PYVALIDATE'
import ipaddress
import sys
try:
    network = ipaddress.ip_network(sys.argv[1], strict=False)
    if network.prefixlen == 0 or network.network_address.is_unspecified or network.network_address.is_multicast:
        raise ValueError("non-routable operator network")
except ValueError:
    raise SystemExit(1)
PYVALIDATE
}

collect_operator_ips() {
  local entry can_prompt=0
  local -a extra_entries=()
  if [[ -z $OPERATOR_STATIC_IP || -z $OPERATOR_EXTRA_IPS ]]; then
    if [[ -t 0 ]]; then
      exec 3<&0
      can_prompt=1
    elif { exec 3<>/dev/tty; } 2>/dev/null; then
      can_prompt=1
    elif [[ -z $OPERATOR_STATIC_IP ]]; then
      abort "OPERATOR_STATIC_IP is required without a terminal; pass the permanent operator IP explicitly"
    fi
  fi
  if [[ -z $OPERATOR_STATIC_IP ]]; then
    (( can_prompt == 1 )) || abort "permanent operator IP is required before installation"
    # FD 3 may be a read-only duplicate of stdin when bootstrap is started with
    # `bash bootstrap.sh </dev/tty`; keep prompts on stdout and use FD 3 only
    # for input so the interactive path works in that invocation mode too.
    printf '  Постоянный внешний IP администратора (IPv4/IPv6 или CIDR): '
    IFS= read -r OPERATOR_STATIC_IP <&3 || OPERATOR_STATIC_IP=""
  fi
  [[ -n $OPERATOR_STATIC_IP ]] || abort "permanent operator IP is required before installation"
  validate_operator_ip "$OPERATOR_STATIC_IP" || abort "invalid OPERATOR_STATIC_IP: '$OPERATOR_STATIC_IP'"
  if [[ -z $OPERATOR_EXTRA_IPS && $can_prompt == 1 ]]; then
    printf '  Дополнительные временные/рабочие IP/CIDR (через пробел или запятую; Enter — пропустить): '
    IFS= read -r OPERATOR_EXTRA_IPS <&3 || OPERATOR_EXTRA_IPS=""
  fi
  OPERATOR_EXTRA_IPS=${OPERATOR_EXTRA_IPS//,/ }
  read -r -a extra_entries <<< "$OPERATOR_EXTRA_IPS"
  OPERATOR_IPS=$OPERATOR_STATIC_IP
  for entry in "${extra_entries[@]}"; do
    validate_operator_ip "$entry" || abort "invalid additional operator IP/CIDR: '$entry'"
    [[ " $OPERATOR_IPS " == *" $entry "* ]] || OPERATOR_IPS+=" $entry"
  done
  log "permanent operator IP validated; additional IPs: ${OPERATOR_EXTRA_IPS:-none}"
  if (( can_prompt == 1 )); then exec 3>&- 3<&-; fi
}

# Authorization values are read from agent.conf and passed to curl through process substitution.
# The token is kept out of argv and command output.
token_url_code() { # <ключ agent.conf> <url>
  local token
  token=$(sed -n "s/^$1=//p" "$AGENT_CONF" | tail -n1)
  [[ -n $token ]] || return 1
  curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
    --config <(printf 'header = "Authorization: %s"\nurl = "%s"\n' "$token" "$2")
}
is_http() { local key=$1 url=$2 want=$3; [[ "$(token_url_code "$key" "$url")" == "$want" ]]; }
unit_active() { [[ "$(systemctl is-active "$1")" == active ]]; }
unit_enabled() { [[ "$(systemctl is-enabled "$1" 2>/dev/null)" == enabled ]]; }
fail2ban_port_matches() {
  # Fail2ban 1.x does not implement `fail2ban-client get <jail> port`.
  # Inspect the daemon's parsed effective configuration instead of asking
  # for an unsupported runtime getter.
  local jail=$1 expected=$2
  # `-d` prints one Python-list command per line. The configured port is
  # nested in the jail's multi-set action command, not a top-level `set`.
  fail2ban-client -d 2>/dev/null | python3 -c '
import ast, sys
jail, expected = sys.argv[1:]
needle = repr(["port", expected])
for line in sys.stdin:
    try:
        command = ast.literal_eval(line)
    except (SyntaxError, ValueError):
        continue
    if (isinstance(command, list) and len(command) > 3
            and command[:3] == ["multi-set", jail, "action"]
            and needle in repr(command)):
        raise SystemExit(0)
raise SystemExit(1)
' "$jail" "$expected"
}
listens_tcp() { ss -lnt | grep -qE ":$1\b"; }
listens_udp() { ss -lun | grep -qE ":$1\b"; }
# waits <tcp|udp> <порт>: юнит становится active раньше, чем процесс поднимает listener, —
# `systemctl restart telemt; sleep 2` и одна проверка порта ловили «не слушает» на живом движке
# (09.11: tcp/443 появился уже после abort). Поэтому порт ждут, а не замеряют один раз.
waits() {
  local attempt
  for attempt in $(seq 1 20); do
    case $1 in
      tcp) listens_tcp "$2" && return 0 ;;
      udp) listens_udp "$2" && return 0 ;;
    esac
    sleep 1
  done
  return 1
}
# waits_addr <адрес:порт> — ждёт listener с конкретной привязкой (loopback — не «0.0.0.0»).
waits_addr() {
  local attempt
  for attempt in $(seq 1 20); do
    ss -lnt | grep -q "$1" && return 0
    sleep 1
  done
  return 1
}
conf_set() { # conf_set KEY VALUE — правка agent.conf без печати значения
  grep -q "^$1=" "$AGENT_CONF" 2>/dev/null || echo "$1=" >> "$AGENT_CONF"
  sed -i -E "s|^$1=.*|$1=$2|" "$AGENT_CONF"
}
conf_keys() { grep -oE '^[A-Z0-9_]+=' "$AGENT_CONF" | tr -d '=' | sort | tr '\n' ' '; }
restart_agent() { systemctl restart awg-panel-agent.service; sleep 1; unit_active awg-panel-agent; }
backup_once() { [[ -s $1 ]] && { cp -a "$1" "$1.bak-$(date +%Y%m%d-%H%M%S)"; warn "было — сохранил копию $1.bak-*"; } || true; }

# Дополнить существующий AWG 3.1 конфиг, сохранив ключи и нормализовав несовместимые S-префиксы.
ensure_awg31_options() {
  local cfg=$1 key value missing=0 normalize_s=0 s1 s2 s3 s4
  grep -qE '^HeaderProtectionKey[[:space:]]*=[[:space:]]*[A-Za-z0-9+/]{43}=$' "$cfg" ||
    abort "$cfg не содержит корректный HeaderProtectionKey; автоматическая миграция без смены профилей невозможна"
  for key in S1 S2 S3 S4; do
    value=$(sed -n "s/^${key}[[:space:]]*=[[:space:]]*//p" "$cfg" | tail -n1)
    [[ $value =~ ^[0-9]+$ ]] && (( value >= 12 )) ||
      abort "$cfg: $key должен быть числом не меньше 12 при включённом HeaderProtectionKey"
    printf -v "s${key#S}" '%s' "$value"
  done
  # RandomTrailers can make a packet match the wrong S1/S2/S3 classifier when
  # the prefixes differ. Amnezia recommends equal S1-S4 in this mode.
  # Keep the shared HPK and peer keys; normalize only the framing values.
  if [[ $s1 != "$s2" || $s1 != "$s3" || $s1 != "$s4" ]] ||
     (( s1 > 64 || s2 > 64 || s3 > 64 || s4 > 32 )); then
    normalize_s=1
  fi
  for key in ContentPaddingAddition RekeyAfterTime RekeyTimeout RejectAfterTime KeepaliveTimeout MaxHandshakeAttempts RandomTrailers DisableCookies; do
    grep -qE "^${key}[[:space:]]*=" "$cfg" || missing=1
  done
  for key in ContentPaddingAddition RekeyAfterTime RekeyTimeout RejectAfterTime KeepaliveTimeout MaxHandshakeAttempts; do
    grep -qE "^${key}[[:space:]]*=[[:space:]]*(0|0-0)$" "$cfg" && missing=1
  done
  grep -qEi '^RandomTrailers[[:space:]]*=[[:space:]]*(off|false|0)$' "$cfg" && missing=1
  grep -qEi '^DisableCookies[[:space:]]*=[[:space:]]*(off|false|0)$' "$cfg" && missing=1
  if (( normalize_s == 1 )); then missing=1; fi
  (( missing == 1 )) || return 0

  backup_once "$cfg"
  cp -a "$cfg" "$cfg.tmp"
  grep -qE '^ContentPaddingAddition[[:space:]]*=' "$cfg.tmp" || printf '\nContentPaddingAddition = 8-44\n' >> "$cfg.tmp"
  grep -qE '^RekeyAfterTime[[:space:]]*=' "$cfg.tmp" || printf 'RekeyAfterTime = 102-121\n' >> "$cfg.tmp"
  grep -qE '^RekeyTimeout[[:space:]]*=' "$cfg.tmp" || printf 'RekeyTimeout = 4-7\n' >> "$cfg.tmp"
  grep -qE '^RejectAfterTime[[:space:]]*=' "$cfg.tmp" || printf 'RejectAfterTime = 150-172\n' >> "$cfg.tmp"
  grep -qE '^KeepaliveTimeout[[:space:]]*=' "$cfg.tmp" || printf 'KeepaliveTimeout = 8-16\n' >> "$cfg.tmp"
  grep -qE '^MaxHandshakeAttempts[[:space:]]*=' "$cfg.tmp" || printf 'MaxHandshakeAttempts = 15-22\n' >> "$cfg.tmp"
  grep -qE '^RandomTrailers[[:space:]]*=' "$cfg.tmp" || printf 'RandomTrailers = on\n' >> "$cfg.tmp"
  grep -qE '^DisableCookies[[:space:]]*=' "$cfg.tmp" || printf 'DisableCookies = on\n' >> "$cfg.tmp"
  if (( normalize_s == 1 )); then
    for key in S1 S2 S3 S4; do
      sed -i -E "s/^${key}[[:space:]]*=.*/${key} = 16/" "$cfg.tmp"
    done
  fi
  sed -i -E \
    -e 's/^ContentPaddingAddition[[:space:]]*=[[:space:]]*(0|0-0)$/ContentPaddingAddition = 8-44/' \
    -e 's/^RekeyAfterTime[[:space:]]*=[[:space:]]*(0|0-0)$/RekeyAfterTime = 102-121/' \
    -e 's/^RekeyTimeout[[:space:]]*=[[:space:]]*(0|0-0)$/RekeyTimeout = 4-7/' \
    -e 's/^RejectAfterTime[[:space:]]*=[[:space:]]*(0|0-0)$/RejectAfterTime = 150-172/' \
    -e 's/^KeepaliveTimeout[[:space:]]*=[[:space:]]*(0|0-0)$/KeepaliveTimeout = 8-16/' \
    -e 's/^MaxHandshakeAttempts[[:space:]]*=[[:space:]]*(0|0-0)$/MaxHandshakeAttempts = 15-22/' \
    -e 's/^RandomTrailers[[:space:]]*=[[:space:]]*(off|false|0)$/RandomTrailers = on/I' \
    -e 's/^DisableCookies[[:space:]]*=[[:space:]]*(off|false|0)$/DisableCookies = on/I' "$cfg.tmp"
  mv "$cfg.tmp" "$cfg"
  chmod 600 "$cfg"
  log "параметры AWG 3.1 приведены к совместимой конфигурации в $cfg; PrivateKey и HeaderProtectionKey сохранены; при необходимости S1..S4 выровнены в 16"
  return 1 # конфиг изменён: работающий интерфейс нужно перезапустить
}

# ---------------------------------------------------------------- этап base
stage_base() {
  note "этап base: пакеты, заголовки ядра под DKMS, форвардинг и буферы"
  export DEBIAN_FRONTEND=noninteractive
  # DEBIAN_FRONTEND не властен над needrestart: у него свой интерфейс, он пишет в терминал и ждёт
  # ответа, когда весь вывод apt уже спрятан в /dev/null — прогон выглядит зависшим на этапе base.
  # Режим a запрещает ему спрашивать и перезапускает службы самому.
  export NEEDRESTART_MODE=a
  apt-get install -y linux-headers-generic dkms build-essential binutils openssl ca-certificates \
    curl iptables iproute2 fail2ban uidmap make jq gnupg git tar libsqlite3-0 >/dev/null
  apt-get install -y "linux-headers-$(uname -r)" >/dev/null 2>&1 || \
    warn "заголовков точно под $(uname -r) нет: после обновления ядра нужен reboot (по согласию) и повтор --stage awg"
  printf 'net.ipv4.ip_forward=1\nnet.ipv6.conf.all.forwarding=1\n' > /etc/sysctl.d/99-awg-forward.conf
  printf 'net.core.rmem_max=16777216\nnet.core.wmem_max=16777216\n' > /etc/sysctl.d/99-hysteria.conf
  sysctl --system >/dev/null 2>&1 || true
  log "база готова, ядро $(uname -r); Docker для native-панели не устанавливается"
}
verify_base() {
  ck "заголовки ядра под $(uname -r) на месте" test -e "/lib/modules/$(uname -r)/build/include"
  ck "ip_forward = 1"                 test "$(sysctl -n net.ipv4.ip_forward)" = 1
  ck "iptables на месте"              test -x "$(command -v iptables)"
  ck "fail2ban установлен"            test -x "$(command -v fail2ban-client)"
  ck "jq доступен для проверки профиля" test -x "$(command -v jq)"
  ck "systemd доступен"                 systemctl --version
}

# ---------------------------------------------------------------- этап awg
amnezia_ppa() {
  local codename list=/etc/apt/sources.list.d/amnezia-ppa.list keyring=/etc/apt/keyrings/amnezia-ppa.gpg
  codename=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release)
  [[ -f $list && -f $keyring ]] && { log "PPA Amnezia уже подключён"; return; }
  # Отпечаток берём из Launchpad API и сверяем с записанным: поставить репозиторий под
  # чужим ключом — значит собрать модуль ядра из ниоткуда.
  local fp
  fp=$(curl -s --max-time 25 "https://launchpad.net/api/1.0/~amnezia/+archive/ubuntu/ppa" |
       jq -r '.signing_key_fingerprint // ""' | tr 'a-z' 'A-Z')
  [[ ${fp^^} == "$AMNEZIA_PPA_FINGERPRINT" ]] ||
    abort "отпечаток ключа PPA = ${fp:-пусто}, ждали $AMNEZIA_PPA_FINGERPRINT — дальше не идём"
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL --max-time 30 "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x${fp}" |
    gpg --dearmor -o "$keyring"
  chmod 0644 "$keyring"
  printf 'deb [arch=amd64 signed-by=%s] https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu %s main\n' \
    "$keyring" "$codename" > "$list"
  apt-get update -y >/dev/null
}

stage_awg() {
  note "этап awg: модуль AmneziaWG и интерфейс $AWG_IF на udp/$AWG_PORT"
  if ! modprobe amneziawg 2>/dev/null; then
    amnezia_ppa
    apt-get install -y amneziawg-dkms amneziawg-tools >/dev/null
    depmod -a; modprobe amneziawg 2>/dev/null || true
  fi
  if [[ ! -d /sys/module/amneziawg ]]; then
    dkms status | sed 's/^/    /'
    abort "модуль amneziawg не грузится под $(uname -r). Обычно это значит, что ядро обновилось: перезагрузитесь (только по согласию оператора) и продолжите --stage awg"
  fi
  printf 'amneziawg\n' > /etc/modules-load.d/amneziawg.conf

  local cfg=/etc/amnezia/amneziawg/${AWG_IF}.conf tpl="$SRC_DIR/host-agent/amneziawg/awg0.conf.example" config_changed=0
  install -d -m 700 /etc/amnezia/amneziawg
  if [[ -s $cfg && $FORCE_CONFIG != 1 ]]; then
    log "$cfg уже есть — не трогаю (пересоздание: --force-config)"
    if ! ensure_awg31_options "$cfg"; then config_changed=1; fi
  else
    [[ -f $tpl ]] || abort "нет шаблона $tpl"
    backup_once "$cfg"
    local priv hpk s
    priv=$(awg genkey)
    hpk=$(openssl rand -base64 32)
    # HeaderProtection требует S1..S4 >= 12. При RandomTrailers официальная рекомендация —
    # одинаковые S1..S4: иначе размеры могут быть неверно классифицированы на приёме.
    # 12..20 оставляет запас до MTU 1280 и сохраняет условия старого генератора.
    s=$(( (RANDOM % 9) + 12 ))
    install -m 600 "$tpl" "$cfg.tmp"
    sed -i -e "s|^PrivateKey = __GENERATED__|PrivateKey = ${priv}|" \
           -e "s|^HeaderProtectionKey = __GENERATED__|HeaderProtectionKey = ${hpk}|" \
           -e "s|^Address = .*|Address = ${AWG_GW}/24|" \
           -e "s|^ListenPort = .*|ListenPort = ${AWG_PORT}|" \
           -e "s|10\.66\.0\.0/24|${AWG_NET}|g" \
           -e "s|-o __UPLINK__|-o ${UPLINK}|g" \
           -e "s|^S1 = .*|S1 = ${s}|" -e "s|^S2 = .*|S2 = ${s}|" \
           -e "s|^S3 = .*|S3 = ${s}|" -e "s|^S4 = .*|S4 = ${s}|" "$cfg.tmp"
    mv "$cfg.tmp" "$cfg"; chmod 600 "$cfg"; unset priv hpk
    log "создан $cfg (секреты не печатаются): $(grep -oE '^[A-Za-z0-9]+' "$cfg" | tr '\n' ' ')"
  fi

  # Порядок (§11.3.2): сначала конфиг, потом юнит. Руками интерфейс не поднимать (§11.3.3):
  # awg-quick up при живом awg0 даёт exit 1 и вешает юнит в failed. При --force-config нужен
  # restart — новый HeaderProtectionKey к уже поднятому интерфейсу сам не применяется.
  systemctl reset-failed "awg-quick@${AWG_IF}.service" 2>/dev/null || true
  if [[ $FORCE_CONFIG == 1 || $config_changed == 1 ]]; then
    systemctl restart "awg-quick@${AWG_IF}.service"
    # Перезапуск awg-quick очищает peer'ов из рантайма. На уже установленной панели
    # повторно применяем drop-in'ы; при первом bootstrap юнита ещё нет.
    if [[ -f /etc/systemd/system/awg-panel-peers.service ]]; then
      systemctl restart awg-panel-peers.service
    fi
  elif ! systemctl is-active --quiet "awg-quick@${AWG_IF}.service"; then
    systemctl start "awg-quick@${AWG_IF}.service"
  fi
  systemctl enable "awg-quick@${AWG_IF}.service" >/dev/null 2>&1
}
verify_awg() {
  ck "модуль amneziawg загружен"      test -d /sys/module/amneziawg
  ck "интерфейс $AWG_IF поднят"       ip link show "$AWG_IF"
  ck "адрес $AWG_GW на $AWG_IF"       bash -c "ip -4 -o addr show $AWG_IF | grep -q '$AWG_GW/'"
  ck "слушает udp/$AWG_PORT"          listens_udp "$AWG_PORT"
  ck "AWG 3.1 HeaderProtection включён" bash -c "awg show $AWG_IF header-protection-key | grep -q ."
  ck "AWG 3.1 ContentPadding включён"   bash -c "awg show $AWG_IF content-padding-addition | grep -qv '^0-0$'"
  ck "AWG 3.1 RandomTrailers включён"   bash -c "awg show $AWG_IF random-trailers | grep -qx on"
  ck "AWG 3.1 DisableCookies включён"   bash -c "awg show $AWG_IF disable-cookies | grep -qx on"
  ck "MASQUERADE для $AWG_NET"        bash -c "iptables -t nat -S POSTROUTING | grep -qF '$AWG_NET'"
  ck "ListenPort в рантайме = $AWG_PORT" bash -c "test \$(awg show $AWG_IF listen-port) = $AWG_PORT"
  ck "юнит включён"                    unit_enabled "awg-quick@${AWG_IF}.service"
  ck "конфиг 0600"                     test "$(stat -c %a /etc/amnezia/amneziawg/${AWG_IF}.conf)" = 600
}

# ---------------------------------------------------------------- этап panel
stage_panel() {
  note "этап panel: нативная Rust-панель, host-agent, systemd и backup timer"
  local pwfile=$SECRETS_DIR/admin-password.txt
  # Re-runs accept only the listener owned by our own systemd panel service.
  # Any unrelated process on the requested port remains a hard failure.
  if ss -ltnH "sport = :$PANEL_PORT" | grep -q .; then
    local panel_pid
    panel_pid=$(systemctl show -p MainPID --value awg-panel.service 2>/dev/null || true)
    [[ "$panel_pid" =~ ^[1-9][0-9]*$ ]] || abort "Panel TCP port $PANEL_PORT is occupied but awg-panel.service has no active MainPID"
    ss -ltnpH "sport = :$PANEL_PORT" | grep -Fq "pid=$panel_pid," ||
      abort "Panel TCP port $PANEL_PORT belongs to a process other than awg-panel.service (PID $panel_pid)"
    log "Panel TCP port $PANEL_PORT is already owned by awg-panel.service (PID $panel_pid); rerun allowed"
  fi
  secret "логин администратора: ${ADMIN_LOGIN}"
  if [[ ! -s $pwfile ]]; then
    openssl rand -base64 18 > "$pwfile"; chmod 600 "$pwfile"
    ADMIN_PASSWORD_FRESH=1
    log "пароль администратора сгенерирован в $pwfile (0600)"
    # наружу — в этом прогоне и без tee: файл в $SECRETS_DIR остаётся единственным хранилищем
    secret "пароль администратора: $(cat "$pwfile")"
    secret "при первом входе в http://${PUBLIC_HOST}:${PANEL_PORT}/login панель потребует его заменить"
  else
    # Повторный прогон после прерванного этапа: пароль уже создан, наружу его не тащим, но и молчать
    # с вопросами «где пароль» нельзя — поэтому хотя бы путь.
    log "пароль администратора уже создан ранее — читать из $pwfile (0600), в вывод его не печатаю"
  fi
  # The source bundle does not contain Cargo's target/ directory. Release
  # binaries are built on the operator's Linux/amd64 build host and transferred
  # as a checksum-verified archive; the VPS does not need a Rust toolchain.
  local release_dir="$SRC_DIR/target/release" release_tmp archive_entries
  [[ -n "$AWG_PANEL_RELEASE_ARCHIVE" && -f "$AWG_PANEL_RELEASE_ARCHIVE" && ! -L "$AWG_PANEL_RELEASE_ARCHIVE" && -s "$AWG_PANEL_RELEASE_ARCHIVE" ]] ||
    abort "release archive обязателен при каждом запуске этапа panel. Соберите scripts/package-rust-production.sh на Linux/amd64 и передайте AWG_PANEL_RELEASE_ARCHIVE=/path/to/awg-panel-rust-amd64.tar.gz"
  [[ -f "$AWG_PANEL_RELEASE_ARCHIVE.sha256" && ! -L "$AWG_PANEL_RELEASE_ARCHIVE.sha256" && -s "$AWG_PANEL_RELEASE_ARCHIVE.sha256" ]] || abort "нет checksum sidecar: $AWG_PANEL_RELEASE_ARCHIVE.sha256"
  awk -v expected="$(basename "$AWG_PANEL_RELEASE_ARCHIVE")" \
    'NF != 2 || length($1) != 64 || $1 ~ /[^[:xdigit:]]/ || $2 != expected { bad=1 } END { exit bad }' \
    "$AWG_PANEL_RELEASE_ARCHIVE.sha256" || abort "release sidecar содержит неожиданный формат или путь"
  ( cd "$(dirname "$AWG_PANEL_RELEASE_ARCHIVE")" && sha256sum -c "$(basename "$AWG_PANEL_RELEASE_ARCHIVE").sha256" ) ||
    abort "release archive checksum verification failed"
  release_tmp=$(mktemp -d)
  # Archive validation must be independent of the server's locale. In some
  # locales lowercase names sort before uppercase names, which rejects the
  # valid SHA256SUMS/host-agent/panel-web bundle.
  archive_entries=$(tar -tzf "$AWG_PANEL_RELEASE_ARCHIVE" | LC_ALL=C sort | tr '\n' ' ')
  [[ "$archive_entries" == "SHA256SUMS host-agent panel-web " ]] || abort "release archive содержит неожиданный набор файлов: $archive_entries"
  tar -tvzf "$AWG_PANEL_RELEASE_ARCHIVE" | awk 'substr($0, 1, 1) != "-" { bad=1 } END { exit bad }' ||
    abort "release archive должен содержать только обычные файлы, без ссылок и каталогов"
  tar --no-same-owner --no-same-permissions -xzf "$AWG_PANEL_RELEASE_ARCHIVE" -C "$release_tmp"
  for artifact in host-agent panel-web SHA256SUMS; do
    [[ -f "$release_tmp/$artifact" && ! -L "$release_tmp/$artifact" ]] || abort "release artifact $artifact is not a regular file"
  done
  awk 'NF != 2 || length($1) != 64 || $1 ~ /[^[:xdigit:]]/ || ($2 != "host-agent" && $2 != "panel-web") { bad=1 } { seen[$2]++ } END { if (bad || seen["host-agent"] != 1 || seen["panel-web"] != 1) exit 1 }' \
    "$release_tmp/SHA256SUMS" || abort "SHA256SUMS must contain exactly host-agent and panel-web"
  ( cd "$release_tmp" && sha256sum -c SHA256SUMS ) || abort "release archive checksum verification failed"
  # Always replace target/release from the verified archive. Existing binaries
  # must never skip checksum verification on a bootstrap rerun.
  install -d -m 755 "$release_dir"
  install -o root -g root -m 0755 "$release_tmp/host-agent" "$release_dir/host-agent"
  install -o root -g root -m 0755 "$release_tmp/panel-web" "$release_dir/panel-web"
  rm -rf -- "$release_tmp"
  # Пароль передаётся через закрытый файл, не через argv и не через environment.
  # Production installer не запускает Docker и не меняет upstream engine services.
  ( cd "$SRC_DIR" && umask 022 && ADMIN_LOGIN=$ADMIN_LOGIN INTERFACE=$AWG_IF PANEL_PORT=$PANEL_PORT \
      ./install-rust-production.sh --profile full --admin-password-file "$pwfile" --defer-profile-engines )
  [[ -f $AGENT_CONF ]] || abort "Rust installer не установил $AGENT_CONF"
  conf_set INTERFACE "$AWG_IF"
  conf_set INTERFACE_CONFIG "/etc/amnezia/amneziawg/${AWG_IF}.conf"
  conf_set PEERS_DIR "/etc/amnezia/amneziawg/panel-peers"
  conf_set NETWORK "$AWG_NET"
  conf_set GATEWAY_ADDRESS "$AWG_GW"
  conf_set ENDPOINT_DEV "$UPLINK"
  conf_set PUBLIC_ENDPOINT "$PUBLIC_HOST"
  restart_agent
  if [[ $PANEL_BIND == 0.0.0.0 ]] && command -v ufw >/dev/null 2>&1 && ufw status | grep -q 'Status: active'; then
    ufw allow "$PANEL_PORT/tcp" comment 'AWG panel'
  fi
}
verify_panel() {
  ck "Rust panel healthz 200"           bash -c "test \$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PANEL_PORT/healthz) = 200"
  ck "страница входа 200"              bash -c "test \$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PANEL_PORT/login) = 200"
  ck "панель слушает внешний интерфейс" bash -c "ss -lntH 'sport = :$PANEL_PORT' | grep -Eq '0\\.0\\.0\\.0:$PANEL_PORT|\\*:$PANEL_PORT'"
  ck "Rust panel unit активен"         unit_active awg-panel
  ck "Rust agent unit активен"         unit_active awg-panel-agent
  ck "AWG peers apply unit активен"    unit_active awg-panel-peers
  ck "сокет агента есть"                 test -S /run/awg-panel/agent.sock
  ck "бэкап-таймер включён"              unit_enabled awg-panel-backup.timer
  ck "БД панели читается только владельцем" bash -c "test \$(stat -c %a /var/lib/awg-panel/panel.sqlite3) = 600"
  ck "ключ бэкапов 0600"                 test "$(stat -c %a $HOST_DIR/backup.key)" = 600
  ck "backup key существует"             test -s "$HOST_DIR/backup.key"
  ck_warn "агент не падал на NAMESPACE за сутки" bash -c "test \$(journalctl -u awg-panel-agent --since -24h --no-pager | grep -c 226/NAMESPACE) = 0"
}

# ---------------------------------------------------------------- этап hysteria
stage_hysteria() {
  note "Hysteria2 stage: version $HYSTERIA_VERSION, UDP port $HY2_PORT, panel authentication"
  local bin=/usr/local/bin/hysteria dir=/etc/hysteria
  local conf=$dir/config.yaml cert=$dir/tls.crt key=$dir/tls.key
  local stats_file=$SECRETS_DIR/hy2-stats-secret obfs_file=$SECRETS_DIR/hy2-obfs-password
  local stats obfs stats_port config_port cert_tmp key_tmp conf_tmp restart_required=0 tls_changed=0

  [[ $HY2_PORT =~ ^[0-9]+$ ]] && (( 10#$HY2_PORT >= 1 && 10#$HY2_PORT <= 65535 )) || abort "HY2_PORT must be between 1 and 65535"
  [[ $HY2_STATS_PORT =~ ^[0-9]+$ ]] && (( 10#$HY2_STATS_PORT >= 1024 && 10#$HY2_STATS_PORT <= 65535 )) || abort "HY2_STATS_PORT must be between 1024 and 65535"
  (( HY2_STATS_PORT != PANEL_PORT && HY2_STATS_PORT != 9091 )) || abort "HY2_STATS_PORT conflicts with panel or Telemt API port"

  if [[ -x $bin ]] && "$bin" version 2>&1 | grep -qE "Version:[[:space:]]*$HYSTERIA_VERSION"; then
    log "Hysteria2 binary $HYSTERIA_VERSION already installed; download skipped"
  else
    local url="https://github.com/apernet/hysteria/releases/download/app/$HYSTERIA_VERSION/hysteria-linux-amd64"
    curl -fsSL --max-time 300 -o "$bin.tmp" "$url"
    local actual
    actual=$(sha256sum "$bin.tmp" | awk '{print $1}')
    [[ $actual == "$HYSTERIA_SHA256" ]] || { rm -f "$bin.tmp"; abort "Hysteria2 SHA-256 mismatch: got $actual, expected $HYSTERIA_SHA256"; }
    install -o root -g root -m 0755 "$bin.tmp" "$bin"
    rm -f "$bin.tmp"
    restart_required=1
  fi

  install -d -o root -g root -m 0700 "$dir"
  # A partial certificate/key pair is not reusable. Validate the private key,
  # certificate and public-key match before preserving the pair.
  if [[ -s $cert && -s $key && $FORCE_CONFIG != 1 ]] && openssl x509 -in "$cert" -noout -checkip "$PUBLIC_HOST" -checkend 86400 >/dev/null 2>&1 &&
     openssl pkey -in "$key" -noout >/dev/null 2>&1 &&
     [[ $(openssl x509 -in "$cert" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}') == $(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}') ]]; then
    log "TLS certificate and private key are valid and match; preserving both"
  else
    backup_once "$cert"; backup_once "$key"
    cert_tmp=$(mktemp "$dir/.tls.crt.XXXXXX")
    key_tmp=$(mktemp "$dir/.tls.key.XXXXXX")
    if ! openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 3650 -keyout "$key_tmp" \
      -out "$cert_tmp" -subj "/CN=$PUBLIC_HOST" -addext "subjectAltName=IP:$PUBLIC_HOST" 2>/dev/null; then
      rm -f "$cert_tmp" "$key_tmp"; abort "failed to generate Hysteria2 TLS certificate/key"
    fi
    chown root:root "$cert_tmp" "$key_tmp"; chmod 0600 "$cert_tmp" "$key_tmp"
    mv -f "$key_tmp" "$key"; mv -f "$cert_tmp" "$cert"
    tls_changed=1
    restart_required=1
    log "generated matching self-signed TLS certificate/key with IP SAN=$PUBLIC_HOST"
  fi

  if [[ -s $conf && $FORCE_CONFIG != 1 ]]; then
    # Existing config is authoritative on reruns. Recover companion secret files
    # from it if an earlier interrupted run did not persist them.
    obfs=$(awk '/^obfs:[[:space:]]*$/{inside=1;next} inside && /^[^[:space:]]/{inside=0} inside && /^[[:space:]]+password:[[:space:]]*/{sub(/^[[:space:]]+password:[[:space:]]*/, ""); gsub(/^["\047]|["\047]$/, ""); print; exit}' "$conf")
    stats=$(awk '/^trafficStats:[[:space:]]*$/{inside=1;next} inside && /^[^[:space:]]/{inside=0} inside && /^[[:space:]]+secret:[[:space:]]*/{sub(/^[[:space:]]+secret:[[:space:]]*/, ""); gsub(/^["\047]|["\047]$/, ""); print; exit}' "$conf")
    stats_port=$(awk '/^trafficStats:[[:space:]]*$/{inside=1;next} inside && /^[^[:space:]]/{inside=0} inside && /^[[:space:]]+listen:[[:space:]]*/{sub(/^[[:space:]]+listen:[[:space:]]*/, ""); sub(/^.*:/, ""); gsub(/["\047]/, ""); print; exit}' "$conf")
    config_port=$(awk '/^listen:[[:space:]]*/{sub(/^listen:[[:space:]]*/, ""); sub(/^.*:/, ""); gsub(/["\047]/, ""); print; exit}' "$conf")
    [[ -n $obfs && -n $stats && $stats_port =~ ^[0-9]+$ && $config_port =~ ^[0-9]+$ ]] || abort "Existing Hysteria2 config is incomplete: listen, obfs or trafficStats secrets are missing"
    [[ $obfs != __OBFS_PASSWORD__ && $stats != __STATS_SECRET__ ]] || abort "Existing Hysteria2 config contains unresolved placeholders"
    printf '%s' "$obfs" > "$obfs_file.tmp"; chmod 0600 "$obfs_file.tmp"; mv -f "$obfs_file.tmp" "$obfs_file"
    printf '%s' "$stats" > "$stats_file.tmp"; chmod 0600 "$stats_file.tmp"; mv -f "$stats_file.tmp" "$stats_file"
    if [[ $stats_port != "$HY2_STATS_PORT" ]]; then
      log "Preserving existing Traffic Stats port 127.0.0.1:$stats_port instead of requested $HY2_STATS_PORT"
    fi
    HY2_STATS_PORT=$stats_port
    log "Existing Hysteria2 config validated; config and embedded secrets preserved"
  else
    backup_once "$conf"
    obfs=$(openssl rand -hex 32); stats=$(openssl rand -hex 32)
    printf '%s' "$obfs" > "$obfs_file.tmp"; chmod 0600 "$obfs_file.tmp"; mv -f "$obfs_file.tmp" "$obfs_file"
    printf '%s' "$stats" > "$stats_file.tmp"; chmod 0600 "$stats_file.tmp"; mv -f "$stats_file.tmp" "$stats_file"
    conf_tmp=$(mktemp "$dir/.config.yaml.XXXXXX")
    sed -e "s|__HY2_PORT__|${HY2_PORT}|g" \
        -e "s|__HY2_STATS_PORT__|${HY2_STATS_PORT}|g" \
        -e "s|__PANEL_AUTH_URL__|http://127.0.0.1:${PANEL_PORT}/authenticate|g" \
        -e "s|__MASQUERADE_URL__|https://${TLS_DOMAIN}/|g" \
        -e "s|__OBFS_PASSWORD__|${obfs}|g" -e "s|__STATS_SECRET__|${stats}|g" \
        "$SRC_DIR/host-agent/hysteria/config.yaml.example" > "$conf_tmp"
    if grep -Eq '__[A-Z0-9_]+__' "$conf_tmp"; then rm -f "$conf_tmp"; abort "Hysteria2 template contains unresolved placeholders"; fi
    chown root:root "$conf_tmp"; chmod 0600 "$conf_tmp"; mv -f "$conf_tmp" "$conf"
    restart_required=1
    unset obfs stats
    log "Created new Hysteria2 config with fresh independent obfs and stats secrets"
  fi

  config_port=$(awk '/^listen:[[:space:]]*/{sub(/^listen:[[:space:]]*/, ""); sub(/^.*:/, ""); gsub(/["\047]/, ""); print; exit}' "$conf")
  stats_port=$(awk '/^trafficStats:[[:space:]]*$/{inside=1;next} inside && /^[^[:space:]]/{inside=0} inside && /^[[:space:]]+listen:[[:space:]]*/{sub(/^[[:space:]]+listen:[[:space:]]*/, ""); sub(/^.*:/, ""); gsub(/["\047]/, ""); print; exit}' "$conf")
  [[ $config_port =~ ^[0-9]+$ ]] && (( 10#$config_port >= 1 && 10#$config_port <= 65535 )) || abort "Invalid Hysteria2 listen port in $conf"
  [[ $stats_port =~ ^[0-9]+$ ]] && (( 10#$stats_port >= 1024 && 10#$stats_port <= 65535 )) || abort "Invalid Traffic Stats port in $conf"
  (( stats_port != PANEL_PORT && stats_port != 9091 )) || abort "Configured Traffic Stats port conflicts with panel or Telemt API"
  grep -q "^[[:space:]]*listen: 127.0.0.1:${stats_port}$" "$conf" || abort "Traffic Stats must listen only on 127.0.0.1"
  grep -q '^  type: http$' "$conf" || abort "Hysteria2 auth type must be HTTP"
  grep -q "^[[:space:]]*url: http://127.0.0.1:${PANEL_PORT}/authenticate$" "$conf" || abort "Hysteria2 HTTP auth URL does not match the local panel endpoint"
  HY2_PORT=$config_port
  HY2_STATS_PORT=$stats_port
  local hysteria_pid
  hysteria_pid=$(systemctl show -p MainPID --value hysteria-server.service 2>/dev/null || true)
  if ss -lunH "sport = :$HY2_PORT" | grep -q .; then
    [[ "$hysteria_pid" =~ ^[1-9][0-9]*$ ]] && ss -lunpH "sport = :$HY2_PORT" | grep -Fq "pid=$hysteria_pid," ||
      abort "Hysteria2 UDP port $HY2_PORT is occupied by another process"
  fi
  if ss -ltnH "sport = :$HY2_STATS_PORT" | grep -q .; then
    [[ "$hysteria_pid" =~ ^[1-9][0-9]*$ ]] && ss -ltnpH "sport = :$HY2_STATS_PORT" | grep -Fq "pid=$hysteria_pid," ||
      abort "Hysteria2 Traffic Stats TCP port $HY2_STATS_PORT is occupied by another process"
  fi

  install -o root -g root -m 0644 "$SRC_DIR/host-agent/hysteria/hysteria-server.service" /etc/systemd/system/hysteria-server.service
  systemctl daemon-reload
  systemctl enable hysteria-server.service >/dev/null 2>&1
  if ! systemctl is-active --quiet hysteria-server.service || [[ $FORCE_CONFIG == 1 || $restart_required == 1 || $tls_changed == 1 ]]; then
    systemctl restart hysteria-server.service
  else
    log "Hysteria2 is already active and unchanged; restart skipped"
  fi
  conf_set HYSTERIA_CONFIG "$conf"
  conf_set HYSTERIA_CERT "$cert"
  conf_set HYSTERIA_SERVICE hysteria-server
  local hysteria_sni="$TLS_DOMAIN"
  if [[ $FORCE_CONFIG != 1 && -s $AGENT_CONF ]]; then
    local saved_sni
    saved_sni=$(awk -F= '$1 == "HYSTERIA_SNI" {sub(/^[^=]*=/, ""); print; exit}' "$AGENT_CONF")
    [[ -z $saved_sni ]] || hysteria_sni=$saved_sni
  fi
  conf_set HYSTERIA_SNI "$hysteria_sni"
  conf_set HYSTERIA_STATS_URL "http://127.0.0.1:${HY2_STATS_PORT}"
  conf_set HYSTERIA_STATS_SECRET "$(cat "$stats_file")"
  restart_agent
}

verify_hysteria() {
  ck "Hysteria2 service active"          unit_active hysteria-server
  ck "Hysteria2 service enabled"         unit_enabled hysteria-server
  ck "Hysteria2 listens on UDP/$HY2_PORT" waits udp "$HY2_PORT"
  ck "config.yaml mode 0600"             test "$(stat -c %a /etc/hysteria/config.yaml)" = 600
  ck "TLS certificate valid"             openssl x509 -in /etc/hysteria/tls.crt -noout
  ck "TLS private key valid"             openssl pkey -in /etc/hysteria/tls.key -noout
  ck "HTTP auth is loopback-only"        bash -c "grep -q 'http://127.0.0.1:$PANEL_PORT/authenticate' /etc/hysteria/config.yaml"
  ck "Traffic Stats listens on loopback" bash -c "grep -q 'listen: 127.0.0.1:$HY2_STATS_PORT' /etc/hysteria/config.yaml"
  ck "Traffic Stats API returns 200"     is_http HYSTERIA_STATS_SECRET "http://127.0.0.1:$HY2_STATS_PORT/online" 200
}

stage_telemt() {
  note "этап telemt: MTProto-движок $TELEMT_VERSION на tcp/$TELEMT_PORT, Control API $TELEMT_API"
  local bin=/bin/telemt conf=/etc/telemt/telemt.toml
  if [[ -x $bin ]] && telemt --version 2>&1 | grep -q "$TELEMT_VERSION"; then
    log "бинарник уже $TELEMT_VERSION — скачивание пропущено"
  else
    install -d /usr/local/src/telemt
    local a="telemt-$(uname -m)-linux-gnu.tar.gz"
    ( cd /usr/local/src/telemt && curl -fsSL --proto '=https' -o "$a" \
        "https://github.com/telemt/telemt/releases/download/$TELEMT_VERSION/$a" &&
      printf '%s  %s\n' "$TELEMT_SHA256" "$a" | sha256sum -c - && tar -xzf "$a" )
    install -m 755 "/usr/local/src/telemt/telemt" "$bin"
  fi
  id telemt >/dev/null 2>&1 || useradd -d /opt/telemt -m -r -U telemt
  install -d -m 755 -o telemt -g telemt /etc/telemt
  if [[ -s $conf && $FORCE_CONFIG != 1 ]]; then
    log "$conf уже есть — не трогаю"
  else
    backup_once "$conf"
    install -m 640 "$SRC_DIR/host-agent/telemt/telemt.toml" "$conf"
    local token boot
    token="Bearer $(openssl rand -hex 32)"; boot=$(openssl rand -hex 16)
    sed -i -e "s|^auth_header = .*|auth_header = \"${token}\"|" \
           -e "s|^bootstrap = .*|bootstrap = \"${boot}\"|" \
           -e "s|^listen = .*|listen = \"${TELEMT_API}\"|" \
           -e "s|^public_host = .*|public_host = \"${PUBLIC_HOST}\"|" \
           -e "s|^public_port = .*|public_port = ${TELEMT_PORT}|" \
           -e "s|^port = .*|port = ${TELEMT_PORT}|" \
           -e "s|^tls_domain = .*|tls_domain = \"${TLS_DOMAIN}\"|" "$conf"
    unset token boot
    # НЕ root:telemt, а telemt:telemt (§13.3): Control API пишет конфиг атомарной заменой,
    # и при чужом владельце отвечает internal_error, молча не добавив клиента.
    chown telemt:telemt "$conf"; chmod 640 "$conf"
  fi
  install -m 644 "$SRC_DIR/host-agent/telemt/telemt.service" /etc/systemd/system/telemt.service
  systemctl daemon-reload
  systemctl enable telemt >/dev/null 2>&1
  systemctl restart telemt; sleep 2
  local token
  token=$(awk -F'"' '/^auth_header/{print $2; exit}' "$conf")
  conf_set MTPROTO_API_URL "http://${TELEMT_API}"
  conf_set MTPROTO_API_TOKEN "$token"
  conf_set MTPROTO_SERVICE telemt
  unset token
  restart_agent
  warn "в движке пока только служебный клиент bootstrap. Создайте настоящего в разделе «MTProto», "
  warn "затем удалите bootstrap кнопкой «Удалить»: без хоть одного пользователя движок не стартует после reboot."
}
verify_telemt() {
  ck "бинарник $TELEMT_VERSION"          bash -c "telemt --version | grep -q '$TELEMT_VERSION'"
  ck "юнит активен"                       unit_active telemt
  ck "нет crash-loop (NRestarts <= 2)"    bash -c "test \$(systemctl show telemt -p NRestarts --value) -le 2"
  ck "слушает tcp/$TELEMT_PORT"           waits tcp "$TELEMT_PORT"
  ck "конфиг принадлежит движку"           bash -c "test \$(stat -c '%U:%G' /etc/telemt/telemt.toml) = telemt:telemt"
  ck "Control API на loopback"             waits_addr "$TELEMT_API"
  ck "/v1/users отвечает 200"              is_http MTPROTO_API_TOKEN "http://$TELEMT_API/v1/users" 200
  ck_warn "движок не ругается на конфиг"   bash -c "! journalctl -u telemt --since -10min --no-pager | grep -q 'Invalid config'"
}

# ---------------------------------------------------------------- этап mtproxyl
stage_mtproxyl() {
  note "этап mtproxyl: MTProxyL только как набор host-фиксов (Reanimator + Zapret2)"
  local inst=/tmp/mtproxyl-install.sh
  curl -fsSL -o "$inst" "https://raw.githubusercontent.com/Liafanx/MTProxyL/v${MTPROXYL_VERSION}/install.sh"
  local actual
  actual=$(sha256sum "$inst" | awk '{print $1}')
  [[ $actual == "$MTPROXYL_INSTALLER_SHA256" ]] || abort "sha256 установщика MTProxyL = $actual, ждали $MTPROXYL_INSTALLER_SHA256. Upstream изменился: сверьте вручную и поправьте пин — непроверенный скрипт от root не запускаем"
  local archive_sha
  archive_sha=$(curl -fsSL "https://github.com/Liafanx/MTProxyL/releases/download/v${MTPROXYL_VERSION}/mtproxyl-${MTPROXYL_VERSION}.tar.gz.sha256" | awk 'NR == 1 {print $1}')
  [[ $archive_sha == "$MTPROXYL_ARCHIVE_SHA256" ]] || abort "SHA-256 архива MTProxyL v${MTPROXYL_VERSION} = $archive_sha, ожидался $MTPROXYL_ARCHIVE_SHA256"
  # §14.1: без аргументов стартует мастер, где по умолчанию Manager (свой telemt, отбирание 443).
  # Аргументы после -- уходят в `mtproxyl install`, а --help завершает его до установки:
  # файлы в /opt/mtproxyl есть, мастера нет.
  MTPROXYL_VERSION="$MTPROXYL_VERSION" bash "$inst" -- --help >/dev/null 2>&1 || true
  command -v mtproxyl >/dev/null || abort "после установщика нет команды mtproxyl"

  # umask 077 всего скрипта доходил и сюда: MTProxyL создал /opt/mtproxyl-zapret2 как 0700, а
  # nfqws2 после --uid=65534 читает lua уже от nobody → «LUA file … not accessible», exit 1 и
  # полный откат этапа (09.11: четыре провала mtproxyl из-за одной унаследованной umask).
  # Дерево не секретное — бинарники и lua, — поэтому права выставляются явно и до, и во время.
  if [[ -d /opt/mtproxyl-zapret2 ]]; then
    chmod -R u+rwX,go+rX /opt/mtproxyl-zapret2
  fi
  (
    umask 022
    MTPROXYL_ASSUME_YES=1 mtproxyl mode reanimator 2>&1 | sed 's/^/    /' || true
    mtproxyl status 2>&1 | sed -n '1,12p;s/^/    /'
    # Вывод не глушим: `|| true` без него превращает отказ Zapret2 в молчаливый пропуск, и на живом
    # узле (09.11) причину «служба не активна» пришлось искать вручную.
    MTPROXYL_ASSUME_YES=1 mtproxyl nft zapret2 2>&1 | sed 's/^/    /' || true
  )
  warn "после Zapret2 обязана быть пересчитана гранулярность окна (win ACK, §14.2):"
  warn '  `mtproxyl nft zapret2-wscale` только показывает; если ACK остался 10 — обхода по факту нет'
}
nft_queue_packets() { nft list chain ip MTProtoL postrouting 2>/dev/null | grep -E "tcp sport $TELEMT_PORT" | grep -oE 'counter packets [0-9]+' | awk '{print $3}'; }
# nfqws2 читает lua уже после --uid=65534, поэтому права на /opt/mtproxyl-zapret2 проверяем от его
# лица: у root любой файл «читается», и единственной подсказкой остаётся «служба не активна» (09.11).
zapret2_lua_readable_by_nobody() {
  local f
  for f in /opt/mtproxyl-zapret2/lua/*.lua; do
    setpriv --reuid="$(id -u nobody)" --regid="$(id -g nobody)" --clear-groups test -r "$f" || return 1
  done
}
verify_mtproxyl() {
  ck "режим Reanimator"                   bash -c "mtproxyl status 2>&1 | grep -qi reanimator"
  ck "цель — наш конфиг движка"            bash -c "mtproxyl status 2>&1 | grep -q '/etc/telemt/telemt.toml'"
  ck "служба zapret2 активна"              unit_active mtproxyl-zapret2
  ck "nfqws2 после смены UID читает lua"   zapret2_lua_readable_by_nobody
  ck "nft-таблица MTProtoL есть"            nft list table ip MTProtoL
  ck "интерфейс $AWG_IF выведен из очереди" bash -c "nft list chain ip MTProtoL postrouting | grep -q \"oifname \\\"$AWG_IF\\\"\""
  ck "sysctl tcp_tw_reuse = 1"             test "$(sysctl -n net.ipv4.tcp_tw_reuse)" = 1
  ck_warn "движок после Zapret2 не перезапускался" bash -c "test \$(systemctl show telemt -p NRestarts --value) -le 2"
}

# ---------------------------------------------------------------- этап fail2ban
stage_fail2ban() {
  note "этап fail2ban: sshd + панель + Hysteria2 + recidive (лестница: 2 неудачи → 30 минут)"
  [[ -n $OPERATOR_STATIC_IP ]] || abort "OPERATOR_STATIC_IP is required"
  [[ -n $OPERATOR_IPS ]] || OPERATOR_IPS=$OPERATOR_STATIC_IP
  local entry
  for entry in ${OPERATOR_IPS//,/ }; do
    validate_operator_ip "$entry" || abort "invalid operator IP/CIDR: '$entry'"
  done
  command -v fail2ban-client >/dev/null 2>&1 || abort "fail2ban не установлен (apt-get install fail2ban)"
  install -d -m 755 /etc/fail2ban/jail.d /etc/fail2ban/filter.d
  local target
  target=/etc/fail2ban/jail.d/awg-panel.conf
  if [[ -f $target ]] && ! grep -q 'managed by awg-panel native installer' "$target"; then
    abort "$target существует и не принадлежит native installer; ручная сверка обязательна"
  fi
  sed -e "s|__PANEL_PORT__|${PANEL_PORT}|g" -e "s|__HY2_PORT__|${HY2_PORT}|g" \
    "$SRC_DIR/host-agent/fail2ban-native/awg-panel.conf" > "$target"
  for target in awg-panel.conf awg-hy2.conf; do
    local source="$SRC_DIR/host-agent/fail2ban/filter.d/$target"
    local destination="/etc/fail2ban/filter.d/$target"
    [[ -f $source ]] || abort "нет фильтра $source"
    if [[ -f $destination ]] && ! grep -q 'managed by awg-panel native installer' "$destination"; then
      abort "$destination существует и не принадлежит native installer; ручная сверка обязательна"
    fi
    { echo '# managed by awg-panel native installer'; cat "$source"; } > "$destination"
    chmod 644 "$destination"
  done
  # ignoreip — список через пробел; запятую в значение из окружения вставляют по привычке, и она
  # склеила бы два адреса в один неверный токен.
  OPERATOR_IPS=${OPERATOR_IPS//,/ }
  if [[ -f /etc/fail2ban/jail.d/awg-panel.local ]] &&
     ! grep -q 'managed by awg-panel native installer' /etc/fail2ban/jail.d/awg-panel.local; then
    abort "/etc/fail2ban/jail.d/awg-panel.local существует и не принадлежит native installer"
  fi
  sed -e "s|__OPERATOR_STATIC_IP__|${OPERATOR_STATIC_IP}|g" \
      -e "s|__OPERATOR_IPS__|${OPERATOR_IPS} ${PUBLIC_HOST}|g" \
    "$SRC_DIR/host-agent/fail2ban-native/awg-panel.local.example" > /etc/fail2ban/jail.d/awg-panel.local
  chmod 600 /etc/fail2ban/jail.d/awg-panel.local
  systemctl enable --now fail2ban
  systemctl restart fail2ban; sleep 3
}
verify_fail2ban() {
  ck "fail2ban активен"                   unit_active fail2ban
  ck "четыре jail'а"                       bash -c "fail2ban-client status | grep -qE 'Number of jail:\s*4'"
  ck "jail awg-panel поднят"               fail2ban-client status awg-panel
  ck "jail awg-hy2 поднят"                 fail2ban-client status awg-hy2
  ck "jail recidive поднят"                fail2ban-client status recidive
  ck "maxretry = 2"                         test "$(fail2ban-client get awg-panel maxretry)" = 2
  ck "адрес узла в ignoreip панели"         bash -c "fail2ban-client get awg-panel ignoreip | grep -qF '$PUBLIC_HOST'"
  ck "jail awg-panel ограничивает TCP-порт панели" fail2ban_port_matches awg-panel "$PANEL_PORT"
  ck "jail awg-hy2 ограничивает UDP-порт"          fail2ban_port_matches awg-hy2 "$HY2_PORT"
  # sshd inherits ignoreip from [DEFAULT], so verify the permanent and optional operator
  # addresses against the effective sshd jail configuration.
  ck "permanent operator IP in sshd ignoreip" bash -c "fail2ban-client get sshd ignoreip | grep -qF '$OPERATOR_STATIC_IP'"
  local entry
  for entry in ${OPERATOR_IPS//,/ }; do
    ck "operator $entry in sshd ignoreip" bash -c "fail2ban-client get sshd ignoreip | grep -qF '$entry'"
  done

}
# ---------------------------------------------------------------- итог прогона
print_access() {
  # Отдельный блок в конце: пароль печатается на этапе panel, а после него идут ещё этапы —
  # к концу прогона он уезжает за экран, и оператор успевает спросить «где пароль».
  local pwfile=$SECRETS_DIR/admin-password.txt
  echo
  note "доступ к панели"
  secret "адрес:  http://${PUBLIC_HOST}:${PANEL_PORT}/login"
  secret "Панель опубликована на всех сетевых интерфейсах; SSH-туннель не используется."
  secret "ВНИМАНИЕ: HTTP не шифрует пароль. Используйте доверенную сеть; для публичного доступа нужен HTTPS."
  secret "логин:  ${ADMIN_LOGIN}"
  if [[ ! -s $pwfile ]]; then
    secret "пароль: не создавался (этап panel не выполнялся) — $pwfile пуст"
    return 0
  fi
  if [[ $ADMIN_PASSWORD_FRESH == 1 ]]; then
    secret "пароль: $(cat "$pwfile")"
  else
    secret "пароль: тот, что вы задали сами (панель меняет его при первом входе)"
  fi
  secret "ВНИМАНИЕ: смените пароль при первом входе — пока must_change = 1, панель пускает только на /password."
  secret "Первоначальный пароль всегда можно перечитать с узла: sudo cat $pwfile (0600; в лог прогона он не писался)"
}

run_initial_backup() {
  note "создание первой зашифрованной резервной копии полного стека"
  systemctl start awg-panel-backup.service || abort "native backup service завершился ошибкой; смотрите journalctl -u awg-panel-backup"
  local latest mode
  latest=$(find /var/backups/awg-panel -maxdepth 1 -type f -name 'awg-panel-*.tar.gz.enc' -printf '%T@ %p\n' |
    sort -nr | head -n1 | cut -d' ' -f2-)
  [[ -n $latest && -s $latest ]] || abort "backup service завершился без архива"
  mode=$(stat -c '%a' "$latest")
  [[ $mode == 600 ]] || abort "права архива $latest = $mode, ожидалось 600"
  log "первая резервная копия создана: $latest (0600)"
}

# ---------------------------------------------------------------- --check
do_check() {
  CHECK_ONLY=1
  note "проверка узла: только чтение, ничего из конфигов не меняется"
  local s
  for s in "${STAGES[@]}"; do "verify_$s" || true; done
  note "что должно слушаться наружу"
  echo "  ожидалось: tcp/22, tcp/$PANEL_PORT, tcp/$TELEMT_PORT, udp/$AWG_PORT, udp/$HY2_PORT"
  ss -tulnp | grep -vE '127\.0\.0\.1|\[::1\]|127\.0\.0\.53' | sed 's/^/    /'
  note "сверка"
  echo "  ключи agent.conf (только имена): $(conf_keys)"
  echo "  очередь Zapret2: пакетов через правило sport $TELEMT_PORT = $(nft_queue_packets || echo нет)"
  echo "  диск: $(df -h / | awk 'NR==2{print $4" свободно из "$2", занято "$5}')"
  echo "  бэкапы: $(ls -1 /var/backups/awg-panel 2>/dev/null | wc -l) архивов (retention 7)"
  echo "  пароль администратора: $SECRETS_DIR/admin-password.txt (0600)"
  echo "  backup.key: /etc/awg-panel/backup.key — копию держать ВНЕ узла, без неё архивы нечитаемы"
  if (( CHECK_FAILS > 0 )); then echo; echo "  ИТОГ: провалено проверок — $CHECK_FAILS"; return 1; fi
  echo; echo "  ИТОГ: все проверки пройдены"
}

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "${BASH_SOURCE[0]}"; }

main() {
  local only="" skip_list=() mode=install
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --check) mode=check ;;
      --stage) only=${2:?укажите этап: ${STAGES[*]}}; shift ;;
      --skip) skip_list+=("${2:?укажите этап: ${STAGES[*]}}"); shift ;;
      --force-config) FORCE_CONFIG=1 ;;
      -h|--help) usage; exit 0 ;;
      *) abort "неизвестный режим $1 (см. --help)" ;;
    esac
    shift
  done
  require_root; prepare_paths; require_platform
  [[ $PANEL_BIND == 0.0.0.0 ]] || abort "панель обязана слушать 0.0.0.0 для прямого внешнего доступа"
  [[ $PANEL_PORT =~ ^[0-9]+$ ]] && (( 10#$PANEL_PORT >= 1024 && 10#$PANEL_PORT <= 65535 )) || abort "PANEL_PORT должен быть в диапазоне 1024–65535"
  case $PANEL_PORT in 22|80|443|9091|9999) abort "TCP-порт панели $PANEL_PORT зарезервирован другим сервисом" ;; esac
  detect_uplink
  if [[ $mode == check ]]; then do_check; exit $?; fi
  [[ -z $only || " ${STAGES[*]} " == *" $only "* ]] || abort "нет этапа $only; есть: ${STAGES[*]}"
  local sk
  for sk in "${skip_list[@]:-}"; do
    [[ -z $sk || " ${STAGES[*]} " == *" $sk "* ]] || abort "нет этапа $sk в списке пропуска; есть: ${STAGES[*]}"
  done
  if [[ -z $only || $only == fail2ban ]]; then collect_operator_ips; fi
  prepare_system_updates
  log "узел $PUBLIC_HOST на $UPLINK: панель :$PANEL_PORT, awg udp/$AWG_PORT, hy2 udp/$HY2_PORT, mtproto tcp/$TELEMT_PORT"
  local s
  for s in "${STAGES[@]}"; do
    [[ -n $only && $only != "$s" ]] && continue
    [[ " ${skip_list[*]:-} " == *" $s "* ]] && { log "этап $s пропущен (--skip)"; continue; }
    log "--- этап $s: начало ---"
    "stage_$s"
    "verify_$s"
    log "--- этап $s: проверкой подтверждён ---"
  done
  if [[ -n $only ]]; then
    log "этап $only завершён; полный отчёт: sudo ./bootstrap.sh --check"
  else
    run_initial_backup
    do_check || warn "есть непройденные проверки — см. [FAIL] и [ВНИМ]"
    print_access
    log "Дальше: создать первого клиента в каждом протоколе и проверить выдаваемые профили (§1 runbook)."
  fi
}

main "$@"
