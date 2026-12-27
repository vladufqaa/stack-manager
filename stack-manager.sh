#!/usr/bin/env bash
STACK_MANAGER_VERSION="1.0.48"
# =====================================================================
# stack-manager.sh — управление SNI-стеком (3x-ui/LucX + AdGuard)
#   - Установка AdGuard Home (если не установлен)
#   - Установка панели LucX UI (если не установлена)
#   - Создание инбаундов через скрипт (автоопределение схемы БД)
#   - SNI-роутер на 443
#   - Decoy: панель (stub / AdGuard+DoH), Reality
#   - fail2ban, UFW, бэкапы, сертификаты, DNS Xray
# =====================================================================
set -o pipefail

G=$'\033[0;32m'; R=$'\033[0;31m'; Y=$'\033[1;33m'; B=$'\033[0;36m'; N=$'\033[0m'
# ANSI-цвета только в интерактивном терминале: пайпы/боты/лог-файлы получают чистый текст
[[ -t 1 ]] || { G=""; R=""; Y=""; B=""; N=""; }
log()  { echo -e "${G}[+]${N} $*"; }
warn() { echo -e "${Y}[!]${N} $*"; }
# Любая ошибка в интерактивном режиме должна быть замечена пользователем:
# печатаем короткую рекомендацию и ждём Enter. Это защищает от ситуации,
# когда важный отказ прокручивается следующими сообщениями.
ERROR_PAUSED=0
error_recommendation() {
  local __m="$*" __r="Проверьте причину выше; исправьте её и повторите этот пункт."
  case "$__m" in
    *сертификат*|*серт*|*certbot*|*CERT*)
      __r="Проверьте DNS A/AAAA, доступность порта 80 и лимиты Let's Encrypt; затем повторите выпуск сертификата." ;;
    *DNS*|*dns*|*резолв*|*разреш*)
      __r="Проверьте A/AAAA-запись домена: она должна указывать на этот сервер; после обновления DNS повторите операцию." ;;
    *порт*|*Port*|*listen*|*занят*)
      __r="Проверьте, какое приложение заняло порт (ss -lntup); выберите свободный порт или остановите конфликтующую службу." ;;
    *nginx*|*Nginx*)
      __r="Проверьте конфигурацию командой nginx -t и журнал systemctl status nginx; после исправления повторите." ;;
    *UFW*|*фаервол*|*firewall*)
      __r="Проверьте правила UFW и временно разрешите только необходимый порт; затем повторите операцию." ;;
    *x-ui*|*Xray*|*инбаунд*)
      __r="Проверьте состояние x-ui/Xray и журнал journalctl -u x-ui; исправьте причину и повторите настройку инбаунда." ;;
  esac
  echo -e "${Y}[>] Рекомендация: ${__r}${N}" >&2
}
err() {
  echo -e "${R}[x]${N} $*" >&2
  error_recommendation "$*"
  # В автоматическом/не-TTY запуске не блокируем пайплайн.
  if [[ -t 0 ]]; then
    ERROR_PAUSED=1
    pause
  fi
}
ok()   { echo -e "${G}[✓]${N} $*"; }
line() { echo -e "${B}────────────────────────────────────────────────────────${N}"; }

# Аудит действий: каждая операция, меняющая систему, — строка в журнал.
audit() {
  local f="${ACTION_LOG:-/root/stack-actions.log}"
  printf '%s root%s | %s\n' "$(date '+%F %T')" "${SUDO_USER:+ (sudo:$SUDO_USER)}" "$*" >> "$f" 2>/dev/null || true
}

# Сигнатура html-файлов каталога шаблонов — чтобы иниты печатали «готово»
# только когда реально что-то создали, а не при каждом запуске.
dir_sig() {
  find "$1" -maxdepth 1 -type f -name '*.html' -print0 2>/dev/null \
    | sort -z | xargs -0 -r md5sum 2>/dev/null | md5sum | awk '{print $1}'
}

[[ $EUID -eq 0 ]] || { err "Запустите от root (sudo $0)"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
# Стабильный EN-вывод subprocess (ufw/systemctl/certbot): RU-локаль даёт
# «Статус: активен» и ломает парсинг. Собственные RU-сообщения скрипта не страдают.
# UTF-8 обязателен для корректного Backspace в Bash Readline.
export LC_ALL=C.UTF-8 LANG=C.UTF-8
# Просим терминал клиента переключиться в UTF-8 (xterm-совместимые, incl. Windows
# Terminal): без этого консоль Windows с кодовой страницей 1251/866 показывает кракозябры.
[[ -t 1 ]] && printf '\033%%G'
read_safe() {
  local __prompt="$1" __var="$2"
  builtin read -e -r -p "$__prompt" "$__var"
}

BACKUP_DIR="/root/stack-backups"
# До явной настройки через меню скрипт работает только в режиме чтения.
# Этот маркер создаётся только после подтверждённой настройки пользователем.
STACK_CONFIGURED_FILE="/root/stack-backups/.stack-configured"
FW_STATE_DIR="/root/stack-backups/firewall-state"
ACTION_LOG="/root/stack-actions.log"

# Старые версии не всегда создавали .stack-configured. Если стек уже был
# установлен/поднят самим stack-manager, распознаём его по legacy-маркеру
# запуска и реально созданным артефактам. Это важно после обновления старой
# версии: существующую рабочую установку нельзя ошибочно считать «первым
# запуском» и закрывать пользователю разделы меню.
stack_legacy_installed() {
  [[ -f "$BACKUP_DIR/.stack-ever-ran" ]] || return 1
  [[ -n "${XUI_DB:-}" && -f "$XUI_DB" ]] || return 1
  [[ -f "$STACK_CONF" ]] || return 1
  [[ -f /etc/nginx/streams-available/sni-router.conf || -f "$SNI_CONF" ]] || return 1
  return 0
}
stack_is_configured() {
  [[ -f "$STACK_CONFIGURED_FILE" ]] && return 0
  # Миграция legacy-установки: маркер создаётся только при наличии всех
  # основных артефактов, а не просто из-за установленной панели.
  stack_legacy_installed || return 1
  stack_mark_configured
}
stack_mark_configured() {
  mkdir -p "$BACKUP_DIR" 2>/dev/null || return 1
  printf '%s\n' "configured=$(date '+%F %T')" > "$STACK_CONFIGURED_FILE" 2>/dev/null
}

# Wildcard-сертификат Cloudflare (один на все поддомены базового домена)
WILDCARD_DOMAIN=""
WILDCARD_STATE="/root/stack-backups/wildcard-domain"
CF_CREDS="/root/.secrets/cloudflare.ini"
CERT_DOMAINS_FILE="/etc/letsencrypt/stack-domains.txt"
# Режим выпуска сертификатов (A/B): файл + переменная (см. cert_mode_*)
CERT_MODE=""
CERT_MODE_FILE="/root/stack-backups/cert-mode"
# Файлы линий сертификатов (для режима B — несколько линий)
#   /root/stack-backups/cert-lines.txt              → список имён линий
#   /root/stack-backups/cert-line-<имя>.domains     → SAN этой линии (по строке)
CERT_LINES_FILE="/root/stack-backups/cert-lines.txt"
CERT_LINE_FILE_PREFIX="/root/stack-backups/cert-line-"
# Журнал отката: что скрипт поменял в панели — то и возвращает
PANEL_JOURNAL="/root/stack-backups/panel-journal.tsv"
LISTEN_JOURNAL="/root/stack-backups/inbound-listen.tsv"
ROWS_JOURNAL="/root/stack-backups/rows-journal.tsv"   # полные строки inbounds/hosts
JOURNAL_MARK="/root/stack-backups/.panel-journal-started"
DB_BIN="/usr/bin/sqlite3"
# =====================================================================
# CDN-режим XHTTP (см. xhttp_cdn_setup): инбаунд любого протокола с
# транспортом xhttp переводится в security=none (голый HTTP на loopback),
# TLS терминирует nginx. Единый локальный SSL-фронтенд + tsv-профили.
# =====================================================================
CDN_FE_PORT=47443                                        # локальный ssl-фронтенд nginx (http{})
CDN_PROFILES="/root/stack-backups/cdn-profiles.tsv"      # id|proto|origin|cdn|path|tpl|decoy_port|provider
CDN_FORCE_IDS=""                                         # инбаунды, выбранные мастером как CDN
declare -a CERT_LINES=()
CERT_MULTI_NAME=""           # динамически = домен панели (cert_multi_name_resolve)
CERT_DEFER=0
CERT_BATCH_ENABLED=1
declare -a CERT_DOMAINS=()

# Сохранение email Let's Encrypt (переживает перезапуски скрипта)
LE_EMAIL_FILE="/root/stack-backups/le-email"


NGINX_STREAM_DIR="/etc/nginx/streams-enabled"
NGINX_SITES_DIR="/etc/nginx/sites-enabled"
NGINX_SITES_AVAIL="/etc/nginx/sites-available"
STACK_CONF="$NGINX_SITES_AVAIL/stack.conf"     # единый http-конфиг: ACME :80 + панель :4443 + все decoy
STACK_LINK="$NGINX_SITES_DIR/stack.conf"       # симлинк в sites-enabled
SNI_CONF="$NGINX_STREAM_DIR/sni-router.conf"
PANEL_DECOY_DIR="/var/www/panel-decoy"
DECOY_TPL_DIR="/var/www/decoy-templates"
DECOY_LOGIN_DIR="/var/www/decoy-login"
DECOY_LOG_ACCESS="/var/log/nginx/decoy-access.log"
# Внешние таргеты для Reality БЕЗ своего SNI: dest = <хост>:443, serverNames = [хост].
# Список — как «найти цели» в панели (крупные площадки со стабильным TLS 1.3 + h2).
REALITY_TARGETS=(
  "www.cloudflare.com"
  "dl.google.com"
  "www.amazon.com"
  "aws.amazon.com"
  "www.amd.com"
  "www.microsoft.com"
  "www.nvidia.com"
  "www.samsung.com"
  "www.intel.com"
  "www.sony.com"
)
# Печатает хост-таргет для инбаунда без своего SNI (сид = id инбаунда, детерминированно)
reality_pick_target() {
  local n=${#REALITY_TARGETS[@]}
  printf '%s' "${REALITY_TARGETS[$(( (${1:-0} + RANDOM) % n ))]}"
}

# Меню «найти цели» с живой проверкой (TLS 1.3 + h2) — как кнопка в панели.
#   $1 = переменная результата, $2 = имя инбаунда (для заголовка)
reality_target_menu() {
  local __v="$1" cname="${2:-reality}" _i=1 _c _st _out rt=""
  echo >&2
  echo -e "${B}Reality «найти цели» — кандидаты (нужен TLS 1.3 + h2):${N}" >&2
  for _c in "${REALITY_TARGETS[@]}"; do
    _out=$(timeout 4 openssl s_client -connect "$_c:443" -servername "$_c" -alpn h2 </dev/null 2>/dev/null || true)
    if grep -q "TLSv1.3" <<<"$_out" && grep -q "ALPN protocol: h2" <<<"$_out"; then
      _st="✓ TLS1.3+h2"
    else
      _st="✗ не отвечает"
    fi
    printf "  %2d) %-22s %s\n" "$_i" "$_c" "$_st" >&2; _i=$((_i+1))
  done
  if [[ ! -t 0 ]]; then
    printf -v "$__v" '%s' "$(reality_find_target 1)"
    return 0
  fi
  ask rt "Цель для «$cname» (1-${#REALITY_TARGETS[@]})" "1" '^[0-9]+$'
  if (( rt >= 1 && rt <= ${#REALITY_TARGETS[@]} )); then
    printf -v "$__v" '%s' "${REALITY_TARGETS[$((rt-1))]}"
  else
    printf -v "$__v" '%s' "$(reality_find_target 1)"
  fi
  return 0
}

# «Найти цели» как кнопка в панели: перебираем кандидатов и берём первый, кто
# отвечает TLS 1.3 + ALPN h2 (именно это Reality требует от внешнего таргета).
# Кеш — в файл: функция вызывается через $(…) и глобальные переменные не переживают subshell.
reality_find_target() {
  local cf="/tmp/.reality-found-target"
  [[ -s "$cf" ]] && { printf '%s' "$(cat "$cf" 2>/dev/null)"; return 0; }
  local c out
  for c in "${REALITY_TARGETS[@]}"; do
    out=$(timeout 6 openssl s_client -connect "$c:443" -servername "$c" -alpn h2 </dev/null 2>/dev/null || true)
    if grep -q "TLSv1.3" <<<"$out" && grep -q "ALPN protocol: h2" <<<"$out"; then
      printf '%s' "$c" > "$cf" 2>/dev/null || true
      printf '%s' "$c"
      return 0
    fi
  done
  # ни один не прошёл живую проверку — fallback на выбор из списка
  reality_pick_target "${1:-0}"
}
DECOY_MAX_FAILS=10
DECOY_BAN_SECONDS=7200

LUCX_INSTALL_URL="https://raw.githubusercontent.com/AlexeyLCP/lucx-ui/main/install.sh"
ADG_INSTALL_URL="https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh"

# Бинарник Xray для генерации Reality-ключей (LucX использует xray-linux-amd64)
XRAY_BIN=""
find_xray_bin() {
  local cand
  for cand in \
    /usr/local/x-ui/bin/xray-linux-amd64 \
    /usr/local/x-ui/bin/xray-linux-arm64 \
    /usr/local/x-ui/bin/xray-linux-arm32 \
    /usr/local/x-ui/bin/xray-linux-386 \
    /usr/local/x-ui/xray \
    /usr/local/bin/xray; do
    [[ -x "$cand" ]] && { XRAY_BIN="$cand"; return 0; }
  done
  # поиск по имени
  local found
  found=$(find /usr/local /opt -maxdepth 4 -type f -name 'xray*' -perm -u+x 2>/dev/null | head -1 || true)
  [[ -n "$found" ]] && { XRAY_BIN="$found"; return 0; }
  return 1
}

ADG_WEB_PORT=3000
XUI_DB=""
PANEL_FLAVOR=""
ADG_PRESENT=false
ADG_SERVICE=""
ADG_CONFIG=""
EMAIL=""
SSH_PORT="22"

DECOY_TEMPLATES=(
  "default|Nginx default — стандартная заглушка"
  "blank|Пустая белая страница"
  "corporate|Корпоративный лендинг (варьируется)"
  "blog|Персональный блог (варьируется)"
  "docs|Документация / wiki"
  "cloudflare|Cloudflare-style"
  "maintenance|▶ Техработы — «вернёмся позже»"
  "hosting-panel|▶ Панель хостинга — login (интерактивный)"
  "portfolio|▶ Фото-портфолио"
  "shop|▶ Магазин «скоро открытие» (трап-подписка)"
  "redirect|▶ Редирект 302 на URL — контента нет вовсе"
  "locked|▶ Закрытый раздел 401 — только окно логина"
  "adguard|▶ AdGuard Home — login (интерактивный)"
  "portainer|▶ Portainer — login (интерактивный)"
  "pihole|▶ Pi-hole — login (интерактивный)"
  "omv|▶ OpenMediaVault — login (интерактивный)"
  "jellyfin|▶ Jellyfin — login (интерактивный)"
  "homeassistant|▶ Home Assistant — login (интерактивный)"
  "uptime-kuma|▶ Uptime Kuma — login (интерактивный)"
)

# name|proto|transport|security|flow|net
# Создавать из скрипта можно ТОЛЬКО то, что LucX умеет запускать сам по данным БД:
#   VLESS + hysteria/qwdtt/csqtt/tproxy (рецепты lucx-ui-pro) + naive/trusttunnel/anytls
#   (tunnel-инбаунды LucX: панель сама поднимает caddy-naive / trusttunnel / anytls,
#    логины-пароли клиентов генерирует HMAC от authSeed).
# mtproto из скрипта не создаём — в LucX его роль играет tproxy (TG WEB-PROXY).
RECOMMENDED_INBOUNDS=(
  "VLESS TCP REALITY|vless|tcp|reality|xtls-rprx-vision|tcp"
  "VLESS TCP TLS|vless|tcp|tls||tcp"
  "VLESS XHTTP (через CDN)|vless|xhttp|none||tcp"
  "VLESS XHTTP REALITY|vless|xhttp|reality||tcp"
  "NAIVE (TLS, за 443)|naive|naive|tls|-|tcp"
  "TRUSTTUNNEL (TLS, за 443)|trusttunnel|trusttunnel|tls|-|tcp"
  "ANYTLS (TLS, за 443)|anytls|anytls|tls|-|tcp"
  "HYSTERIA2 (UDP)|hysteria|hysteria|tls|-|udp"
  "QWDTT (UDP 56000)|qwdtt|qwdtt|-|-|udp"
  "CSQTT (UDP 46000)|csqtt|csqtt|-|-|udp"
  "AMNEZIAWG 3.1|awg|awg31|-|-|udp"
  "AMNEZIAWG 2.0|awg|awg20|-|-|udp"
  "TG WEB-PROXY (443→11443)|tproxy|tproxy|-|-|tcp"
)

is_login_template() {
  case "$1" in
    adguard|portainer|pihole|omv|jellyfin|homeassistant|uptime-kuma|hosting-panel|shop) return 0 ;;
    *) return 1 ;;
  esac
}

# =====================================================================
# ВВОД
# =====================================================================
ask() {
  # внутренние имена с __: если целевая переменная тоже называется d/in/p/r,
  # printf -v попадал в локальную ask, а не в вызывающую функцию (потеря ввода)
  local __v="$1" __p="$2" __d="$3" __r="${4:-}" __in
  while :; do
    # Единый read для обеих веток: EOF-защита обязательна в ОБЕИХ. Раньше
    # ветка без дефолта крутилась вечно: EOF → пустой ответ → regex мимо →
    # «Некорректно» → снова read (90k ошибок в авто-установке 28.10).
    if ! read_safe "? ${__p}${__d:+ [${__d}]}: " __in; then
      if [[ -n "$__d" ]]; then
        warn "Ввод завершён (EOF) — принято значение по умолчанию: $__d"
        __in="$__d"
      elif [[ ! -t 0 ]]; then
        warn "Ввод завершён (EOF, авто-ответы) — пустой ответ"
        __in=""
      else
        warn "Ввод завершён (EOF) — возврат в меню"
        exit 42
      fi
    fi
    # Убираем CR от Windows/вставки и пробелы вокруг ответа.
    __in="${__in//$'\r'/}"
    __in="${__in#"${__in%%[![:space:]]*}"}"
    __in="${__in%"${__in##*[![:space:]]}"}"
    [[ -z "$__in" && -n "$__d" ]] && __in="$__d"
    case "${__in,,}" in
      q|quit|exit|выход)
        warn "Прервано — возврат в меню"
        exit 42 ;;          # под-оболочка пункта меню ловит 42 → назад в меню
    esac
    [[ -z "$__r" || "$__in" =~ $__r ]] && { printf -v "$__v" '%s' "$__in"; return; }
    if [[ ! -t 0 ]]; then
      # Авто-ответы (файл/пайп): повторный read бесполезен — вернётся то же
      # самое. Принимаем как есть, чтобы рассинхрон анкеты не превращался
      # в бесконечный спин «Некорректно».
      warn "Авто-ответ не прошёл проверку (${__p}) — принято как есть: ${__in:-<пусто>}"
      printf -v "$__v" '%s' "$__in"
      return
    fi
    err "Некорректно."
  done
}

askyn() {
  local __v="$1" __p="$2" __d="$3" __in
  while :; do
    # Не зацикливаться при stdin без TTY/EOF (например, запуск через tee):
    # в этом случае безопасно принять значение по умолчанию.
    if ! read_safe "? ${__p} [${__d}]: " __in; then
      warn "Ввод недоступен (EOF) — принято значение по умолчанию: $__d"
      __in="$__d"
    fi
    # Убираем CR от Windows/вставки и пробелы вокруг ответа.
    __in="${__in//$'\r'/}"
    __in="${__in#"${__in%%[![:space:]]*}"}"
    __in="${__in%"${__in##*[![:space:]]}"}"
    __in="${__in:-$__d}"
    case "${__in,,}" in
      q|quit|exit|выход)
        warn "Прервано — возврат в меню"
        exit 42 ;;
      y|yes|д|да) printf -v "$__v" 'true'; return;;
      n|no|н|нет) printf -v "$__v" 'false'; return;;
    esac
    if [[ ! -t 0 ]]; then
      # Авто-ответы: повтор бесполезен — берём дефолт, не крутим «y/n».
      if [[ "${__d:0:1}" == "y" || "${__d:0:1}" == "д" ]]; then
        warn "Авто-ответ не распознан (${__p}) — принято значение по умолчанию: $__d"
        printf -v "$__v" 'true'
      else
        warn "Авто-ответ не распознан (${__p}) — принято значение по умолчанию: ${__d:-n}"
        printf -v "$__v" 'false'
      fi
      return
    fi
    err "y/n"
  done
}

pause() { read_safe "Нажмите Enter" _; }
# Ошибка сертификата не должна исчезать среди последующих сообщений.
# В интерактивном мастере обязательно ждём Enter; в автоматическом запуске
# не блокируем stdin, но полный текст ошибки всё равно остаётся в логе.
# STACK_AUTOPILOT=1 (динамическая область stack_check_fix) — автопоток
# «проверить и починить» никогда не останавливается до Enter (28.10).
cert_error_pause() {
  if [[ -t 0 && "${ERROR_PAUSED:-0}" != 1 && "${STACK_AUTOPILOT:-0}" != 1 ]]; then
    pause
  fi
  ERROR_PAUSED=0
}

# =====================================================================
# ПРОВЕРКА ОС
# =====================================================================
check_os() {
  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}" in
      ubuntu) [[ "$VERSION_ID" == "24.04" || "$VERSION_ID" == "26.04" ]] && return 0 ;;
      debian) [[ "$VERSION_ID" == "12" || "$VERSION_ID" == "13" ]] && return 0 ;;
    esac
    warn "ОС ${PRETTY_NAME:-неизвестна} не в списке поддерживаемых"
    sleep 2
  fi
  return 0
}

# =====================================================================
# УТИЛИТЫ
# =====================================================================
# Единые проверки состояния стека — не дублировать проверки путей по меню.
sni_router_present() {
  [[ -f "$SNI_CONF" || -f /etc/nginx/streams-enabled/sni-router.conf || -f /etc/nginx/streams-available/sni-router.conf ]]
}
stack_heal_present() {
  [[ -f /etc/systemd/system/stack-heal.timer || -f /etc/systemd/system/stack-heal.service ]] || \
    systemctl is-enabled --quiet stack-heal.timer 2>/dev/null || \
    systemctl is-active --quiet stack-heal.timer 2>/dev/null
}
nginx_ready() {
  command -v nginx >/dev/null 2>&1 && [[ -f /etc/nginx/nginx.conf ]]
}

# Безопасное восстановление связки SNI-файлов без пересоздания инбаундов.
# Ничего не меняет в БД и не генерирует новые маршруты.

# Пересборка SNI-карты из текущей БД, без изменений БД и сертификатов.
rebuild_sni_from_db() {
  line; echo -e "${B}   ПЕРЕСБОРКА SNI ИЗ ТЕКУЩЕЙ БД${N}"; line
  nginx_ready || { err "nginx или nginx.conf отсутствует"; pause; return 1; }
  [[ -f "$XUI_DB" && -f "$SNI_CONF" ]] || { err "Нужны x-ui.db и существующий SNI-конфиг"; pause; return 1; }
  local pd="${PANEL_DOMAIN:-}"; [[ -z "$pd" ]] && pd=$(xui_get webDomain 2>/dev/null || true)
  [[ "$pd" =~ ^[A-Za-z0-9.-]+$ ]] || { err "Некорректный домен панели"; pause; return 1; }
  local tmp bak rows count=0 id proto port dom backend sec dest
  tmp=$(mktemp "${SNI_CONF}.rebuild.XXXXXX") || { err "Не удалось создать временный SNI-конфиг"; pause; return 1; }
  if ! rows=$(python3 - "$XUI_DB" <<'PY'
import sqlite3,json,sys,re
con=sqlite3.connect(sys.argv[1]); con.row_factory=sqlite3.Row
skip={'wireguard','amnezia','amneziawg','awg','qwdtt','csqtt','csqdt','mtproto','tun'}
for r in con.execute("SELECT id,protocol,port,settings,stream_settings FROM inbounds WHERE enable=1 AND port>0 ORDER BY id"):
    try: s=json.loads(r['settings'] or '{}'); t=json.loads(r['stream_settings'] or '{}')
    except Exception: continue
    net=(t.get('network') or '').lower(); proto=(r['protocol'] or '').lower()
    if proto in skip or net in ('udp','quic'): continue
    dom=s.get('domain') or s.get('hostname') or s.get('sni')
    tls=t.get('tlsSettings') or {}; dom=dom or tls.get('serverName')
    rs=t.get('realitySettings') or {}; names=rs.get('serverNames') or []
    dom=dom or (names[0] if names else '')
    if not isinstance(dom,str) or not re.fullmatch(r'[A-Za-z0-9.-]+',dom): continue
    dest=rs.get('dest') or rs.get('target') or ''
    backend='tproxy' if proto=='tproxy' else f'inb_{r["id"]}_backend'
    port=11443 if proto=='tproxy' else int(r['port'])
    print(f'{r["id"]}|{proto}|{port}|{dom}|{backend}|{dest}')
PY
); then
    rm -f "$tmp"
    err "Не удалось прочитать БД при пересборке SNI"
    pause; return 1
  fi
  {
    echo 'map $ssl_preread_server_name $backend {'
    echo '    default                       panel_backend;'
    printf '    %-30s panel_backend;\n' "$pd"
    while IFS='|' read -r id proto port dom backend sec dest; do
      [[ -n "$dom" ]] || continue
      printf '    %-30s %s;\n' "$dom" "$backend"
      count=$((count+1))
    done <<<"$rows"
    # Сохраняем существующий AdGuard SNI-маршрут, если он был.
    awk '/^[[:space:]]+[A-Za-z0-9.-]+[[:space:]]+agh_backend;/{print}' "$SNI_CONF" 2>/dev/null
    # CDN-профили: SNI origin/cdn → единый локальный TLS-фронтенд nginx
    cdn_profiles_load
    local _cp_row _cp_origin _cp_cdn
    while IFS='|' read -r _cp_row; do
      _cp_origin=$(printf '%s' "$_cp_row" | cut -d'|' -f3)
      _cp_cdn=$(printf '%s' "$_cp_row" | cut -d'|' -f4)
      [[ -n "$_cp_origin" ]] && { printf '    %-30s cdn_frontend;\n' "$_cp_origin"; count=$((count+1)); }
      [[ -n "$_cp_cdn" ]] && printf '    %-30s cdn_frontend;\n' "$_cp_cdn"
    done < <(cat "$CDN_PROFILES" 2>/dev/null)
    echo '}'
    echo
    echo 'upstream panel_backend { server 127.0.0.1:4443; }'
    # cdn_frontend — только если есть хотя бы один CDN-профиль
    if [[ -s "$CDN_PROFILES" ]]; then
      echo "upstream cdn_frontend { server 127.0.0.1:$CDN_FE_PORT; }"
    fi
    while IFS='|' read -r id proto port dom backend sec dest; do
      [[ -n "$backend" ]] || continue
      printf 'upstream %s { server 127.0.0.1:%s; }\n' "$backend" "$port"
    done <<<"$rows"
    if grep -q '^upstream agh_backend[[:space:]]*{' "$SNI_CONF" 2>/dev/null; then
      awk '/^upstream agh_backend[[:space:]]*\{/{p=1} p{print} p&&/^}/{exit}' "$SNI_CONF"
    fi
    echo
    echo 'server {'
    echo '    listen 443;'
    ipv6_global_present && echo '    listen [::]:443;'
    echo '    proxy_pass $backend;'
    echo '    ssl_preread on;'
    echo '    proxy_connect_timeout 5s;'
    echo '    proxy_timeout 10m;'
    echo '}'
  } > "$tmp" || { rm -f "$tmp"; err "Не удалось записать временный SNI-конфиг"; pause; return 1; }
  bak="${SNI_CONF}.bak-rebuild-$(date +%Y%m%d-%H%M%S)"
  cp -a "$SNI_CONF" "$bak" || { rm -f "$tmp"; err "Не удалось сохранить резервную копию SNI"; pause; return 1; }
  mv -f "$tmp" "$SNI_CONF" || { rm -f "$tmp"; err "Не удалось заменить SNI-конфиг"; pause; return 1; }
  if ! nginx -t 2>/dev/null; then
    mv -f "$bak" "$SNI_CONF"; err "nginx -t не прошёл — исходный SNI восстановлен"; nginx -t 2>&1 | tail -6; pause; return 1
  fi
  mkdir -p /etc/nginx/streams-available 2>/dev/null || true
  rm -f /etc/nginx/streams-available/sni-router.conf 2>/dev/null || true
  ln -s "$SNI_CONF" /etc/nginx/streams-available/sni-router.conf 2>/dev/null || cp -f "$SNI_CONF" /etc/nginx/streams-available/sni-router.conf 2>/dev/null || true
  nginx_reload || { mv -f "$bak" "$SNI_CONF"; nginx_reload >/dev/null 2>&1 || true; err "SNI заменён, но nginx не перезагрузился — восстановлен старый"; pause; return 1; }
  log "SNI пересобран из БД: маршрутов $count; БД и сертификаты не менялись."
  pause
}

ensure_deps() {  local missing=() t
  for t in sqlite3 jq curl ss nginx certbot openssl dig ufw fail2ban-client nc xxd; do
    command -v "$t" >/dev/null 2>&1 && continue
    case "$t" in
      sqlite3) missing+=(sqlite3);;
      jq) missing+=(jq);;
      curl) missing+=(curl);;
      ss) missing+=(iproute2);;
      nginx) missing+=(nginx);;
      certbot) missing+=(certbot);;
      openssl) missing+=(openssl);;
      dig) missing+=(dnsutils);;
      ufw) missing+=(ufw);;
      fail2ban-client) missing+=(fail2ban);;
      nc) missing+=(netcat-openbsd);;
      xxd) missing+=(xxd);;
    esac
  done
  dpkg -s libnginx-mod-stream >/dev/null 2>&1 || missing+=(libnginx-mod-stream)
  if [[ ${#missing[@]} -gt 0 ]]; then
    log "Установка: ${missing[*]}"
    apt-get update -y >/dev/null 2>&1 || { err "apt-get update не удался — зависимости не установлены"; return 1; }
    apt-get install -y "${missing[@]}" >/dev/null 2>&1 || { err "apt-get install не удался: ${missing[*]}"; return 1; }
  fi
  local _need _miss_after=()
  for _need in sqlite3 jq curl ss nginx certbot openssl dig ufw fail2ban-client nc xxd; do
    command -v "$_need" >/dev/null 2>&1 || _miss_after+=("$_need")
  done
  dpkg -s libnginx-mod-stream >/dev/null 2>&1 || _miss_after+=(libnginx-mod-stream)
  if [[ ${#_miss_after[@]} -gt 0 ]]; then
    err "После установки отсутствуют зависимости: ${_miss_after[*]}"
    return 1
  fi
  # nginx числится установленным, но конфигов /etc/nginx нет ИЛИ набор усечён
  # (после отката/демонтажа apt не возвращает conffiles — считает их «удалёнными
  # администратором»). Проверяем не только nginx.conf: без mime.types/snippets
  # nginx вообще не стартует, а без modules-enabled динамический модуль stream не
  # подключается и директива stream становится «unknown directive».
  local _ngx_missing=() _ngxf
  [[ -f /etc/nginx/nginx.conf ]] || _ngx_missing+=(nginx.conf)
  for _ngxf in mime.types fastcgi_params uwsgi_params scgi_params \
               snippets/fastcgi-php.conf snippets/snakeoil.conf; do
    [[ -f "/etc/nginx/$_ngxf" ]] || _ngx_missing+=("$_ngxf")
  done
  if dpkg -s nginx >/dev/null 2>&1 && [[ ${#_ngx_missing[@]} -gt 0 ]]; then
    log "nginx: не хватает файлов конфигурации (${_ngx_missing[*]}) — переустанавливаю пакеты (conffiles)"
    local _ngx_pkgs
    _ngx_pkgs=$(dpkg -l 2>/dev/null | awk '/^ii/ && $2 ~ /nginx/ {print $2}' | tr '\n' ' ')
    [[ -z "$_ngx_pkgs" ]] && _ngx_pkgs="nginx nginx-common nginx-full"
    local -a _ngx_pkgs_arr=()
    read -r -a _ngx_pkgs_arr <<< "$_ngx_pkgs"
    apt-get install -y --reinstall -o Dpkg::Options::=--force-confmiss "${_ngx_pkgs_arr[@]}" >/dev/null 2>&1 || true
    if [[ ! -f /etc/nginx/nginx.conf ]]; then
      # nginx.conf и базовые каталоги принадлежат nginx-common, а не всегда
      # пакету nginx. force-confmiss нужен для conffile, удалённого вручную.
      apt-get install -y --reinstall -o Dpkg::Options::=--force-confmiss \
        nginx nginx-common nginx-core nginx-full >/dev/null 2>&1 || true
    fi
    if [[ ! -f /etc/nginx/nginx.conf ]]; then
      mkdir -p /etc/nginx/{sites-available,sites-enabled,streams-available,streams-enabled,snippets,conf.d} 2>/dev/null || true
      # После ручного rm -rf dpkg иногда считает nginx.conf «удалённым
      # администратором» и не возвращает conffile даже с reinstall. В этом
      # случае берём штатный конфиг непосредственно из deb-пакета.
      local _ngx_tmp="" _got=""
      _ngx_tmp=$(mktemp -d /tmp/nginx-common.XXXXXX 2>/dev/null || true)
      if [[ -n "$_ngx_tmp" ]] && (cd "$_ngx_tmp" && apt-get download nginx-common >/dev/null 2>&1); then
        _got=$(ls -1t "$_ngx_tmp"/nginx-common_*.deb 2>/dev/null | head -1 || true)
        if [[ -n "$_got" ]]; then
          dpkg-deb --fsys-tarfile "$_got" 2>/dev/null | tar -xOf - ./etc/nginx/nginx.conf > /etc/nginx/nginx.conf 2>/dev/null || true
        fi
      fi
      rm -rf "$_ngx_tmp" 2>/dev/null || true
    fi
    # Последний fallback: минимальный рабочий конфиг. Он достаточен для
    # последующей сборки stack.conf и SNI-router; пакетный conffile мог быть
    # недоступен из-за DNS/репозитория или нестандартного состояния dpkg.
    if [[ ! -f /etc/nginx/nginx.conf ]]; then
      cat > /etc/nginx/nginx.conf <<'NGINXCFG'
# Загружаем stream-модуль до events (нужен для SNI на 443).
load_module /usr/lib/nginx/modules/ngx_stream_module.so;
user www-data;
worker_processes auto;
worker_rlimit_nofile 65535;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log;
events { worker_connections 4096; }
stream { include /etc/nginx/streams-enabled/*.conf; }
http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log /var/log/nginx/access.log;
    sendfile on;
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
NGINXCFG
      [[ -f /etc/nginx/nginx.conf ]] && log "  создан минимальный базовый /etc/nginx/nginx.conf"
    fi
    if [[ ! -f /etc/nginx/nginx.conf ]]; then
      err "  nginx.conf не восстановлен: проверь состояние nginx-пакетов и DNS репозитория"
      err "  Выполни: apt-get update && apt-get install -y --reinstall nginx nginx-common"
      return 1
    else
      log "  /etc/nginx восстановлен"
    fi
  fi
  # Модуль stream (443/SNI): подключаем сразу, иначе сборка с --with-stream=dynamic
  # не знает директиву stream и любой stream-блок ломает конфиг целиком.
  if ! nginx_stream_module_enable; then
    warn "nginx: модуль stream не подключился — 443/SNI работать не будет (проверь пакет libnginx-mod-stream)"
  fi
  nginx_tune_limits
  ipv6_ingress_sync
  ipv6_udp_listen_sync
  # легаси-таймер stack-heal (heal_once удалён из скрипта) — дочищаем у старых
  # установок: иначе он каждые 2 минуты падает с «heal_once: command not found»
  if [[ -e /etc/systemd/system/stack-heal.timer || -e /etc/systemd/system/stack-heal.service ]]; then
    uninstall_heal_timer >/dev/null 2>&1 || true
  fi
  # certbot deploy-hook: после автопродления сервисы должны перечитать серт
  command -v certbot >/dev/null 2>&1 && { cert_deploy_hook_install 2>/dev/null || true; }
  # бэкап БД x-ui в Telegram: скрипт + systemd-сервис (таймер ведёт бот)
  [[ -n "${XUI_DB:-}" && -f "$XUI_DB" ]] && { xui_db_backup_install 2>/dev/null || true; }
  # плановый снимок состояния стека (auto-* в /root/stack-backups) раз в сутки
  [[ -f /etc/systemd/system/stack-backup.timer ]] || stack_backup_timer_install 2>/dev/null || true
  conntrack_tune
}

# nginx держит под SNI-роутингом ВСЕ клиентские соединения на 443. Дефолтов
# Debian/Ubuntu (worker_connections 768, rlimit 1024) не хватает: на пике
# connections nginx пишет в error.log «768 worker_connections are not enough»,
# перестаёт принимать новые коннекты и 443 «залипает» до перезапуска xray —
# ровно тот симптом, когда «после перезапуска инбаунда снова работает».
# Поднимаем лимиты идемпотентно: правим только когда значение не наше.
nginx_tune_limits() {
  local conf=${NGINX_CONF:-/etc/nginx/nginx.conf}
  [[ -f "$conf" ]] || return 0
  local want_conn=4096 want_no=65535 cur_conn="" cur_no=""
  cur_conn=$(sed -nE 's/.*worker_connections[[:space:]]+([0-9]+).*/\1/p' "$conf" | head -1)
  cur_no=$(sed -nE 's/^[[:space:]]*worker_rlimit_nofile[[:space:]]+([0-9]+).*/\1/p' "$conf" | head -1)
  if [[ "$cur_conn" == "$want_conn" && "$cur_no" == "$want_no" ]]; then
    return 0
  fi
  local bak
  bak="${conf}.bak-limits-$(date +%Y%m%d-%H%M%S)"
  cp -a "$conf" "$bak" 2>/dev/null || true
  if [[ -z "$cur_no" ]]; then
    if grep -qE '^[[:space:]]*worker_processes' "$conf"; then
      sed -i -E "0,/^[[:space:]]*worker_processes[^;]*;/s//worker_rlimit_nofile ${want_no};\n&/" "$conf"
    elif grep -qE '^[[:space:]]*user[[:space:]]' "$conf"; then
      sed -i -E "0,/^[[:space:]]*user[^;]*;/s//&\nworker_rlimit_nofile ${want_no};/" "$conf"
    else
      sed -i "1i worker_rlimit_nofile ${want_no};" "$conf"
    fi
  elif [[ "$cur_no" != "$want_no" ]]; then
    sed -i -E "s/^([[:space:]]*worker_rlimit_nofile[[:space:]]+)[0-9]+/\1${want_no}/" "$conf"
  fi
  if grep -q 'worker_connections' "$conf"; then
    sed -i -E "s/worker_connections[[:space:]]+[0-9]+/worker_connections ${want_conn}/g" "$conf"
  elif grep -qE '^[[:space:]]*events[[:space:]]*\{' "$conf"; then
    sed -i -E "0,/^[[:space:]]*events[[:space:]]*\{/s//events {\n    worker_connections ${want_conn};/" "$conf"
  else
    # Блока events нет вовсе — дописываем его в конец файла (уровень main).
    printf 'events {\n    worker_connections %s;\n}\n' "$want_conn" >> "$conf"
  fi
  if ! nginx -t >/dev/null 2>&1; then
    err "nginx: лимиты соединений не применились (nginx -t) — возвращаю прежний nginx.conf"
    [[ -f "$bak" ]] && cp -a "$bak" "$conf" 2>/dev/null || true
    return 0
  fi
  log "nginx: лимиты соединений подняты (worker_connections ${want_conn}, worker_rlimit_nofile ${want_no})"
  nginx_reload >/dev/null 2>&1 || warn "nginx: конфиг с новыми лимитами записан, но reload не удался"
  rm -f "$bak" 2>/dev/null || true
  return 0
}

# --- IPv6 ingress -----------------------------------------------------------
# Внутренние сервисы (x-ui, панель, подписки, decoy, upstream'ы) остаются на
# 127.0.0.1 — nginx проксирует в них сам. Для клиентов ПО IPv6-адресу нужен
# внешний listen [::]:443 (SNI-роутер) и [::]:80 (ACME/redirect). Включается
# автоматически, только если у сервера есть глобальный IPv6-адрес.
ipv6_global_present() {
  ip -6 addr show scope global 2>/dev/null | grep -qE 'inet6[[:space:]]+[0-9a-fA-F:]+/[0-9]+'
}

# Добавить listen [::]:443; в SNI-роутер (0 — изменили файл).
ipv6_fix_sni_file() {   # <file>
  local f="$1"
  [[ -f "$f" ]] || return 1
  grep -qE '^[[:space:]]*listen[[:space:]]+\[::\]:443([[:space:]]|;)' "$f" 2>/dev/null && return 1
  grep -qE '^[[:space:]]*listen[[:space:]]+443[[:space:]]*;' "$f" 2>/dev/null || return 1
  sed -i -E '0,/^([[:space:]]*)listen[[:space:]]+443[[:space:]]*;/s//&\n\1listen [::]:443;/' "$f"
}

# Добавить listen [::]:80 default_server; в HTTP-блок stack.conf.
ipv6_fix_http_file() {   # <file>
  local f="$1"
  [[ -f "$f" ]] || return 1
  grep -qE '^[[:space:]]*listen[[:space:]]+\[::\]:80([[:space:]]|;)' "$f" 2>/dev/null && return 1
  grep -qE '^[[:space:]]*listen[[:space:]]+80([[:space:]]+default_server)?[[:space:]]*;' "$f" 2>/dev/null || return 1
  sed -i -E '0,/^([[:space:]]*)listen[[:space:]]+80([[:space:]]+default_server)?[[:space:]]*;/s//&\n\1listen [::]:80 default_server;/' "$f"
}

# Идемпотентно включить IPv6 на уже настроенном сервере (с откатом при ошибке).
ipv6_ingress_sync() {   # [quiet]
  local quiet="${1:-}"
  ipv6_global_present || return 0
  local changed=0 bak=""
  bak=$(mktemp -d /tmp/sm-ipv6.XXXXXX 2>/dev/null || true)
  if [[ -n "$bak" ]]; then
    [[ -n "${SNI_CONF:-}" && -f "$SNI_CONF" ]] && cp -a "$SNI_CONF" "$bak/sni.conf" 2>/dev/null || true
    [[ -n "${STACK_CONF:-}" && -f "$STACK_CONF" ]] && cp -a "$STACK_CONF" "$bak/stack.conf" 2>/dev/null || true
  fi
  if [[ -n "${SNI_CONF:-}" ]] && ipv6_fix_sni_file "$SNI_CONF"; then changed=1; fi
  if [[ -n "${STACK_CONF:-}" ]] && ipv6_fix_http_file "$STACK_CONF"; then changed=1; fi
  if (( changed )); then
    if ! nginx -t >/dev/null 2>&1; then
      [[ -n "$bak" && -f "$bak/sni.conf" ]] && cp -a "$bak/sni.conf" "$SNI_CONF" 2>/dev/null || true
      [[ -n "$bak" && -f "$bak/stack.conf" ]] && cp -a "$bak/stack.conf" "$STACK_CONF" 2>/dev/null || true
      [[ -n "$quiet" ]] || warn "IPv6: nginx -t не прошёл — правки listen [::] откатаны"
      [[ -n "$bak" ]] && rm -rf "$bak"
      return 0
    fi
    nginx_reload >/dev/null 2>&1 || true
    [[ -n "$quiet" ]] || log "nginx: включён приём IPv6 (listen [::]:443 и [::]:80)"
  fi
  [[ -n "$bak" ]] && rm -rf "$bak"
  return 0
}

# Существующие hysteria-инбаунды на IPv6-сервере слушают ''/0.0.0.0 (только IPv4).
# Переводим их listen на "::" (dual-stack). БД правим при остановленном x-ui,
# со страховочной копией (sqlite backup API) и откатом при сбое запуска.
ipv6_udp_listen_sync() {
  ipv6_global_present || return 0
  [[ -n "${XUI_DB:-}" && -f "$XUI_DB" ]] || return 0
  local n
  n=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE protocol='hysteria' AND enable=1 AND COALESCE(listen,'') IN ('','0.0.0.0');" 2>/dev/null | tr -d '[:space:]')
  [[ "$n" =~ ^[0-9]+$ ]] && (( n > 0 )) || return 0
  local bk="/root/stack-backups/x-ui-pre-ipv6udp-$(date +%Y%m%d-%H%M%S).db"
  mkdir -p /root/stack-backups 2>/dev/null || true
  local was=false
  systemctl is-active --quiet x-ui 2>/dev/null && was=true
  [[ "$was" == true ]] && systemctl stop x-ui 2>/dev/null || true
  python3 - "$XUI_DB" "$bk" <<'PYIPV6UDP' 2>/dev/null || true
import sqlite3, sys
try:
    src = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True, timeout=30)
    dst = sqlite3.connect(sys.argv[2])
    try: src.backup(dst)
    finally: dst.close(); src.close()
except Exception:
    pass
PYIPV6UDP
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" "UPDATE inbounds SET listen='::' WHERE protocol='hysteria' AND enable=1 AND COALESCE(listen,'') IN ('','0.0.0.0');" 2>/dev/null || true
  [[ "$was" == true ]] && systemctl start x-ui 2>/dev/null || true
  sleep 1
  if [[ "$was" == true ]] && ! systemctl is-active --quiet x-ui; then
    systemctl stop x-ui 2>/dev/null || true
    [[ -s "$bk" ]] && cp -f "$bk" "$XUI_DB" 2>/dev/null || true
    rm -f "${XUI_DB}-wal" "${XUI_DB}-shm" 2>/dev/null || true
    systemctl start x-ui 2>/dev/null || true
    warn "IPv6 UDP: x-ui не поднялся — listen hysteria откатан"
    return 0
  fi
  log "IPv6 UDP: hysteria-инбаунды переведены на listen :: (dual-stack): $n"
  return 0
}

get_random_port() { echo $(( ((RANDOM<<15)|RANDOM) % 49152 + 10000 )); }
gen_random_string() { head -c 4096 /dev/urandom | tr -dc 'a-zA-Z0-9' | head -c "$1"; }

# conntrack-guard: на малых ВМ таблица nf_conntrack (дефолт часто 8192) быстро
# забивается трафиком — новые соединения молча отбрасываются, сервер «тупит».
# Идемпотентно поднимаем nf_conntrack_max до 131072 (min) и hashsize=max/4;
# сохраняем в /etc/sysctl.d, чтобы пережило перезагрузку. Чужое большее
# значение не понижаем.
conntrack_tune() {
  local maxf=/proc/sys/net/netfilter/nf_conntrack_max
  local hashf=/sys/module/nf_conntrack/parameters/hashsize
  local f=/etc/sysctl.d/99-stack-conntrack.conf
  local mf=/etc/modprobe.d/99-stack-conntrack.conf
  local want=131072 want_hash=32768 cur=0 hcur=0
  [[ -r "$maxf" ]] || return 0
  cur=$(cat "$maxf" 2>/dev/null || echo 0)
  [[ "$cur" =~ ^[0-9]+$ ]] || return 0
  # текущий hashsize не понижаем (если он больше нашего — сохраняем его)
  if [[ -r "$hashf" ]]; then
    hcur=$(cat "$hashf" 2>/dev/null || echo 0)
    [[ "$hcur" =~ ^[0-9]+$ ]] || hcur=0
  fi
  (( hcur > want_hash )) && want_hash=$hcur
  # Уже всё на месте — ничего не делаем
  if (( cur >= want )) && [[ -f "$f" ]] && grep -q "nf_conntrack_max = $want" "$f" 2>/dev/null \
     && [[ -f "$mf" ]] && grep -q "hashsize=$want_hash" "$mf" 2>/dev/null; then
    return 0
  fi
  if (( cur < want )); then
    if ! sysctl -w "net.netfilter.nf_conntrack_max=$want" >/dev/null 2>&1; then
      echo "$want" > "$maxf" 2>/dev/null || { warn "conntrack: не удалось поднять nf_conntrack_max (нет прав?)"; return 0; }
    fi
  fi
  if [[ -w "$hashf" ]] && (( hcur < want_hash )); then
    echo "$want_hash" > "$hashf" 2>/dev/null || true
  fi
  mkdir -p /etc/sysctl.d /etc/modprobe.d 2>/dev/null || true
  cat > "$f" <<EOF 2>/dev/null || true
# stack-manager: conntrack-guard — на малых ВМ дефолтная таблица (8192) забивается
# '-' = optional: на boot nf_conntrack может быть ещё не загружен (ошибка — не страшна;
# фактический максимум задаёт hashsize в modprobe-опции ниже / runtime sysctl -w).
-net.netfilter.nf_conntrack_max = $want
EOF
  # hashsize — параметр модуля, через sysctl не пишется: задаём опцией modprobe
  cat > "$mf" <<EOF 2>/dev/null || true
# stack-manager: conntrack-guard (hashsize = nf_conntrack_max / 4)
options nf_conntrack hashsize=$want_hash
EOF
  sysctl -p "$f" >/dev/null 2>&1 || true
  log "conntrack: nf_conntrack_max=$want, hashsize=$want_hash (защита от забитой таблицы соединений)"
  return 0
}

port_in_use() {
  local p="$1"
  ss -Hltn "sport = :$p" 2>/dev/null | grep -q . && return 0
  ss -Huln "sport = :$p" 2>/dev/null | grep -q . && return 0
  command -v nc >/dev/null 2>&1 && { timeout 1 nc -w 1 -z 127.0.0.1 "$p" &>/dev/null; return $?; }
  return 1
}

is_port_reserved() {
  local p="$1"
  case "$p" in
    22|53|80|443|3000|4443|5432|6060|8080|8443) return 0 ;;
  esac
  (( p >= 4444 && p <= 4600 )) && return 0   # decoy-порты 4444+
  [[ "$p" == "$SSH_PORT" ]] && return 0
  [[ -n "${PANEL_PORT:-}" && "$p" == "$PANEL_PORT" ]] && return 0
  [[ -n "${SUB_PORT:-}"   && "$p" == "$SUB_PORT"   ]] && return 0
  return 1
}

make_port() {
  local p tries=0
  while (( tries < 200 )); do
    p=$(get_random_port)
    if ! port_in_use "$p" && ! is_port_reserved "$p"; then
      echo "$p"; return 0
    fi
    tries=$((tries+1))
  done
  echo "$p"
}

# =====================================================================
# УНИКАЛЬНОСТЬ SNI-ДОМЕНОВ
#   SNI_USED[домен] = backend — домены, занятые панелью/инбаундами
# =====================================================================
declare -A SNI_USED=()

sni_used_load() {
  SNI_USED=()
  [[ -f "$SNI_CONF" ]] || return 0
  local line dom be
  local _re='^[[:space:]]+([A-Za-z0-9.-]+)[[:space:]]+([A-Za-z0-9_-]+);'
  while IFS= read -r line; do
    [[ "$line" =~ $_re ]] || continue
    dom="${BASH_REMATCH[1]}"; be="${BASH_REMATCH[2]}"
    [[ "$dom" == "default" ]] && continue
    SNI_USED["$dom"]="$be"
  done < "$SNI_CONF"
  return 0
}

# Печатает backend, который уже занимает домен $1 (кроме инбаунда $2), иначе пусто
sni_domain_owner() {
  local dom="$1" self="${2:-}" be=""
  [[ -z "$dom" ]] && { echo ""; return; }
  be="${SNI_USED[$dom]:-}"
  if [[ -z "$be" && -f "$SNI_CONF" ]]; then
    be=$(grep -E "^[[:space:]]+${dom//./\\.}[[:space:]]+[A-Za-z0-9_-]+;" "$SNI_CONF" 2>/dev/null | head -1 | awk '{print $2}' | tr -d ';' || true)
    [[ -n "$be" ]] && SNI_USED["$dom"]="$be"
  fi
  [[ -n "$self" && "$be" == "inb_${self}_backend" ]] && be=""
  [[ -n "$self" && "$be" == "hysteria_${self}_web" ]] && be=""
  # Мёртвые записи (инбаунд удалён в панели, SNI-маршрут остался) не «занимают»
  # домен — иначе создание нового инбаунда на тот же домен ложно падало
  # «Домен X уже занят». БД не ответила (блокировка) — считаем занятым:
  # перестраховка от ложного «свободно» на пустом ответе sqlite.
  #
  # ВАЖНО: проверка охватывает ОБА вида backend'ов с идентификатором инбаунда:
  #   • inb_<id>_backend        — vless/trojan/naive/anytls/trusttunnel...
  #   • hysteria_<id>_web       — Hysteria2. Раньше охватывался только первый,
  #     и после удаления Hysteria2 маршрут «домен → hysteria_N_web» навсегда
  #     блокировал повторное использование его домена («уже занят»).
  local __sid=""
  if [[ "$be" =~ ^inb_([0-9]+)_backend$ ]]; then
    __sid="${BASH_REMATCH[1]}"
  elif [[ "$be" =~ ^hysteria_([0-9]+)_web$ ]]; then
    __sid="${BASH_REMATCH[1]}"
  fi
  if [[ -n "$__sid" && -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    local _cnt=""
    _cnt=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
           "SELECT COUNT(*) FROM inbounds WHERE id=$__sid;" 2>/dev/null | tr -d '[:space:]') || true
    [[ "$_cnt" == "0" ]] && be=""
  fi
  # tg web proxy: backend без id в имени (tproxy / tg_backend). Маршрут валиден,
  # пока есть живой tproxy-инбаунд; иначе запись мёртвая и домен свободен.
  if [[ ( "$be" == "tproxy" || "$be" == "tg_backend" ) && -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    local _tcount=""
    _tcount=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
              "SELECT COUNT(*) FROM inbounds WHERE protocol='tproxy';" 2>/dev/null | tr -d '[:space:]') || true
    [[ "$_tcount" == "0" ]] && be=""
  fi
  echo "$be"
}

# Мёртвые SNI-записи: строки «домен|backend|id», у которых инбаунда id уже нет
# в БД (удалён в панели, а маршрут остался). Тихо, без вывода и меню;
# БД не ответила (блокировка) — запись считается живой (перестраховка).
# Зависимости (sni_map_domains/sni_map_remove/sni_upstream_remove/nginx_reload/
# stack_del_decoy) определены в других модулях и доступны в рантайме.
sni_stale_list() {
  [[ -f "$SNI_CONF" && -n "$XUI_DB" && -f "$XUI_DB" ]] || return 0
  local dom be iid cnt
  while IFS='|' read -r dom be iid; do
    [[ "$iid" =~ ^[0-9]+$ ]] || continue
    cnt=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
          "SELECT COUNT(*) FROM inbounds WHERE id=$iid;" 2>/dev/null | tr -d '[:space:]') || true
    [[ "$cnt" == "0" ]] && echo "$dom|$be|$iid"
  done < <(sni_map_domains)
}

# Тихая авто-чистка мёртвых SNI-записей (инбаунд удалён в панели):
# map-строка + осиротевший upstream + decoy-блок + hosts-флаги БД.
# Вызывается ТОЛЬКО в явных потоках настройки/создания инбаундов — до
# проверки «домен занят», чтобы хвост удалённого инбаунда не блокировал
# повторное использование его домена. Идемпотентна; печатает каждое удаление.
sni_stale_purge_quiet() {
  local -a dead=()
  local row dom be iid
  while IFS= read -r row; do
    [[ -n "$row" ]] && dead+=("$row")
  done < <(sni_stale_list)
  [[ ${#dead[@]} -eq 0 ]] && return 0
  local _lh _lng
  _lh=$(xui_local_host_row_sql)
  _lng=$(_xui_host_ng_guard)
  for row in "${dead[@]}"; do
    IFS='|' read -r dom be iid <<<"$row"
    sni_map_remove "$dom"
    [[ -n "$be" && "$be" != "panel_backend" ]] && sni_upstream_remove "$be"
    unset "SNI_USED[$dom]" 2>/dev/null || true
    stack_del_decoy "$dom"
    sqlite3 "$XUI_DB" "DELETE FROM hosts WHERE inbound_id=$iid AND port=443 AND $_lh AND $_lng;" 2>/dev/null || true
    sqlite3 "$XUI_DB" "DELETE FROM hosts WHERE sni='$dom' AND $_lh AND $_lng;" 2>/dev/null || true
    log "Авто-чистка SNI: \"$dom\" → $be (инбаунда #$iid больше нет — удалён в панели)"
  done
  nginx_reload || true
  sni_used_load 2>/dev/null || true
  return 0
}

# Спросить SNI-домен для инбаунда: непустой, синтаксически валидный, не занятый
# другим инбаундом/панелью. Занятый домен записывается в SNI_USED.
#   $1 = имя переменной результата, $2 = id инбаунда, $3 = значение по умолчанию,
#   $4 = подпись вопроса (опционально).
# Восстановлено после ошибочного удаления в 1.0.23: вызовы остались в
# cdn/initial-setup/inbound-ops, и без определения поток создания инбаунда
# падал «command not found».
ask_sni_domain() {
  local __v="$1" __id="$2" __def="$3" d_val owner
  local __label="${4:-SNI-домен для #${__id}}"
  while :; do
    d_val=""
    ask d_val "$__label" "$__def" '^[a-zA-Z0-9.-]+$'
    # Не-TTY: пустой ответ → дефолт (EOF-петля невозможна).
    [[ -z "$d_val" && ! -t 0 ]] && d_val="$__def"
    [[ -z "$d_val" ]] && { err "Пустой домен."; continue; }
    owner=$(sni_domain_owner "$d_val" "$__id")
    if [[ -n "$owner" ]]; then
      if [[ ! -t 0 ]]; then
        # Не-TTY: переспрашивание бесполезно — EOF каждый раз вернёт тот же
        # дефолт, и валидация зациклится («уже занят» до бесконечности).
        # Подбираем свободный вариант автоматически (суффикс 2,3,…).
        local __base="${d_val%%.*}" __rest="${d_val#*.}" __n=2
        while [[ -n "$(sni_domain_owner "${__base}${__n}.${__rest}" "$__id")" && "$__n" -le 50 ]]; do
          __n=$((__n+1))
        done
        d_val="${__base}${__n}.${__rest}"
        warn "Не-TTY: домен занят ($owner) — подобран свободный: $d_val"
      else
        err "Домен $d_val уже занят ($owner). Укажите другой SNI-домен — у двух инбаундов не может быть один SNI."
        continue
      fi
    fi
    printf -v "$__v" '%s' "$d_val"
    SNI_USED["$d_val"]="inb_${__id}_backend"
    return 0
  done
}


check_domain_points_to_server() {
  local domain="$1" server_ip="${2:-}"
  [[ -z "$server_ip" ]] && server_ip=$(curl -s --max-time 5 ifconfig.me 2>/dev/null || true)
  [[ -z "$server_ip" ]] && return 0
  local resolved=""
  resolved=$(dig +short "$domain" @1.1.1.1 2>/dev/null | grep -E '^[0-9.]+$' | tail -1 || true)
  [[ -z "$resolved" ]] && resolved=$(dig +short "$domain" @8.8.8.8 2>/dev/null | grep -E '^[0-9.]+$' | tail -1 || true)
  [[ -z "$resolved" ]] && { warn "Домен $domain не резолвится"; return 1; }
  [[ "$resolved" != "$server_ip" ]] && { warn "DNS mismatch: $domain=$resolved, server=$server_ip"; return 1; }
  log "DNS OK: $domain -> $resolved"
  return 0
}

# Определяем вариант панели: LucX-форк vs оригинальный 3x-ui.
#   Маркеры в БД: триггеры lucx_shareonly_*, таблица client_inbounds,
#   фикс-теги sidecar-инбаундов (inbound-qwdtt/csqtt/tproxy).
#   Маркеры самой установки: строка «lucx» в бинарнике панели и в её
#   менеджер-скрипте x-ui.sh (у оригинального 3x-ui таких строк нет).
#   Они нужны для свежей установки LucX, где в БД ещё нет ни одного маркера:
#   триггеры/таблицы создаются миграциями панели, а sqlite3 при первом запуске
#   скрипта может быть ещё не установлен — без них мастер показывал
#   «оригинальный 3x-ui» и не предлагал LucX-протоколы.
#   XUI_BIN — тестовая точка подмены пути бинарника (по умолчанию путь
#   ExecStart юнита x-ui, затем /usr/local/x-ui/x-ui).
# Если ни одного маркера нет — считаем оригинальным 3x-ui.
# Печатает: lucx | 3x-ui | none
detect_panel_flavor() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { echo "none"; return 0; }
  local v=""
  v=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'lucx_shareonly_%' LIMIT 1;" 2>/dev/null || true)
  [[ -n "$v" ]] && { echo "lucx"; return 0; }
  v=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT name FROM sqlite_master WHERE type='table' AND name='client_inbounds' LIMIT 1;" 2>/dev/null || true)
  [[ -n "$v" ]] && { echo "lucx"; return 0; }
  v=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT 1 FROM inbounds WHERE tag IN ('inbound-qwdtt','inbound-csqtt','inbound-tproxy') LIMIT 1;" 2>/dev/null || true)
  [[ "$v" == "1" ]] && { echo "lucx"; return 0; }
  # В БД маркеров нет — смотрим саму установку панели. Работает и тогда,
  # когда sqlite3 недоступен: grep бинарника от него не зависит.
  local bin="${XUI_BIN:-}" sh=""
  if [[ -z "$bin" ]]; then
    bin=$(systemctl show x-ui -p ExecStart --no-pager 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -1 || true)
  fi
  [[ -z "$bin" || ! -f "$bin" ]] && bin="/usr/local/x-ui/x-ui"
  if [[ -f "$bin" ]] && grep -aqi lucx "$bin" 2>/dev/null; then
    echo "lucx"; return 0
  fi
  for sh in "$(dirname "$bin")/x-ui.sh" "/usr/local/x-ui/x-ui.sh"; do
    if [[ -f "$sh" ]] && grep -aqi lucx "$sh" 2>/dev/null; then
      echo "lucx"; return 0
    fi
  done
  echo "3x-ui"
}

detect_env() {
  XUI_DB=""
  local db
  for db in /etc/x-ui/x-ui.db /usr/local/x-ui/x-ui.db /opt/x-ui/x-ui.db; do
    [[ -f "$db" ]] && { XUI_DB="$db"; break; }
  done
  # какой панели принадлежит найденная БД: lucx | 3x-ui | none
  PANEL_FLAVOR=$(detect_panel_flavor)

  ADG_PRESENT=false; ADG_SERVICE=""; ADG_CONFIG=""
  local svc cfg
  for svc in AdGuardHome adguard-home adguardhome; do
    if [[ -f "/etc/systemd/system/${svc}.service" ]] || \
       systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -qE "^${svc}\.service"; then
      ADG_SERVICE="$svc"; ADG_PRESENT=true; break
    fi
  done
  for cfg in /opt/AdGuardHome/AdGuardHome.yaml /root/AdGuardHome/AdGuardHome.yaml \
             /etc/AdGuardHome.yaml /etc/adguardhome/AdGuardHome.yaml; do
    [[ -f "$cfg" ]] && { ADG_CONFIG="$cfg"; ADG_PRESENT=true; break; }
  done
  if [[ "$ADG_PRESENT" == true && -z "$ADG_SERVICE" ]]; then
    local found
    found=$(systemctl list-unit-files 2>/dev/null | grep -iE 'adguard' | awk '{print $1}' | head -1 || true)
    [[ -n "$found" ]] && ADG_SERVICE="${found%.service}"
  fi

  SSH_PORT=""
  if [[ -f /etc/ssh/sshd_config ]]; then
    SSH_PORT=$(grep -E '^[[:space:]]*Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | head -1 || true)
  fi
  SSH_PORT="${SSH_PORT:-22}"

  find_xray_bin || true
  PANEL_FLAVOR=$(detect_panel_flavor)
}

xui_get() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  sqlite3 "$XUI_DB" "SELECT value FROM settings WHERE key='$1' LIMIT 1;" 2>/dev/null | tr -d '"' || true
}

# UPSERT настройки панели (UPDATE, если ключ есть; INSERT — если нет)
xui_set_setting() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  local k="$1" v="$2"
  sqlite3 "$XUI_DB" "UPDATE settings SET value='$v' WHERE key='$k';" 2>/dev/null || true
  sqlite3 "$XUI_DB" "INSERT INTO settings (key, value) SELECT '$k','$v' WHERE NOT EXISTS (SELECT 1 FROM settings WHERE key='$k');" 2>/dev/null || true
}

# URL подписки (обратный прокси): https://<домен><subPath> — без ":443",
# 443 и так дефолтный для https; лишний порт в URL не нужен.
# subPath ОБЯЗАТЕЛЬНО с ведущим и хвостовым "/" — иначе LucX клеит токен
# вплотную к домену: https://domTOKEN вместо https://dom/путь/TOKEN
suburi_build() {
  local dom="$1" sp="${2:-}"
  [[ -z "$sp" ]] && sp=$(xui_get subPath 2>/dev/null || true)
  sp="/${sp#/}"; sp="${sp%/}/"
  [[ "$sp" == "/" ]] && sp=""
  printf 'https://%s%s' "$dom" "$sp"
}

# Консервативно определяет внешний Reality по фактическому dest/target,
# а не по закрытому списку REALITY_TARGETS.
reality_external_dest() {
  local id="$1" d=""
  d=$(sqlite3 "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),json_extract(stream_settings,'\$.realitySettings.target'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  d="${d%%:*}"
  [[ -n "$d" && "$d" != "127.0.0.1" && "$d" != "::1" && "$d" != "localhost" ]]
}

# Единая read-only классификация decoy-политики для inbound.
decoy_policy_classify() {
  local id="$1" proto="$2" stream="${3:-}"
  [[ "$proto" == "tproxy" ]] && { echo tproxy; return 0; }
  if grep -qi '"security"[[:space:]]*:[[:space:]]*"reality"' <<<"$stream"; then
    if reality_external_dest "$id"; then echo reality-external; else echo reality-local; fi
    return 0
  fi
  case "$proto" in
    openflux|open-flux)
      echo no-decoy ;;
    naive|anytls|trusttunnel|trust-tunnel|hysteria|hysteria2|qwdtt|csqtt|csqdtt|wireguard|amnezia|amneziawg|awg|mtproto|tun)
      echo unsupported ;;
    *) echo no-decoy ;;
  esac
}

is_udp_proto() {
  case "$1" in
    hysteria|hysteria2|wireguard|amnezia|amneziawg|awg|qwdtt|csqdtt|csqtt|kroute|krout|krw) return 0 ;;
    *) return 1 ;;
  esac
}

# Порты UDP-инбаундов из БД панели — ЕДИНСТВЕННЫЙ источник правды для файрвола.
# Сокет-сканирование UDP не годится: xray и резолверы плодят несвязанные
# sendto()-сокеты на ephemeral-портах, неотличимые по peer от слушателей.
udp_inbound_ports() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  sqlite3 "$XUI_DB" "SELECT id, protocol, port FROM inbounds WHERE enable=1 AND port>0;" 2>/dev/null |
  while IFS='|' read -r _id _pr _pt; do
    [[ -z "$_pt" ]] && continue
    is_udp_proto "$_pr" && echo "$_pt"
  done | sort -un
}

# Заморозка самолечения и защита БД выведены из архитектуры: отклонения
# чинятся вручную через меню. db_protect_on/off/remove — no-op заглушки,
# оставленные под существующие вызовы; отдельного состояния защиты нет.
db_protect_on() { return 0; }
db_protect_off() { return 0; }

# Для функций скрипта, осознанно меняющих защищённые ключи (dest/target,
# литералы сертов, certFile/keyFile/hostname).
#
# ВАЖНО (исправление): раньше здесь стояла RETURN-ловушка
# (`trap 'db_protect_on' RETURN`), но bash выполняет RETURN-ловушку СРАЗУ при
# возврате из самой db_protect_suspend — триггеры возвращались ДО правки, и
# каждая запись dest/сертов молча откатывалась триггером, хотя скрипт писал
# «Reality dest → …». Отсюда вечный цикл «автопочинки» каждые 2 минуты и
# расхождение конфига с работающим nginx.
#
# Теперь триггеры не роняются: ставится «аренда» (строка в sm_protect_off), при
# которой sm_prot_inb не вмешивается. Аренда снимается явно
# (db_protect_resume) либо истекает сама через 15 минут — защита не остаётся
# выключенной навсегда.
DB_PROTECT_SUSPENDED=0
db_protect_suspend() { return 0; }
db_protect_resume() { return 0; }

# =====================================================================
# ПОЛНЫЙ СНИМОК СТРОКИ ПЕРЕД ИЗМЕНЕНИЕМ (для отката «ровно как было»)
#   settings копируется по значениям (panel-journal.tsv), а inbounds/hosts
#   правятся внутри JSON-полей и строк — там снимаем ВСЮ строку целиком и
#   при откате возвращаем её дословно (столбцы читаются из схемы в момент
#   восстановления, поэтому снимок не зависит от версии схемы панели).
# =====================================================================
panel_journal_capture_row() {
  # $1 = inbounds|hosts, $2 = id
  local kind="$1" id="$2" out="" rc=0
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" || -z "$id" ]] && return 0
  [[ -f "$JOURNAL_MARK" ]] || return 0
  case "$kind" in inbounds|hosts) ;; *) return 0 ;; esac
  mkdir -p "$BACKUP_DIR" 2>/dev/null || return 0
  [[ -s "$ROWS_JOURNAL" ]] && grep -q "^${kind}	${id}	" "$ROWS_JOURNAL" 2>/dev/null && return 0
  local has=0
  has=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
        "SELECT COUNT(*) FROM $kind WHERE id=$id;" 2>/dev/null || echo 0)
  if [[ "$has" == "0" ]]; then
    printf '%s\t%s\t0\t{}\t%s\n' "$kind" "$id" "$XUI_DB" >> "$ROWS_JOURNAL" 2>/dev/null || true
    return 0
  fi
  out=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
        "SELECT json_object($(inbounds_json_pairs "$kind" "$id")) FROM $kind WHERE id=$id;")
  rc=$?
  if [[ $rc -ne 0 || -z "$out" ]]; then
    # молча терять снимок нельзя: без него откат не вернёт строку
    warn "journal: не удалось снять снимок строки $kind#$id (код $rc) — откат её не восстановит"
    return 1
  fi
  if ! printf '%s\t%s\t1\t%s\t%s\n' "$kind" "$id" "$out" "$XUI_DB" >> "$ROWS_JOURNAL" 2>/dev/null; then
    warn "journal: не удалось записать снимок $kind#$id"; return 1
  fi
  return 0
}

# "имя", <значение столбца как JSON> для всех столбцов таблицы.
#   json_extract(col,'$') отдаёт значение с сохранением типа (JSON остаётся
#   структурой, а не строкой); для скаляров (id/port) extra-клауза CASE просто
#   отдаёт значение как есть. ВАЖНО: путь именно '$', а не '$.имя' — столбец
#   сам является JSON-документом, а не объектом с ключом-именем столбца.
inbounds_json_pairs() {
  local kind="$1" col parts=""
  while IFS= read -r col; do
    [[ -z "$col" ]] && continue
    [[ -n "$parts" ]] && parts+=","
    parts+="'$col',(CASE WHEN json_valid(\"$col\") THEN json_extract(\"$col\",'\$') ELSE \"$col\" END)"
  done < <(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "PRAGMA table_info($kind);" 2>/dev/null | awk -F'|' '{print $2}')
  [[ -z "$parts" ]] && { printf "'' , NULL"; return 0; }
  printf '%s' "$parts"
}

# Обновление строки inbounds с автоматическим снимком для отката

# Сменить listen инбаунда напрямую в БД, при mode=journal — с записью прежнего
# значения в LISTEN_JOURNAL (формат читателя panel_journal_apply:
# id<TAB>значение_для_отката<TAB>db, спецзначения __NULL__/__EMPTY__).
#   $1 = id, $2 = новое значение ('' | 127.0.0.1 | 0.0.0.0 | что угодно),
#   $3 = journal|direct (по умолчанию journal)
# Первое изменение для id — приоритетное: откат возвращает исходный listen,
# а не промежуточный. Восстановлено самодостаточно: в v1.0.15 функцию удалили
# вместе со старыми journal-хелперами, а вызовы (cdn-профиль, полный откат)
# остались — слушатель молча не переключался, «command not found» гасился || true.
db_set_listen() {
  local id="$1" want="$2" mode="${3:-journal}"
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" || -z "$id" ]] && return 1
  # Значение не ограничиваем списком: в поле может лежать что угодно (в т.ч.
  # вписанное руками), и откат обязан вернуть именно его. Требование одно —
  # без кавычек и переводов строк, иначе ломается SQL-литерал.
  if [[ "$want" == *"'"* || "$want" == *$'\n'* ]]; then
    err "db_set_listen: значение listen содержит кавычку/перевод строки — запись невозможна"
    return 1
  fi
  if [[ "$mode" == "journal" ]]; then
    panel_journal_capture_row inbounds "$id" 2>/dev/null || true
    if ! awk -F'\t' -v i="$id" '$1==i{f=1} END{exit !f}' "$LISTEN_JOURNAL" 2>/dev/null; then
      local old enc
      old=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
            "SELECT CASE WHEN listen IS NULL THEN '__NULL__' WHEN listen='' THEN '__EMPTY__' ELSE listen END FROM inbounds WHERE id=$id;" 2>/dev/null || true)
      enc="${old:-__EMPTY__}"
      mkdir -p "$BACKUP_DIR" 2>/dev/null || true
      printf '%s\t%s\t%s\n' "$id" "$enc" "$XUI_DB" >> "$LISTEN_JOURNAL" 2>/dev/null || true
    fi
  fi
  local sq; sq=$(sql_escape "$want")
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
    "UPDATE inbounds SET listen='$sq' WHERE id=$id AND COALESCE(listen,'') <> '$sq';" 2>/dev/null || true
  return 0
}

# Строка hosts/восстановление всей строки — та же логика для таблицы hosts



# Применить журнал в обратном порядке: вернуть старые значения.
# $1 = 1 — тихо (журнал отката, без интерактива)
panel_journal_apply() {
  local quiet="${1:-0}" n_set=0 n_listen=0 n_rows=0 skipped=0
  local key val db id set_clause
  if [[ -s "$PANEL_JOURNAL" ]]; then
    db_protect_off
    while IFS=$'\t' read -r _kind key val db; do
      [[ -z "$key" || -z "$db" || ! -f "$db" ]] && { skipped=$((skipped+1)); continue; }
      case "$val" in
        __NULL__)
          "$DB_BIN" "$db" "DELETE FROM settings WHERE key='$key';" >/dev/null 2>&1 \
            && n_set=$((n_set+1)) || skipped=$((skipped+1)) ;;
        *)
          local sq=""
          if [[ "$val" == "__EMPTY__" ]]; then sq=""; else sq=$(sql_escape "$val"); fi
          "$DB_BIN" "$db" "UPDATE settings SET value='$sq' WHERE key='$key';" >/dev/null 2>&1 \
            && n_set=$((n_set+1)) || skipped=$((skipped+1)) ;;
      esac
    done < "$PANEL_JOURNAL"
  fi
  if [[ -s "$ROWS_JOURNAL" ]]; then
    db_protect_off
    local rf="" rsql=""
    rf=$(mktemp /tmp/stack-rows.XXXXXX 2>/dev/null || true)
    if [[ -n "$rf" ]]; then
      rsql="$rf.sql"
      # Готовим SQL по снимкам строк. Пишем во ФАЙЛ явным utf-8: через
      # sys.stdout нельзя — скрипт выставляет LC_ALL=C, и кириллица в значениях
      # роняет python с UnicodeEncodeError (откат при этом молча ничего не делал).
      # Значения экранируются как JSON-строки, поэтому возврат дословный.
      command -v python3 >/dev/null 2>&1 && python3 - "$ROWS_JOURNAL" "$rsql" >/dev/null 2>"$rf.err" <<'PYROWS'
import json, os, sqlite3, sys

path, outpath = sys.argv[1], sys.argv[2]

def lit(v):
    # В SQL-литерал строку отдаём В ОДИНАРНЫХ кавычках: json.dumps даёт двойные,
    # а SQLite считает "..." идентификатором и падает «unrecognized token».
    # Одинарные кавычки внутри значения удваиваем — так требует SQL.
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    if isinstance(v, (dict, list)):
        # json.loads разобрал JSON-колонку в объект — назад в JSON, а НЕ через
        # str(): str(dict) даёт одинарные кавычки и пишет в БД мусор вместо JSON
        return "'" + json.dumps(v, ensure_ascii=False).replace("'", "''") + "'"
    return "'" + str(v).replace("'", "''") + "'"

stmts = []
with open(path, encoding="utf-8", errors="replace") as fh:
    lines = [l.rstrip("\n") for l in fh if l.strip()]
# обратный порядок: последняя зафиксированная строка восстанавливается первой
for ln in reversed(lines):
    parts = ln.split("\t")
    if len(parts) < 4:
        continue
    kind, rid, existed, js = parts[0], parts[1], parts[2], parts[3]
    db = parts[4] if len(parts) > 4 else ""
    # Инбаунды никогда не откатываем и не удаляем: они должны остаться.
    if kind not in ("hosts",) or not db or not os.path.exists(db):
        continue
    try:
        data = json.loads(js) if js else {}
    except Exception:
        data = {}
    if existed != "1" or not data:
        stmts.append("DELETE FROM %s WHERE id=%s;" % (kind, rid))
        continue
    try:
        con = sqlite3.connect(db, timeout=10)
        cols = [r[1] for r in con.execute("PRAGMA table_info(%s)" % kind).fetchall()]
        con.close()
    except Exception:
        continue
    use = [c for c in cols if c in data]
    if not use:
        continue
    col_sql = ",".join('"%s"' % c.replace('"', '""') for c in use)
    vals = ",".join(lit(data[c]) for c in use)
    stmts.append("INSERT OR REPLACE INTO %s (%s) VALUES (%s);" % (kind, col_sql, vals))
with open(outpath, "w", encoding="utf-8", errors="replace") as fo:
    fo.write("\n".join(stmts) + ("\n" if stmts else ""))
PYROWS
      if [[ -s "$rsql" ]]; then
        # один вызов sqlite3 на все строки: быстрее и не теряет ошибки по одной
        if sqlite3 -cmd ".timeout 3000" "$XUI_DB" < "$rsql" >/dev/null 2>&1; then
          n_rows=$(grep -c . "$rsql" 2>/dev/null || echo 0)
        else
          warn "journal: SQL восстановления строк не выполнился целиком (см. вывод sqlite3 вручную)"
          skipped=$((skipped+1))
        fi
      elif [[ -s "$rf.err" ]]; then
        # молчать нельзя: это ровно тот случай, когда откат «прошёл», а строки не вернулись
        warn "journal: не удалось подготовить восстановление строк inbounds/hosts:"
        head -3 "$rf.err" 2>/dev/null | sed 's/^/    /'
        skipped=$((skipped+1))
      fi
      rm -f "$rf" "$rsql" "$rf.err" 2>/dev/null || true
    fi
  fi
  if [[ -s "$LISTEN_JOURNAL" ]]; then
    db_protect_off
    while IFS=$'\t' read -r id val db; do
      [[ -z "$id" || -z "$db" || ! -f "$db" ]] && { skipped=$((skipped+1)); continue; }
      case "$val" in
        __NULL__)  set_clause="listen=NULL" ;;
        __EMPTY__) set_clause="listen=''" ;;
        *)         set_clause="listen='$(sql_escape "$val")'" ;;
      esac
      "$DB_BIN" "$db" "UPDATE inbounds SET $set_clause WHERE id=$id;" >/dev/null 2>&1 \
        && n_listen=$((n_listen+1)) || skipped=$((skipped+1))
    done < "$LISTEN_JOURNAL"
    unset set_clause
  fi
  if [[ "$quiet" != "1" ]]; then
    log "Журнал отката: настроек панели восстановлено $n_set, listen инбаундов $n_listen, строк inbounds/hosts $n_rows${skipped:+, пропущено: $skipped}"
  fi
  [[ "$n_set" -gt 0 || "$n_listen" -gt 0 || "$n_rows" -gt 0 || "$skipped" -gt 0 ]]
}

panel_journal_clear() {
  rm -f "$PANEL_JOURNAL" "$LISTEN_JOURNAL" "$ROWS_JOURNAL" "$JOURNAL_MARK" 2>/dev/null || true
}

# Панель держит состояние в памяти — настройки пишем только при остановленной
# панели, иначе при рестарте панель перетрёт правку своим состоянием.
stop_xui_for_edit() {
  if systemctl is-active --quiet x-ui 2>/dev/null; then
    systemctl stop x-ui >/dev/null 2>&1 || true
    sleep 1
  fi
}

proto_remark() {
  local proto="$1" stream="${2:-}"
  case "$proto" in
    vless) grep -q '"security": *"reality"' <<<"$stream" && echo "reality" || echo "vless" ;;
    trusttunnel|trust-tunnel) echo "trusttunnel" ;;
    naive|naiveproxy) echo "naive" ;;
    mtproto) echo "mtproto" ;;
    hysteria|hysteria2) echo "hysteria2" ;;
    qwdtt) echo "qwdtt" ;;
    csqtt|csqdtt) echo "csqtt" ;;
    tproxy) echo "webproxy" ;;
    awg|amneziawg|wireguard) echo "awg" ;;
    *) echo "$proto" ;;
  esac
}

# Название инбаунда для remark. Страна определяется один раз по внешнему IPv4
# сервера и кэшируется: это не зависит от SNI/домена и не требует ручного ввода.
# Пример: «🇩🇪 VLESS TCP Reality», «🇩🇪 Naive», «🇩🇪 VLESS TCP Reality №2».
SERVER_COUNTRY_CACHE="/root/stack-backups/server-country-code"
server_country_code() {
  local cc=""
  if [[ -s "$SERVER_COUNTRY_CACHE" ]]; then
    cc=$(tr -d '[:space:]' < "$SERVER_COUNTRY_CACHE" 2>/dev/null || true)
  fi
  if [[ ! "$cc" =~ ^[A-Z]{2}$ ]]; then
    cc=$(curl -4 -fsS --connect-timeout 3 --max-time 6 https://ipapi.co/country/ 2>/dev/null | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]' || true)
    [[ "$cc" =~ ^[A-Z]{2}$ ]] && { mkdir -p "$(dirname "$SERVER_COUNTRY_CACHE")" 2>/dev/null || true; printf '%s\n' "$cc" > "$SERVER_COUNTRY_CACHE" 2>/dev/null || true; }
  fi
  printf '%s' "$cc"
}
country_flag() {
  # Флаг хранится в remark как настоящий Unicode emoji (две regional
  # indicator-буквы), а не как текстовая замена [SE]. Печатаем его через
  # Python, чтобы не зависеть от особенностей printf/локали Bash.
  local cc="${1^^}"
  [[ "$cc" =~ ^[A-Z]{2}$ ]] || return 0
  python3 - "$cc" <<'PYFLAG'
import sys
cc = sys.argv[1].upper()
if len(cc) == 2 and cc.isascii() and cc.isalpha():
    print(''.join(chr(127397 + ord(c)) for c in cc), end='')
PYFLAG
}
inbound_remark_base() {
  local proto="$1" transport="$2" security="$3" label=""
  case "$proto:$transport:$security" in
    vless:tcp:reality) label="VLESS TCP Reality" ;;
    vless:tcp:tls)     label="VLESS TCP TLS" ;;
    vless:xhttp:reality) label="VLESS XHTTP Reality" ;;
    vless:xhttp:tls)   label="VLESS XHTTP TLS" ;;
    vless:xhttp:*)     label="VLESS XHTTP" ;;
    vless:*)           label="VLESS" ;;
    naive:* )          label="Naive" ;;
    trusttunnel:*|trust-tunnel:*) label="TrustTunnel" ;;
    anytls:*)          label="AnyTLS" ;;
    trojan:*)          label="Trojan" ;;
    shadowsocks:*)     label="Shadowsocks" ;;
    hysteria:*|hysteria2:*) label="Hysteria2" ;;
    qwdtt:*)           label="QWDT" ;;
    csqtt:*)           label="CSQTT" ;;
    tproxy:*)          label="TG Web Proxy" ;;
    # AWG: версия берём из transport (awg31/awg20) — имя инбаунда обязано
    # показывать версию AmneziaWG, а не просто «Awg».
    awg:awg31:*)       label="AmneziaWG 3.1" ;;
    awg:awg20:*)       label="AmneziaWG 2.0" ;;
    awg:*)             label="AmneziaWG" ;;
    *)                 label="${proto^}" ;;
  esac
  printf '%s' "$label"
}
# Добавляет флаг страны к уже созданным стандартным именам инбаундов.
# Нужен для миграции: старые записи могли быть созданы, когда geo-API был
# временно недоступен, поэтому у них remark остался без флага.
backfill_country_remarks() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  local cc flag id proto stream remark transport security base new suffix
  cc=$(server_country_code)
  flag=$(country_flag "$cc")
  [[ -n "$flag" ]] || return 0
  while IFS='|' read -r id proto stream remark; do
    [[ -n "$id" && -n "$remark" && "$remark" != "$flag"* ]] || continue
    transport=$(grep -oE '"network"[[:space:]]*:[[:space:]]*"[^"]+' <<<"$stream" | head -1 | sed 's/.*"//')
    security=$(grep -oE '"security"[[:space:]]*:[[:space:]]*"[^"]+' <<<"$stream" | head -1 | sed 's/.*"//')
    [[ -n "$transport" ]] || transport="tcp"
    [[ -n "$security" ]] || security="none"
    base=$(inbound_remark_base "$proto" "$transport" "$security")
    if [[ "$remark" == "$base" ]]; then
      new="$flag $remark"
    elif [[ "$remark" =~ ^${base//\/\\}[^0-9]*№[0-9]+$ ]]; then
      suffix="${remark#"$base"}"
      new="$flag $base$suffix"
    elif [[ "$remark" == *"$base"* ]]; then
      # В старых версиях emoji-флаг мог сохраниться как «����».
      # Восстанавливаем имя по протоколу и оставляем возможный №N.
      suffix="${remark#*"$base"}"
      new="$flag $base$suffix"
    else
      continue
    fi
    sqlite3 "$XUI_DB" "UPDATE inbounds SET remark='$(sql_escape "$new")' WHERE id=$id;" 2>/dev/null || true
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,COALESCE(stream_settings,''),COALESCE(remark,'') FROM inbounds WHERE enable=1;" 2>/dev/null || true)
}

# Возвращает remark с порядковым номером только при повторе того же типа.
inbound_remark_next() {
  local proto="$1" transport="$2" security="$3" base flag prefix n=1 max=0 r suffix
  base=$(inbound_remark_base "$proto" "$transport" "$security")
  flag=$(country_flag "$(server_country_code)")
  prefix="${flag:+$flag }$base"
  while IFS= read -r r; do
    [[ "$r" == "$prefix" ]] && (( max < 1 )) && max=1
    local re="^${prefix//\/\\} №([0-9]+)$"
    if [[ "$r" =~ $re ]]; then
      n="${BASH_REMATCH[1]}"; (( n > max )) && max=$n
    fi
  done < <(sqlite3 "$XUI_DB" "SELECT COALESCE(remark,'') FROM inbounds WHERE remark IS NOT NULL;" 2>/dev/null || true)
  (( max > 0 )) && printf '%s №%d' "$prefix" "$((max+1))" || printf '%s' "$prefix"
}

# IP сервера (IPv4) — для subHost у tunnel-протоколов
server_ip4() {
  local ip=""
  ip=$(curl -4 -s --connect-timeout 4 --max-time 8 ifconfig.me 2>/dev/null | tr -d '[:space:]')
  [[ -z "$ip" ]] && ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  echo "$ip"
}

# Триггеры синхронизации клиентов qwdtt/csqtt/tproxy (как в lucx-ui-pro):
# клиенты хранятся в clients+client_inbounds, а inbounds.settings[].clients зеркалится
ensure_shareonly_triggers() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  sqlite3 "$XUI_DB" <<'SQL' 2>/dev/null || true
UPDATE inbounds
SET settings = json_set(
  CASE WHEN json_valid(settings) THEN settings ELSE '{}' END,
  '$.clients',
  CASE WHEN json_type(json_extract(settings, '$.clients')) = 'array'
       THEN json_extract(settings, '$.clients')
       ELSE json('[]') END
)
WHERE protocol IN ('qwdtt','csqtt','tproxy','awg');
DROP TRIGGER IF EXISTS lucx_shareonly_clients_ins;
DROP TRIGGER IF EXISTS lucx_shareonly_clients_del;
CREATE TRIGGER lucx_shareonly_clients_ins
AFTER INSERT ON client_inbounds
WHEN EXISTS (SELECT 1 FROM inbounds WHERE id = NEW.inbound_id AND protocol IN ('qwdtt','csqtt','tproxy','awg'))
BEGIN
  UPDATE inbounds SET settings = json_insert(
    json_set(
      settings,
      '$.clients',
      CASE WHEN json_type(json_extract(settings, '$.clients')) = 'array'
           THEN json_extract(settings, '$.clients')
           ELSE json('[]') END
    ),
    '$.clients[#]',
    json_object(
      'email', COALESCE((SELECT email FROM clients WHERE id = NEW.client_id), ''),
      'enable', json('true')
    )
  )
  WHERE id = NEW.inbound_id
    AND COALESCE((SELECT email FROM clients WHERE id = NEW.client_id), '') != ''
    AND NOT EXISTS (
      SELECT 1 FROM json_each(
        CASE WHEN json_type(json_extract(inbounds.settings, '$.clients')) = 'array'
             THEN json_extract(inbounds.settings, '$.clients')
             ELSE json('[]') END
      )
      WHERE json_extract(value, '$.email') = (SELECT email FROM clients WHERE id = NEW.client_id)
    );
END;
CREATE TRIGGER lucx_shareonly_clients_del
AFTER DELETE ON client_inbounds
WHEN EXISTS (SELECT 1 FROM inbounds WHERE id = OLD.inbound_id AND protocol IN ('qwdtt','csqtt','tproxy','awg'))
BEGIN
  UPDATE inbounds SET settings = json_set(
    settings,
    '$.clients',
    (
      SELECT json_group_array(json(value))
      FROM json_each(
        CASE WHEN json_type(json_extract(inbounds.settings, '$.clients')) = 'array'
             THEN json_extract(inbounds.settings, '$.clients')
             ELSE json('[]') END
      )
      WHERE json_extract(value, '$.email') != (SELECT email FROM clients WHERE id = OLD.client_id)
         OR (SELECT email FROM clients WHERE id = OLD.client_id) IS NULL
    )
  )
  WHERE id = OLD.inbound_id;
END;
SQL
}

# Камуфляж-сайт для tproxy: НЕЙТРАЛЬНАЯ заглушка (blog), НЕ связанная с Telegram —
# мимикрия под Telegram на tg-домене = прямая подсказка, что за ним tg-прокси.
ensure_tproxy_site() {
  mkdir -p /var/www/html 2>/dev/null || true
  rm -f /var/www/html/telegram.html 2>/dev/null || true   # след прошлой версии
  # перезаписываем ВСЕГДА: пустышка/старый index = белый лист для посторонних
  if [[ -n "$DECOY_TPL_DIR" && -f "$DECOY_TPL_DIR/blog.html" ]]; then
    cp -f "$DECOY_TPL_DIR/blog.html" /var/www/html/index.html 2>/dev/null || true
  elif [[ ! -s /var/www/html/index.html ]]; then
    printf '%s\n' \
      '<!DOCTYPE html><html><head><meta charset="utf-8"><title></title></head><body></body></html>' \
      > /var/www/html/index.html
  fi
  chmod 644 /var/www/html/index.html 2>/dev/null || true
}

# открыть UDP-порты в UFW, если он активен
ufwd_allow_udp() {
  command -v ufw >/dev/null 2>&1 || return 0
  ufw status 2>/dev/null | grep -q "Status: active" || return 0
  local p
  for p in "$@"; do ufw allow "$p/udp" >/dev/null 2>&1 || true; done
}

# =====================================================================
# ADGUARD HOME
# =====================================================================
# свободный порт для web-UI AdGuard: 3000, если занят — первый свободный из 3001..3099
adg_pick_port() {
  local p="$ADG_WEB_PORT" i
  if port_in_use "$p"; then
    for i in $(seq 3001 3099); do
      port_in_use "$i" || { p=$i; break; }
    done
  fi
  ADG_WEB_PORT="$p"
}

# bcrypt-хэш для AdGuard (Go bcrypt понимает $2a/$2b/$2y): python3 → htpasswd
adg_bcrypt() {
  local pw="$1" h=""
  if command -v python3 >/dev/null 2>&1; then
    # 1) pip-модуль bcrypt (основной; модуль crypt УДАЛЁН из Python 3.13+)
    h=$(python3 -c 'import sys
try:
    import bcrypt
    sys.stdout.write(bcrypt.hashpw(sys.argv[1].encode(), bcrypt.gensalt(10)).decode())
except Exception:
    sys.exit(1)' "$pw" 2>/dev/null || true)
    [[ "$h" == \$2* ]] && { echo "$h"; return 0; }
    # 2) stdlib crypt (Python < 3.13)
    h=$(python3 -c 'import sys
try:
    import crypt
    sys.stdout.write(crypt.crypt(sys.argv[1], crypt.mksalt(crypt.METHOD_BLOWFISH)))
except Exception:
    sys.exit(1)' "$pw" 2>/dev/null || true)
    [[ "$h" == \$2* ]] && { echo "$h"; return 0; }
  fi
  # 3) htpasswd (ставим apache2-utils при необходимости)
  command -v htpasswd >/dev/null 2>&1 || apt-get install -y apache2-utils >/dev/null 2>&1 || true
  if command -v htpasswd >/dev/null 2>&1; then
    h=$(htpasswd -bnBC 10 "" "$pw" 2>/dev/null | tr -d ':\n' || true)
    [[ "$h" == \$2* ]] && { echo "$h"; return 0; }
  fi
  return 1
}

# записать админа AdGuard (заменяет всех пользователей; пропускает визард первого запуска)
adg_set_admin() {
  local cfg="$ADG_CONFIG" user="$1" pass="$2"
  if [[ -z "$cfg" || ! -f "$cfg" ]]; then
    local c2
    for c2 in /opt/AdGuardHome/AdGuardHome.yaml /root/AdGuardHome/AdGuardHome.yaml \
              /etc/AdGuardHome.yaml /etc/adguardhome/AdGuardHome.yaml; do
      [[ -f "$c2" ]] && { cfg="$c2"; ADG_CONFIG="$c2"; break; }
    done
  fi
  [[ -z "$cfg" || ! -f "$cfg" ]] && { err "adg_set_admin: AdGuardHome.yaml не найден (ADG_CONFIG='$ADG_CONFIG')"; return 1; }
  local hash
  hash=$(adg_bcrypt "$pass") || { err "adg_set_admin: не удалось создать bcrypt-хэш (нет python3-bcrypt и htpasswd)"; return 1; }
  local svc="${ADG_SERVICE:-AdGuardHome}"
  systemctl stop "$svc" 2>/dev/null || true
  if grep -q '^users:' "$cfg"; then
    # заменяем ВЕСЬ блок users (до следующей строки верхнего уровня) — иначе
    # старый вложенный password: остаётся рядом с новым → yaml не парсится
    awk -v n="  - name: $user" -v p="    password: $hash" '
      /^users:/ { print; print n; print p; inu=1; next }
      inu && /^[^ #]/ { inu=0 }
      inu { next }
      { print }
    ' "$cfg" > "$cfg.new" && mv "$cfg.new" "$cfg"
  else
    printf 'users:\n  - name: %s\n    password: %s\n' "$user" "$hash" >> "$cfg"
  fi
  systemctl start "$svc" 2>/dev/null || true
  sleep 1
  return 0
}

# bootstrap конфига AdGuard при ЧИСТОЙ установке: без yaml сервис висит
# в режиме визарда на 0.0.0.0:3000. Конфиг НЕ пишем руками (схема меняется
# между версиями) — проходим официальный визард через его API: AdGuard сам
# генерирует родной AdGuardHome.yaml (web 127.0.0.1, DNS bind 127.0.0.1:53).
adg_bootstrap_config() {
  local admin_pass="$1"
  local cfg="${ADG_CONFIG:-/opt/AdGuardHome/AdGuardHome.yaml}"
  local dir; dir=$(dirname "$cfg")
  mkdir -p "$dir/data" "$dir/filters" 2>/dev/null || true
  systemctl start "$ADG_SERVICE" 2>/dev/null || true
  sleep 2
  local code=""
  code=$(curl -s -o /tmp/.agh-install.json -w '%{http_code}' --max-time 20 \
    -X POST http://127.0.0.1:3000/control/install/configure \
    -H 'Content-Type: application/json' \
    -d "{\"web\":{\"ip\":\"127.0.0.1\",\"port\":$ADG_WEB_PORT},\"dns\":{\"ip\":\"127.0.0.1\",\"port\":53},\"username\":\"admin\",\"password\":\"$admin_pass\"}" 2>/dev/null) || true
  if [[ "$code" != "200" ]]; then
    err "AdGuard wizard API не ответил 200 (got: $code)"
    head -c 300 /tmp/.agh-install.json 2>/dev/null; echo
    return 1
  fi
  # сервис перезапускается сам — ждём новый порт
  local i
  for i in 1 2 3 4 5 6; do
    ss -tlnH "sport = :$ADG_WEB_PORT" 2>/dev/null | grep -q . && break
    sleep 2
  done
  if ! ss -tlnH "sport = :$ADG_WEB_PORT" 2>/dev/null | grep -q .; then
    err "AdGuard не поднялся на 127.0.0.1:$ADG_WEB_PORT после визарда"
    return 1
  fi
  ADG_CONFIG="$cfg"
  # upstream'ы → Cloudflare/Google (дефолт визарда — quad9)
  curl -s -o /dev/null --max-time 10 -u "admin:$admin_pass" \
    -X POST "http://127.0.0.1:$ADG_WEB_PORT/control/dns_config" \
    -H 'Content-Type: application/json' \
    -d '{"upstream_dns":["https://dns.cloudflare.com/dns-query","8.8.8.8"],"bootstrap_dns":["1.1.1.1","8.8.8.8"]}' 2>/dev/null || true
  log "AdGuard: конфиг создан визард-API (web 127.0.0.1:$ADG_WEB_PORT · DNS 127.0.0.1:53 · admin/admin_pass)"
  return 0
}

# фактический web-порт AdGuard: при включённом TLS — tls.port_https (UI+DoH),
# иначе — порт из http.address
adg_config_port() {
  local cfg="$ADG_CONFIG"
  if [[ -z "$cfg" || ! -f "$cfg" ]]; then echo "$ADG_WEB_PORT"; return; fi
  local tls_en="" p=""
  tls_en=$(awk '/^tls:/{f=1;next} /^[^ ]/{f=0} f && /^  enabled:/{print $2; exit}' "$cfg" 2>/dev/null | tr -d '"')
  if [[ "$tls_en" == "true" ]]; then
    p=$(awk '/^tls:/{f=1;next} /^[^ ]/{f=0} f && /^  port_https:/{print $2; exit}' "$cfg" 2>/dev/null)
    if [[ -n "$p" && "$p" != "0" ]]; then echo "$p"; return; fi
  fi
  p=$(awk '/^http:/{f=1;next} /^[^ ]/{f=0} f && /^  address:/{n=split($2,a,":"); print a[n]; exit}' "$cfg" 2>/dev/null | tr -d '"')
  echo "${p:-$ADG_WEB_PORT}"
}

install_adguard_home() {
  line; echo -e "${B}   УСТАНОВКА ADGUARD HOME${N}"; line
  detect_env
  [[ "$ADG_PRESENT" == true ]] && { log "AdGuard Home уже установлен"; return 0; }
  warn "AdGuard Home не найден — устанавливаю (вопрос задаётся один раз, в начале скрипта)."

  log "Запуск установщика AdGuard Home..."
  if ! curl -s -S -L "$ADG_INSTALL_URL" | sh -s -- -v; then
    err "Ошибка установки AdGuard Home"; return 1
  fi
  sleep 3
  detect_env
  [[ "$ADG_PRESENT" != true ]] && { err "AdGuardHome.service не найден"; return 1; }

  log "AdGuard Home установлен: $ADG_SERVICE"
  adg_pick_port
  local adg_user="${U_ADG_USER:-admin}" adg_pass=""
  adg_pass=$(openssl rand -base64 18 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 16)
  [[ -z "$adg_pass" ]] && adg_pass="AdG$(date +%s)"
  # чистая установка: конфига нет (режим визарда) → создаём через wizard-API
  if [[ -z "$ADG_CONFIG" || ! -f "$ADG_CONFIG" ]]; then
    adg_bootstrap_config "$adg_pass" || warn "Bootstrap AdGuardHome.yaml не удался — настройте вручную"
  fi
  configure_adguard_local || warn "Настройте bind вручную"

  # автоматические учётные данные админа — визард не нужен
  adg_user="${U_ADG_USER:-admin}" adg_pass=""
  adg_pass=$(openssl rand -base64 18 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 16)
  [[ -z "$adg_pass" ]] && adg_pass="AdG$(date +%s)"
  if adg_set_admin "$adg_user" "$adg_pass"; then
    {
      echo "AdGuard Home — $(date '+%F %T')"
      echo "  URL:    https://<домен-панели>/          (после п.1, decoy=adguard)"
      echo "  DoH:    https://<домен-панели>/dns-query"
      echo "  Логин:  $adg_user"
      echo "  Пароль: $adg_pass"
    } > /root/adguard-credentials.txt 2>/dev/null || true
    chmod 600 /root/adguard-credentials.txt 2>/dev/null || true
  fi

  # СЕРТ для AdGuard: приоритет — серт, вписанный в x-ui (в т.ч. из меню x-ui),
  # затем subDomain/wildcard через cert_paths; без всего — самоподписанный fallback.
  local _adg_cert="" _adg_key="" _adg_cp="" _adg_dom="" _adg_pline=""
  _adg_pline=$(panel_cert_from_db) || true
  if [[ -n "$_adg_pline" ]]; then
    _adg_cert="${_adg_pline%% *}"; _adg_key=$(echo "$_adg_pline" | awk '{print $2}')
  else
    _adg_dom=$(xui_get subDomain 2>/dev/null || true)
    [[ -n "$_adg_dom" ]] && _adg_cp=$(cert_paths "$_adg_dom" 2>/dev/null || true)
    if [[ -z "$_adg_cp" && -f "$WILDCARD_STATE" ]]; then
      _adg_dom=$(head -n 1 "$WILDCARD_STATE" 2>/dev/null | tr -d '[:space:]')
      [[ -n "$_adg_dom" ]] && _adg_cp=$(cert_paths "adg.$_adg_dom" 2>/dev/null || true)
    fi
    [[ -n "$_adg_cp" ]] && { _adg_cert="${_adg_cp%% *}"; _adg_key="${_adg_cp##* }"; }
  fi

  configure_adguard_doh "" "$_adg_cert" "$_adg_key" || warn "DoH-настройка AdGuardHome.yaml не применена автоматически"

  echo
  line
  log "AdGuard Home установлен и настроен:"
  echo "   web:     127.0.0.1:$ADG_WEB_PORT (снаружи — только https://<домен-панели>/)"
  echo "   DoH:     https://<домен-панели>/dns-query"
  echo "   логин:   $adg_user"
  echo "   пароль:  $adg_pass"
  echo "   → сохранено в /root/adguard-credentials.txt"
  line

  # SNI-стек уже поднят? Сразу вешаем AdGuard за домен панели — иначе
  # nginx-правила появились бы только после перезапуска п.1 и сайт «не открывался».
  if grep -q "listen 127.0.0.1:4443" "$STACK_CONF" 2>/dev/null; then
    panel_decoy_apply adguard || warn "nginx-локация AdGuard не применилась — перезапусти п.1 «Первичная настройка»"
  fi
}
# AdGuard + DoH за nginx (v0.107.79+): plain DoH (allow_unencrypted_doh) больше
# не поддерживается — включаем в AdGuard РОДНОЙ HTTPS на 127.0.0.1:$ADG_WEB_PORT
# (web UI + /dns-query на одном порту) с wildcard/панельным сертификатом.
# nginx затем проксирует location / → https://127.0.0.1:$ADG_WEB_PORT.
#   dns.bind_hosts → 127.0.0.1 (plain DNS только для самого сервера)
# Аргументы: configure_adguard_doh [admin_pass] [cert] [key]
#   без серта — самоподписанный (nginx всё равно терминирует TLS с verify off)
configure_adguard_doh() {
  local adg_pass="${1:-}" cert="${2:-}" key="${3:-}"
  local cfg="$ADG_CONFIG"
  [[ -z "$cfg" || ! -f "$cfg" ]] && return 1

  # фактический порт из http.address конфига (дефолт ADG_WEB_PORT может врать)
  local cfg_port=""
  cfg_port=$(awk '/^http:/{f=1;next} /^[^ ]/{f=0} f && /^  address:/{n=split($2,a,":"); print a[n]; exit}' "$cfg" 2>/dev/null | tr -d '"')
  [[ -n "$cfg_port" && "$cfg_port" != "null" ]] && ADG_WEB_PORT="$cfg_port"

  # сертификат: панельный/wildcard или самоподписанный fallback
  if [[ -z "$cert" || ! -f "$cert" || -z "$key" || ! -f "$key" ]]; then
    local tdir="/etc/nginx/adguard-tls"
    mkdir -p "$tdir" 2>/dev/null || true
    if [[ ! -f "$tdir/adguard.crt" || ! -f "$tdir/adguard.key" ]]; then
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "$tdir/adguard.key" -out "$tdir/adguard.crt" -days 3650 -nodes \
        -subj "/CN=adguard.local" 2>/dev/null || true
    fi
    [[ -f "$tdir/adguard.crt" ]] && { cert="$tdir/adguard.crt"; key="$tdir/adguard.key"; }
  fi

  systemctl stop "$ADG_SERVICE" 2>/dev/null || true
  sleep 1
  cp "$cfg" "$cfg.bak.$(date +%s)" 2>/dev/null || true

  # dns.bind_hosts → 127.0.0.1
  awk '
    /^dns:/  { in_dns=1; print; next }
    /^[^ ]/ && !/^dns:/ { in_dns=0 }
    in_dns && /^  bind_hosts:/ {
      print "  bind_hosts:"
      print "    - 127.0.0.1"
      skip_list=1
      next
    }
    skip_list && /^    - / { next }
    skip_list && !/^    - / { skip_list=0 }
    { print }
  ' "$cfg" > "$cfg.new" && mv "$cfg.new" "$cfg"

  # plain-http (админка) уводим на соседний порт: дубликат порта с https запрещён
  local plain_port=""
  local cand=$((ADG_WEB_PORT + 1)) j
  for j in 1 2 3 4 5; do
    if ! port_in_use "$cand"; then plain_port=$cand; break; fi
    cand=$((cand + 1))
  done
  [[ -z "$plain_port" ]] && plain_port=$((ADG_WEB_PORT + 1))
  awk -v pp="$plain_port" '
    /^http:/ { f=1; print; next }
    /^[^ ]/ && !/^http:/ { f=0 }
    f && /^  address:/ { print "  address: 127.0.0.1:" pp; next }
    { print }
  ' "$cfg" > "$cfg.new" && mv "$cfg.new" "$cfg"

  # tls: → enabled + порт https = web порт (UI и DoH на одном порту, TLS на AdGuard)
  # ВАЖНО: в новых версиях (schema 34+) пути серта — certificate_path/private_key_path
  # (certificate_chain/private_key — это САМО PEM-содержимое).
  if grep -q "^tls:" "$cfg"; then
    awk -v ph="$ADG_WEB_PORT" -v sn="${ADG_SNI:-$PANEL_DOMAIN}" -v crt="$cert" -v key="$key" '
      /^tls:/ { in_tls=1; print; next }
      /^[^ ]/ && !/^tls:/ { in_tls=0 }
      in_tls && /^  enabled:/               { print "  enabled: true"; next }
      in_tls && /^  server_name:/           { print "  server_name: \"" sn "\""; next }
      in_tls && /^  force_https:/           { print "  force_https: false"; next }
      in_tls && /^  port_https:/            { print "  port_https: " ph; next }
      in_tls && /^  port_dns_over_tls:/     { print "  port_dns_over_tls: 0"; next }
      in_tls && /^  port_dns_over_quic:/    { print "  port_dns_over_quic: 0"; next }
      in_tls && /^  port_privileged_https:/ { print "  port_privileged_https: 0"; next }
      in_tls && /^  port_dnscrypt:/         { print "  port_dnscrypt: 0"; next }
      in_tls && /^  certificate_chain:/     { print "  certificate_chain: \"\""; next }
      in_tls && /^  private_key:/           { print "  private_key: \"\""; next }
      in_tls && /^  certificate_path:/      { print "  certificate_path: " crt; next }
      in_tls && /^  private_key_path:/      { print "  private_key_path: " key; next }
      { print }
    ' "$cfg" > "$cfg.new" && mv "$cfg.new" "$cfg"
    # отсутствующие ключи — вставляем после ^tls:
    local kv k
    for kv in "  enabled: true" "  port_https: $ADG_WEB_PORT" "  port_dns_over_tls: 0" "  port_dns_over_quic: 0" "  port_dnscrypt: 0" "  certificate_path: $cert" "  private_key_path: $key"; do
      k="${kv%%:*}"
      grep -q "^${k}:" "$cfg" || sed -i "s/^tls:/tls:\n${kv}/" "$cfg"
    done
  else
    {
      echo ""
      echo "tls:"
      echo "  enabled: true"
      echo "  server_name: \"${ADG_SNI:-$PANEL_DOMAIN}\""
      echo "  force_https: false"
      echo "  port_https: $ADG_WEB_PORT"
      echo "  port_dns_over_tls: 0"
      echo "  port_dns_over_quic: 0"
      echo "  port_dnscrypt: 0"
      echo "  certificate_path: $cert"
      echo "  private_key_path: $key"
    } >> "$cfg"
  fi

  systemctl start "$ADG_SERVICE" 2>/dev/null || true
  sleep 3
  if ! ss -tlnH "sport = :$ADG_WEB_PORT" 2>/dev/null | grep -q .; then
    warn "AdGuard не поднялся на 127.0.0.1:$ADG_WEB_PORT"
    return 1
  fi
  # DoH должен отвечать по https (403/200/4xx от хендлера, НЕ 404)
  local code=""
  code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 8 \
    -H "accept: application/dns-message" \
    "https://127.0.0.1:$ADG_WEB_PORT/dns-query?dns=q80BAAABAAAAAAAAA3d3dwZnb29nbGUDY29tAAABAAE" 2>/dev/null) || true
  if [[ "$code" == "404" ]]; then
    warn "DoH /dns-query не отвечает (HTTP $code)"
    return 1
  fi
  log "AdGuard: https://127.0.0.1:$ADG_WEB_PORT (UI+DoH, TLS на AdGuard) · plain http 127.0.0.1:$plain_port · DNS=127.0.0.1:53 · DoH /dns-query: HTTP $code"
  return 0
}

# AdGuard на ОТДЕЛЬНОМ SNI-домене (adguard.<база панели>): серт (точный или
# wildcard), родной TLS AdGuard на 127.0.0.1:3002, маршрут SNI-роутера
# <домен> → agh_backend. UI + DoH живут на своём домене, панель — на своём корне.
adg_setup_sni_domain() {
  local dom="$1"
  [[ -z "$dom" ]] && return 1
  if [[ "$ADG_PRESENT" != true || -z "$ADG_SERVICE" ]]; then
    warn "AdGuard не установлен — отдельный домен $dom пропущен"
    return 1
  fi
  log "AdGuard → отдельный домен $dom: серт + TLS + SNI-маршрут…"
  cert_issue "$dom" || warn "серт $dom НЕ выпущен — проверь DNS; после выпуска перезапусти п.1 (или таймер самолечения доделает)"
  local cline cert="" key=""
  cline=$(cert_lineage_for "$dom")
  if [[ -n "$cline" ]]; then
    cert="${cline%% *}"; key="${cline##* }"
  else
    cert="/etc/letsencrypt/live/$dom/fullchain.pem"; key="/etc/letsencrypt/live/$dom/privkey.pem"
  fi
  ADG_WEB_PORT=3002
  port_in_use "$ADG_WEB_PORT" && ADG_WEB_PORT=13002
  ADG_SNI="$dom"
  configure_adguard_doh "" "$cert" "$key" || warn "TLS AdGuard для $dom не применился (смотри yaml)"
  sni_upstream_add agh_backend "$ADG_WEB_PORT"
  sni_map_add "$dom" "agh_backend"
  SNI_USED["$dom"]="agh_backend"
  nginx -t >/dev/null 2>&1 && nginx_reload || true
  log "AdGuard: https://$dom/ (UI + DoH /dns-query) — через SNI-роутер на 443"
  return 0
}

# Применить decoy/прокси КОРНЯ домена панели к УЖЕ существующему 4443-блоку
# (без перегенерации stack.conf): adguard | stub | tpl:ИМЯ.
# Нужна, чтобы AdGuard, установленный ПОСЛЕ первичной настройки, сразу
# открывался по домену панели — а не «после перезапуска п.1».
panel_decoy_apply() {
  local mode="$1" custom_path="${2:-}"
  [[ -f "$STACK_CONF" ]] || return 1
  grep -q "listen 127.0.0.1:4443" "$STACK_CONF" 2>/dev/null || return 1
  local adg_port="" panel_path="" panel_conf_bak=""
  panel_conf_bak=$(mktemp /tmp/stack-conf.XXXXXX 2>/dev/null || true)
  [[ -n "$panel_conf_bak" ]] && cp -f "$STACK_CONF" "$panel_conf_bak" 2>/dev/null || true
  adg_port=$(adg_config_port 2>/dev/null || true)
  [[ -z "$adg_port" ]] && adg_port="${ADG_WEB_PORT:-3000}"
  panel_path=$(xui_get webBasePath 2>/dev/null || true)
  panel_path="/${panel_path#/}"; panel_path="${panel_path%/}/"
  PD_MODE="$mode" PD_PORT="$adg_port" PD_DIR="$PANEL_DECOY_DIR" PD_CUSTOM="$custom_path" PD_PATH="$panel_path" python3 - "$STACK_CONF" <<'PYPDA'
import sys, os
mode, adg_port, pdir = os.environ["PD_MODE"], os.environ["PD_PORT"], os.environ["PD_DIR"]
custom = os.environ.get("PD_CUSTOM", "")
panel_path = os.environ.get("PD_PATH", "/")
path = sys.argv[1]
src = open(path).read()
if mode == "custom" and custom:
    block = (
        "    location / {\n"
        f"        root {custom};\n"
        "        try_files $uri $uri/ /index.html;\n"
        "    }"
    )
elif mode == "adguard":
    block = (
        "    location / {\n"
        f"        proxy_pass https://127.0.0.1:{adg_port};\n"
        "        proxy_ssl_verify off;\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto https;\n"
        "        proxy_set_header Upgrade $http_upgrade;\n"
        '        proxy_set_header Connection "upgrade";\n'
        "        proxy_read_timeout 86400;\n"
        "    }"
    )
else:
    block = (
        "    location / {\n"
        f"        root {pdir};\n"
        "        try_files /index.html =404;\n"
        "    }"
    )
lines = src.split("\n")
out, i, done, in4443 = [], 0, False, False
while i < len(lines):
    l = lines[i]
    if "listen 127.0.0.1:4443" in l:
        in4443 = True
    # Меняем только отдельный корневой location / — никогда не трогаем
    # webBasePath панели и subPath подписки.
    if in4443 and l.strip() == "location / {":
        j = i + 1
        depth = 1
        while j < len(lines):
            s = lines[j].strip()
            if s.endswith("{"): depth += 1
            if s == "}":
                depth -= 1
                if depth == 0: break
            j += 1
        if j >= len(lines):
            sys.exit(2)
        out.append(block)
        done = True
        i = j + 1
        continue
    out.append(l)
    i += 1
if not done:
    sys.exit(1)
open(path, "w").write("\n".join(out))
PYPDA
  local rc=$?
  if [[ $rc -eq 0 ]]; then
    if nginx -t >/dev/null 2>&1; then
      nginx_reload || true
      log "Корень домена панели → $mode (nginx перезагружен)"
    else
      err "nginx -t не прошёл после смены корня панели — откатываю stack.conf"
      if [[ -s "$panel_conf_bak" ]]; then
        cp -f "$panel_conf_bak" "$STACK_CONF" 2>/dev/null || true
        nginx -t 2>&1 | tail -4 | sed 's/^/    /'
      fi
      rc=1
    fi
  elif [[ -s "$panel_conf_bak" ]]; then
    # Python-редактор не должен оставлять частично изменённый конфиг.
    cp -f "$panel_conf_bak" "$STACK_CONF" 2>/dev/null || true
  fi
  rm -f "$panel_conf_bak" 2>/dev/null || true
  return $rc
}

configure_adguard_local() {
  local cfg="$ADG_CONFIG"
  [[ -z "$cfg" || ! -f "$cfg" ]] && return 1
  systemctl stop "$ADG_SERVICE" 2>/dev/null || true
  sleep 1
  cp "$cfg" "$cfg.bak.$(date +%s)" 2>/dev/null || true
  awk -v web="  address: 127.0.0.1:$ADG_WEB_PORT" '
    /^http:/ { in_http=1; print; next }
    /^[^ ]/ && !/^http:/ { in_http=0 }
    in_http && /^  address:/ { print web; next }
    { print }
  ' "$cfg" > "$cfg.new" && mv "$cfg.new" "$cfg"
  systemctl start "$ADG_SERVICE" 2>/dev/null || true
  sleep 2
  ss -tlnH "sport = :$ADG_WEB_PORT" 2>/dev/null | grep -q . && { log "AdGuard слушает 127.0.0.1:$ADG_WEB_PORT"; return 0; }
  warn "AdGuard не поднялся на $ADG_WEB_PORT"
  return 1
}

decoy_panel_choose() {
  local __result="$1"
  local no_adg="${2:-}"   # "1" = вариант adguard недоступен (пользователь отказался от настройки за панелью)
  echo
  echo -e "${B}Decoy для панели (что показывать по корню домена панели):${N}"
  echo "  1) stub     — стандартная заглушка nginx"
  if [[ "$no_adg" != "1" ]]; then
    echo "  2) adguard  — AdGuard Home web UI + DoH через домен панели"
    echo "  3) шаблон   — decoy-заглушка из каталога (corporate, blog, docs, cloudflare, login-страницы...)"
    echo "  4) adguard+ — AdGuard на ОТДЕЛЬНОМ SNI-домене (adguard.<база панели>)"
  else
    echo "  2) шаблон   — decoy-заглушка из каталога (corporate, blog, docs, cloudflare, login-страницы...)"
  fi
  echo
  if [[ "$no_adg" != "1" && "$ADG_PRESENT" != true ]]; then
    warn "AdGuard Home не установлен — варианты 2 и 4 потребуют установки."
  fi
  if [[ "$no_adg" == "1" ]]; then
    warn "Настройка AdGuard за панелью отклонена — доступен stub или шаблон."
  fi
  echo
  local choice=""
  if [[ "$no_adg" == "1" ]]; then
    ask choice "Выбор" "1" '^[12]$'
    [[ "$choice" == "2" ]] && choice=3
  else
    ask choice "Выбор" "1" '^[1234]$'
  fi
  if [[ "$choice" == "2" && "$ADG_PRESENT" != true ]]; then
    askyn do_install "AdGuard Home не установлен. Установить сейчас?" "y"
    # shellcheck disable=SC2154 # задаётся askyn выше
    if [[ "$do_install" == true ]]; then
      install_adguard_home || { warn "Не удалось — падаем на stub"; choice=1; }
    else
      choice=1
    fi
  fi
  if [[ "$choice" == "4" ]]; then
    if [[ "$ADG_PRESENT" != true ]]; then
      askyn do_install4 "AdGuard Home не установлен. Установить сейчас?" "y"
      # shellcheck disable=SC2154 # задаётся askyn выше
      if [[ "$do_install4" == true ]]; then
        install_adguard_home || { warn "Не удалось — падаем на stub"; choice=1; }
      else
        choice=1
      fi
    fi
    if [[ "$choice" == "4" ]]; then
      printf -v "$__result" '%s' "adguard-sni"
      return 0
    fi
  fi
  if [[ "$choice" == "3" ]]; then
    local tpl=""
    decoy_template_choose tpl "Decoy-шаблон для панели" "corporate"
    printf -v "$__result" '%s' "tpl:$tpl"
    return 0
  fi
  [[ "$choice" == "2" ]] && printf -v "$__result" '%s' "adguard" || printf -v "$__result" '%s' "stub"
}

panel_decoy_stub_init() {
  mkdir -p "$PANEL_DECOY_DIR" 2>/dev/null || true
  cat > "$PANEL_DECOY_DIR/index.html" <<'HTML'
<!doctype html><html><head><meta charset="utf-8"><title>Welcome to nginx!</title>
<style>body{font-family:sans-serif;background:#f4f4f4;text-align:center;padding-top:80px;color:#333}
h1{color:#2b6cb0}p{color:#666}</style></head>
<body><h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working.</p></body></html>
HTML
  chown -R www-data:www-data "$PANEL_DECOY_DIR" 2>/dev/null || true
}

# =====================================================================
# УСТАНОВКА ПАНЕЛИ
# =====================================================================
# СЕРТ, ВПИСАННЫЙ В НАСТРОЙКИ x-ui (в т.ч. выпущенный через меню x-ui: x-ui setting
# -webCert/-webCertKey или acme-модулем панели). Скрипт СЧИТЫВАЕТ его и пользуется им,
# ничего не перевыпуская. Печатает "<cert> <key> [domain]"; код 1 — живого серта нет.
panel_cert_from_db() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 1
  local c k d end
  c=$(xui_get webCertFile)
  k=$(xui_get webKeyFile)
  d=$(xui_get webDomain)
  [[ -z "$c" || ! -f "$c" ]] && return 1
  [[ -z "$k" || ! -f "$k" ]] && k=$(xui_get subKeyFile)
  [[ -z "$k" || ! -f "$k" ]] && return 1
  openssl x509 -noout -in "$c" >/dev/null 2>&1 || return 1
  end=$(openssl x509 -noout -enddate -in "$c" 2>/dev/null | cut -d= -f2)
  [[ -z "$end" ]] && return 1
  [[ $(date -d "$end" +%s 2>/dev/null || echo 0) -lt $(date +%s) ]] && return 1
  # домен: webDomain → subDomain → SAN/CN самого серта (x-ui меню могло не вписать домен)
  [[ -z "$d" ]] && d=$(xui_get subDomain)
  if [[ -z "$d" ]]; then
    d=$(openssl x509 -noout -ext subjectAltName -in "$c" 2>/dev/null \
        | grep -oE 'DNS:[^,]+' | head -1 | sed 's/DNS://; s/^\*\.//')
    [[ -z "$d" ]] && d=$(openssl x509 -noout -subject -in "$c" 2>/dev/null \
        | grep -oE 'CN ?= ?[^/,]+' | head -1 | sed 's/.*CN *= *//')
  fi
  echo "$c $k ${d}"
  return 0
}

# Автобэкап состояния стека при каждом старте: x-ui.db + nginx-конфиги.
# Держим последние 5 копий в /root/stack-backups/auto-*
auto_backup_stack() {
  local bd="/root/stack-backups/auto-$(date +%Y%m%d-%H%M%S)"
  local saved=false
  mkdir -p "$bd" 2>/dev/null || return 0
  # x-ui.db работает в WAL: простой cp основного файла теряет свежие транзакции
  # из -wal (снимок получается устаревшим/несогласованным). Снимаем через
  # sqlite backup API; при отсутствии python3 — старый fallback cp.
  if [[ -f "$XUI_DB" ]]; then
    if python3 - "$XUI_DB" "$bd/x-ui.db" <<'PYAUTOBK' 2>/dev/null
import sqlite3, sys
src = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True, timeout=30)
dst = sqlite3.connect(sys.argv[2])
try:
    src.backup(dst)
finally:
    dst.close(); src.close()
PYAUTOBK
    then saved=true
    else cp -a "$XUI_DB" "$bd/" 2>/dev/null && saved=true
    fi
  fi
  for f in /etc/nginx/sites-available/stack.conf /etc/nginx/sites-enabled/stack.conf \
           /etc/nginx/streams-enabled/sni-router.conf /etc/nginx/streams-available/sni-router.conf; do
    [[ -f "$f" ]] && cp -a "$f" "$bd/" 2>/dev/null && saved=true
  done
  # Сохраняем итоговый Xray-конфиг как диагностический снимок. Это не источник
  # восстановления и не заменяет templateSettings: снимок нужен для сравнения
  # тегов api/blackhole и routing после обновлений панели.
  local xf
  for xf in /usr/local/x-ui/bin/config.json /usr/local/x-ui/config.json /etc/x-ui/config.json; do
    if [[ -f "$xf" ]]; then
      cp -a "$xf" "$bd/xray-config.json" 2>/dev/null || true
      sha256sum "$xf" 2>/dev/null | awk '{print $1}' > "$bd/xray-config.sha256" 2>/dev/null || true
      printf '%s\n' "$xf" > "$bd/xray-config.path"
      XRAY_SNAPSHOT_PATH="$xf" XRAY_SNAPSHOT_MANIFEST="$bd/xray-manifest.json" python3 - <<'PYXMAN' 2>/dev/null || true
import json, os, hashlib
from pathlib import Path
p=Path(os.environ['XRAY_SNAPSHOT_PATH']); raw=p.read_bytes(); c=json.loads(raw.decode('utf-8'))
obs=[x.get('tag') for x in c.get('outbounds',[]) if isinstance(x,dict) and isinstance(x.get('tag'),str)]
r=c.get('routing') if isinstance(c.get('routing'),dict) else {}
Path(os.environ['XRAY_SNAPSHOT_MANIFEST']).write_text(json.dumps({
  'schema':1,'source':str(p),'sha256':hashlib.sha256(raw).hexdigest(),
  'outboundTags':obs,'api':'api' in obs,'blackhole':'blackhole' in obs,
  'routingRules':len(r.get('rules',[])) if isinstance(r.get('rules'),list) else 0,
  'hasDns':isinstance(c.get('dns'),dict)
},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
PYXMAN
      # Канонический manifest используется для сравнения с текущим config.json.
      cp -f "$bd/xray-manifest.json" "$BACKUP_DIR/xray-manifest.json" 2>/dev/null || true
      saved=true
      break
    fi
  done
  [[ "$saved" == true ]] || { rmdir "$bd" 2>/dev/null; return 0; }
  echo "backup-ok" > "$bd/.ok"
  # ретеншен: последние 5
  ls -1dt /root/stack-backups/auto-* 2>/dev/null | tail -n +6 | xargs -r rm -rf 2>/dev/null || true
  return 0
}

# Хелпер выпуска серта ЧЕРЕЗ МЕНЮ x-ui: acme.sh панели работает standalone на :80,
# а :80 у нас занимает nginx. Временно освобождаем ТОЛЬКО 80 (443/SNI-роутер и
# туннели продолжают работать), открываем 80 в UFW, ждём, возвращаем всё обратно
# и подхватываем новый серт панели в nginx.
xui_cert_menu_helper() {
  line; echo -e "${B}   ВЫПУСК СЕРТА ЧЕРЕЗ МЕНЮ x-ui${N}"; line
  echo "  Меню x-ui выпускает серт standalone-режимом на :80, а там висит nginx."
  echo "  Этот пункт временно освобождает :80 (443 не трогается), открывает 80 в UFW,"
  echo "  затем ждёт, пока ты выпустишь серт в панели, и восстанавливает всё обратно."
  echo
  local bak="/root/stack-backups/pre-xuicert-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$bak" 2>/dev/null || true
  cp -a /etc/nginx/sites-available/stack.conf /etc/nginx/sites-enabled/stack.conf \
        /etc/nginx/streams-enabled/sni-router.conf "$bak/" 2>/dev/null || true
  [[ -f "$XUI_DB" ]] && cp -a "$XUI_DB" "$bak/" 2>/dev/null || true

  # 1) закомментировать listen :80 во всех наших конфигах (маркер ACME80)
  local touched=()
  local f
  for f in /etc/nginx/sites-enabled/*.conf /etc/nginx/streams-enabled/*.conf /etc/nginx/sites-enabled/default; do
    [[ -f "$f" ]] || continue
    # флаги после порта (default_server, http2 и т.п.) обязательны к учёту:
    # без них `listen 80 default_server;` не комментировался и acme.sh получал
    # «порт 80 занят» от nginx, который так и оставался на :80
    if grep -qE '^[[:space:]]*listen[[:space:]]+([^[:space:]]+:)?80([[:space:]]+[^;]*)?;' "$f"; then
      sed -i -E 's/^([[:space:]]*listen[[:space:]]+([^[:space:]]+:)?80([[:space:]]+[^;]*)?;)/#ACME80 \1/' "$f"
      touched+=("$f")
    fi
  done
  if [[ ${#touched[@]} -gt 0 ]]; then
    if nginx -t >/dev/null 2>&1; then
      nginx_reload || true
      log ":80 освобождён: ${touched[*]}"
    else
      local rf2
      for rf2 in "${touched[@]}"; do
        cp -a "$bak/$(basename "$rf2")" "$rf2" 2>/dev/null || sed -i 's/^#ACME80 //' "$rf2"
      done
      nginx -t >/dev/null 2>&1 && nginx_reload || true
      err "nginx -t не прошёл после правки — откат выполнен"
      return 1
    fi
  else
    log ":80 в nginx-конфигах не найден — освобождать нечего"
  fi
  # контрольный факт: порт должен быть реально свободен, иначе acme.sh/панель
  # снова скажут «порт 80 занят» (несовпадение формата listen уже ловилось)
  if ss -tlnH "sport = :80" 2>/dev/null | grep -q .; then
    warn ":80 всё ещё слушается: $(ss -tlnp 2>/dev/null | grep ':80 ' | awk '{print $NF}' | head -1)"
    warn "  проверь /etc/nginx (listen 80 с флагами) или сторонний сервис на :80"
  fi

  # 2) UFW: открыть 80 (ACME стучится извне)
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow 80/tcp comment "acme-temp" >/dev/null 2>&1 || true
    log "UFW: 80/tcp открыт"
  fi

  # 3) КТО выпускает: скрипт сам (acme.sh) или пользователь в панели x-ui
  local cert_mode="" cert_dom="" cert_ok=false
  ask cert_mode "Кто выпускает серт?  1) скрипт сам (acme.sh, авто)  2) я сам в панели x-ui" "1" '^[12]$'
  if [[ "$cert_mode" == "1" ]]; then
    local db_dom=""
    db_dom=$(xui_get webDomain 2>/dev/null || true)
    [[ -z "$db_dom" ]] && db_dom=$(xui_get subDomain 2>/dev/null || true)
    ask cert_dom "Домен для сертификата" "${db_dom:-panel.example.com}" '^[a-zA-Z0-9.-]+$'
    [[ -z "$cert_dom" ]] && { err "Домен не указан"; return 1; }
    # acme.sh установлен вместе с x-ui; если нет — ставим
    if [[ ! -x ~/.acme.sh/acme.sh ]]; then
      log "acme.sh не найден — устанавливаю…"
      curl -s https://get.acme.sh | sh >/dev/null 2>&1 || true
      [[ -x ~/.acme.sh/acme.sh ]] || { err "acme.sh не установился"; return 1; }
    fi
    log "Выпуск через acme.sh (standalone, :80): $cert_dom"
    ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force >/dev/null 2>&1 || true
    if ~/.acme.sh/acme.sh --issue -d "$cert_dom" --standalone --httpport 80 --force; then
      local cdir="/etc/letsencrypt/live/$cert_dom"
      mkdir -p "$cdir"
      ~/.acme.sh/acme.sh --installcert --force -d "$cert_dom" \
        --key-file "$cdir/privkey.pem" \
        --fullchain-file "$cdir/fullchain.pem" \
        --reloadcmd "true" >/dev/null 2>&1 || true
      if [[ -f "$cdir/fullchain.pem" && -f "$cdir/privkey.pem" ]]; then
        # вписать серт в настройки панели (x-ui прочитает при рестарте)
        xui_set_setting webDomain   "$cert_dom"
        xui_set_setting webCertFile "$cdir/fullchain.pem"
        xui_set_setting webKeyFile  "$cdir/privkey.pem"
        xui_set_setting subCertFile "$cdir/fullchain.pem"
        xui_set_setting subKeyFile  "$cdir/privkey.pem"
        xui_set_setting subDomain   "$cert_dom"
        xui_set_setting subURI      "$(suburi_build "$cert_dom")"
        systemctl restart x-ui 2>/dev/null || true
        cert_ok=true
        log "Серт выпущен и вписан в панель: $cdir"
      else
        err "installcert не создал файлы в $cdir"
      fi
    else
      err "acme.sh не смог выпустить серт (домен резолвится на этот сервер? 80 открыт выше)"
    fi
  else
    warn "СЕЙЧАС: зайди в панель (или CLI x-ui) → SSL-сертификат → получить серт (порт 80)."
    warn "По завершении (успех или ошибка — неважно) вернись сюда и нажми Enter."
    read -rp "  Enter для восстановления :80 … " _r || _r=""
  fi

  # 3) вернуть listen :80
  local rf
  for rf in /etc/nginx/sites-enabled/*.conf /etc/nginx/streams-enabled/*.conf /etc/nginx/sites-enabled/default; do
    [[ -f "$rf" ]] || continue
    grep -q '^#ACME80 ' "$rf" && sed -i 's/^#ACME80 //' "$rf"
  done
  nginx -t >/dev/null 2>&1 && nginx_reload || warn "nginx -t: проверь конфиг вручную"
  # 4) UFW закрыть обратно
  command -v ufw >/dev/null 2>&1 && ufw delete allow 80/tcp >/dev/null 2>&1 || true
  log "UFW: 80/tcp закрыт обратно"
  nginx_reload >/dev/null 2>&1 || true

  # 5) подхватить новый серт панели в nginx (если панель его вписала)
  local pline="" pcert pkey
  pline=$(panel_cert_from_db) || true
  if [[ -n "$pline" && -f /etc/nginx/sites-available/stack.conf ]]; then
    pcert="${pline%% *}"; pkey=$(echo "$pline" | awk '{print $2}')
    local old_cert
    old_cert=$(awk '/# >>> panel/,/# <<< panel/ {if (/ssl_certificate /) print $2}' /etc/nginx/sites-available/stack.conf | head -1)
    if [[ -n "$old_cert" && "$old_cert" != "$pcert" ]]; then
      sed -i "s|$old_cert|$pcert|g; $(echo "$old_cert" | sed 's|fullchain|privkey|')|$pkey|g" /etc/nginx/sites-available/stack.conf
      nginx_reload >/dev/null 2>&1 || true
      log "Новый серт панели вписан в nginx: $pcert"
    else
      log "Серт панели уже актуален в nginx"
    fi
    log "Панель: ${pline##* } → $pcert (действует до: $(openssl x509 -noout -enddate -in "$pcert" 2>/dev/null | cut -d= -f2))"
  else
    warn "Панель не вписала серт в настройки — при следующем п.1 он будет подхвачен автоматически"
  fi
  log "Готово. Бэкап конфигов: $bak"
}

# =====================================================================
# ДОМЕН + СЕРТИФИКАТ ПАНЕЛИ СРАЗУ ПОСЛЕ ЧИСТОЙ УСТАНОВКИ
# =====================================================================
setup_panel_cert_domain() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; return 1; }

  # уже настроено — не трогаем, но серт подписок приводим к панельному
  local cur_dom="" cur_cert="" cur_subcert="" cur_key="" cur_end=""
  cur_dom=$(xui_get webDomain); cur_cert=$(xui_get webCertFile); cur_subcert=$(xui_get subCertFile)
  if [[ -n "$cur_cert" && -f "$cur_cert" ]] && openssl x509 -noout -in "$cur_cert" >/dev/null 2>&1; then
    # СЕРТ УЖЕ ЕСТЬ (в т.ч. выпущенный через меню x-ui) — считываем и пользуемся им
    cur_end=$(openssl x509 -noout -enddate -in "$cur_cert" 2>/dev/null | cut -d= -f2)
    if [[ -z "$cur_dom" ]]; then
      # x-ui меню могло вписать серт без домена — восстанавливаем из SAN/CN
      cur_dom=$(openssl x509 -noout -ext subjectAltName -in "$cur_cert" 2>/dev/null \
          | grep -oE 'DNS:[^,]+' | head -1 | sed 's/DNS://; s/^\*\.//')
      [[ -z "$cur_dom" ]] && cur_dom=$(openssl x509 -noout -subject -in "$cur_cert" 2>/dev/null \
          | grep -oE 'CN ?= ?[^/,]+' | head -1 | sed 's/.*CN *= *//')
      if [[ -n "$cur_dom" ]]; then
        xui_set_setting webDomain "$cur_dom"
        xui_set_setting subDomain "$cur_dom"
        xui_set_setting subURI "$(suburi_build "$cur_dom")"
        log "Домен панели восстановлен из серта: $cur_dom (вписан в webDomain/subDomain)"
      fi
    fi
    log "Считан серт панели из настроек x-ui: ${cur_dom:-домен не определён} → $cur_cert"
    [[ -n "$cur_end" ]] && log "  действует до: $cur_end"
    cur_key=$(xui_get webKeyFile)
    # ПАНЕЛЬ: пути серта должны указывать в /etc/letsencrypt/live/ (единое место)
    if [[ "$cur_cert" != /etc/letsencrypt/live/* && -n "$cur_dom" ]]; then
      local mline=""
      mline=$(cert_mirror_to_certroot "$(dirname "$cur_cert")" "$cur_dom" 2>/dev/null || true)
      if [[ -n "$mline" ]]; then
        xui_set_setting webCertFile "${mline%% *}"
        xui_set_setting webKeyFile  "${mline##* }"
        xui_set_setting subCertFile "${mline%% *}"
        xui_set_setting subKeyFile  "${mline##* }"
        systemctl restart x-ui 2>/dev/null || true
        log "Серт панели перепривязан на ${mline%% *} (единое место live/)"
      fi
    fi
    if [[ -z "$cur_subcert" || "$cur_subcert" != "$cur_cert" || ! -f "$cur_subcert" ]]; then
      warn "subCertFile ($cur_subcert) ≠ панельному — заменяю на $cur_cert"
      xui_set_setting subCertFile "$cur_cert"
      xui_set_setting subKeyFile  "$cur_key"
      systemctl restart x-ui 2>/dev/null || true
      log "subCertFile/subKeyFile обновлены: $cur_cert"
    fi
    PANEL_DOMAIN="${PANEL_DOMAIN:-$cur_dom}"
    return 0
  fi

  echo; line; echo -e "${B}   ДОМЕН И СЕРТИФИКАТ ПАНЕЛИ${N}"; line
  local pdomain="${PANEL_DOMAIN:-}"
  if [[ -z "$pdomain" ]]; then
    ask pdomain "Домен панели (A-запись → этот сервер)" "panel.example.com" '^[a-zA-Z0-9.-]+$'
  fi
  [[ -z "$pdomain" ]] && { warn "Домен не указан — панель остаётся на самоподписанном сертификате"; return 1; }

  cert_issue "$pdomain" || { err "Сертификат $pdomain не выпущен"; return 1; }
  local cp_line="" pc="" pk=""
  cp_line=$(cert_paths "$pdomain") || true
  if [[ -z "$cp_line" ]]; then
    # certbot мог выпустить серт под другим именем линии (-0001 / режим линий) —
    # ищем фактический серт по SAN, иначе после успешного выпуска панель
    # оставалась без сертификата
    local _fc=""
    _fc=$(find_covering_cert "$pdomain") || true
    if [[ -n "$_fc" ]]; then
      cp_line="${_fc%%|*}/fullchain.pem ${_fc%%|*}/privkey.pem"
      warn "cert_paths пуст, серт найден по SAN: ${_fc%%|*} — использую его"
    fi
  fi
  [[ -z "$cp_line" ]] && { err "cert_paths пуст для $pdomain"; return 1; }
  pc="${cp_line%% *}"; pk="${cp_line##* }"
  # пути панели — из /etc/letsencrypt/live/ (единое место)
  local mline=""
  mline=$(cert_mirror_to_certroot "$(dirname "$pc")" "$pdomain" 2>/dev/null || true)
  [[ -n "$mline" ]] && { pc="${mline%% *}"; pk="${mline##* }"; }

  xui_set_setting webDomain   "$pdomain"
  xui_set_setting webCertFile "$pc"
  xui_set_setting webKeyFile  "$pk"
  xui_set_setting subCertFile "$pc"
  xui_set_setting subKeyFile  "$pk"
  xui_set_setting subDomain   "$pdomain"
  # URL обратного прокси для подписок: иначе share-ссылки получают порт панели
  xui_set_setting subURI      "$(suburi_build "$pdomain")"

  systemctl restart x-ui 2>/dev/null || true
  sleep 2
  local chk=""
  chk=$(xui_get webCertFile)
  if [[ "$chk" == "$pc" ]]; then
    log "Панель: домен $pdomain + сертификат вписаны в настройки"
    PANEL_DOMAIN="$pdomain"
    SNI_USED["$pdomain"]="${SNI_USED[$pdomain]:-panel_backend}"
    return 0
  fi
  err "webCertFile не применился (chk='$chk')"
  return 1
}

install_lucx_panel() {
  line; echo -e "${B}   УСТАНОВКА ПАНЕЛИ LUCX UI${N}"; line
  detect_env
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] && { log "Панель уже установлена: $XUI_DB"; return 0; }
  warn "x-ui.db не найден — устанавливаю LucX UI (вопрос задаётся один раз, в начале скрипта)."

  local tmp_sh rc
  tmp_sh=$(mktemp /tmp/lucx-install.XXXXXX.sh 2>/dev/null) || { err "mktemp failed"; return 1; }
  log "Скачивание установщика LucX UI..."
  if ! curl -fSL --retry 3 "$LUCX_INSTALL_URL" -o "$tmp_sh" || [[ ! -s "$tmp_sh" ]]; then
    rm -f "$tmp_sh"
    err "Не удалось скачать установщик LucX UI ($LUCX_INSTALL_URL)"; return 1
  fi
  # ЖЁСТКИЙ SKIP SSL УСТАНОВЩИКА: панель ставится БЕЗ SSL (reverse proxy = наш nginx).
  # XUI_NONINTERACTIVE=1 обязателен: только в этом режиме установщик читает
  # XUI_SSL_MODE=none и НЕ показывает меню «1..4, default 2» (в интерактиве оно
  # показывается всегда и ведёт к конфликту «порт занят 80»).
  # Все параметры передаём через env — вопросов ноль. Серт панели вписывается
  # сразу после установки (setup_panel_cert_domain) или через СЕРТИФИКАТЫ → 5.
  # пароль панели: заданный при авто-установке (U_PANEL_PASS) → интерактивный
  # вопрос (Enter — случайный) → случайный; логин — U_PANEL_USER (Enter — admin)
  local lucx_user="${U_PANEL_USER:-admin}"
  local lucx_pass="${U_PANEL_PASS:-}"
  if [[ -z "$lucx_pass" ]]; then
    lucx_pass=$(openssl rand -base64 18 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 16)
    [[ -z "$lucx_pass" ]] && lucx_pass="LucX$(date +%s)"
    if [[ -t 0 ]]; then
      ask lucx_pass "Пароль панели admin (Enter — случайный)" "$lucx_pass" '^.{6,}$'
    fi
  fi
  # Порт/путь установщику: собранные ранее в этой сессии (ask_panel_creds ДО
  # установки — единый путь первого запуска), иначе случайные. Без этого
  # установщик ставит панель на свой случайный порт/путь, а собранные значения
  # «догоняют» только в самом конце (initial_setup) — панель живёт пол-установки
  # не на том адресе. Установщик LucX ждёт путь БЕЗ слэшей (U_PANEL_PATH = /путь/).
  lucx_port="${U_PANEL_PORT:-$(make_port)}"
  lucx_wbp="${U_PANEL_PATH:-/$(gen_random_string 12)/}"
  lucx_wbp="${lucx_wbp#/}"; lucx_wbp="${lucx_wbp%/}"
  log "Запуск установщика LucX UI (XUI_NONINTERACTIVE=1 + XUI_SSL_MODE=none — без вопросов и без SSL)..."
  XUI_NONINTERACTIVE=1 XUI_SSL_MODE=none XUI_DB_TYPE=sqlite \
    XUI_USERNAME="$lucx_user" XUI_PASSWORD="$lucx_pass" \
    XUI_PANEL_PORT="$lucx_port" XUI_WEB_BASE_PATH="$lucx_wbp" \
    bash "$tmp_sh"
  rc=$?
  rm -f "$tmp_sh"

  # креды панели — фиксируем (установщик в неинтерактиве берёт их из env)
  {
    echo "LucX UI панель — $(date '+%F %T')"
    echo "  Логин:  $lucx_user"
    echo "  Пароль: $lucx_pass"
  } > /root/panel-credentials.txt 2>/dev/null || true
  chmod 600 /root/panel-credentials.txt 2>/dev/null || true
  # запомнить финальные креды глобально — авто-поток не спрашивает второй раз
  U_PANEL_PASS="$lucx_pass"
  U_PANEL_USER="$lucx_user"

  if [[ $rc -ne 0 ]]; then
    err "Ошибка установки LucX UI"; return 1
  fi
  detect_env
  if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    log "Панель установлена: $XUI_DB"
    # ЧИСТАЯ установка: старые SNI-записи панели/decoy/AdGuard недействительны
    # (новые порты/пути). Сносим sni-роутер и stack.conf — п.1 создаст заново.
    rm -f /etc/nginx/streams-enabled/sni-router.conf 2>/dev/null || true
    rm -f /etc/nginx/sites-enabled/stack.conf /etc/nginx/sites-available/stack.conf 2>/dev/null || true
    nginx -t >/dev/null 2>&1 && nginx_reload || true
    log "Старые SNI-записи панели/AdGuard очищены (п.1 создаст новые)"
    # nginx ставится зависимостью и может быть без автозапуска — стек обязан подниматься после ребра
    systemctl enable nginx >/dev/null 2>&1 || true
    # СРАЗУ после чистой установки: домен + настоящий сертификат панели
    setup_panel_cert_domain || warn "Домен/сертификат панели можно задать позже (п.1)"
    return 0
  fi
  err "Установка прошла, но x-ui.db не найден"; return 1
}

# =====================================================================
# ГЕНЕРАТОРЫ
# =====================================================================
gen_uuid() { cat /proc/sys/kernel/random/uuid 2>/dev/null || openssl rand -hex 16; }
gen_hex()  { openssl rand -hex "$1" 2>/dev/null || head -c "$1" /dev/urandom | xxd -p | head -c "$(( $1 * 2 ))"; }
gen_b64()  { openssl rand -base64 24 2>/dev/null | tr -d '/+=' | head -c 22; }
sql_escape() { echo "${1//\'/\'\'}"; }

gen_reality_keys() {
  local out="" priv="" pub=""
  if [[ -n "$XRAY_BIN" && -x "$XRAY_BIN" ]]; then
    out=$("$XRAY_BIN" x25519 2>/dev/null || true)
    priv=$(echo "$out" | grep -iE 'private' | awk '{print $NF}' | head -1)
    pub=$(echo "$out"  | grep -iE 'public'  | awk '{print $NF}' | head -1)
  fi
  if [[ -z "$priv" || -z "$pub" ]]; then
    priv=$(openssl rand -base64 32 | tr -d '/+=' | head -c 43)
    pub=$(openssl rand -base64 32 | tr -d '/+=' | head -c 43)
    warn "  xray не найден — Reality-ключи сгенерированы openssl и НЕВАЛИДНЫ! Установите панель (п.14), затем пересоздайте инбаунд."
  fi
  echo "$priv|$pub"
}

# =====================================================================
# СОЗДАНИЕ ИНБАУНДОВ
# =====================================================================
inbounds_columns() {
  sqlite3 "$XUI_DB" "PRAGMA table_info(inbounds);" 2>/dev/null \
    | awk -F'|' '{print $2}' | tr '\n' ' '
}

create_inbound_db() {
  local proto="$1" transport="$2" security="$3" flow="$4" port="$5" remark="$6"
  local net="$7"            # tcp / udp
  local sn="${8:-}"         # SNI-домен (подтягивается в serverNames/serverName)
  local vk="${9:-}"         # VK call hashes (только qwdtt/csqtt, через запятую)
  local cemail="${10:-}"    # имя клиента (email); пусто → безликий user
  local cert="" key=""
  if [[ -n "$sn" ]]; then
    local cp_line=""
    cp_line=$(cert_paths "$sn") || true     # wildcard- или персональный сертификат
    if [[ -z "$cp_line" && "${CERT_DEFER:-0}" == "1" ]]; then
      # Отложенный выпуск (мастер установки): серт появится в ЛИНИИ после
      # пачки cert_batch_flush, а путь live/<линия>/ детерминирован — вписываем
      # его сразу, иначе tunnel-инбаунды создаются с пустыми certFile/keyFile.
      cp_line=$(cert_line_paths_expect "$sn") || true
      if [[ -n "$cp_line" ]]; then
        cert="${cp_line%% *}"; key="${cp_line##* }"
        warn "  серт $sn ещё не выпущен (пачка в конце установки) — вписан путь линии"
      fi
    fi
    [[ -n "$cp_line" ]] && { cert="${cp_line%% *}"; key="${cp_line##* }"; }
  fi
  # xray-hysteria НЕ стартует без TLS ("tls config is nil"). Self-signed убран —
  # браузеры/клиенты его не принимают. Нет серта на домен и на панель → инбаунд
  # не создаётся (выпусти серт и добавь заново).
  if [[ "$proto" == "hysteria" && ( -z "$cert" || -z "$key" ) ]]; then
    local fdom="${PANEL_DOMAIN:-$(xui_get webDomain 2>/dev/null || true)}"
    local fline=""
    [[ -n "$fdom" ]] && fline=$(cert_paths "$fdom" 2>/dev/null || true)
    if [[ -n "$fline" ]]; then
      cert="${fline%% *}"; key="${fline##* }"
      warn "  hysteria: серт $sn не найден — использую серт $fdom (клиент: insecure=true)"
      [[ -z "$sn" ]] && sn="$fdom"
    else
      err "  hysteria: нет ни серта $sn, ни серта панели — инбаунд НЕ создан. Выпусти серт (Wildcard/Сертификаты) и добавь инбаунд заново."
      echo ""; return 1
    fi
  fi

  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; echo ""; return 1; }

  local cols
  cols=$(inbounds_columns)
  local missing=()
  local need
  for need in port protocol settings stream_settings remark enable listen sniffing; do
    grep -qw "$need" <<<"$cols" || missing+=("$need")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    err "В таблице inbounds нет колонок: ${missing[*]}"
    echo ""; return 1
  fi

  local uuid sub_id
  uuid=$(gen_uuid)
  sub_id=$(gen_hex 8)
  local salamander="" secret32="" ip4=""
  salamander=$(gen_b64 | tr '[:upper:]' '[:lower:]')
  secret32=$(gen_hex 16)
  ip4=$(server_ip4)

  # --- settings ---
  local settings_json
  case "$proto" in
    vless)
      settings_json=$(cat <<EOF
{"clients":[],"decryption":"none","fallbacks":[]}
EOF
)
      ;;
    anytls)
      # tunnel-инбаунд LucX (internal/lucx/tunnel/anytls_inbound.go):
      # панель запускает anytls-server, пароль общий на порт
      settings_json=$(cat <<EOF
{"remark":"anytls-$port","enabled":true,"port":$port,"listen":"127.0.0.1","password":"$(gen_b64)","sni":"$sn","certFile":"$cert","keyFile":"$key"}
EOF
) ;;
    trusttunnel|trust-tunnel)
      # tunnel-инбаунд LucX (trusttunnel_inbound.go): hostname+cert обязательны,
      # клиенты → HMAC-креды из authSeed (панель покажет их и в share-ссылках)
      settings_json=$(cat <<EOF
{"remark":"trusttunnel-$port","hostname":"$sn","listen":"127.0.0.1","port":$port,"ipv6":false,"certFile":"$cert","keyFile":"$key","clientDns":"1.1.1.1","upstreamProtocol":"http2","routeThroughXray":false,"routeXrayPort":0,"outboundTag":"","metricsPort":0,"listenPreset":"fast","clientRandomPrefix":"$(gen_hex 4)/ffffffff","authSeed":"$(gen_hex 32)","clients":[]}
EOF
) ;;
    naive|naiveproxy)
      # tunnel-инбаунд LucX (naive_inbound.go): caddy forward_proxy за nginx 443.
      # СЕРВИСНЫЙ логин/пароль генерируем сразу + authSeed для клиентских пар.
      settings_json=$(cat <<EOF
{"remark":"naive-$port","listen":"127.0.0.1","port":$port,"domain":"$sn","useAcme":false,"acmeEmail":"","certFile":"$cert","keyFile":"$key","authUser":"$(gen_hex 4)","authPass":"$(gen_b64)","enableH3":false,"probeResistance":false,"logLevel":"WARN","extraArgs":"","routeThroughXray":false,"routeXrayPort":0,"outboundTag":"","useRawConfig":false,"rawConfig":"","behindCover":false,"hideOn443":false,"authSeed":"$(gen_hex 32)","clients":[{"email":"user","enable":true}]}
EOF
) ;;
    hysteria)
      # рецепт lucx-ui-pro: hysteriaSettings v2 + salamander в finalmask
      settings_json='{"version":2,"clients":[]}' ;;
    qwdtt)
      # рецепт lucx-ui-pro: tunnel-протокол, клиенты добавляются в панели (share-only)
      settings_json=$(cat <<EOF
{"clients":[],"remark":"$remark","enabled":true,"listenAddr":"0.0.0.0:$port","wgPort":56001,"password":"$(gen_b64)","dns":"8.8.8.8","configDir":"","listenRaw":"0.0.0.0:56003","listenDirect":"","subHost":"$ip4:$port","vkHashes":"$vk","clientPort":9000,"workers":16,"routeThroughXray":true,"outboundTag":""}
EOF
) ;;
    csqtt)
      settings_json=$(cat <<EOF
{"clients":[],"remark":"$remark","enabled":true,"listenAddr":"0.0.0.0:$port","password":"$(gen_b64)","deviceId":"","webPass":"$(gen_b64)","subHost":"$ip4","vkHashes":"$vk","configDir":"","routeThroughXray":true,"outboundTag":""}
EOF
) ;;
    tproxy)
      # Telegram WEB-proxy LucX: слушает 127.0.0.1:11443, наружу через nginx 443
      settings_json=$(cat <<EOF
{"clients":[],"port":11443,"hostname":"$sn","secret":"$secret32","siteSource":"dir","siteDir":"/var/www/html","siteUpstream":"","carrierMode":"https","certFile":"$cert","keyFile":"$key","externalTLS":false,"behindCover":false,"routeThroughXray":false,"outboundTag":"","routeXrayPort":0}
EOF
) ;;
    awg|amneziawg|wireguard)
      # LucX sidecar: settings генерирует awg_settings_json (версия в transport:
      # awg31 → AmneziaWG 3.1, awg20 → 2.0; профиль обфускации Amnezia Premium)
      settings_json=$(awg_settings_json "${transport#awg}" "$port") ;;
    *)
      settings_json="{\"clients\":[{\"id\":\"$uuid\",\"email\":\"user@$port\",\"enable\":true}]}" ;;
  esac

  # --- stream_settings ---
  local stream_json
  case "$transport" in
    tcp)
      if [[ "$security" == "reality" ]]; then
        local keys priv pub short_id
        keys=$(gen_reality_keys); priv="${keys%%|*}"; pub="${keys##*|}"
        short_id=$(gen_hex 8)
        local sn_show=""
        if [[ -n "${REALITY_EXT_TARGET:-}" ]]; then
          sn_show="$REALITY_EXT_TARGET"   # выбранный пользователем/авто таргет
        else
          sn_show=$(reality_find_target "${id:-0}")
        fi
        [[ -n "$sn" ]] && sn_show="$sn"
        local dest_show="$sn_show:443"
        [[ -n "$sn" ]] && dest_show="127.0.0.1:4444"   # локальный decoy; точный порт проставит configure_sni_for_inbound
        stream_json=$(cat <<EOF
{"network":"tcp","security":"reality","realitySettings":{"show":false,"xver":0,"dest":"$dest_show","target":"$dest_show","serverNames":["$sn_show"],"privateKey":"$priv","shortIds":["$short_id"],"settings":{"publicKey":"$pub","fingerprint":"firefox","serverName":"","spiderX":"/"},"fingerprint":"firefox"},"tcpSettings":{"acceptProxyProtocol":false,"header":{"type":"none"}}}
EOF
)
      elif [[ "$security" == "tls" ]]; then
        if [[ -n "$cert" && -n "$key" ]]; then
          stream_json="{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"$sn\",\"minVersion\":\"1.2\",\"alpn\":[\"http/1.1\"],\"certificates\":[{\"certificateFile\":\"$cert\",\"keyFile\":\"$key\"}]},\"tcpSettings\":{\"acceptProxyProtocol\":false,\"header\":{\"type\":\"none\"}}}"
        else
          stream_json="{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"$sn\",\"minVersion\":\"1.2\",\"alpn\":[\"http/1.1\"]},\"tcpSettings\":{\"acceptProxyProtocol\":false,\"header\":{\"type\":\"none\"}}}"
        fi
      else
        stream_json='{"network":"tcp","security":"none","tcpSettings":{"acceptProxyProtocol":false,"header":{"type":"none"}}}'
      fi
      ;;
    xhttp)
      if [[ "$security" == "reality" ]]; then
        local keys priv pub short_id
        keys=$(gen_reality_keys); priv="${keys%%|*}"; pub="${keys##*|}"
        short_id=$(gen_hex 8)
        local sn_show=""
        if [[ -n "${REALITY_EXT_TARGET:-}" ]]; then
          sn_show="$REALITY_EXT_TARGET"   # выбранный пользователем/авто таргет
        else
          sn_show=$(reality_find_target "${id:-0}")
        fi
        [[ -n "$sn" ]] && sn_show="$sn"
        local dest_show="$sn_show:443"
        [[ -n "$sn" ]] && dest_show="127.0.0.1:4444"   # локальный decoy; точный порт проставит configure_sni_for_inbound
        stream_json=$(cat <<EOF
{"network":"xhttp","security":"reality","realitySettings":{"show":false,"xver":0,"dest":"$dest_show","target":"$dest_show","serverNames":["$sn_show"],"privateKey":"$priv","shortIds":["$short_id"],"settings":{"publicKey":"$pub","fingerprint":"firefox","serverName":"","spiderX":"/"},"fingerprint":"firefox"},"xhttpSettings":{"path":"/$(gen_hex 6)","host":"","mode":"auto"}}
EOF
)
      elif [[ "$security" == "tls" ]]; then
        if [[ -n "$cert" && -n "$key" ]]; then
          stream_json="{\"network\":\"xhttp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"$sn\",\"minVersion\":\"1.2\",\"certificates\":[{\"certificateFile\":\"$cert\",\"keyFile\":\"$key\"}]},\"xhttpSettings\":{\"path\":\"/$(gen_hex 6)\",\"host\":\"$sn\",\"mode\":\"auto\"}}"
        else
          stream_json="{\"network\":\"xhttp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"$sn\",\"minVersion\":\"1.2\"},\"xhttpSettings\":{\"path\":\"/$(gen_hex 6)\",\"host\":\"$sn\",\"mode\":\"auto\"}}"
        fi
      else
        stream_json="{\"network\":\"xhttp\",\"security\":\"none\",\"xhttpSettings\":{\"path\":\"/$(gen_hex 6)\",\"host\":\"\",\"mode\":\"auto\"}}"
      fi
      ;;
    hysteria)
      # рецепт lucx-ui-pro: TLS + hysteriaSettings + salamander в finalmask
      if [[ -n "$cert" && -n "$key" ]]; then
        stream_json=$(cat <<EOF
{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"udpIdleTimeout":60},"tlsSettings":{"serverName":"$sn","minVersion":"1.2","maxVersion":"1.3","cipherSuites":"","rejectUnknownSni":false,"disableSystemRoot":false,"enableSessionResumption":false,"alpn":["h3"],"certificates":[{"useFile":true,"certificateFile":"$cert","keyFile":"$key","certificate":[],"key":[],"ocspStapling":0,"oneTimeLoading":false,"usage":"encipherment","buildChain":false}],"settings":{"fingerprint":"firefox","echConfigList":"","pinnedPeerCertSha256":[],"verifyPeerCertByName":""}},"finalmask":{"tcp":[],"udp":[{"type":"salamander","settings":{"password":"$salamander"}}]}}
EOF
)
      else
        stream_json='{"network":"hysteria","security":"none","hysteriaSettings":{"version":2,"udpIdleTimeout":60}}'
      fi
      ;;
    naive|anytls|trusttunnel|trust-tunnel)
      # tunnel-инбаунд LucX: stream не используется (конфиг живёт в settings)
      stream_json='{}'
      ;;
    qwdtt|csqtt|tproxy)
      # tunnel-протоколы LucX: БЕЗ network-блока (иначе xray падает "unknown transport")
      stream_json='{"security":"none"}'
      ;;
    awg)
      # kernel-инбаунд панели: stream_settings пустая строка (как у созданных в UI)
      stream_json=''
      ;;
    udp)
      stream_json='{"network":"udp","security":"none","udpSettings":{}}'
      ;;
    *)
      stream_json='{"network":"tcp","security":"none","tcpSettings":{"acceptProxyProtocol":false,"header":{"type":"none"}}}'
      ;;
  esac

  local sniffing_json='{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":false}'
  case "$proto" in
    qwdtt|csqtt|tproxy|hysteria)
      sniffing_json='{"enabled":true,"destOverride":["http","tls","quic","fakedns"],"metadataOnly":false,"routeOnly":false}' ;;
    awg)
      sniffing_json='' ;;   # kernel-инбаунд: без sniffing (как у созданных в UI)
  esac
  local listen udp_bind="0.0.0.0"
  # IPv6: если у сервера есть глобальный IPv6, UDP-инбаунды Xray (hysteria2,
  # generic udp) слушаем на "::" — dual-stack (IPv4-mapped + IPv6). AWG —
  # kernel-интерфейс (адрес в settings не задаётся, слушает все адреса).
  ipv6_global_present && udp_bind="::"
  case "$proto" in
    qwdtt|csqtt) listen="" ;;          # порт живёт в settings.listenAddr (IPv4 sidecar)
    hysteria)    listen="$udp_bind" ;; # xray udp: 0.0.0.0 (IPv4) или :: (dual-stack)
    tproxy)      listen="127.0.0.1" ;; # наружу только через nginx 443
    awg)         listen="" ;;          # порт живёт в settings (ListenPort конфига)
    *) [[ "$net" == "udp" ]] && listen="$udp_bind" || listen="127.0.0.1" ;;
  esac
  local tag_name="inbound-$port"
  case "$proto" in
    qwdtt) tag_name="inbound-qwdtt" ;;
    csqtt) tag_name="inbound-csqtt" ;;
    tproxy) tag_name="inbound-tproxy" ;;
    awg)   tag_name="in-$port-tcp" ;;   # панель LucX именует теги AWG так
  esac

  # --- экранируем одинарные кавычки ---
  settings_json=$(sql_escape "$settings_json")
  stream_json=$(sql_escape   "$stream_json")
  sniffing_json=$(sql_escape "$sniffing_json")
  remark=$(sql_escape "$remark")

  # --- собираем INSERT по фактической схеме ---
  local field_list="port,protocol,settings,stream_settings,remark,enable,listen,sniffing"
  local value_list="$port,'$proto','$settings_json','$stream_json','$remark',1,'$listen','$sniffing_json'"

  grep -qw user_id     <<<"$cols" && { field_list+=",user_id";     value_list+=",1"; }
  grep -qw up          <<<"$cols" && { field_list+=",up";          value_list+=",0"; }
  grep -qw down        <<<"$cols" && { field_list+=",down";        value_list+=",0"; }
  grep -qw total       <<<"$cols" && { field_list+=",total";       value_list+=",0"; }
  grep -qw expiry_time <<<"$cols" && { field_list+=",expiry_time"; value_list+=",0"; }
  grep -qw tag         <<<"$cols" && { field_list+=",tag";         value_list+=",'$tag_name'"; }
  grep -qw allocate    <<<"$cols" && { field_list+=",allocate";    value_list+=",'{}'"; }

  local err_out
  # понятная ошибка вместо SQL UNIQUE: LucX-sidecar теги (inbound-qwdtt/csqtt/tproxy)
  # фиксированы — один инбаунд такого протокола на сервер
  if sqlite3 "$XUI_DB" "SELECT 1 FROM inbounds WHERE tag='$tag_name' LIMIT 1;" 2>/dev/null | grep -q 1; then
    err "  Тег '$tag_name' уже занят (инбаунд id=$(sqlite3 "$XUI_DB" "SELECT id FROM inbounds WHERE tag='$tag_name';" 2>/dev/null)). Для sidecar-протоколов LucX допускается только один экземпляр."
    echo ""; return 1
  fi
  err_out=$(sqlite3 "$XUI_DB" "INSERT INTO inbounds ($field_list) VALUES ($value_list);" 2>&1) || {
    err "  SQL error: $err_out"
    echo ""; return 1
  }

  local new_id
  new_id=$(sqlite3 "$XUI_DB" "SELECT id FROM inbounds WHERE port=$port AND protocol='$proto' ORDER BY id DESC LIMIT 1;" 2>/dev/null || true)
  if [[ -z "$new_id" ]]; then
    err "  Инбаунд не найден после INSERT"
    echo ""; return 1
  fi
  if [[ "$proto" == "vless" && "$transport" == "xhttp" && "$security" == "tls" ]]; then
    XHTTP_TLS_CREATED_IDS="${XHTTP_TLS_CREATED_IDS:-} $new_id"
  fi

  # --- пост-действия по рецептам lucx-ui-pro ---
  # ВАЖНО: для hysteria HOSTS в панели НЕ создаются (UDP-инбаунд, подписка без hosts)
  if [[ "$proto" == "tproxy" ]]; then
    umask 077
    cat > /root/.lucx-tg-web-proxy-info <<EOF2
TG_WEB_PROXY_DOMAIN=$sn
TG_WEB_PROXY_SECRET=$secret32
EOF2
    chmod 600 /root/.lucx-tg-web-proxy-info 2>/dev/null || true
    umask 022
    ensure_tproxy_site
  fi
  if [[ "$proto" == "naive" || "$proto" == "anytls" || "$proto" == "trusttunnel" ]]; then
    # вытащить сгенерированные креды из settings — в файл пользователю
    local svc_user="" svc_pass="" anytls_pw="" seed=""
    svc_user=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.authUser') FROM inbounds WHERE id=$new_id;" 2>/dev/null || true)
    svc_pass=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.authPass') FROM inbounds WHERE id=$new_id;" 2>/dev/null || true)
    anytls_pw=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.password') FROM inbounds WHERE id=$new_id;" 2>/dev/null || true)
    seed=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.authSeed') FROM inbounds WHERE id=$new_id;" 2>/dev/null || true)
    umask 077
    {
      echo "=== $proto #$new_id (LucX tunnel) ==="
      echo "Домен (SNI): $sn"
      echo "Порт инбаунда: $port (панель слушает 127.0.0.1:$port, снаружи — https://$sn:443 через nginx)"
      if [[ "$proto" == "naive" ]]; then
        echo "Сервисный логин: $svc_user"
        echo "Сервисный пароль: $svc_pass"
        echo "URL: naive+https://$svc_user:$svc_pass@$sn:443"
        echo "Клиентские пары (HMAC от authSeed) — в панели: инбаунд naive → клиенты/share"
      elif [[ "$proto" == "anytls" ]]; then
        echo "Пароль: $anytls_pw"
        echo "URL: anytls://$anytls_pw@$sn:443/?sni=$sn (порт 443 через nginx)"
      else
        echo "Клиент: user — логин/пароль панель генерирует HMAC от authSeed,"
        echo "смотрите в панели (инбаунд trusttunnel → клиенты, tt:// ссылки)"
      fi
      echo "authSeed: $seed"
    } > "/root/.lucx-$proto-info"
    chmod 600 "/root/.lucx-$proto-info" 2>/dev/null || true
    umask 022
  fi
  case "$proto" in
    qwdtt|csqtt|tproxy|awg) ensure_shareonly_triggers ;;
  esac

  echo "$new_id"
  return 0
}

create_inbounds_menu() {
  line; echo -e "${B}   СОЗДАНИЕ ИНБАУНДОВ${N}"; line

  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; return 1; }

  local existing=0
  existing=$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE enable=1;" 2>/dev/null || echo 0)
  [[ "$existing" -gt 0 ]] && log "Активных инбаундов: $existing — выбирай тип нового."

  # быстрая проверка схемы
  local cols
  cols=$(inbounds_columns)
  [[ -z "$cols" ]] && { err "Не удалось получить схему inbounds"; return 1; }
  local miss=() n
  for n in port protocol settings stream_settings remark enable listen sniffing; do
    grep -qw "$n" <<<"$cols" || miss+=("$n")
  done
  [[ ${#miss[@]} -gt 0 ]] && { err "В таблице нет колонок: ${miss[*]}"; return 1; }

  echo
  echo -e "${B}Выберите инбаунды для создания:${N}"
  echo
  # Гейт по типу панели: в оригинальном 3x-ui доступны VLESS и Hysteria2.
  # QWDTT/CSQTT/tproxy/naive/anytls/trusttunnel/hysteria — рецепты LucX UI:
  # панель LucX сама поднимает sidecar'ы и понимает свои форматы settings.
  local flavor="${PANEL_FLAVOR:-}"
  [[ -z "$flavor" ]] && flavor=$(detect_panel_flavor)
  case "$flavor" in
    lucx) echo "  Обнаружена панель: LucX UI — доступны LucX sidecar-протоколы." ;;
    3x-ui) echo "  Обнаружена панель: оригинальный 3x-ui — доступны только VLESS и Hysteria2." ;;
    *) echo "  Панель не распознана — доступны только базовые протоколы VLESS и Hysteria2." ;;
  esac
  if [[ "$flavor" != "lucx" ]]; then
    warn "Панель: ${flavor:-неизвестно} — показываю только то, что она умеет запускать."
    [[ "$flavor" == "3x-ui" ]] && warn "QWDTT/CSQTT/tproxy/naive/anytls/trusttunnel — доступны только в LucX UI: п.7 → «Мигрировать 3x-ui → LucX UI»."
  fi
  local i=1 entry name proto
  local -a NAMES=()
  for entry in "${RECOMMENDED_INBOUNDS[@]}"; do
    IFS='|' read -r _ proto _ <<<"$entry"
    [[ "$flavor" != "lucx" && "$proto" != "vless" && "$proto" != "hysteria" ]] && continue
    name="${entry%%|*}"
    printf "  %2d) %s\n" "$i" "$name"
    NAMES+=("$entry")
    i=$((i+1))
  done
  if [[ ${#NAMES[@]} -eq 0 ]]; then
    err "Для панели ${flavor:-неизвестно} доступных протоколов нет — открой п.7 и проверь установленную панель."
    return 1
  fi
  echo
  echo "  0) Отмена"
  echo
  if [[ "$flavor" == "lucx" ]]; then
    echo "Пример: 1 2    (VLESS TCP Reality, VLESS XHTTP Reality)"
  else
    echo "Пример: 1 2    (из показанных протоколов VLESS или Hysteria2)"
  fi
  echo

  local choices=""
  ask choices "Номера (через пробел)" "" '^[0-9 ]+$'
  [[ "$choices" == "0" || -z "$choices" ]] && return 0

  sni_stale_purge_quiet    # инбаунд могли удалить в панели — его SNI-запись мешает
  sni_used_load            # занятые SNI-домены: для проверки ДО создания инбаунда
  local panel_domain=""
  local -a used_ports=()
  local num
  for num in $choices; do
    (( num < 1 || num > ${#NAMES[@]} )) && { warn "Пропуск: $num"; continue; }
    local entry="${NAMES[$((num-1))]}"
    IFS='|' read -r name proto transport security flow net <<<"$entry"

    # Фиксированный пункт CDN в ручном мастере тоже должен пройти полный
    # CDN-профиль. Раньше create_inbounds_menu создавал только голый XHTTP,
    # потому что CDN-логика была реализована лишь в auto_full_setup.
    local _is_cdn=false
    CDN_PRE_ANSWER=""; CDN_PRE_CDN=""; CDN_PRE_ORIGIN=""; CDN_PRE_PATH=""; CDN_PRE_TPL=""; CDN_PRE_PROVIDER=""
    if [[ "$name" == "VLESS XHTTP (через CDN)" ]]; then
      _is_cdn=true
      cdn_ask_profile "0" "$proto"
      CDN_PRE_ANSWER="true"
      CDN_PRE_CDN="$CDN_DOM"; CDN_PRE_ORIGIN="$CDN_ORIGIN"; CDN_PRE_PATH="$CDN_PATH"; CDN_PRE_TPL="$CDN_TPL"; CDN_PRE_PROVIDER="$CDN_PROVIDER"
      security="none"
    fi

    local port
    case "$proto" in
      tproxy) port=11443 ;;
      qwdtt)  port=56000; while port_in_use "$port"; do port=$((port+100)); done ;;
      csqtt)  port=46000; while port_in_use "$port"; do port=$((port+100)); done ;;
      awg)    port=$(awg_port_next); [[ -z "$port" ]] && port=$(make_port) ;;
      *)      port=$(make_port) ;;
    esac
    local remark
    remark=$(inbound_remark_next "$proto" "$transport" "$security")

    # Домен панели для hosts-записи — резолвим ДО создания для ЛЮБОГО типа
    # (иначе reality/tproxy уходят с адресом-фолбэком, вплоть до IP сервера).
    if [[ -z "$panel_domain" ]]; then
      panel_domain="${PANEL_DOMAIN:-}"
      [[ -z "$panel_domain" ]] && panel_domain=$(xui_get subDomain 2>/dev/null || true)
      if [[ -z "$panel_domain" && -t 0 ]]; then
        ask panel_domain "Домен панели (адрес для hosts-записи инбаунда)" "panel.example.com" '^[a-zA-Z0-9.-]+$'
      fi
      [[ -n "$panel_domain" ]] && SNI_USED["$panel_domain"]="${SNI_USED[$panel_domain]:-panel_backend}"
    fi

    # --- Reality: свой/чужой — тот же вопрос, что и в авто-установке ---
    local rmode=""
    if [[ "$security" == "reality" ]]; then
      echo
      echo "  $name:"
      echo "   1) Чужой реалити «найти цели» — за 443 по SNI цели, серт НЕ нужен"
      echo "   2) Свой SNI-домен — нужен серт + decoy"
      ask rmode "Выбор [1/2]" "1" '^[12]$'
    fi

    # --- SNI-домен/цель спрашиваем и проверяем на занятость ДО создания ---
    # Вопросы НЕ зависят от наличия SNI_CONF (создаётся/привязывается позже).
    local sni_domain="" rdtpl=""
    if [[ "$proto" == "qwdtt" || "$proto" == "csqtt" ]]; then
      sni_domain=""   # чистый UDP, SNI не нужен
    elif [[ "$security" == "reality" && "$rmode" == "1" ]]; then
      # чужой реалити: живая проверка кандидатов + выбор цели (как в панели)
      local tgt=""
      reality_target_menu tgt "$name"
      REALITY_EXT_TARGET="$tgt"
      printf '%s' "$tgt" > /tmp/.reality-found-target 2>/dev/null || true
      log "  $name: цель → $tgt (dest+serverNames, за 443 по SNI цели)"
    elif [[ "$proto" == "hysteria" || "$proto" == "tproxy" || "$proto" == "naive" || "$proto" == "anytls" || "$proto" == "trusttunnel" || "$proto" == "trust-tunnel" || "$security" == "reality" || ( "$security" == "tls" && ( "$proto" == "trojan" || "$proto" == "vless" ) && ! ( "$proto" == "vless" && "$transport" == "xhttp" && "$name" == "VLESS XHTTP (через CDN)" ) ) ]]; then
      echo
      if [[ -z "$panel_domain" ]]; then
        panel_domain="${PANEL_DOMAIN:-}"
        [[ -z "$panel_domain" ]] && panel_domain=$(xui_get subDomain)
        [[ -z "$panel_domain" ]] && ask panel_domain "Домен панели" "panel.example.com" '^[a-zA-Z0-9.-]+$'
        [[ -n "$panel_domain" ]] && SNI_USED["$panel_domain"]="${SNI_USED[$panel_domain]:-panel_backend}"
      fi
      local def2="h.example.com"
      case "$proto" in
        trojan) def2="t.example.com";;
        vless)
          if [[ "$transport" == "xhttp" ]]; then def2="x.example.com"; else def2="r.example.com"; fi ;;
        naive) def2="n.example.com";;
        anytls) def2="at.example.com";;
        trusttunnel|trust-tunnel) def2="tt.example.com";;
        tproxy) def2="tg.example.com";;
      esac
      local d_new="" owner2="" __dom_tries=0
      while :; do
        d_new=""
        ask d_new "Домен для $name (нужен сертификат + decoy)" "$def2" '^[a-zA-Z0-9.-]+$'
        # EOF/залипший дефолт не должен крутить петлю: 3 неудачи подряд —
        # инбаунд пропускается (в не-TTY повтор бесполезен: вернётся тот же
        # дефолт-плейсхолдер, и «шаблон-плейсхолдер → continue» вечен).
        __dom_tries=$((__dom_tries+1))
        [[ "$__dom_tries" -ge 3 ]] && { d_new=""; break; }
        [[ -z "$d_new" ]] && continue
        if [[ "$d_new" == *.example.com ]]; then
          err "Это шаблон-плейсхолдер. Введи НАСТОЯЩИЙ домен (поддомен своего base-домена)"
          continue
        fi
        owner2=$(sni_domain_owner "$d_new" "")
        if [[ -n "$owner2" ]]; then
          err "Домен $d_new уже занят ($owner2). Укажите другой — инбаунд ещё не создан."
          continue
        fi
        break
      done
      if [[ -z "$d_new" ]]; then
        warn "$name пропущен — валидный SNI-домен не задан (EOF/отказ)"
        continue
      fi
      sni_domain="$d_new"
      if [[ "$security" == "reality" && "$rmode" != "1" ]]; then
        # Свой SNI у Reality использует только настройки Reality.
        :
      elif ! cert_issue "$sni_domain"; then
        local keep=""
        askyn keep "Серт $sni_domain НЕ выпущен (DNS/ACME). Создать инбаунд всё равно? Серт можно дозапустить позже (Сертификаты → обновить)." "n"
        [[ "$keep" != true ]] && { warn "$name пропущен"; continue; }
        warn "$name создаётся БЕЗ сертификата — работать начнёт после выпуска серта"
      fi
    fi
    # (протоколы без SNI — например wireguard — создаются как есть)

    # --- Порт: запрет 443/80 + занятость (как в авто-установке) ---
    local port_ok=false __port_tries=0
    while [[ "$port_ok" != true ]]; do
      # 3 неудачи подряд (EOF/Ctrl+D возвращает тот же дефолт) → выходим,
      # инбаунд будет пропущен ниже — петля невозможна.
      __port_tries=$((__port_tries+1))
      [[ "$__port_tries" -ge 3 ]] && break
      ask port "Порт для $name (Enter — $port)" "$port" '^[0-9]{2,5}$'
      if [[ "$port" == "443" ]]; then

        err "Порт 443 запрещён для inbound — это только внешний SNI/nginx-порт"

        continue

      fi

      if [[ "$port" == "80" ]]; then

        err "Порт 80 занят ACME/nginx — выбери другой"
        continue
      fi
      if [[ " ${used_ports[*]:-} " == *" $port "* ]]; then
        err "Порт $port уже назначен другому инбаунду в этой установке"
        continue
      fi
      if [[ -n "$XUI_DB" && -f "$XUI_DB" ]] && \
         [[ "$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE port=$port;" 2>/dev/null || echo 0)" != "0" ]]; then
        err "Порт $port уже используется инбаундом в панели — выбери другой"
        continue
      fi
      port_ok=true
    done
    if [[ "$port_ok" != true ]]; then
      warn "$name пропущен — валидный порт не подобран (EOF/отказ)"
      continue
    fi
    used_ports+=("$port")

    echo
    # Клиентов НЕ создаём (по решению пользователя) — добавляй сам в панели.
    # VK call hashes — только для qwdtt/csqtt; пусто → поле остаётся пустым
    local vk=""
    if [[ "$proto" == "qwdtt" || "$proto" == "csqtt" ]]; then
      ask vk "VK call hashes (через запятую, БЕЗ пробелов; Enter — пропустить)" "" '^[a-zA-Z0-9,_-]*$'
    fi
    log "Создаю: $name (proto=$proto, transport=$transport, sec=$security, port=$port, клиентов: 0)"
    local new_id
    new_id=$(create_inbound_db "$proto" "$transport" "$security" "$flow" "$port" "$remark" "$net" "$sni_domain" "$vk") || continue
    if [[ -n "$new_id" ]]; then
      case "$proto" in
        qwdtt|csqtt)
          log "  → id=$new_id (UDP $port). Клиенты добавляйте в панели: инбаунд → клиент (синк настроен)"
          ufwd_allow_udp 56000 56001 56003 46000
          ;;
        awg)
          # AmneziaWG (LucX sidecar): панель сама напишет /etc/amnezia/amneziawg/
          # awg<id>.conf и поднимет kernel-интерфейс при рестарте x-ui.
          log "  → id=$new_id (UDP $port, AWG $([[ "$transport" == awg31 ]] && echo 3.1 || echo 2.0), Premium-профиль)"
          fw_allow "$port" udp "AmneziaWG awg${new_id}"
          systemctl restart x-ui >/dev/null 2>&1 || true
          sleep 3
          if ip link show "awg${new_id}" >/dev/null 2>&1; then
            log "  → интерфейс awg${new_id} поднят, клиенты: панель → инбаунд → «Сгенерировать»"
          else
            warn "  интерфейс awg${new_id} ещё не поднялся — смотри журнал панели (до 30 с)"
          fi
          ;;
        hysteria)
          log "  → id=$new_id (UDP $port, SNI $sni_domain)"
          SNI_USED["$sni_domain"]="hysteria_${new_id}_web"
          ufwd_allow_udp "$port"
          # UDP Hysteria не может обслужить браузерный TCP/443. Создаём
          # отдельный локальный HTTPS-decoy с тем же доменом и маршрутом SNI.
          local hdecoy_port=$((47000 + new_id)) hcp hcert hkey
          while ss -tlnH "sport = :$hdecoy_port" 2>/dev/null | grep -q .; do hdecoy_port=$((hdecoy_port+1)); done
          hcp=$(cert_paths "$sni_domain" 2>/dev/null || true)
          hcert="${hcp%% *}"; hkey="${hcp##* }"
          if [[ -n "$hcert" && -f "$hcert" && -f "$hkey" ]]; then
            local htpl=""
            decoy_template_choose_impl htpl "Decoy для Hysteria #$new_id ($sni_domain)" "$(decoy_tpl_current "$sni_domain")"
            htpl="${htpl:-$(decoy_tpl_for "$sni_domain")}"
            decoy_tpl_store_set "$sni_domain" "$htpl" >/dev/null 2>&1 || true
            mk_decoy "$hdecoy_port" "$sni_domain" "$hcert" "$hkey" "/var/www/decoy-hysteria-$new_id" "$htpl"
            sni_upstream_add "hysteria_${new_id}_web" "$hdecoy_port"
            sni_map_add "$sni_domain" "hysteria_${new_id}_web"
            nginx_reload || true
            log "  → TCP/443 для $sni_domain ведёт в 404-decoy (UDP Hysteria не изменён)"
          else
            warn "  Сертификат $sni_domain не найден — TCP-decoy не создан"
          fi
          ;;
        naive|anytls|trusttunnel|trust-tunnel)
          log "  → id=$new_id (панель запустит сервис на 127.0.0.1:$port; снаружи https://$sni_domain:443)"
          sni_upstream_add "inb_${new_id}_backend" "$port"
          sni_map_add "$sni_domain" "inb_${new_id}_backend"
          SNI_USED["$sni_domain"]="inb_${new_id}_backend"
          hosts_upsert "$new_id" "${panel_domain:-$sni_domain}" "$sni_domain"   # адрес=панель, SNI=свой домен
          nginx_reload || true
          log "  Логины/пароли: /root/.lucx-$proto-info (+ в панели у инбаунда)"
          systemctl restart x-ui >/dev/null 2>&1 || true
          ;;
        tproxy)
          log "  → id=$new_id (SNI $sni_domain → 127.0.0.1:11443)"
          sni_upstream_add "tproxy" 11443
          sni_map_add "$sni_domain" "tproxy"
          SNI_USED["$sni_domain"]="tproxy"
          hosts_upsert "$new_id" "${panel_domain:-$sni_domain}" "$sni_domain"   # адрес=панель, SNI=tg-домен
          nginx_reload || true
          log "  Секрет сохранён: /root/.lucx-tg-web-proxy-info"
          ;;
        *)
           if [[ "${_is_cdn:-false}" == true ]]; then
             CDN_FORCE_IDS="${CDN_FORCE_IDS:-} $new_id"
             xhttp_cdn_setup "$new_id" "$proto" "$port" || warn "  CDN-профиль для #$new_id не применён"
           fi
          log "  → id=$new_id, listen=$([[ "$net" == "udp" ]] && echo "0.0.0.0" || echo "127.0.0.1")"
          if [[ -n "$sni_domain" ]]; then
            SNI_USED["$sni_domain"]="inb_${new_id}_backend"
            configure_sni_for_inbound "$new_id" "$proto" "$port" "$panel_domain" "$sni_domain" "${rdtpl:-default}"
          elif [[ "$security" == "reality" ]]; then
            # доктрина «всё за 443»: чужой реалити прячем по SNI цели
            local ext_dom="${REALITY_EXT_TARGET:-$(reality_find_target "$new_id")}"
            reality_ext_hide "$new_id" "$ext_dom" "$port" || true
            systemctl restart x-ui >/dev/null 2>&1 || true
          fi
          ;;
      esac
    fi
  done

  # Перезапускаем x-ui, чтобы панель увидела новые инбаунды
  systemctl restart x-ui >/dev/null 2>&1 || true
  sleep 2


  local final
  final=$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE enable=1;" 2>/dev/null || echo 0)
  log "Итого активных инбаундов: $final"
  return 0
}

# =====================================================================
# =====================================================================
# AMNEZIAWG (LucX sidecar): инбаунды протокола 'awg' в панели.
# Панель LucX сама пишет /etc/amnezia/amneziawg/awg<id>.conf и поднимает
# kernel-интерфейс (модуль amneziawg 3.x) при рестарте. Скрипт только
# создаёт инбаунд в БД с корректным settings-JSON — «кнопка Сгенерировать».
# Две версии (профиль обфускации Amnezia Premium, obfLevel=4, mimicry tls):
#   3.1 — header protection + content padding + таймеры-диапазоны, H1-H4 не
#         используются (заглушки 1..4), I1-маскировка под TLS ClientHello;
#   2.0 — H1-H4 как ДИАПАЗОНЫ, S1-S4, I1; без header protection.
# I1-шаблоны взяты из реальных инбаундов LucX (регион ru, browser chrome).
# =====================================================================

# Генератор ключей AWG: <privateKey>|<publicKey>
awg_keypair() {
  local priv="" pub=""
  if command -v awg >/dev/null 2>&1; then
    priv=$(awg genkey 2>/dev/null) || true
    [[ -n "$priv" ]] && pub=$(printf '%s' "$priv" | awg pubkey 2>/dev/null) || true
  fi
  if [[ -z "$priv" || -z "$pub" ]]; then
    # fallback: чистый wireguard-toolset формат (base64 32 байта)
    priv=$(openssl rand -base64 32 2>/dev/null) || true
    pub=""
  fi
  [[ -z "$priv" ]] && { err "awg genkey недоступен (нужен пакет amneziawg-tools)"; return 1; }
  echo "${priv}|${pub}"
  return 0
}

# Случайный диапазон "a-b" (для H1-H4 2.0 и таймеров 3.1)
__awg_range() {   # <start_min> <start_max> <width_min> <width_max>
  local a=$(( (RANDOM % ($2 - $1 + 1)) + $1 ))
  local w=$(( (RANDOM % ($4 - $3 + 1)) + $3 ))
  echo "$a-$(( a + w ))"
}

# Следующая свободная подсеть 10.2XX.0.1/24 (XX: 200..249) по существующим awg
awg_subnet_next() {
  local used="" a
  if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    while IFS= read -r a; do
      [[ "$a" =~ ^10\.([0-9]+)\.0\. ]] && used+=" ${BASH_REMATCH[1]} "
    done < <(sqlite3 -noheader "$XUI_DB" \
      "SELECT COALESCE(json_extract(settings,'\$.address'),'') FROM inbounds WHERE protocol='awg';" 2>/dev/null || true)
  fi
  local n
  for n in $(seq 200 249); do
    [[ " $used " != *" $n "* ]] && { echo "$n"; return 0; }
  done
  err "Подсети 10.200-10.249 исчерпаны"
  return 1
}

# Свободный UDP-порт под AWG (20000-59999, вне БД и сокетов)
awg_port_next() {
  local p tries=0 in_db
  while (( tries < 40 )); do
    p=$(( (RANDOM % 40000) + 20000 ))
    in_db=0
    [[ -n "$XUI_DB" && -f "$XUI_DB" ]] && \
      in_db=$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE port=$p;" 2>/dev/null || echo 1)
    if ! port_in_use "$p" && [[ "$in_db" == "0" ]]; then
      echo "$p"; return 0
    fi
    tries=$((tries+1))
  done
  echo ""
  return 1
}

# I1-маскировочный пакет: шаблон TLS ClientHello (легитимный SNI внутри).
#   3.1 → ozon-профиль (как в панели LucX), 2.0 → facebook-профиль
awg_i1_for() {   # <31|20>
  case "$1" in
    31)
      echo '<b 0x1603010137010001330303><r 32><b 0x20><r 32><b 0x00209a9a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035010000ca5a5a00000000000c000a0000076f7a6f6e2e727500170000ff01000100000a000a00087a7a001d00170018000b00020100002300000010000e000c02683208687474702f312e31000500050100000000000d0014001204030804040105030805020308060402020100120000002b0007068a8a030403030033002b00294a4a000100001d0020a9af016c4da0e62c79c34ba5dead40d42a123795c336c8091f18104ed611de08002d00020101001b000302000244690004000268323a3a00000015000700000000000000>'
      ;;
    20)
      echo '<b 0x160301014b010001470303><r 32><b 0x20><r 32><b 0x0020aaaa130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035010000de5a5a000000000011000f00000c66616365626f6f6b2e636f6d00170000ff01000100000a000a00080a0a001d00170018000b00020100002300000010000e000c02683208687474702f312e31000500050100000000000d0014001204030804040105030805020308060402020100120000002b0007065a5a030403030033002b00299a9a000100001d00209deaea5f5cc268bab070c4de1eb07c9a1a4b233811ead9a717858eb4aac79ae9002d00020101001b00030200024469000400026832baba00000015001600000000000000000000000000000000000000000000>'
      ;;
  esac
}

# settings-JSON инбаунда awg. $1 = 31|20, $2 = UDP-порт
awg_settings_json() {   # <31|20> <port>
  local ver="$1" port="$2"
  [[ "$ver" != "31" && "$ver" != "20" ]] && { err "AWG версия: 31 или 20"; return 1; }
  local kp priv pub
  kp=$(awg_keypair) || return 1
  priv="${kp%%|*}"; pub="${kp##*|}"
  [[ -z "$pub" ]] && { err "не удалось получить publicKey"; return 1; }

  local subnet; subnet=$(awg_subnet_next) || return 1
  # Профиль обфускации Amnezia Premium (obfLevel=4): значения как в панели LucX
  local jc=5 jmin=10 jmax=80 s1=164 s2=528 s3=389 s4=12
  local i1; i1=$(awg_i1_for "$ver")
  local hpk="" h1 h2 h3 h4 cpa rkt rat kat mha rt dc
  if [[ "$ver" == "31" ]]; then
    hpk=$(awg genkey 2>/dev/null || openssl rand -base64 32)
    h1=1; h2=2; h3=3; h4=4                       # заглушки: заголовки закрыты HPK
    cpa="10-100"                                 # как в профиле панели LucX
    rat="100-120"; rkt="4-8"; kat="7-13"; mha="13-15"
    rt="true"; dc="true"
  else
    h1=$(__awg_range 20000 60000 40000 90000)
    h2=$(__awg_range 100000 160000 40000 90000)
    h3=$(__awg_range 200000 260000 40000 90000)
    h4=$(__awg_range 300000 360000 40000 90000)
    cpa="0"; rat="0"; rkt="0"; kat="0"; mha="0"
    rt="false"; dc="false"
  fi
  # ВАЖНО: json-строки без переносов; I1 уже однострочный
  cat <<EOF
{"privateKey":"$priv","publicKey":"$pub","address":"10.$subnet.0.1/24","mtu":1420,"dns":"1.1.1.1, 1.0.0.1","obfLevel":4,"mimicryProfile":"tls","browserProfile":"chrome","region":"ru","jc":$jc,"jmin":$jmin,"jmax":$jmax,"s1":$s1,"s2":$s2,"s3":$s3,"s4":$s4,"h1":"$h1","h2":"$h2","h3":"$h3","h4":"$h4","i1":"$i1","i2":"","i3":"","i4":"","i5":"","headerProtectionKey":"$hpk","contentPaddingAddition":"$cpa","rekeyAfterTime":"$rat","rekeyTimeout":"$rkt","rejectAfterTime":"$rat","keepaliveTimeout":"$kat","maxHandshakeAttempts":"$mha","randomTrailers":$rt,"disableCookies":$dc,"awgVersion":"$([[ "$ver" == 31 ]] && echo 3.1 || echo 2)","clients":[],"routeThroughXray":true,"xrayRoutingMode":"tun","tproxyPort":51453,"outboundTag":"","p2p":false}
EOF
  return 0
}

# Список AWG-инбаундов панели: id|порт|версия|адрес
awg_inbounds_list() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  sqlite3 -separator '|' "$XUI_DB" \
    "SELECT id, port, COALESCE(json_extract(settings,'\$.awgVersion'),'?'), COALESCE(json_extract(settings,'\$.address'),'') FROM inbounds WHERE protocol='awg' AND enable=1 ORDER BY id;" 2>/dev/null || true
}

# __awg_ufw_has <порт> → 0, если правило UDP есть (и UFW активен); 1 — нет/выключен
__awg_ufw_has() {
  command -v ufw >/dev/null 2>&1 || return 1
  ufw status 2>/dev/null | grep -q "Status: active" || return 1
  ufw status 2>/dev/null | awk -v p="$1" \
    '$0 ~ ("(^|[[:space:]])" p "/udp([[:space:]]|$)") || $0 ~ ("(^|[[:space:]])" p "([[:space:]]|$)") {found=1} END{exit !found}'
}

# Секция аудита для stack_full_audit (п.4). Число проблем — в $AWG_AUDIT_ISSUES.
awg_audit() {
  AWG_AUDIT_ISSUES=0
  local row id port ver addr n=0 cfg ifc
  while IFS='|' read -r id port ver addr; do
    [[ -z "$id" ]] && continue
    n=$((n+1))
    cfg="нет"; [[ -f "/etc/amnezia/amneziawg/awg${id}.conf" ]] && cfg="да"
    ifc="нет"; ip link show "awg${id}" >/dev/null 2>&1 && ifc="да"
    local msg="  #$id AWG v$ver UDP/$port $addr — конфиг: $cfg, интерфейс: $ifc"
    if [[ "$cfg" == "нет" || "$ifc" == "нет" ]]; then
      warn "$msg"; AWG_AUDIT_ISSUES=$((AWG_AUDIT_ISSUES+1))
    else
      log "$msg"
    fi
    if __awg_ufw_has "$port"; then
      log "  #$id: UFW UDP/$port — есть"
    elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
      warn "  #$id: UFW UDP/$port — правила нет"; AWG_AUDIT_ISSUES=$((AWG_AUDIT_ISSUES+1))
    fi   # UFW выключен — не замечание
  done < <(awg_inbounds_list)
  (( n == 0 )) && echo "  (AWG-инбаундов нет)"
  return 0
}

# Починка AWG для п.6.1: отсутствующие UFW-правила + не поднятые интерфейсы.
# Конфиги awg<id>.conf НЕ пишем — их генерирует панель; если интерфейсов нет,
# рестарт x-ui заставляет панель пересоздать их из БД.
awg_repair() {
  local any=0 missing=0 id port ver addr
  while IFS='|' read -r id port ver addr; do
    [[ -z "$id" ]] && continue
    any=$((any+1))
    ip link show "awg${id}" >/dev/null 2>&1 || missing=$((missing+1))
    if ! __awg_ufw_has "$port"; then
      fw_allow "$port" udp "AmneziaWG awg${id}"
      log "  AWG #$id: UDP/$port открыт в UFW"
    fi
  done < <(awg_inbounds_list)
  (( any == 0 )) && return 0
  if (( missing > 0 )); then
    warn "  AWG: интерфейсов нет у $missing из $any — рестарт x-ui (панель поднимает их сама)"
    systemctl restart x-ui >/dev/null 2>&1 || true
    sleep 4
    local still=0
    while IFS='|' read -r id port ver addr; do
      [[ -z "$id" ]] && continue
      if ! ip link show "awg${id}" >/dev/null 2>&1; then
        still=$((still+1))
        warn "  AWG #$id: интерфейс awg${id} не поднялся — journalctl -u x-ui | tail -30"
      fi
    done < <(awg_inbounds_list)
    (( still == 0 )) && log "  AWG: все интерфейсы подняты"
  fi
  return 0
}

# DECOY: СТАТИЧЕСКИЕ ШАБЛОНЫ
# =====================================================================
# записать шаблон, только если его ещё нет — повторные запуски ничего не перезаписывают
tpl_write() {
  [[ -s "$1" ]] && return 0
  cat > "$1"
}

decoy_templates_init() {
  mkdir -p "$DECOY_TPL_DIR" 2>/dev/null || true
  local sig_before; sig_before=$(dir_sig "$DECOY_TPL_DIR")

  # honeypot-ссылки: невидимы для человека, но их парсят боты → путь /admin,
  # /wp-login.php, /.env → nginx отдаёт 404 в лог decoy-access → fail2ban банит
  local honey='<a href="/admin" style="position:fixed;left:-9999px;top:-9999px" aria-hidden="true" tabindex="-1">admin</a>
<a href="/wp-login.php" style="position:fixed;left:-9999px;top:-9999px" aria-hidden="true" tabindex="-1">wp login</a>
<a href="/.env" style="position:fixed;left:-9999px;top:-9999px" aria-hidden="true" tabindex="-1">env</a>'

  tpl_write "$DECOY_TPL_DIR/default.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Welcome to nginx!</title>
<style>body{font-family:sans-serif;background:#f4f4f4;text-align:center;padding-top:80px;color:#333}
h1{color:#2b6cb0}p{color:#666}</style></head>
<body><h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working.</p>
$honey</body></html>
HTML

  tpl_write "$DECOY_TPL_DIR/blank.html" <<'HTML'
<!doctype html><html><head><meta charset="utf-8"><title> </title></head><body></body></html>
HTML

  # corporate: случайные год основания и слоган — домены не выглядят близнецами
  local cy=$(( 1998 + RANDOM % 20 ))
  local ctg; case $(( RANDOM % 3 )) in
    0) ctg="Building the future of infrastructure." ;;
    1) ctg="Reliable software for ambitious teams." ;;
    2) ctg="Engineering clarity into complex systems." ;;
  esac
  tpl_write "$DECOY_TPL_DIR/corporate.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Corp — Solutions</title>
<style>*{box-sizing:border-box;margin:0;padding:0}body{font-family:-apple-system,sans-serif;color:#111;line-height:1.6}
nav{padding:20px 40px;border-bottom:1px solid #eee;display:flex;justify-content:space-between}nav a{color:#111;text-decoration:none;margin-left:24px;font-size:14px}
.logo{font-weight:600;font-size:18px}.hero{padding:100px 40px;max-width:1100px;margin:auto}
h1{font-size:52px;font-weight:600;letter-spacing:-1px;margin-bottom:24px}p.lead{font-size:20px;color:#555;max-width:600px}
.btn{display:inline-block;margin-top:32px;padding:14px 28px;background:#111;color:#fff;text-decoration:none;border-radius:6px}
footer{padding:40px;border-top:1px solid #eee;color:#888;font-size:13px;text-align:center}</style></head><body>
<nav><div class="logo">Corp</div><div><a href="#">Product</a><a href="#">Solutions</a><a href="#">Contact</a></div></nav>
<div class="hero"><h1>$ctg</h1>
<p class="lead">We help enterprises scale with confidence.</p><a href="#" class="btn">Learn more</a></div>
<footer>© $cy Corp Inc. All rights reserved.</footer>
$honey</body></html>
HTML

  # blog: случайные даты постов — каждая генерация чуть другая
  local bd1 bd2
  bd1=$(date -d "-$(( RANDOM % 18 + 2 )) days" '+%B %-d, %Y' 2>/dev/null || date '+%B %d, %Y')
  bd2=$(date -d "-$(( RANDOM % 55 + 25 )) days" '+%B %-d, %Y' 2>/dev/null || date -d '-30 days' '+%B %d, %Y')
  tpl_write "$DECOY_TPL_DIR/blog.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Notes</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:Georgia,serif;max-width:720px;margin:auto;padding:60px 24px;color:#222;line-height:1.7}
h1{font-size:32px;margin-bottom:8px}.sub{color:#888;font-size:14px;margin-bottom:48px}article{margin-bottom:48px}
article h2{font-size:22px;margin-bottom:8px}article .meta{color:#888;font-size:13px;margin-bottom:12px}article p{color:#444}</style></head><body>
<h1>Notes</h1><p class="sub">Thoughts on software, systems, and craft.</p>
<article><h2>On simple systems</h2><div class="meta">$bd1</div>
<p>The best systems are the ones you can hold in your head.</p></article>
<article><h2>The quiet majority</h2><div class="meta">$bd2</div>
<p>Most software does its job silently.</p></article>
$honey</body></html>
HTML

  tpl_write "$DECOY_TPL_DIR/docs.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Documentation</title>
<style>*{box-sizing:border-box;margin:0;padding:0}body{font-family:-apple-system,sans-serif;display:flex;color:#222}
aside{width:260px;background:#fafafa;border-right:1px solid #eee;padding:24px;min-height:100vh}
aside h2{font-size:14px;text-transform:uppercase;color:#888;margin-bottom:16px;letter-spacing:1px}
aside a{display:block;padding:6px 0;color:#444;text-decoration:none;font-size:14px}
main{padding:60px 80px;max-width:900px}h1{font-size:36px;margin-bottom:24px}
p{margin-bottom:16px;color:#444;line-height:1.7}code{background:#f4f4f4;padding:2px 6px;border-radius:3px;font-size:13px}
pre{background:#1e1e1e;color:#f8f8f8;padding:20px;border-radius:8px;overflow-x:auto;margin:20px 0}</style></head><body>
<aside><h2>Getting Started</h2><a href="#">Introduction</a><a href="#">Installation</a><a href="#">Configuration</a></aside>
<main><h1>Introduction</h1><p>Welcome to the documentation.</p>
<pre>npm install @example/sdk</pre><p>Then call <code>client.connect()</code>.</p></main>
$honey</body></html>
HTML

  tpl_write "$DECOY_TPL_DIR/cloudflare.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Attention Required! | Cloudflare</title>
<style>body{font-family:sans-serif;background:#f5f5f5;color:#333;margin:0;padding:60px 20px}
.container{max-width:800px;margin:auto;background:#fff;border-radius:6px;padding:60px;box-shadow:0 2px 12px rgba(0,0,0,.06)}
h1{font-size:26px;margin-bottom:24px;color:#111}p{line-height:1.7;color:#555;margin-bottom:16px}
.footer{border-top:1px solid #eee;margin-top:40px;padding-top:20px;color:#888;font-size:13px}</style></head><body>
<div class="container"><h1>Attention Required!</h1>
<p>You are unable to access this site.</p><p>Please enable cookies and JavaScript.</p>
<div class="footer">Cloudflare Ray ID: 8a3f... &nbsp;•&nbsp; Performance &amp; security by Cloudflare</div>
</div>$honey</body></html>
HTML

  # maintenance: правдоподобное «почему не работает» — отбивает желание копать
  local mh
  mh=$(date -d "+$(( RANDOM % 3 + 2 )) hours" '+%H:%M' 2>/dev/null || echo "12:00")
  tpl_write "$DECOY_TPL_DIR/maintenance.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Scheduled maintenance</title>
<style>*{box-sizing:border-box;margin:0;padding:0}body{font-family:-apple-system,sans-serif;background:#fffde7;color:#333;display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{max-width:520px;text-align:center;padding:40px}
.ic{font-size:44px;margin-bottom:12px}h1{font-size:24px;margin-bottom:14px}p{color:#666;line-height:1.7;margin-bottom:8px}
.t{font-weight:600;color:#a05a00}</style></head><body><div class="card">
<div class="ic">&#128736;</div><h1>Scheduled maintenance</h1>
<p>We are performing planned maintenance on our systems.</p>
<p>Expected back online by <span class="t">$mh</span>. Thank you for your patience.</p></div>
$honey</body></html>
HTML

  # portfolio: тихая фото-визитка, без логина — совсем не палево
  tpl_write "$DECOY_TPL_DIR/portfolio.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Selected Works — A. Raven</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:Georgia,serif;background:#111;color:#ddd}
header{padding:80px 40px 40px;max-width:900px;margin:auto}h1{font-size:40px;font-weight:400;letter-spacing:1px}
header p{color:#888;margin-top:10px;font-style:italic}
.grid{max-width:900px;margin:auto;padding:0 40px 80px;display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:18px}
.ph{aspect-ratio:4/3;border-radius:4px;position:relative;overflow:hidden}
.ph:nth-child(1){background:linear-gradient(140deg,#23303d,#3d5266)}.ph:nth-child(2){background:linear-gradient(140deg,#3d2f33,#66424a)}
.ph:nth-child(3){background:linear-gradient(140deg,#2d3d33,#48664f)}.ph:nth-child(4){background:linear-gradient(140deg,#38332d,#5f5744)}
.ph span{position:absolute;bottom:10px;left:12px;font-size:13px;color:#cfcfcf;opacity:.75}
footer{padding:30px;text-align:center;color:#666;font-size:13px}</style></head><body>
<header><h1>Anna Raven</h1><p>photographer &mdash; selected works, 2019&ndash;2026</p></header>
<div class="grid">
<div class="ph"><span>Nordkapp, series IV</span></div><div class="ph"><span>Harbor study 12</span></div>
<div class="ph"><span>Forest interval</span></div><div class="ph"><span>Concrete noon</span></div></div>
<footer>contact: studio@raven.example &middot; prints on request</footer>
$honey</body></html>
HTML

  # hosting-panel и shop — интерактивные (трап через $js) → живут в
  # decoy_login_templates_init, где определены $css/$js.

  # tg-домену НЕ даём отдельного шаблона в меню: мимикрия под Telegram — палево
  # (сразу видно, что за доменом tg-прокси). Сайт tproxy получает нейтральный
  # blog (ensure_tproxy_site) — не совпадающий с corporate у reality-декоев.

  [[ "$sig_before" == "$(dir_sig "$DECOY_TPL_DIR")" ]] || log "Статические decoy-шаблоны готовы"
}

# =====================================================================
# DECOY: LOGIN-ШАБЛОНЫ
# =====================================================================
decoy_login_templates_init() {
  mkdir -p "$DECOY_LOGIN_DIR" 2>/dev/null || true
  local sig_before; sig_before=$(dir_sig "$DECOY_LOGIN_DIR")
  # реплики 1:1 (окт 2026): по умолчанию НЕ сносим — шаблоны пишутся один раз
  # (рандомная версия в футере фиксируется при установке; перегенерация при
  # каждом старте только меняла блобы и шумела в логе). Принудительно
  # обновить реплики из скрипта: SMG_FORCE_TPL=1 bash stack-manager.sh
  if [[ "${SMG_FORCE_TPL:-0}" == "1" ]]; then
    rm -f "$DECOY_LOGIN_DIR/adguard.html" "$DECOY_LOGIN_DIR/portainer.html" \
          "$DECOY_LOGIN_DIR/pihole.html" "$DECOY_LOGIN_DIR/omv.html" \
          "$DECOY_LOGIN_DIR/jellyfin.html" "$DECOY_LOGIN_DIR/homeassistant.html" \
          "$DECOY_LOGIN_DIR/uptime-kuma.html" "$DECOY_LOGIN_DIR/hosting-panel.html" \
          "$DECOY_LOGIN_DIR/shop.html" 2>/dev/null || true
  fi

  local agv="0.107.$(( RANDOM % 25 + 40 ))"   # версия в футере — правдоподобная рандомизация

  local css='<style>
*{box-sizing:border-box;margin:0;padding:0}
.msg{padding:12px;border-radius:4px;margin-bottom:16px;text-align:center;font-size:14px;display:none}
.msg.err{display:block;background:#fdecea;color:#b71c1c;border:1px solid #f5c6cb}
.msg.ban{display:block;background:#fff4e5;color:#a05a00;border:1px solid #ffd8a8}
label{display:block;font-size:13px;color:#555;margin-bottom:6px}
input{width:100%;padding:11px;border:1px solid #dcdcdc;border-radius:4px;font-size:14px;margin-bottom:16px}
button{width:100%;padding:12px;border:none;border-radius:4px;font-size:15px;cursor:pointer}
</style>'

  local js='<script>
document.getElementById("form").addEventListener("submit", async e=>{
  e.preventDefault();
  try{
    await fetch("/login",{method:"POST",body:new FormData(e.target)});
    showErr("Invalid credentials");
  }catch(err){showBan();}
});
function showErr(t){const el=document.getElementById("msg");el.className="msg err";el.textContent=t;}
function showBan(){
  const el=document.getElementById("msg");el.className="msg ban";
  el.textContent="Too many failed attempts. Access blocked for 2 hours.";
  document.getElementById("form").style.display="none";
}
</script>'

  tpl_write "$DECOY_LOGIN_DIR/adguard.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>AdGuard Home</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%2368b279' d='M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5z'/%3E%3C/svg%3E">
$css<style>
body{font-family:Roboto,-apple-system,'Segoe UI',sans-serif;background:#fff;color:#3c4043;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh}
.logo{display:flex;align-items:center;gap:10px;margin-bottom:26px}
.logo svg{width:46px;height:46px}
.logo b{font-size:27px;font-weight:500;color:#3c4043}
.card{width:360px;padding:32px;background:#fff;border:1px solid #e0e0e0;border-radius:8px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
input{border:1px solid #c6c6c6;border-radius:4px;padding:12px}
input:focus{border-color:#68b279;outline:none}
button{background:#68b279;color:#fff;font-weight:500;border-radius:4px}
button:hover{background:#5aa36c}
.foot{margin-top:20px;font-size:12px;color:#9aa0a6;text-align:center}
.foot span{color:#68b279;cursor:pointer}
</style></head><body>
<div class="logo"><svg viewBox="0 0 24 24"><path fill="#68b279" d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3z"/><path fill="#fff" d="M10.6 14.9l-2.9-2.9 1.2-1.2 1.7 1.7 4.5-4.5 1.2 1.2-5.7 5.7z"/></svg><b>AdGuard Home</b></div>
<div class="card">
<div id="msg" class="msg"></div>
<form id="form" method="POST" action="/login">
<label>Username</label><input name="u" required autocomplete="off">
<label>Password</label><input name="p" type="password" required>
<button>Sign in</button>
</form></div>
<div class="foot">AdGuard Home v$agv · <span>Homepage</span> · <span>Report issue</span></div>
$js</body></html>
HTML

  tpl_write "$DECOY_LOGIN_DIR/portainer.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Portainer</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect width='24' height='24' rx='5' fill='%2313bef9'/%3E%3Cpath fill='%23fff' d='M5 8h9v3.5H5V8zm0 5.5h9V17H5v-3.5zm11-5.5h3v3.5h-3V8zm0 5.5h3V17h-3v-3.5z'/%3E%3C/svg%3E">
$css<style>
body{font-family:'Segoe UI',Roboto,-apple-system,sans-serif;background:#eceff1;color:#333;display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{background:#fff;padding:40px 36px;width:400px;border-radius:4px;box-shadow:0 1px 4px rgba(0,0,0,.14)}
.logo{width:56px;height:56px;background:#13bef9;border-radius:12px;display:flex;align-items:center;justify-content:center;margin:0 auto 18px}
.logo svg{width:32px;height:32px}
h1{font-size:24px;font-weight:400;color:#333;text-align:center;margin-bottom:26px}
button{background:#2b7fd4;color:#fff;font-weight:500}
button:hover{background:#246cb4}
</style></head><body><div class="card">
<div class="logo"><svg viewBox="0 0 24 24"><path fill="#fff" d="M4 7h10v4H4V7zm0 6h10v4H4v-4zm12-6h4v4h-4V7zm0 6h4v4h-4v-4z"/></svg></div>
<h1>Portainer</h1>
<div id="msg" class="msg"></div>
<form id="form" method="POST" action="/login">
<label>Username</label><input name="u" required autocomplete="off">
<label>Password</label><input name="p" type="password" required>
<button>Log in</button>
</form></div>$js</body></html>
HTML

  tpl_write "$DECOY_LOGIN_DIR/pihole.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Pi-hole - Admin Console</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Ccircle cx='12' cy='12' r='10' fill='%23c0392b'/%3E%3Ccircle cx='12' cy='12' r='5' fill='%23fff'/%3E%3Ccircle cx='12' cy='12' r='2' fill='%23c0392b'/%3E%3C/svg%3E">
$css<style>
body{font-family:'Helvetica Neue',Arial,sans-serif;background:#f5f6f7;color:#333;display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{background:#fff;padding:36px 40px;width:400px;border-radius:6px;border:1px solid #e2e4e6;box-shadow:0 1px 4px rgba(0,0,0,.06)}
.logo{display:flex;align-items:center;gap:12px;margin-bottom:24px;justify-content:center}
.logo svg{width:44px;height:44px}
.logo b{font-size:28px;font-weight:600;color:#2b3033}
.logo b i{font-style:normal;color:#c0392b}
input{border:1px solid #ccc;border-radius:3px;padding:10px}
button{background:#3c8dbc;color:#fff;border-radius:3px}
button:hover{background:#3579a8}
</style></head><body><div class="card">
<div class="logo"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#c0392b"/><circle cx="12" cy="12" r="6" fill="#fff"/><circle cx="12" cy="12" r="2.5" fill="#c0392b"/></svg><b>Pi-<i>hole</i></b></div>
<div id="msg" class="msg"></div>
<form id="form" method="POST" action="/login">
<label>Password</label><input name="p" type="password" required>
<button>Log in</button>
</form></div>$js</body></html>
HTML

  tpl_write "$DECOY_LOGIN_DIR/omv.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>openmediavault - Login</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect width='24' height='24' rx='5' fill='%235d7789'/%3E%3Cpath fill='%23fff' d='M7 14a5 5 0 1 1 10 0h-2a3 3 0 1 0-6 0H7z'/%3E%3C/svg%3E">
$css<style>
body{font-family:'Segoe UI',Roboto,sans-serif;background:#262c31;color:#e8eaed;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh}
.brand{font-size:30px;font-weight:300;color:#fff;margin-bottom:6px;letter-spacing:.5px}
.brand i{font-style:normal;color:#5d9cec}
.sub{font-size:13px;color:#8a939b;margin-bottom:28px}
.card{background:#31373d;width:400px;padding:36px 32px;border-radius:6px;box-shadow:0 4px 18px rgba(0,0,0,.35)}
label{color:#b8bfc6}
input{background:#262c31;border:1px solid #454d54;color:#e8eaed;border-radius:4px}
input:focus{border-color:#5d9cec;outline:none}
button{background:#5d7789;color:#fff;border-radius:4px}
button:hover{background:#4d6575}
</style></head><body>
<div class="brand">openmediavault<i>.</i></div>
<div class="sub">Network Attached Storage Solution</div>
<div class="card">
<div id="msg" class="msg"></div>
<form id="form" method="POST" action="/login">
<label>Username</label><input name="u" required autocomplete="off">
<label>Password</label><input name="p" type="password" required>
<button>Sign in</button>
</form></div>$js</body></html>
HTML

  tpl_write "$DECOY_LOGIN_DIR/jellyfin.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Jellyfin</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Ccircle cx='12' cy='12' r='10' fill='%23aa5cc3'/%3E%3Ccircle cx='12' cy='12' r='4.5' fill='none' stroke='%23fff' stroke-width='1.5'/%3E%3Ccircle cx='12' cy='12' r='1.5' fill='%23fff'/%3E%3C/svg%3E">
$css<style>
body{font-family:'Segoe UI',Roboto,-apple-system,sans-serif;background:linear-gradient(160deg,#141e2c,#0b1017);color:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh}
.logo svg{width:72px;height:72px;margin-bottom:12px}
h1{font-size:30px;font-weight:400;text-align:center;margin-bottom:24px;letter-spacing:.5px}
.card{width:340px}
label{color:#aebac9}
input{background:#1a2431;border:1px solid #2f3d4f;color:#fff;border-radius:4px}
input:focus{border-color:#52b54b;outline:none}
button{background:#52b54b;color:#fff;font-weight:500;border-radius:4px}
button:hover{background:#46a03f}
</style></head><body>
<div class="logo"><svg viewBox="0 0 24 24"><defs><linearGradient id="jg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#aa5cc3"/><stop offset="1" stop-color="#00a4dc"/></linearGradient></defs><circle cx="12" cy="12" r="11" fill="url(#jg)"/><circle cx="12" cy="12" r="5.5" fill="none" stroke="#fff" stroke-width="1.6"/><circle cx="12" cy="12" r="1.6" fill="#fff"/></svg></div>
<h1>Jellyfin</h1>
<div class="card">
<div id="msg" class="msg"></div>
<form id="form" method="POST" action="/login">
<label>Username</label><input name="u" required autocomplete="off">
<label>Password</label><input name="p" type="password" required>
<button>Sign In</button>
</form></div>$js</body></html>
HTML

  tpl_write "$DECOY_LOGIN_DIR/homeassistant.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Home Assistant</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%2341bdf2' d='M12 3 2 12h3v8h5v-5h4v5h5v-8h3L12 3z'/%3E%3C/svg%3E">
$css<style>
body{font-family:Roboto,'Segoe UI',sans-serif;background:#fafafa;color:#212121;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh}
.logo svg{width:64px;height:64px;margin-bottom:10px}
h1{font-size:28px;font-weight:400;text-align:center;margin-bottom:26px;color:#424242}
.card{width:360px;padding:28px;background:#fff;border:1px solid #e0e0e0;border-radius:8px}
input{border:1px solid #c6c6c6;border-radius:4px;padding:12px}
input:focus{border-color:#41bdf2;outline:none}
button{background:#41bdf2;color:#fff;font-weight:500;border-radius:4px}
button:hover{background:#2cabdf}
</style></head><body>
<div class="logo"><svg viewBox="0 0 24 24"><path fill="#41bdf2" d="M12 3 2 12h3v8h5v-5h4v5h5v-8h3L12 3z"/></svg></div>
<h1>Home Assistant</h1>
<div class="card">
<div id="msg" class="msg"></div>
<form id="form" method="POST" action="/login">
<label>Username</label><input name="u" required autocomplete="off">
<label>Password</label><input name="p" type="password" required>
<button>Connect</button>
</form></div>$js</body></html>
HTML

  tpl_write "$DECOY_LOGIN_DIR/uptime-kuma.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Uptime Kuma</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Ccircle cx='12' cy='12' r='10' fill='none' stroke='%235cdd8b' stroke-width='2.5'/%3E%3Cpath fill='none' stroke='%235cdd8b' stroke-width='2' d='M6 12h3l2-4 2 8 2-4h3'/%3E%3C/svg%3E">
$css<style>
body{font-family:Roboto,'Segoe UI',sans-serif;background:#1b2637;color:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh}
.logo{display:flex;align-items:center;gap:10px;margin-bottom:30px}
.logo svg{width:40px;height:40px}
.logo b{font-size:24px;font-weight:600;color:#fff}
.logo b i{font-style:normal;color:#5cdd8b}
.card{width:360px;padding:32px;background:#243447;border:1px solid #2e4157;border-radius:10px}
label{color:#9fb0c0}
input{background:#1b2637;border:1px solid #33475e;color:#fff;border-radius:6px}
input:focus{border-color:#5cdd8b;outline:none}
button{background:#5cdd8b;color:#1b2637;font-weight:700;border-radius:6px}
button:hover{background:#4bcf7b}
</style></head><body>
<div class="logo"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="none" stroke="#5cdd8b" stroke-width="2"/><path fill="none" stroke="#5cdd8b" stroke-width="2" d="M6 12h3l2-4 2 8 2-4h3"/></svg><b>Uptime <i>Kuma</i></b></div>
<div class="card">
<div id="msg" class="msg"></div>
<form id="form" method="POST" action="/login">
<label>Username</label><input name="u" required autocomplete="off">
<label>Password</label><input name="p" type="password" required>
<button>Login</button>
</form></div>$js</body></html>
HTML

  # hosting-panel: cPanel-стиль, ловит POST /login как остальные реплики
  tpl_write "$DECOY_LOGIN_DIR/hosting-panel.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Hosting Control Panel — Login</title>
$css<style>
body{font-family:Arial,Helvetica,sans-serif;background:linear-gradient(180deg,#0b2d4d,#123c66);display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{background:#fff;width:400px;border-radius:8px;overflow:hidden;box-shadow:0 10px 30px rgba(0,0,0,.3)}
.head{background:#f5f7f9;padding:26px;text-align:center;border-bottom:1px solid #e3e8ec}
.logo{font-size:22px;font-weight:700;color:#0b5c8c}.logo i{font-style:normal;color:#ff6c2c}
.head small{display:block;color:#8a97a0;font-size:12px;margin-top:4px}
.body{padding:28px}
button{background:#ff6c2c;color:#fff;border-radius:4px;font-weight:600}
button:hover{background:#e85a1c}
label{color:#5a6a75;text-transform:uppercase;font-size:11px;letter-spacing:.5px}
.foot{padding:14px;text-align:center;color:#9aa7b0;font-size:12px;border-top:1px solid #e3e8ec}
</style></head><body><div class="card">
<div class="head"><div class="logo">Hosting<i>Panel</i></div><small>Client Area &middot; cPanel 110.4</small></div>
<div class="body">
<div id="msg" class="msg"></div>
<form id="form" method="POST" action="/login">
<label>Username</label><input name="u" required autocomplete="off">
<label>Password</label><input name="p" type="password" required>
<button>Log in</button>
</form></div>
<div class="foot">&copy; 2019 Hosting Solutions &middot; License v3</div></div>$js</body></html>
HTML

  # shop: «скоро открытие» — форма подписки постит в тот же трап /login
  tpl_write "$DECOY_LOGIN_DIR/shop.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Ember Goods — coming soon</title>
$css<style>
body{font-family:-apple-system,sans-serif;background:#faf7f4;color:#2b2b2b;display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{max-width:480px;text-align:center;padding:40px}
.logo{font-size:28px;font-weight:700;letter-spacing:3px;color:#b3541e;margin-bottom:8px}
h1{font-size:22px;font-weight:400;margin-bottom:14px}p{color:#777;line-height:1.7;margin-bottom:22px}
input{border:1px solid #ddd;border-radius:4px;padding:12px}
button{background:#b3541e;color:#fff;border-radius:4px}
.small{font-size:12px;color:#aaa;margin-top:16px}
</style></head><body><div class="card">
<div class="logo">EMBER GOODS</div>
<h1>Something warm is coming.</h1>
<p>We are putting the finishing touches on our store.<br>Leave your email to get 15% off at launch.</p>
<div id="msg" class="msg"></div>
<form id="form" method="POST" action="/login">
<input name="u" placeholder="you@example.com" required autocomplete="off">
<button>Notify me</button>
</form>
<p class="small">No spam. Unsubscribe anytime.</p></div>$js</body></html>
HTML

  chown -R www-data:www-data "$DECOY_LOGIN_DIR" 2>/dev/null || true
  [[ "$sig_before" == "$(dir_sig "$DECOY_LOGIN_DIR")" ]] || log "9 login-шаблонов установлены"
}

# =====================================================================
# FAIL2BAN
# =====================================================================
decoy_fail2ban_init() {
  command -v fail2ban-client >/dev/null 2>&1 || {
    apt-get update -y >/dev/null 2>&1 || true
    apt-get install -y fail2ban >/dev/null 2>&1 || true
  }
  touch "$DECOY_LOG_ACCESS" 2>/dev/null || true
  chown www-data:adm "$DECOY_LOG_ACCESS" 2>/dev/null || true
  chmod 640 "$DECOY_LOG_ACCESS" 2>/dev/null || true
  mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d 2>/dev/null || true

  cat > /etc/fail2ban/filter.d/decoy-login.conf <<'F2B'
[Definition]
# формат decoy_ext: IP [time] "REQUEST" STATUS "UA" host=dom
failregex = ^<HOST> \[[^\]]+\] "POST /login HTTP/[0-9.]+" 401
            ^<HOST> \[[^\]]+\] "(?:GET|POST|HEAD) /(?:admin|wp-admin|wp-login\.php|\.env|\.git|api/debug|phpmyadmin|configuration\.php|actuator)(?:/|\?| )[^\"]*" \d+
ignoreregex =
F2B

  cat > /etc/fail2ban/jail.d/decoy-login.local <<EOF
[decoy-login]
enabled  = true
filter   = decoy-login
logpath  = $DECOY_LOG_ACCESS
maxretry = $DECOY_MAX_FAILS
findtime = 600
bantime  = $DECOY_BAN_SECONDS
action   = iptables-multiport[name=decoy, port="80,443"]
EOF

  systemctl enable fail2ban >/dev/null 2>&1 || true
  systemctl restart fail2ban >/dev/null 2>&1 || true
  sleep 2
  fail2ban-client status decoy-login >/dev/null 2>&1 && log "fail2ban активен" || warn "fail2ban jail не поднялся"
}

decoy_full_init() {
  decoy_templates_init || true
  decoy_login_templates_init || true
  decoy_fail2ban_init || true
  # тихий старт/decoy-init только что рестартовали юниты — дать им дожить
  # до active, иначе первый рендер шапки покажет 🔴 для живых сервисов
  local _u _t
  for _u in nginx x-ui fail2ban; do
    systemctl is-active --quiet "$_u" 2>/dev/null && continue
    for _t in 1 2 3 4 5 6 7 8 9 10; do
      sleep 0.5
      systemctl is-active --quiet "$_u" 2>/dev/null && break
    done
  done
}

# =====================================================================
# СЕРТИФИКАТЫ
# =====================================================================
# =====================================================================
# СЕРТЫ ЖИВУТ ТОЛЬКО В /etc/letsencrypt/live/ — дубликатов больше нет
# =====================================================================
# Раньше каждый серт зеркалировался в /root/cert/<домен>/ (папка панели) —
# дублирование. Теперь функция возвращает пути исходной live-линии, все
# вызывающие (панель, decoy, AdGuard) автоматически получают live-пути,
# а cert_dedup_migrate() разово перепривязывает старые ссылки и сносит /root/cert.
cert_mirror_to_certroot() {   # <live-dir> <domain> → echo "<fullchain> <privkey>"
  local src="$1"
  [[ -f "$src/fullchain.pem" && -f "$src/privkey.pem" ]] || return 1
  echo "$src/fullchain.pem $src/privkey.pem"
  return 0
}



# deploy-hook: после каждого certbot renew — рестарт панели/nginx/AdGuard
# (серты живут в live/, зеркало упразднено). Хук перезаписывается при каждом
# запуске скрипта — старая версия с зеркалом не должна выжить.
# ВАЖНО: без этого хука продление (таймер/меню) обновит файлы в live/, но
# x-ui/nginx/AdGuard продолжат держать старый серт в памяти до ручного рестарта.
cert_deploy_hook_install() {
  [[ -d /etc/letsencrypt ]] || return 0
  local hook=/etc/letsencrypt/renewal-hooks/deploy/stack-cert-mirror.sh
  mkdir -p "$(dirname "$hook")" 2>/dev/null || true
  cat > "$hook" <<'HOOK' 2>/dev/null || return 0
#!/usr/bin/env bash
# stack-manager: после renew рестартуем потребителей сертов (серты в live/)
systemctl restart x-ui 2>/dev/null || true
nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true
if [ -f /opt/AdGuardHome/AdGuardHome.yaml ] && grep -q "certificate_path: /etc/letsencrypt/live/" /opt/AdGuardHome/AdGuardHome.yaml 2>/dev/null; then
  systemctl restart AdGuardHome 2>/dev/null || systemctl restart adguardhome 2>/dev/null || true
fi
HOOK
  chmod +x "$hook" 2>/dev/null || true
  return 0
}

# Вписывает пути сертификатов в settings инбаундов:
#   naive/anytls/trusttunnel/tproxy → settings.certFile/keyFile
#   hysteria → stream tlsSettings.certificates[0]
# Lineage для домена: точный, иначе wildcard базового домена (если уже выпущен) —
# чтобы в wildcard-режиме не плодить персональные серты на каждый субдомен
cert_lineage_for() {
  local d="$1" wb="${1#*.}" c
  c=$(cert_paths "$d" 2>/dev/null || true)
  [[ -z "$c" && "$wb" == *.* ]] && c=$(cert_paths "$wb" 2>/dev/null || true)
  printf '%s' "$c"
}

# --- tg web proxy (tproxy): hostname + серт + сайт-заглушка + маршрут 443 -----
# Панель создаёт tproxy-инбаунд пустым — без hostname он отключается
# ("tproxy: hostname is required"), без index.html в siteDir не стартует caddy.
# Здесь доводим до рабочего вида: домен tg.<база панели>, серт (точный или
# wildcard базы), enable=1, маршрут SNI-роутера на 11443.
setup_tproxy_web() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  local tid
  tid=$(sqlite3 "$XUI_DB" "SELECT id FROM inbounds WHERE protocol='tproxy' ORDER BY id LIMIT 1;" 2>/dev/null || true)
  [[ -z "$tid" ]] && return 0   # tproxy не выбран при установке — нечего настраивать
  db_protect_suspend
  local tdom="${T_PROXY_DOMAIN:-}"
  if [[ -z "$tdom" ]]; then
    # реальный домен — из настроек инбаунда (если не плейсхолдер *.example.com)
    tdom=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
           "SELECT COALESCE(json_extract(settings,'\$.hostname'),'') FROM inbounds WHERE id=$tid;" 2>/dev/null | tr -d '[:space:]')
    [[ "$tdom" =~ \.example\.com$ ]] && tdom=""
  fi
  if [[ -z "$tdom" ]]; then
    local base="${PANEL_DOMAIN#*.}"
    [[ "$base" != *.* ]] && base="$PANEL_DOMAIN"
    tdom="tg.${base:-example.com}"
  fi
  # сайт-заглушка обязательна: без index.html в siteDir caddy tproxy не поднимается
  mkdir -p /var/www/html
  ensure_tproxy_site   # нейтральная blog-заглушка (перезаписывает пустышку/старое)
  # серт: точный → wildcard базового домена → выпуск
  local cline c_cert="" c_key=""
  cline=$(cert_lineage_for "$tdom")
  if [[ -z "$cline" ]]; then
    cert_issue "$tdom" || warn "  tg web proxy: серт $tdom НЕ выпущен (проверь DNS) — запусти скрипт повторно после добавления записи"
    cline=$(cert_lineage_for "$tdom")
  fi
  [[ -n "$cline" ]] && { c_cert="${cline%% *}"; c_key="${cline##* }"; }
  # БД: hostname + пути серта + enable=1 (строго при остановленном x-ui)
  systemctl stop x-ui 2>/dev/null || true
  T_PROXY_ID="$tid" T_PROXY_DOM="$tdom" T_PROXY_CERT="$c_cert" T_PROXY_KEY="$c_key" python3 - "$XUI_DB" <<'PYTP'
import sqlite3, json, os, sys
con = sqlite3.connect(sys.argv[1])
iid, dom = int(os.environ["T_PROXY_ID"]), os.environ["T_PROXY_DOM"]
s = json.loads(con.execute("SELECT settings FROM inbounds WHERE id=?", (iid,)).fetchone()[0] or "{}")
s["hostname"] = dom
if os.environ.get("T_PROXY_CERT"):
    s["certFile"] = os.environ["T_PROXY_CERT"]; s["keyFile"] = os.environ["T_PROXY_KEY"]
s["externalTLS"] = False
con.execute("UPDATE inbounds SET settings=?, enable=1 WHERE id=?", (json.dumps(s), iid))
con.commit()
print(f"  tproxy #{iid}: hostname={dom}, серт {'вписан' if os.environ.get('T_PROXY_CERT') else 'НЕ найден'}, enable=1")
PYTP
  systemctl start x-ui 2>/dev/null || true
  sleep 4
  # маршрут 443 → tproxy. Сначала удаляем ВСЕ старые строки этого домена,
  # затем добавляем ровно одну актуальную запись — это предотвращает conflict
  # parameter при миграции старого svc-*/inb_* маршрута в tg_backend.
  if [[ -f "$SNI_CONF" ]]; then
    if ! grep -q "upstream tg_backend" "$SNI_CONF"; then
      sed -i "1i upstream tg_backend { server 127.0.0.1:11443; }" "$SNI_CONF" 2>/dev/null || true
    fi
    awk -v dom="$tdom" '
      !($1 == dom && $2 != "") { print }
    ' "$SNI_CONF" > "$SNI_CONF.tmp" && mv "$SNI_CONF.tmp" "$SNI_CONF" || {
      rm -f "$SNI_CONF.tmp" 2>/dev/null || true
      warn "tg web proxy: не удалось очистить старые SNI-записи для $tdom"
    }
    sni_map_add "$tdom" "tg_backend" || warn "tg web proxy: не удалось добавить SNI-запись $tdom"
    : # рутина: мап tg на месте — молча
  fi
  # доктрина «всё за 443»: 11443 наружу не открываем (и закрываем, если было);
  # UDP-порт здесь — HTTP/3 caddy, наружу не нужен и палится сканерами
  ufw delete allow 11443/tcp >/dev/null 2>&1 || true
  ufw delete allow 11443/udp >/dev/null 2>&1 || true
  nginx -t >/dev/null 2>&1 && nginx_reload || true
  log "tg web proxy: https://$tdom/ — сайт-заглушка + веб-интерфейс прокси (ключи/ссылки в панели)"
}

# --- Смена паролей admin (панель и/или AdGuard) ------------------------------
change_admin_passwords() {
  line; echo -e "${B}   СМЕНИТЬ ПАРОЛИ ADMIN${N}"; line
  detect_env >/dev/null 2>&1 || true
  local what=""
  if [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]]; then
    ask what "Что меняем? [1] панель, [2] AdGuard, [3] обе" "3" '^[123]$'
  else
    log "AdGuard Home не установлен — меняем только пароль панели."
    what="1"
  fi
  if [[ "$what" == "1" || "$what" == "3" ]]; then
    [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; return 1; }
    local ppass=""
    ask ppass "Новый пароль ПАНЕЛИ (admin; Enter — случайный)" "" '^$|.{6,}'
    [[ -z "$ppass" ]] && ppass=$(openssl rand -base64 18 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 16)
    systemctl stop x-ui 2>/dev/null || true
    PPASS="$ppass" python3 - "$XUI_DB" <<'PYPASS'
import sqlite3, sys, os
try:
    import bcrypt
except Exception:
    print("  нет python3-bcrypt: apt install python3-bcrypt"); sys.exit(1)
h = bcrypt.hashpw(os.environ["PPASS"].encode(), bcrypt.gensalt()).decode()
con = sqlite3.connect(sys.argv[1])
tabs = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
if "users" in tabs:
    cols = [r[1] for r in con.execute("PRAGMA table_info(users)")]
    if "username" in cols and "password" in cols:
        n = con.execute("UPDATE users SET password=? WHERE username='admin'", (h,)).rowcount
        if n == 0:
            con.execute("INSERT INTO users (username, password) VALUES ('admin', ?)", (h,))
        con.commit(); print("  панель: users.password обновлён (bcrypt)")
elif "pass" in [r[0] for r in con.execute("SELECT key FROM settings")]:
    con.execute("UPDATE settings SET value=? WHERE key='pass'", (h,))
    con.commit(); print("  панель: settings.pass обновлён (bcrypt)")
else:
    print("  панель: не нашёл, где хранится пароль — напиши разработчику"); sys.exit(1)
PYPASS
    local rc=$?
    systemctl start x-ui 2>/dev/null || true
    if [[ $rc -eq 0 ]]; then
      {
        echo "LucX UI панель — $(date '+%F %T')"
        echo "  Логин:  admin"
        echo "  Пароль: $ppass"
      } > /root/panel-credentials.txt
      chmod 600 /root/panel-credentials.txt
      log "Пароль панели обновлён ✓ — логин admin, сохранено в /root/panel-credentials.txt"
    else
      err "Пароль панели НЕ изменён"
    fi
  fi
  if [[ "$what" == "2" || "$what" == "3" ]]; then
    local auser="" apass=""
    auser=$(grep -i "логин" /root/adguard-credentials.txt 2>/dev/null | awk '{print $NF}' | head -1)
    [[ -z "$auser" ]] && auser="${U_ADG_USER:-admin}"
    ask auser "Логин ADGUARD (Enter — $auser)" "$auser" '^[a-zA-Z0-9._-]{3,32}$'
    ask apass "Новый пароль ADGUARD (Enter — случайный)" "" '^$|.{6,}'
    [[ -z "$apass" ]] && apass=$(openssl rand -base64 18 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 16)
    if adg_set_admin "$auser" "$apass"; then
      local apd
      apd=$(xui_get webDomain 2>/dev/null || true)
      [[ -z "$apd" || "$apd" == "null" ]] && apd="${PANEL_DOMAIN:-}"
      {
        echo "AdGuard Home — $(date '+%F %T')"
        [[ -n "$apd" ]] && { echo "  URL:    https://$apd/"; echo "  DoH:    https://$apd/dns-query"; }
        echo "  Логин:  $auser"
        echo "  Пароль: $apass"
      } > /root/adguard-credentials.txt
      chmod 600 /root/adguard-credentials.txt
      log "Пароль AdGuard обновлён ✓ — сохранено в /root/adguard-credentials.txt"
    else
      err "Пароль AdGuard НЕ изменён"
    fi
  fi
  return 0
}

# Read-only проверка: есть ли вообще, что чинить. Пустой вывод = все серты
# на месте — тогда sync_inbound_certs не останавливает панель и молчит.
sync_inbound_needs() {
  python3 - "$XUI_DB" "${REALITY_TARGETS[@]}" <<'PYNEED' 2>/dev/null
import sqlite3, json, sys, subprocess, re
db = sys.argv[1]
targets = set(a.lower() for a in sys.argv[2:])
SKIP = {"qwdtt","csqdtt","csqtt","wireguard","amnezia","amneziawg","awg","mtproto","tun"}
CDN_IDS = set()
try:
    CDN_IDS = {l.strip().split("|",1)[0] for l in open("/root/stack-backups/cdn-profiles.tsv")
               if l.strip() and "|" in l and l.split("|",1)[0].isdigit()}
except Exception:
    pass
def listening(port):
    try:
        out = subprocess.run(["ss","-tln"],capture_output=True,text=True,timeout=5).stdout
    except Exception:
        return False
    return bool(re.search(rf":{port}(\s|$)", out))
try:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
    rows = con.execute("SELECT id,protocol,settings,stream_settings FROM inbounds WHERE enable=1 AND port>0").fetchall()
except Exception:
    sys.exit(0)
for iid, proto, s1, s2 in rows:
    p = (proto or "").lower()
    if p in SKIP: continue
    if str(iid) in CDN_IDS: continue            # CDN-режим: TLS у nginx, серт в инбаунде не нужен
    try: se = json.loads(s1 or "{}")
    except Exception: se = {}
    try: st = json.loads(s2 or "{}")
    except Exception: st = {}
    rs = st.get("realitySettings") or {}
    dom = se.get("domain") or se.get("hostname") or se.get("sni") \
       or (st.get("tlsSettings") or {}).get("serverName") \
       or (rs.get("serverNames") or [None])[0] or ""
    dom = str(dom).strip()
    if not dom: continue
    if (st.get("security") or "").lower() == "reality":
        dest = str(rs.get("dest") or rs.get("target") or "")
        if dest and dest.split(":")[0] != "127.0.0.1": continue   # чужой reality
        if dom.lower() in targets: continue                        # домен = цель
        # Порт берём из ФАКТИЧЕСКОГО dest, а не по формуле 4444+id: если decoy
        # уже рабочий, самолечение не должно его «переносить» (иначе вечный цикл
        # починки и расхождение конфига с работающим nginx).
        m = re.search(r'127\.0\.0\.1:(\d+)', dest)
        if m and listening(int(m.group(1))):
            continue                                               # decoy жив
    else:
        cert = se.get("certFile") or ""
        if not cert:
            c = (st.get("tlsSettings") or {}).get("certificates") or []
            if c: cert = c[0].get("certificateFile","")
        if cert.startswith("/etc/letsencrypt/live/"): continue
    print(f"{iid}\x1f{proto}\x1f{dom}\x1f{json.dumps(st, ensure_ascii=False)}")
PYNEED
}

sync_inbound_certs() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 1
  # Тихий проход: если самолечению нечего чинить — панель НЕ останавливаем
  # и ничего не печатаем (раньше каждый запуск бил x-ui и сыпал «cert вписан»).
  [[ -z "$(sync_inbound_needs)" ]] && return 0
  db_protect_suspend   # осознанные правки сертов/dest — триггеры вернутся на выходе
  local cnt=0 id proto dom stream line cert key
  # x-ui держит inbounds в памяти и при рестарте сбрасывает её поверх БД —
  # поэтому ВСЕ правки inbounds делаем только при ОСТАНОВЛЕННОМ x-ui
  systemctl stop x-ui 2>/dev/null || true
  # tproxy (caddy) отказывается стартовать без index.html в siteDir — нейтральный blog
  if [[ -d /var/www/html && -n "$DECOY_TPL_DIR" && -f "$DECOY_TPL_DIR/blog.html" ]]; then
    cp -f "$DECOY_TPL_DIR/blog.html" /var/www/html/index.html 2>/dev/null || true
  fi
  # Читаем через python: панель хранит stream/settings pretty-JSON (многострочно),
  # sqlite3|while-read обрезал бы значение на первом переносе — reality-инбаунды
  # молча выпадали из самолечения и не получали серты/decoy.
  while IFS=$'\x1f' read -r id proto dom stream; do
    [[ -z "$id" || -z "$dom" || "$dom" == "null" ]] && continue
    dom="$(printf '%s' "$dom" | tr -d '[:space:]')"   # хвост-пробел/CR ломает пути live/<домен>
    # «аренда» снятия защиты на КАЖДУЮ итерацию: правки сертов/dest этой итерации
    # не должны откатываться триггером (см. db_protect_suspend)
    db_protect_suspend
    # qwdtt/csqtt/wireguard/т.п. — серты и decoy не нужны никогда
    case "$proto" in
      qwdtt|csqdtt|csqtt|wireguard|amnezia|amneziawg|awg|mtproto|tun) continue ;;
    esac

    # --- Reality: серт нужен DECOY-бекенду (dest). Если decoy нет/мёртв — создаём.
    if grep -qi '"security": *"reality"' <<<"$stream" 2>/dev/null; then
      # ЧУЖОЙ реалити (dest = внешняя цель, НЕ 127.0.0.1): серт и decoy НЕ НУЖНЫ —
      # инбаунд спрятан за 443 через SNI-маршрут на имя цели. dom здесь — это
      # serverNames (цель), выпускать на неё серт нельзя и не нужно.
      local rdest="" rt2
      rdest=$(sqlite3 "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
      rdest="${rdest%%:*}"
      if reality_external_dest "$id"; then
        continue   # внешний Reality — cert/decoy не требуются
      fi
      # Канонический домен — из SNI-карты nginx (маршрут 443), а не из БД:
      # serverNames/hosts могут держать общий (панельный) домен, а декой и
      # serverNames обязаны жить на домене, которым SNI-роутер ведёт сюда.
      local sni_dom=""
      sni_dom=$(sni_domain_for_inbound "$id" 2>/dev/null || true)
      [[ -n "$sni_dom" && "$sni_dom" != "$dom" ]] && dom="$sni_dom"
      local cline2 c_cert c_key want_port droot
      cline2=$(cert_lineage_for "$dom")
      if [[ -z "$cline2" ]]; then
        cert_issue "$dom" >/dev/null 2>&1 || warn "  #$id (reality): серт $dom НЕ выпущен. Причина:"
        cline2=$(cert_lineage_for "$dom")
      fi
      if [[ -z "$cline2" ]]; then
        warn "  #$id (reality): без серта decoy не создать — пробивы увидят отказ соединения"
        continue
      fi
      c_cert="${cline2%% *}"; c_key="${cline2##* }"
      # Порт decoy: сначала смотрим, на каком порту домен уже обслуживается
      # (маркер decoy-блока), и только если блока нет — берём канонический
      # 4444+id. Так самолечение никогда не «переносит» уже рабочий decoy и не
      # расходится с п.1/работающим nginx.
      local _dmeta="" want_port=""
      _dmeta=$(stack_decoy_meta "$dom" 2>/dev/null || true)
      want_port="${_dmeta%% *}"
      [[ "$want_port" =~ ^[0-9]+$ ]] || want_port=$(( 4444 + id ))
      # dest уже указывает на живой decoy с этим портом? тогда не трогаем
      if grep -Eq "\"(dest|target)\": ?\"127\.0\.0\.1:$want_port\"" <<<"$stream" && ss -tln 2>/dev/null | grep -q ":$want_port "; then
        continue
      fi
      droot="/var/www/decoy-$id"
      mkdir -p "$droot"
      [[ -f "$droot/index.html" ]] || { cp "$DECOY_TPL_DIR/corporate.html" "$droot/index.html" 2>/dev/null || echo '<html><body><h1>Welcome</h1></body></html>' > "$droot/index.html"; }
      if mk_decoy "$want_port" "$dom" "$c_cert" "$c_key" "$droot" "$(decoy_tpl_for "$dom")" && reality_set_dest "$id" "$want_port" "$dom"; then
        log "  #$id (reality): decoy на $want_port + dest восстановлены (серт $dom)"
        cnt=$((cnt+1))
      else
        warn "  #$id (reality): не удалось создать decoy/dest"
      fi
      continue
    fi

    # --- TLS-инбаунды (naive/anytls/trusttunnel/hysteria) ---
    line=$(cert_lineage_for "$dom")
    if [[ -z "$line" ]]; then
      local ci_out=""
      if ! ci_out=$(cert_issue "$dom" 2>&1); then
        warn "  #$id ($proto): серт $dom НЕ выпущен. Причина:"
        echo "$ci_out" | tail -10 | sed 's/^/    /'
      fi
      line=$(cert_lineage_for "$dom")
    fi
    [[ -z "$line" ]] && { warn "  #$id ($proto): останется БЕЗ серта — порт подниматься не будет"; continue; }
    cert="${line%% *}"; key="${line##* }"
    # ВАЖНО: sidecar-инбаунды (naive) берут серт из settings.certFile,
    # xray-инбаунды (trusttunnel/anytls/hysteria) — из stream_settings.
    # Пишем ОБА места, иначе x-ui пропускает инбаунд и он не слушает порт.
    python3 - "$XUI_DB" "$id" "$proto" "$dom" "$cert" "$key" "$SNI_CONF" <<'PY' && cnt=$((cnt+1))
import sqlite3, json, sys, re
db, i, proto, dom, cert, key, sni_conf = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7]
con = sqlite3.connect(db)
def one(sql, *a):
    return con.execute(sql, a).fetchone()
changed = False
if proto == "hysteria":
    st = json.loads((one("SELECT stream_settings FROM inbounds WHERE id=?", i)[0] or "{}"))
    st["network"] = st.get("network") or "udp"
    st["security"] = "tls"
    tls = st.get("tlsSettings") or {}
    tls["serverName"] = dom
    tls["certificates"] = [{"certificateFile": cert, "keyFile": key}]
    st["tlsSettings"] = tls
    con.execute("UPDATE inbounds SET stream_settings=? WHERE id=?", (json.dumps(st), i))
    changed = True
else:
    try:
        s = json.loads((one("SELECT settings FROM inbounds WHERE id=?", i)[0] or "{}"))
    except Exception:
        s = {}
    # БЕЗУСЛОВНО: ключа certFile может не быть (панель перегенерила settings) —
    # создаём. Иначе самолечение зацикливается: sync «вписал», проверка не видит.
    s["certFile"] = cert; s["keyFile"] = key
    con.execute("UPDATE inbounds SET settings=? WHERE id=?", (json.dumps(s), i))
    changed = True
    # Tunnel-класс LucX читает порт из settings.port; если панель его потеряла —
    # сервис не биндится. Восстанавливаем из SNI-маршрута (upstream inb_<id>_backend).
    if proto in ("naive", "naiveproxy", "anytls", "trusttunnel", "trust-tunnel", "tproxy") and not s.get("port"):
        try:
            m = re.search(r"inb_%d_backend\s*\{[^}]*?server[^\d]*127\.0\.0\.1:(\d+)" % i,
                          open(sni_conf, encoding="utf-8", errors="ignore").read(), re.S)
            if m:
                s["port"] = int(m.group(1))
                con.execute("UPDATE inbounds SET settings=? WHERE id=?", (json.dumps(s), i))
                print(f"  #{i} ({proto}): порт восстановлен из SNI-маршрута → {s['port']}")
        except Exception:
            pass
    if proto in ("anytls", "trusttunnel", "trust-tunnel", "vless"):
        st2 = json.loads((one("SELECT stream_settings FROM inbounds WHERE id=?", i)[0] or "{}"))
        if st2.get("security") not in (None, "", "tls"):
            pass   # reality и прочие — stream не трогаем
        else:
            st2["network"] = "tcp"; st2["security"] = "tls"
            st2["tlsSettings"] = {"serverName": dom, "certificates": [{"certificateFile": cert, "keyFile": key}]}
            con.execute("UPDATE inbounds SET stream_settings=? WHERE id=?", (json.dumps(st2), i))
con.commit()
if changed:
    print(f"  #{i} ({proto}): cert вписан ({dom} → {cert})")
    sys.exit(0)
print(f"  #{i} ({proto}): ПРЕДУПРЕЖДЕНИЕ: серт никуда не вписан — структура не распознана")
sys.exit(4)
PY
  done < <(python3 - "$XUI_DB" <<'PYROWS' 2>/dev/null
import sqlite3, json, sys
try:
    con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=5)
    rows = con.execute("SELECT id, protocol, settings, stream_settings FROM inbounds WHERE enable=1 AND port>0").fetchall()
except Exception:
    sys.exit(0)
for iid, proto, setts_s, stream_s in rows:
    try:    se = json.loads(setts_s or "{}")
    except Exception: se = {}
    try:    st = json.loads(stream_s or "{}")
    except Exception: st = {}
    rs = st.get("realitySettings") or {}
    dom = se.get("domain") or se.get("hostname") or se.get("sni") \
          or (st.get("tlsSettings") or {}).get("serverName") \
          or (rs.get("serverNames") or [None])[0]
    dom = str(dom or "")   # None → пустая строка (bash-фильтр её отбросит)
    # json.dumps — гарантированно ОДНА строка, какими бы кривыми ни были данные в БД
    print(f"{iid}\x1f{proto}\x1f{dom}\x1f{json.dumps(st, ensure_ascii=False)}")
PYROWS
  )
  # hosts из тени НЕ восстанавливаем: строки hosts — генератор ссылок подписок
  # и на маршрутизацию не влияют. Модель пользователя — «минимум hosts»:
  # вручную удалённые строки не воскресаем. Защита БД/триггеры выведены
  # из архитектуры — эта страховка больше не нужна.
  if [[ $cnt -gt 0 ]]; then
    systemctl start x-ui 2>/dev/null || true
    sleep 3
    # decoy-блоки и/или SNI-карта могли измениться — nginx обязан подхватить
    # конфиг, иначе его слушатели разойдутся с stack.conf (заглушки «пропадают»,
    # reality-dest смотрит в мёртвый порт).
    nginx_reload || true
    log "Серты вписаны в $cnt инбаунд(ов), x-ui запущен"
  else
    systemctl start x-ui 2>/dev/null || true
  fi
  # дедупликация: серты только в /etc/letsencrypt/live/, зеркала /root/cert нет
  cert_dedup_migrate
  db_protect_resume   # правки закончены — защита БД возвращается
  return 0
}

# --- Дедупликация сертификатов: live/ — единственное место -------------------
# Разово перепривязывает ВСЕ ссылки на зеркало /root/cert/ на
# /etc/letsencrypt/live/ (БД панели — строго при остановленном x-ui, конфиги
# nginx, yaml AdGuard) и удаляет саму папку-дубль. Идемпотентно: без ссылок
# и папки ничего не делает — безопасно звать из таймера самолечения.
cert_dedup_migrate() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  local refs=0
  refs=$(sqlite3 "$XUI_DB" "SELECT (SELECT COUNT(*) FROM settings WHERE value LIKE '/root/cert/%') + (SELECT COUNT(*) FROM inbounds WHERE settings LIKE '%/root/cert/%' OR stream_settings LIKE '%/root/cert/%');" 2>/dev/null || echo 0)
  if [[ "${refs:-0}" -gt 0 ]]; then
    systemctl stop x-ui 2>/dev/null || true
    python3 - "$XUI_DB" <<'PYDEDUP'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
cur = con.cursor()
n = 0
for k, v in cur.execute("SELECT key, value FROM settings WHERE value LIKE '/root/cert/%'").fetchall():
    cur.execute("UPDATE settings SET value=? WHERE key=?", (v.replace('/root/cert/', '/etc/letsencrypt/live/'), k)); n += 1
for iid, s, st in cur.execute("SELECT id, settings, stream_settings FROM inbounds WHERE settings LIKE '%/root/cert/%' OR stream_settings LIKE '%/root/cert/%'").fetchall():
    cur.execute("UPDATE inbounds SET settings=?, stream_settings=? WHERE id=?",
                ((s or '').replace('/root/cert/', '/etc/letsencrypt/live/'),
                 (st or '').replace('/root/cert/', '/etc/letsencrypt/live/'), iid)); n += 1
con.commit()
print(f"  дедуп: в БД панели перепривязано ссылок: {n}")
PYDEDUP
    systemctl start x-ui 2>/dev/null || true
  fi
  local nf
  nf=$(grep -rl '/root/cert/' /etc/nginx/ 2>/dev/null | head -5)
  if [[ -n "$nf" ]]; then
    grep -rl '/root/cert/' /etc/nginx/ 2>/dev/null | while read -r f; do
      sed -i 's|/root/cert/|/etc/letsencrypt/live/|g' "$f" 2>/dev/null || true
      log "  дедуп: nginx-конфиг переведён на live: $(basename "$f")"
    done
    nginx -t >/dev/null 2>&1 && nginx_reload || true
  fi
  if [[ -f /opt/AdGuardHome/AdGuardHome.yaml ]] && grep -q '/root/cert/' /opt/AdGuardHome/AdGuardHome.yaml 2>/dev/null; then
    sed -i 's|/root/cert/|/etc/letsencrypt/live/|g' /opt/AdGuardHome/AdGuardHome.yaml 2>/dev/null || true
    systemctl restart AdGuardHome 2>/dev/null || systemctl restart adguardhome 2>/dev/null || true
    log "  дедуп: AdGuard переведён на live и перезапущен"
  fi
  # Не удаляем /root/cert: это может быть рабочее хранилище сертификатов,
  # созданное панелью или администратором. Перепривязка ссылок выше безопасна,
  # но уничтожение каталога при откате/самолечении недопустимо.
  if [[ -d /root/cert ]]; then
    log "  дедуп: /root/cert сохранён (удаление отключено; панельные сертификаты не трогаются)"
  fi
  return 0
}

# --- Самолечение по таймеру убрано из архитектуры ----------------------------
# Таймер stack-heal.timer больше не существует: install_heal_timer()/heal_once()
# и проверка inbounds_need_heal() удалены как мёртвый код. При установке и
# переустановке uninstall_heal_timer() дочищает остатки старых юнитов.
# Отклонения чинятся вручную (п.1/п.4).

uninstall_heal_timer() {
  systemctl disable --now stack-heal.timer 2>/dev/null || true
  rm -f /etc/systemd/system/stack-heal.service /etc/systemd/system/stack-heal.timer
  systemctl daemon-reload 2>/dev/null || true
  # убрать «not-found failed» из systemctl --failed после удаления юнита
  systemctl reset-failed stack-heal.service 2>/dev/null || true
}

# =====================================================================
# МУЛЬТИСЕРТ (единый серт на все домены стека) + сохранение email LE
# =====================================================================
le_email_load() {
  [[ "$EMAIL" =~ ^[^@]+@[^@]+\.[^@]+$ ]] && return 0
  EMAIL=""
  [[ -s "$LE_EMAIL_FILE" ]] && EMAIL=$(head -n1 "$LE_EMAIL_FILE" 2>/dev/null | tr -d '[:space:]')
  [[ "$EMAIL" =~ ^[^@]+@[^@]+\.[^@]+$ ]] && return 0
  EMAIL=""
  return 1
}
le_email_save() {
  local e="${1:-$EMAIL}"
  [[ -z "$e" ]] && return 1
  mkdir -p "$(dirname "$LE_EMAIL_FILE")" 2>/dev/null || true
  printf '%s\n' "$e" > "$LE_EMAIL_FILE" 2>/dev/null || return 1
  chmod 600 "$LE_EMAIL_FILE" 2>/dev/null || true
  EMAIL="$e"
  return 0
}
le_email_forget() {
  rm -f "$LE_EMAIL_FILE" 2>/dev/null || true
  EMAIL=""
}

# --- Режим выпуска сертификатов (A/B) -----------------------------------
#   A = одна линия на всё (имя = домен панели, SAN = все домены)
#   B = линия на базовый домен (разные базовые → разные линии all.<база>)
# Обе ветки реализованы: роутинг доменов — cert_line_for/cert_domains_add,
# выпуск — cert_batch_flush (обход линий).
# Совместимость со старым мультисертом (live/stack-multi): домены → stack-domains.txt
cert_multi_compat_migrate() {
  [[ -s "/root/stack-multi-cert-domains.txt" ]] || return 0
  local d
  while IFS= read -r d; do
    d="$(printf '%s' "$d" | tr -d '[:space:]')"
    [[ -z "$d" ]] && continue
    cert_domains_add "$d"
  done < "/root/stack-multi-cert-domains.txt"
  mv "/root/stack-multi-cert-domains.txt" "/root/stack-multi-cert-domains.txt.migrated" 2>/dev/null || true
  log "Старый мультисписок перенесён в $CERT_DOMAINS_FILE (линия live/stack-multi не тронута — уберёт п.10.13)"
}

cert_mode_load() {
  CERT_MODE=""
  if [[ -f "$CERT_MODE_FILE" ]]; then
    CERT_MODE=$(head -n1 "$CERT_MODE_FILE" 2>/dev/null | tr -d '[:space:]')
    if [[ "$CERT_MODE" == "A" || "$CERT_MODE" == "B" ]]; then
      return 0
    fi
    CERT_MODE=""
  fi
  # Автоопределение для существующего стека: есть stack-domains.txt →
  # значит работала одна линия → режим A. Пишем молча.
  if [[ -s "$CERT_DOMAINS_FILE" ]]; then
    CERT_MODE="A"
    mkdir -p "$(dirname "$CERT_MODE_FILE")" 2>/dev/null || true
    printf '%s\n' "$CERT_MODE" > "$CERT_MODE_FILE" 2>/dev/null || true
    chmod 600 "$CERT_MODE_FILE" 2>/dev/null || true
  fi
  cert_multi_compat_migrate
  return 0
}

cert_mode_save() {
  local m="${1:-$CERT_MODE}"
  [[ "$m" != "A" && "$m" != "B" ]] && return 1
  mkdir -p "$(dirname "$CERT_MODE_FILE")" 2>/dev/null || true
  printf '%s\n' "$m" > "$CERT_MODE_FILE" 2>/dev/null || return 1
  chmod 600 "$CERT_MODE_FILE" 2>/dev/null || true
  CERT_MODE="$m"
  return 0
}

# Краткое описание режимов (для меню)
cert_mode_describe() {
  echo
  echo -e "${B}  A) Одна линия на всё${N}"
  echo "     Имя: <домен панели>. SAN: домен панели + ВСЕ домены инбаундов."
  echo -e "     ${G}+${N} Проще: одна линия, один список"
  echo -e "     ${R}-${N} Если один домен не валидируется - ВЕСЬ перевыпуск падает"
  echo -e "     ${R}-${N} Лимит 100 SAN на серт"
  echo -e "     ${R}-${N} Разные DNS-провайдеры (Cloudflare + Route53) - сложнее"
  echo
  echo -e "${B}  B) Линия на базовый домен${N} ${Y}(рекомендуется)${N}"
  echo "     Имя: <домен панели> для доменов той же базы."
  echo "     Домены других баз - отдельные линии (имя = сам домен)."
  echo -e "     ${G}+${N} Устойчиво: битый домен не валит остальные"
  echo -e "     ${G}+${N} Разные DNS-провайдеры - естественно"
  echo -e "     ${G}+${N} Нет риска упереться в лимит SAN"
  echo -e "     ${R}-${N} Сложнее: несколько линий, разные сроки обновления"
  echo
}

# Интерактивный вопрос про режим. В не-TTY сразу выходит.
# $1 == "force" — спрашивать, даже если уже задан.
cert_mode_ask() {
  local force="${1:-}"
  [[ -t 0 ]] || return 0
  cert_mode_load
  if [[ -n "$CERT_MODE" && "$force" != "force" ]]; then
    return 0
  fi
  echo
  echo -e "${B}+- Логика выпуска сертификатов -+${N}"
  cert_mode_describe
  local cur="${CERT_MODE:-B}"
  local m=""
  ask m "Выбор [A/B]" "$cur" '^[ABab]$'
  m="${m^^}"
  cert_mode_save "$m"
  log "Режим: $m"
  if [[ "$m" == "B" ]]; then
    log "Режим B: домены вне базы панели пойдут в отдельные линии all.<база> (пересборка — п.10.9)"
  fi
  return 0
}

# Реальное наличие wildcard, а не только флаг wildcard-domain.
cert_wildcard_valid() {
  local base="${1:-${WILDCARD_DOMAIN:-}}" pem
  [[ -n "$base" ]] || return 1
  pem="/etc/letsencrypt/live/$base/fullchain.pem"
  [[ -f "$pem" ]] || return 1
  openssl x509 -noout -ext subjectAltName -in "$pem" 2>/dev/null \
    | grep -qE "DNS:\*\.${base//./\\.}([,[:space:]]|$)"
}

# Явный тип сертификатов для первоначальной установки/п.1.
# $1 == force — спрашивать заново даже при выборе в текущем shell.
cert_type_ask() {
  local force="${1:-}" cm=""
  [[ -t 0 ]] || { [[ -n "${CERT_MODE_CHOICE:-}" ]] || CERT_MODE_CHOICE="personal"; return 0; }
  if [[ -n "${CERT_MODE_CHOICE:-}" && "$force" != "force" ]]; then return 0; fi
  echo
  echo -e "${B}  Сертификаты: тип выпуска и линии${N}"
  echo "  1) Wildcard Cloudflare DNS-01 + A: одна линия на всё"
  echo "  2) Wildcard Cloudflare DNS-01 + B: линия на базовый домен"
  echo "  3) Персональные HTTP-01 + A: одна линия на всё"
  echo "  4) Персональные HTTP-01 + B: линия на базовый домен"
  if [[ -n "${WILDCARD_DOMAIN:-}" ]]; then
    if cert_wildcard_valid "$WILDCARD_DOMAIN"; then
      echo -e "  ${G}✓ Реальный wildcard *.$WILDCARD_DOMAIN найден${N}"
    else
      echo -e "  ${Y}! Флаг wildcard есть, но реальный cert *.$WILDCARD_DOMAIN не найден${N}"
    fi
  fi
  ask cm "Выбор [1/4]" "2" '^[1-4]$'
  case "$cm" in
    1) CERT_MODE_CHOICE="wildcard"; cert_mode_save A ;;
    2) CERT_MODE_CHOICE="wildcard"; cert_mode_save B ;;
    3) CERT_MODE_CHOICE="personal"; cert_mode_save A ;;
    4) CERT_MODE_CHOICE="personal"; cert_mode_save B ;;
  esac
  if [[ "$CERT_MODE_CHOICE" == "wildcard" ]]; then
    log "Тип сертификатов: wildcard Cloudflare DNS-01 (линии: $CERT_MODE)"
    if [[ -n "${WILDCARD_DOMAIN:-}" ]] && ! cert_wildcard_valid "$WILDCARD_DOMAIN"; then
      warn "Выбран wildcard, но реального сертификата *.$WILDCARD_DOMAIN нет."
      cert_wildcard_issue "$WILDCARD_DOMAIN" || warn "Wildcard не выпущен — причина показана выше; выбор сохранён."
    elif [[ -z "${WILDCARD_DOMAIN:-}" ]]; then
      cert_wildcard_issue || warn "Wildcard не выпущен — причина показана выше; выбор сохранён."
    fi
  else
    log "Тип сертификатов: персональные HTTP-01 (линии: $CERT_MODE)"
  fi
}

cert_mode_menu() {
  cert_mode_load
  line; echo -e "${B}   ЛОГИКА ВЫПУСКА СЕРТИФИКАТОВ${N}"; line
  echo "  Текущий режим: ${CERT_MODE:-<не задан>}"
  cert_mode_ask force
  echo
  echo "  Тип сертификатов выбирается при запуске п.1/первоначальной установке."
  pause
}

cert_multi_name_resolve() {
  [[ -n "$CERT_MULTI_NAME" ]] && return 0
  local pd="${PANEL_DOMAIN:-}"
  [[ -z "$pd" && -n "$XUI_DB" && -f "$XUI_DB" ]] && pd=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$pd" || "$pd" == "null" ]] && return 1
  CERT_MULTI_NAME="$pd"
  return 0
}


# =====================================================================
# ФАЙЛЫ ЛИНИЙ СЕРТИФИКАТОВ (для режима B — несколько линий)
# =====================================================================
# В режиме A — одна линия, имя = домен панели, SAN = stack-domains.txt.
# В режиме B — несколько линий: cert-lines.txt (список имён) + файл на каждую.
# Для совместимости: cert_lines_load() в режиме A возвращает одну линию,
# читая домены из stack-domains.txt.

cert_line_file() {   # <line-name> → путь к файлу SAN этой линии
  printf '%s%s.domains' "$CERT_LINE_FILE_PREFIX" "$1"
}

# валидный домен: >=2 метки из [a-z0-9-], без ведущих/хвостовых дефисов.
# Отсекает мусор из файлов линий («0», обрезки), который раньше доезжал до ACME.
cert_domain_valid() {
  local d="$1"
  [[ "$d" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$ ]]
}

# валидное имя линии: домен ИЛИ all.<домен>
cert_line_name_valid() {
  local n="$1"
  [[ "$n" == all.* ]] && n="${n#all.}"
  cert_domain_valid "$n"
}

# Загрузка списка линий в массив CERT_LINES
cert_lines_load() {
  CERT_LINES=()
  cert_mode_load >/dev/null 2>&1 || true
  if [[ "${CERT_MODE:-A}" == "A" ]]; then
    # Режим A: одна линия (имя = домен панели) — вычисляем при необходимости
    local nm=""
    nm=$(cert_multi_name_resolve >/dev/null 2>&1; printf '%s' "${CERT_MULTI_NAME:-}")
    [[ -z "$nm" ]] && nm=$(xui_get webDomain 2>/dev/null || true)
    [[ -n "$nm" && "$nm" != "null" ]] && CERT_LINES=("$nm")
    return 0
  fi
  # Режим B: список из файла. Если список линий потерян, восстанавливаем
  # его по cert-line-*.domains и по установленным certbot live-каталогам.
  if [[ ! -f "$CERT_LINES_FILE" ]]; then
    local _lf _ln
    for _lf in "${CERT_LINE_FILE_PREFIX}"*.domains; do
      [[ -f "$_lf" ]] || continue
      _ln="${_lf#${CERT_LINE_FILE_PREFIX}}"; _ln="${_ln%.domains}"
      cert_line_name_valid "$_ln" && CERT_LINES+=("$_ln")
    done
    if [[ ${#CERT_LINES[@]} -gt 0 ]]; then
      cert_lines_save
      return 0
    fi
    # Старые установки режима B могли не иметь служебных файлов линий:
    # восстанавливаем их по существующим certbot live-каталогам. Выбор «4»
    # в мастере означает personal+B, а не номер линии — линией является имя
    # сертификата (например example.net или all.example.net).
    local _lf _ln
    for _lf in /etc/letsencrypt/live/*/; do
      [[ -d "$_lf" ]] || continue
      _ln="$(basename "${_lf%/}")"
      [[ "$_ln" == "README" ]] && continue
      cert_line_name_valid "$_ln" || continue
      # Режим B: персональная линия live/<домен> канонизируется в линию
      # домена (панель/все.<база>) — «домен = линия» плодил дубли.
      local _dom="$_ln"
      if [[ "${CERT_MODE:-A}" == "B" && "$_ln" != all.* ]]; then
        local _canon=""; _canon=$(cert_line_for "$_ln" 2>/dev/null || true)
        [[ -n "$_canon" && "$_canon" != "$_ln" ]] && _ln="$_canon"
      fi
      [[ " ${CERT_LINES[*]} " == *" $_ln "* ]] && continue
      CERT_LINES+=("$_ln")
      local _df; _df="$(cert_line_file "$_ln")"
      if [[ -s "$_df" ]]; then
        grep -qxF "$_dom" "$_df" 2>/dev/null || printf '%s\n' "$_dom" >> "$_df"
      else
        printf '%s\n' "$_dom" > "$_df"
      fi
    done
    # Также подхватываем старый общий список (stack-domains.txt), если
    # certbot-каталоги были переименованы или очищены. ВАЖНО: домены
    # распределяются ПО ЛИНИЯМ (режим B — cert_line_for; режим A — главная
    # линия), а НЕ «домен = отдельная линия», как делала старая миграция —
    # именно она оставляла «один домен в двух линиях» (rt/rx/tg…).
    if [[ -s "$CERT_DOMAINS_FILE" ]]; then
      local _d _line
      while IFS= read -r _d; do
        _d="$(printf '%s' "$_d" | tr -d '[:space:]')"; [[ -z "$_d" ]] && continue
        cert_domain_valid "$_d" || continue
        if [[ "${CERT_MODE:-A}" == "B" ]]; then
          _line=$(cert_line_for "$_d" 2>/dev/null || true)
          [[ -z "$_line" ]] && continue
        else
          cert_multi_name_resolve >/dev/null 2>&1 || true
          _line="${CERT_MULTI_NAME:-}"
          [[ -z "$_line" ]] && _line="$_d"   # совсем без домена панели — как сумеем
        fi
        [[ " ${CERT_LINES[*]} " == *" $_line "* ]] || CERT_LINES+=("$_line")
        if [[ "${CERT_MODE:-A}" == "B" ]]; then
          local _df2; _df2="$(cert_line_file "$_line")"
          if [[ -s "$_df2" ]]; then
            grep -qxF "$_d" "$_df2" 2>/dev/null || printf '%s\n' "$_d" >> "$_df2"
          else
            printf '%s\n' "$_d" > "$_df2"
          fi
        fi
      done < "$CERT_DOMAINS_FILE"
    fi
    [[ ${#CERT_LINES[@]} -gt 0 ]] && cert_lines_save
    return 0
  fi
  local l
  while IFS= read -r l; do
    l="$(printf '%s' "$l" | tr -d '[:space:]')"
    [[ -z "$l" ]] && continue
    if ! cert_line_name_valid "$l"; then
      warn "cert-lines: имя линии «$l» не похоже на домен — пропуск (мусор в $CERT_LINES_FILE)"
      continue
    fi
    [[ " ${CERT_LINES[*]} " == *" $l "* ]] && continue
    CERT_LINES+=("$l")
  done < "$CERT_LINES_FILE"
  return 0
}

cert_lines_save() {
  mkdir -p "$(dirname "$CERT_LINES_FILE")" 2>/dev/null || true
  if [[ ${#CERT_LINES[@]} -eq 0 ]]; then
    : > "$CERT_LINES_FILE"
    return 0
  fi
  printf '%s\n' "${CERT_LINES[@]}" > "$CERT_LINES_FILE" 2>/dev/null || true
  chmod 600 "$CERT_LINES_FILE" 2>/dev/null || true
}

cert_lines_add() {   # <line-name>
  local n="$1"
  [[ -z "$n" ]] && return 0
  cert_lines_load
  [[ " ${CERT_LINES[*]} " == *" $n "* ]] && return 0
  CERT_LINES+=("$n")
  cert_lines_save
}

cert_lines_remove() {   # <line-name>
  local n="$1"
  [[ -z "$n" ]] && return 0
  cert_lines_load
  local -a out=() x
  for x in "${CERT_LINES[@]}"; do
    [[ "$x" == "$n" ]] && continue
    out+=("$x")
  done
  if [[ ${#out[@]} -ne ${#CERT_LINES[@]} ]]; then
    CERT_LINES=("${out[@]}")
    cert_lines_save
  fi
  # Удаляем и файл SAN этой линии
  rm -f "$(cert_line_file "$n")" 2>/dev/null || true
}

# Загрузка SAN линии в массив CERT_LINE_DOMAINS
# В режиме A для главной линии SAN = stack-domains.txt
declare -a CERT_LINE_DOMAINS=()
cert_line_domains_load() {   # <line-name>
  CERT_LINE_DOMAINS=()
  local n="$1"
  [[ -z "$n" ]] && return 0
  local f=""
  # Режим A: главная линия → читаем stack-domains.txt
  if [[ "${CERT_MODE:-A}" == "A" ]]; then
    local pn=""
    pn=$(xui_get webDomain 2>/dev/null || true)
    if [[ -n "$pn" && "$n" == "$pn" && -f "$CERT_DOMAINS_FILE" ]]; then
      f="$CERT_DOMAINS_FILE"
    fi
  fi
  [[ -z "$f" ]] && f=$(cert_line_file "$n")
  [[ -f "$f" ]] || return 0
  local d
  while IFS= read -r d; do
    d="$(printf '%s' "$d" | tr -d '[:space:]')"
    [[ -z "$d" ]] && continue
    if ! cert_domain_valid "$d"; then
      warn "cert-line «$n»: домен «$d» не похож на домен — пропуск (мусор в $f)"
      continue
    fi
    [[ " ${CERT_LINE_DOMAINS[*]} " == *" $d "* ]] && continue
    CERT_LINE_DOMAINS+=("$d")
  done < "$f"
  return 0
}

cert_line_domains_save() {   # <line-name>  (использует CERT_LINE_DOMAINS)
  local n="$1"
  [[ -z "$n" ]] && return 0
  # Режим A: главная линия → сохраняем в stack-domains.txt
  if [[ "${CERT_MODE:-A}" == "A" ]]; then
    local pn=""
    pn=$(xui_get webDomain 2>/dev/null || true)
    if [[ -n "$pn" && "$n" == "$pn" ]]; then
      mkdir -p "$(dirname "$CERT_DOMAINS_FILE")" 2>/dev/null || true
      if [[ ${#CERT_LINE_DOMAINS[@]} -eq 0 ]]; then
        : > "$CERT_DOMAINS_FILE"
      else
        printf '%s\n' "${CERT_LINE_DOMAINS[@]}" > "$CERT_DOMAINS_FILE" 2>/dev/null || true
      fi
      return 0
    fi
  fi
  # Режим B / обычный случай → отдельный файл
  local f; f=$(cert_line_file "$n")
  mkdir -p "$(dirname "$f")" 2>/dev/null || true
  if [[ ${#CERT_LINE_DOMAINS[@]} -eq 0 ]]; then
    : > "$f"
  else
    printf '%s\n' "${CERT_LINE_DOMAINS[@]}" > "$f" 2>/dev/null || true
  fi
  chmod 600 "$f" 2>/dev/null || true
}

cert_line_domains_add() {   # <line-name> <domain>
  local n="$1" d="$2"
  [[ -z "$n" || -z "$d" ]] && return 0
  cert_lines_add "$n"
  cert_line_domains_load "$n"
  [[ " ${CERT_LINE_DOMAINS[*]} " == *" $d "* ]] && return 0
  CERT_LINE_DOMAINS+=("$d")
  cert_line_domains_save "$n"
}

cert_line_domains_remove() {   # <line-name> <domain>
  local n="$1" d="$2"
  [[ -z "$n" || -z "$d" ]] && return 0
  cert_line_domains_load "$n"
  local -a out=() x
  for x in "${CERT_LINE_DOMAINS[@]}"; do
    [[ "$x" == "$d" ]] && continue
    out+=("$x")
  done
  if [[ ${#out[@]} -ne ${#CERT_LINE_DOMAINS[@]} ]]; then
    CERT_LINE_DOMAINS=("${out[@]}")
    cert_line_domains_save "$n"
  fi
}

# Определяет имя линии, которая должна содержать домен $1.
# В режиме A: всегда домен панели (одна линия).
# В режиме B:
#   - если домен в зоне базы панели → имя = домен панели (главная линия);
#   - если домен вне зоны → имя = all.<базовый-домен-домена> (доп. линия);
#     для доменов вида a.b.c.com «база» = b.c.com (последние две метки? нет —
#     база = две последние метки: c.com). Для доменов вида panel.a.com → a.com.
# То есть: главная линия = домен панели; доп. линии именуются all.<base>,
# где base = последние две метки домена (или весь домен, если меток меньше 3).
cert_line_for() {   # <domain> → печатает имя линии
  local d="$1"
  [[ -z "$d" ]] && return 1
  cert_mode_load >/dev/null 2>&1 || true
  local pd=""
  pd=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$pd" || "$pd" == "null" ]] && pd="${PANEL_DOMAIN:-}"
  if [[ -z "$pd" ]]; then
    # домен панели неизвестен → главной линии нет, вычислим по базе домена
    cert_mode_line_base "$d"
    return 0
  fi
  if [[ "${CERT_MODE:-A}" == "A" ]]; then
    printf '%s' "$pd"
    return 0
  fi
  # Режим B. Если включён wildcard, все домены его зоны должны жить
  # в одной линии wildcard, а не в отдельных линиях поддоменов.
  if [[ -z "${WILDCARD_DOMAIN:-}" && -f "$WILDCARD_STATE" ]]; then
    WILDCARD_DOMAIN=$(head -n 1 "$WILDCARD_STATE" 2>/dev/null | tr -d '[:space:]' || true)
  fi
  if [[ -n "${WILDCARD_DOMAIN:-}" && ( "$d" == "$WILDCARD_DOMAIN" || "$d" == *."$WILDCARD_DOMAIN" ) ]]; then
    printf '%s' "$WILDCARD_DOMAIN"
    return 0
  fi
  local pbase="${pd#*.}"
  [[ "$pbase" != *.* ]] && pbase="$pd"
  # домен панели сам (panel.exemple.xyz) → база exemple.xyz
  # домен в базе панели?
  if [[ "$d" == "$pd" || "$d" == "$pbase" || "$d" == *."$pbase" ]]; then
    printf '%s' "$pd"
    return 0
  fi
  # вне зоны панели → отдельная линия all.<base>
  cert_mode_line_base "$d"
}

# Вычисляет all.<base> для домена (base = последние две метки)
cert_mode_line_base() {   # <domain> → печатает all.<base>
  local d="$1"
  local IFS='.'
  local -a p
  read -r -a p <<<"$d"
  local n=${#p[@]}
  local base=""
  if (( n >= 3 )); then
    base="${p[n-2]}.${p[n-1]}"
  elif (( n == 2 )); then
    base="$d"
  else
    base="$d"
  fi
  printf 'all.%s' "$base"
}

# Миграция: разложить текущий stack-domains.txt по линиям (для B).
# В режиме A — оставляем как есть.

# Канонизация реестра линий (режим B): линии, названные доменом, который
# cert_line_for уводит в ДРУГУЮ линию (панель/wildcard-база/all.<база>) —
# наследие старой миграции «домен = линия» и персональных выпусков cert_issue.
# Домены такой линии переносятся в каноническую, пустая линия удаляется
# вместе с её SAN-файлом. Идемпотентно: канонические имена (домен панели,
# wildcard-база, all.*) не переклассифицируются. СЕРТИФИКАТЫ не трогаются —
# это правка только реестра; выдачу делает cert_batch_flush.
cert_lines_canon_migrate() {
  cert_mode_load >/dev/null 2>&1 || true
  [[ "${CERT_MODE:-A}" == "B" ]] || return 0
  cert_lines_load
  [[ ${#CERT_LINES[@]} -eq 0 ]] && return 0
  local pd=""
  pd=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$pd" || "$pd" == "null" ]] && pd="${PANEL_DOMAIN:-}"
  if [[ -z "${WILDCARD_DOMAIN:-}" && -f "$WILDCARD_STATE" ]]; then
    WILDCARD_DOMAIN=$(head -n 1 "$WILDCARD_STATE" 2>/dev/null | tr -d '[:space:]' || true)
  fi
  local -a bogus=() targets=()
  local ln target
  for ln in "${CERT_LINES[@]}"; do
    if [[ -n "$pd" && "$ln" == "$pd" ]] \
       || [[ -n "${WILDCARD_DOMAIN:-}" && "$ln" == "$WILDCARD_DOMAIN" ]] \
       || [[ "$ln" == all.* ]]; then
      continue   # каноническое имя — не трогаем
    fi
    target=$(cert_line_for "$ln" 2>/dev/null || true)
    if [[ -z "$target" || "$target" == "$ln" ]]; then
      continue   # маршрутизация не определилась — оставляем как есть
    fi
    bogus+=("$ln"); targets+=("$target")
  done
  [[ ${#bogus[@]} -eq 0 ]] && return 0
  local i d n_moved=0
  for i in "${!bogus[@]}"; do
    ln="${bogus[$i]}"; target="${targets[$i]}"
    cert_line_domains_load "$ln"
    local -a doms=("${CERT_LINE_DOMAINS[@]}")
    for d in "${doms[@]}"; do
      cert_line_domains_add "$target" "$d"
    done
    n_moved=$((n_moved + ${#doms[@]}))
    cert_lines_remove "$ln"
    log "  канонизация линий: «$ln» → «$target» (${#doms[@]} дм.)"
  done
  [[ $n_moved -gt 0 ]] && log "Реестр линий канонизирован: перенесено доменов — $n_moved"
  return 0
}

# Показать все линии с их SAN (для аудита/меню)

# =====================================================================
# ДОМЕН + СЕРТИФИКАТ ПАНЕЛИ СРАЗУ ПОСЛЕ ЧИСТОЙ УСТАНОВКИ
# =====================================================================
cert_domains_load() {
  CERT_DOMAINS=()
  [[ -f "$CERT_DOMAINS_FILE" ]] || return 0
  local d
  while IFS= read -r d; do
    d="$(printf '%s' "$d" | tr -d '[:space:]')"
    [[ -z "$d" ]] && continue
    [[ " ${CERT_DOMAINS[*]} " == *" $d "* ]] && continue
    CERT_DOMAINS+=("$d")
  done < "$CERT_DOMAINS_FILE"
}
cert_domains_save() {
  mkdir -p "$(dirname "$CERT_DOMAINS_FILE")" 2>/dev/null || true
  if [[ ${#CERT_DOMAINS[@]} -eq 0 ]]; then
    : > "$CERT_DOMAINS_FILE"
    return 0
  fi
  printf '%s\n' "${CERT_DOMAINS[@]}" > "$CERT_DOMAINS_FILE" 2>/dev/null || true
}
cert_domains_add() {
  local d="$1" force="${2:-0}"
  [[ -z "$d" ]] && return 0
  # CDN-фронт — не наш домен: серт выдает CDN, в SAN он не добавляется
  if cdn_front_domain_is "$d"; then
    warn "cert_domains_add: «$d» — домен CDN-фронта, в SAN не добавляется (TLS терминирует CDN)"
    return 0
  fi
  # wildcard в SAN-линии не нужен: HTTP-01 его не выпустит, а покрытие
  # *.база уже даёт серт линии/файл доменов — не портим идемпотентность
  if [[ "$d" == "*."* ]]; then
    warn "cert_domains_add: wildcard «$d» в SAN-список не добавляется (не выпускается по HTTP-01)"
    return 0
  fi
  cert_mode_load >/dev/null 2>&1 || true
  # ── В режиме B добавляем в правильную линию (автоопределение по базе) ──
  if [[ "${CERT_MODE:-A}" == "B" ]]; then
    local _line=""
    _line=$(cert_line_for "$d")
    if [[ -z "$_line" ]]; then
      # домен панели неизвестен — некуда класть, пишем в общий (best effort)
      warn "cert_domains_add: домен панели не определён — «$d» не привязан к линии"
      return 1
    fi
    cert_line_domains_add "$_line" "$d"
    return 0
  fi
  # ── Режим A — без фильтра: одна линия (имя = домен панели) ──
  cert_domains_load
  [[ " ${CERT_DOMAINS[*]} " == *" $d "* ]] && return 0
  CERT_DOMAINS+=("$d")
  cert_domains_save
}
cert_domains_remove() {
  local d="$1"
  [[ -z "$d" ]] && return 0
  cert_mode_load >/dev/null 2>&1 || true
  # панельный домен = имя главной линии, нельзя убрать
  cert_multi_name_resolve >/dev/null 2>&1 || true
  [[ -n "$CERT_MULTI_NAME" && "$d" == "$CERT_MULTI_NAME" ]] && return 0
  # ── В режиме B убираем из той линии, где он лежит ──
  if [[ "${CERT_MODE:-A}" == "B" ]]; then
    local _line=""
    _line=$(cert_line_for "$d")
    [[ -z "$_line" ]] && return 0
    cert_line_domains_remove "$_line" "$d"
    # если линия опустела и она НЕ главная — удалить её
    local pd=""
    pd=$(xui_get webDomain 2>/dev/null || true)
    if [[ -n "$pd" && "$_line" != "$pd" ]]; then
      cert_line_domains_load "$_line"
      if [[ ${#CERT_LINE_DOMAINS[@]} -eq 0 ]]; then
        cert_lines_remove "$_line"
        log "  линия $_line удалена (пустая)"
      fi
    fi
    return 0
  fi
  # ── Режим A ──
  cert_domains_load
  local -a newlist=() x
  for x in "${CERT_DOMAINS[@]}"; do
    [[ "$x" == "$d" ]] && continue
    newlist+=("$x")
  done
  if [[ ${#newlist[@]} -ne ${#CERT_DOMAINS[@]} ]]; then
    CERT_DOMAINS=("${newlist[@]}")
    cert_domains_save
  fi
}

# Выпуск единого мультисерта: stack-multi покрывает ВСЕ домены из
# /etc/letsencrypt/stack-domains.txt. Перевыпуск — только при изменении SAN
# или истечении ≤30 дн. Файл-список — источник истины.
# Универсальный выпуск одной линии: cert_issue_line <line-name>
#   • line = имя линии (в A совпадает с доменом панели; в B может быть all.<base>)
#   • Домены SAN берутся из cert_line_domains_load (A: stack-domains.txt;
#     B: cert-line-<имя>.domains).
#   • Первый -d = CN. Для главной линии (имя == домен панели) CN = имя линии.
#     Для доп. линий CN = первый домен из SAN (имя all.<base> не является доменом).
#   • DNS-фильтр: в TTY при невалидном домене — откат + сообщение + ожидание
#     Enter; в не-TTY — исключение невалидных с warn (для таймеров).
#   • Идемпотентно: если SAN совпадает и срок > 30 дн — выпуск не выполняется.
cert_issue_line() {
  local line="$1"
  [[ -z "$line" ]] && { err "cert_issue_line: пустое имя линии"; return 1; }

  cert_mode_load >/dev/null 2>&1 || true
  cert_line_domains_load "$line"
  [[ ${#CERT_LINE_DOMAINS[@]} -eq 0 ]] && { warn "Линия $line пуста — выпуск не нужен"; return 0; }

  # ── Wildcard-зона: линия базы wildcard выпускается через DNS-01 с *.<зона> ──
  # Мульти-SAN перевыпуск через webroot затирал "*.зона" из SAN (HTTP-01 не умеет
  # wildcard) — линия оставалась БЕЗ покрытия, флаг wildcard при этом жил, и
  # cert_paths раздавал серт, не покрывающий новые поддомены. Теперь линия
  # wildcard-зоны всегда содержит -d "<зона>" -d "*.<зона>" и идёт через
  # dns-cloudflare (если токен сохранён).
  local _wc_fix=false
  if [[ -z "$WILDCARD_DOMAIN" && -f "$WILDCARD_STATE" ]]; then
    WILDCARD_DOMAIN=$(head -n 1 "$WILDCARD_STATE" 2>/dev/null | tr -d '[:space:]' || true)
  fi
  if [[ -n "$WILDCARD_DOMAIN" && "$line" == "$WILDCARD_DOMAIN" && -f "$CF_CREDS" ]] \
     && grep -q 'dns_cloudflare_api_token' "$CF_CREDS" 2>/dev/null; then
    _wc_fix=true
  fi

  # CN
  local cn="" pd=""
  pd=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$pd" || "$pd" == "null" ]] && pd="${PANEL_DOMAIN:-}"
  if [[ -n "$pd" && "$line" == "$pd" ]]; then
    cn="$pd"
  else
    cn="${CERT_LINE_DOMAINS[0]}"
  fi

  # ── DNS-фильтр ──
  local -a _valid=() _invalid=()
  local _d2 _a4 _a6 _x
  for _d2 in "${CERT_LINE_DOMAINS[@]}"; do
    _a4=$(dig +short A "$_d2" @1.1.1.1 2>/dev/null | grep -E '^[0-9.]+$' | head -1 || true)
    [[ -z "$_a4" ]] && _a4=$(dig +short A "$_d2" @8.8.8.8 2>/dev/null | grep -E '^[0-9.]+$' | head -1 || true)
    _a6=$(dig +short AAAA "$_d2" @1.1.1.1 2>/dev/null | grep ':' | head -1 || true)
    if [[ -n "$_a4" || -n "$_a6" ]]; then
      _valid+=("$_d2")
    else
      _invalid+=("$_d2")
    fi
  done

  if [[ ${#_invalid[@]} -gt 0 ]]; then
    if [[ -t 0 ]]; then
      echo
      err "Линия «$line»: следующие домены НЕ резолвятся (A/AAAA):"
      for _x in "${_invalid[@]}"; do
        err "  - $_x"
      done
      err "Перевыпуск ОТМЕНЁН — исправь DNS и запусти снова."
      read -rp "$(echo -e "${B}Нажмите Enter чтобы продолжить${N}")" _ || true
      return 1
    fi
    warn "Линия «$line»: исключаю невалидные домены (не-TTY):"
    for _x in "${_invalid[@]}"; do warn "  - $_x"; done
    CERT_LINE_DOMAINS=("${_valid[@]}")
    cert_line_domains_save "$line"
  fi
  [[ ${#CERT_LINE_DOMAINS[@]} -eq 0 ]] && { warn "Линия «$line»: все домены исключены"; return 1; }

  # Email LE
  le_email_load || true
  if [[ -z "$EMAIL" ]]; then
    EMAIL=$(certbot show_account 2>/dev/null | grep -iE 'Email' | awk -F: '{print $2}' | tr -d ' ' | head -1 || true)
  fi
  if [[ -z "$EMAIL" && -t 0 ]]; then
    ask EMAIL "Email для Let's Encrypt" "" '^[^@]+@[^@]+\.[^@]+$'
    le_email_save "$EMAIL"
  fi
  if [[ -z "$EMAIL" ]]; then
    err "cert: email Let's Encrypt не задан. Укажи EMAIL или задай его в разделе сертификатов."
    return 1
  fi
  le_email_save "$EMAIL" || true

  # Идемпотентность: если SAN совпадает и срок > 30 дн — не выпускаем
  local ldir="/etc/letsencrypt/live/$line"
  if [[ -f "$ldir/fullchain.pem" ]]; then
    local cur_san want_san left _wc_missing=false _cf_extra=false
    cur_san=$(openssl x509 -noout -ext subjectAltName -in "$ldir/fullchain.pem" 2>/dev/null \
              | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr -d ' ' | sort | tr '\n' ',')
    if [[ "$_wc_fix" == true && "$cur_san" != *"*.$WILDCARD_DOMAIN"* ]]; then
      _wc_missing=true
      warn "Линия «$line»: wildcard *.$WILDCARD_DOMAIN потерян в SAN — перевыплускаю с ним"
    fi
    # CDN-фронт в SAN быть не должно (серт выдан не нами): если остался от
    # прежних версий — перевыпускаем линию без него, иначе он там так и живёт.
    if cert_san_has_cdn_front "$cur_san"; then
      _cf_extra=true
      warn "Линия «$line»: в SAN есть CDN-домен (TLS терминирует CDN) — перевыпускаю без него"
    fi
    want_san=$(printf '%s\n' "${CERT_LINE_DOMAINS[@]}" | sort -u | tr '\n' ',')
    if [[ "$_wc_missing" == false && "$_cf_extra" == false && "${cur_san%,}" == "${want_san%,}" ]]; then
      left=$(( ($(date -d "$(openssl x509 -enddate -noout -in "$ldir/fullchain.pem" 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0) - $(date +%s)) / 86400 ))
      if (( left > 30 )); then
        : # рутина: линия актуальна — молча
        return 0
      fi
    elif [[ "$_cf_extra" == false ]] && cert_san_set_covers "$ldir/fullchain.pem" "${CERT_LINE_DOMAINS[@]}"; then
      left=$(( ($(date -d "$(openssl x509 -enddate -noout -in "$ldir/fullchain.pem" 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0) - $(date +%s)) / 86400 ))
      if (( left > 30 )); then
        : # рутина: покрыта текущим сертом — молча
        return 0
      fi
    fi
  fi

  # Прикрытие wildcard/SAN: если ВСЕ домены линии уже покрыты одним живым
  # (>30 дн) сертификатом — например wildcard'ом зоны — персональный выпуск
  # избыточен (история 28.10: батч из старого реестра линий навыпускал
  # персональные серты поверх wildcard). Пропускаем и восстанавливаем флаг.
  if [[ "${_wc_fix:-false}" != true && "${_cf_extra:-false}" != true && ${#CERT_LINE_DOMAINS[@]} -gt 0 ]]; then
    local _cover_hit="" _cover_cd _cover_ch
    for _cover_cd in "${CERT_LINE_DOMAINS[@]}"; do
      _cover_ch=$(cert_fresh_cover "$_cover_cd") || { _cover_hit=""; break; }
      if [[ -z "$_cover_hit" ]]; then
        _cover_hit="$_cover_ch"
      elif [[ "$_cover_ch" != "$_cover_hit" ]]; then
        _cover_hit=""; break   # домены покрыты РАЗНЫМИ сертами — прикрытием не считаем
      fi
    done
    if [[ -n "$_cover_hit" ]]; then
      local _cover_dir="${_cover_hit%%|*}" _cover_base="${_cover_hit#*|}"
      if [[ "$_cover_dir" != "$ldir" ]]; then
        : # рутина: домены уже покрыты чужим сертом — молча
        if [[ -n "$_cover_base" ]]; then
          printf '%s' "$_cover_base" > "$WILDCARD_STATE" 2>/dev/null || true
          WILDCARD_DOMAIN="$_cover_base"
          log "  флаг wildcard восстановлен: *.$_cover_base"
        fi
        return 0
      fi
    fi
  fi

  # Аргументы -d: CN первым
  local -a cargs=()
  cargs+=(-d "$cn")
  local d
  for d in "${CERT_LINE_DOMAINS[@]}"; do
    [[ "$d" == "$cn" ]] && continue
    cargs+=(-d "$d")
  done
  if [[ "$_wc_fix" == true ]]; then
    cargs+=(-d "$WILDCARD_DOMAIN" -d "*.$WILDCARD_DOMAIN")
  fi

  log "Выпуск линии «$line» (CN=$cn, ${#CERT_LINE_DOMAINS[@]} дм.)…"
  mkdir -p /var/www/html 2>/dev/null || true
  mkdir -p /var/www/html/.well-known/acme-challenge 2>/dev/null || true
  chown -R www-data:www-data /var/www/html/.well-known 2>/dev/null || true
  chmod 755 /var/www/html /var/www/html/.well-known /var/www/html/.well-known/acme-challenge 2>/dev/null || true

  local ufw_80=false
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    if ! ufw status 2>/dev/null | grep -qE "^80/tcp[[:space:]]+ALLOW"; then
      ufw allow 80/tcp comment "acme-temp" >/dev/null 2>&1 || true
      ufw_80=true
    fi
  fi

  local out=""
  if [[ "$_wc_fix" == true ]]; then
    # wildcard возможен только через DNS-01 Cloudflare
    out=$(certbot certonly --dns-cloudflare \
          --dns-cloudflare-credentials "$CF_CREDS" \
          --dns-cloudflare-propagation-seconds 30 \
          --non-interactive --agree-tos \
          --email "$EMAIL" --cert-name "$line" --force-renewal \
          "${cargs[@]}" 2>&1 || true)
  else
  out=$(certbot certonly --webroot -w /var/www/html --non-interactive --agree-tos \
        --email "$EMAIL" --cert-name "$line" --force-renewal \
        "${cargs[@]}" 2>&1 || true)
  fi

  if [[ ! -f "$ldir/fullchain.pem" || ! -f "$ldir/privkey.pem" ]]; then
    local nginx_was=""
    if systemctl is-active --quiet nginx 2>/dev/null; then
      nginx_was=1; systemctl stop nginx 2>/dev/null || true
    fi
    if [[ "$_wc_fix" == true ]]; then
      out="$out
$(certbot certonly --dns-cloudflare \
      --dns-cloudflare-credentials "$CF_CREDS" \
      --dns-cloudflare-propagation-seconds 30 \
      --non-interactive --agree-tos --email "$EMAIL" --cert-name "$line" \
      --force-renewal "${cargs[@]}" 2>&1 || true)"
    else
    out="$out
$(certbot certonly --standalone --non-interactive --agree-tos \
        --email "$EMAIL" --cert-name "$line" --force-renewal \
        "${cargs[@]}" 2>&1 || true)"
    fi
    [[ -n "$nginx_was" ]] && systemctl start nginx 2>/dev/null || true
  fi

  [[ "$ufw_80" == true ]] && ufw delete allow 80/tcp >/dev/null 2>&1 || true

  if [[ -f "$ldir/fullchain.pem" && -f "$ldir/privkey.pem" ]]; then
    log "Линия «$line» готова: $ldir"
    # если выпуск прошёл standalone-фолбэком — переводим renewal на webroot,
    # чтобы таймер certbot не спотыкался о занятый nginx'ом :80
    cert_renewal_hooks_install 2>/dev/null || true
    cert_renewal_webroot_migrate 2>/dev/null || true
    return 0
  fi
  err "Линия «$line» НЕ выпущена:"
  echo "$out" | tail -10 | sed 's/^/    /'
  [[ -t 0 ]] && read -rp "$(echo -e "${B}Нажмите Enter${N}")" _ || true
  return 1
}

cert_multi_issue() {
  cert_mode_load >/dev/null 2>&1 || true

  # ── Режим A: одна линия ──
  if [[ "${CERT_MODE:-A}" == "A" ]]; then
    cert_multi_name_resolve || { err "cert_multi_issue: домен панели неизвестен"; return 1; }
    cert_domains_add "$CERT_MULTI_NAME"
    cert_domains_load
    [[ ${#CERT_DOMAINS[@]} -eq 0 ]] && return 0
    local -a _final=("$CERT_MULTI_NAME") _x
    for _x in "${CERT_DOMAINS[@]}"; do
      [[ "$_x" == "$CERT_MULTI_NAME" ]] && continue
      _final+=("$_x")
    done
    CERT_DOMAINS=("${_final[@]}")
    cert_domains_save
    cert_issue_line "$CERT_MULTI_NAME"
    return $?
  fi

  # ── Режим B: обход всех линий ──
  local pd=""
  pd=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$pd" || "$pd" == "null" ]] && pd="${PANEL_DOMAIN:-}"
  if [[ -n "$pd" ]]; then
    cert_lines_add "$pd"
    cert_line_domains_add "$pd" "$pd"
  fi
  cert_lines_load
  [[ ${#CERT_LINES[@]} -eq 0 ]] && { warn "cert_multi_issue: нет линий"; return 0; }
  local rc=0 ln
  for ln in "${CERT_LINES[@]}"; do
    cert_issue_line "$ln" || rc=1
  done
  return $rc
}

# Идемпотентный выпуск: если SAN мультисерта совпадает с файлом доменов и
# срок > 30 дн — ничего не делает. Безопасно звать в конце любой операции.
# Синхронизация: пройтись по SNI-карте и добавить пропущенные домены
# в stack-domains.txt / в линии. Нужно, если инбаунд был привязан к SNI
# напрямую (минуя cert_domains_add) — тогда домен есть в карте, но не в списке.
# Безопасно: чужие цели (REALITY_TARGETS), panel_backend и agh_backend не трогаем.
cert_domains_sync_from_sni() {
  [[ -f "$SNI_CONF" ]] || return 0
  cert_mode_load >/dev/null 2>&1 || true

  # Собираем домены из map-блока с их backend
  local -a rows=()
  local ln
  while IFS= read -r ln; do
    [[ -z "$ln" ]] && continue
    rows+=("$ln")
  done < <(awk '
    /^map / { inmap=1; next }
    inmap && /^}/ { inmap=0 }
    inmap && /^[[:space:]]/ && NF >= 2 {
      dom = $1; sub(/;$/, "", dom); be = $2; sub(/;$/, "", be)
      if (dom != "" && dom != "default") print dom "|" be
    }
  ' "$SNI_CONF")

  [[ ${#rows[@]} -eq 0 ]] && return 0

  local -a added=()
  local row dom be t skip is_target
  for row in "${rows[@]}"; do
    IFS='|' read -r dom be <<<"$row"
    [[ -z "$dom" ]] && continue
    # пропускаем служебные backend'ы
    case "$be" in
      panel_backend|agh_backend) continue ;;
    esac
    # пропускаем чужие цели reality
    is_target=0
    for t in "${REALITY_TARGETS[@]}"; do
      [[ "$dom" == "$t" ]] && { is_target=1; break; }
    done
    [[ "$is_target" == "1" ]] && continue
    # CDN-фронт (домен, привязанный к внешнему CDN) в SAN не попадает: серт ему
    # не выдаётся, TLS терминирует CDN. ORIGIN тоже в карте (cdn_frontend) и
    # добавляется как обычный домен — он наш.
    cdn_front_domain_is "$dom" && continue
    # уже в списке?
    if [[ "${CERT_MODE:-A}" == "A" ]]; then
      cert_domains_load
      [[ " ${CERT_DOMAINS[*]} " == *" $dom "* ]] && continue
      cert_domains_add "$dom"
    else
      # режим B: проверяем в правильной линии
      local _line=""
      _line=$(cert_line_for "$dom")
      [[ -z "$_line" ]] && continue
      cert_line_domains_load "$_line"
      [[ " ${CERT_LINE_DOMAINS[*]} " == *" $dom "* ]] && continue
      cert_line_domains_add "$_line" "$dom"
    fi
    added+=("$dom")
  done

  if [[ ${#added[@]} -gt 0 ]]; then
    log "cert-domains-sync: добавлены в список: ${added[*]}"
  fi
  return 0
}

# Есть ли в SAN (строка «DNS:a,DNS:b», без пробелов) домен CDN-фронта
cert_san_has_cdn_front() {   # <cur_san>
  local san="${1:-}" d
  [[ -n "$san" ]] || return 1
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    case ",$san," in *",$d,"*) return 0 ;; esac
  done < <(cdn_front_domains)
  return 1
}

# Убрать CDN-фронты из списков SAN: они не наши (TLS терминирует CDN), а в серт
# попадали автоматически через SNI-карту.
cert_drop_cdn_fronts() {
  cert_mode_load >/dev/null 2>&1 || true
  local d _line
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    if [[ "${CERT_MODE:-A}" == "B" ]]; then
      _line=$(cert_line_for "$d" 2>/dev/null || true)
      [[ -n "$_line" ]] || continue
      cert_line_domains_load "$_line"
      [[ " ${CERT_LINE_DOMAINS[*]} " == *" $d "* ]] || continue
    else
      cert_domains_load
      [[ " ${CERT_DOMAINS[*]} " == *" $d "* ]] || continue
    fi
    cert_domains_remove "$d"
    log "  CDN-домен $d исключён из SAN (серт выдаёт CDN, не мы)"
  done < <(cdn_front_domains)
}

# Идемпотентная пересборка сертов.
#   • Режим A — одна линия (имя = домен панели).
#   • Режим B — обход всех линий (главная + доп. all.<base>).
#   • Если SAN совпадает и срок > 30 дн — перевыпуск не запускается.
#   • Выводит состояние каждой линии.
# Покрывает ли SAN серта ($1) все перечисленные домены — точно или wildcard *.база.
# Защита от перезатирания wildcard-серта SAN-перевыпуском (п.10.9/самолечение).
cert_san_set_covers() {
  local certf="$1"; shift
  local san dom
  [[ -f "$certf" ]] || return 1
  san=$(openssl x509 -noout -ext subjectAltName -in "$certf" 2>/dev/null \
        | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr -d ' ')
  [[ -n "$san" ]] || return 1
  for dom in "$@"; do
    grep -qx "$dom" <<<"$san" && continue
    local base="${dom#*.}"
    if [[ "$dom" == *.* && "$dom" != "$base" ]] && grep -qx "*.$base" <<<"$san"; then
      continue
    fi
    return 1
  done
  return 0
}

cert_batch_flush() {
  cert_mode_load >/dev/null 2>&1 || true
  # Перед перевыпуском — синхронизировать список с SNI-картой (могут быть
  # пропущенные домены, если инбаунд когда-то был привязан к SNI напрямую).
  cert_domains_sync_from_sni >/dev/null 2>&1 || true
  # CDN-фронты (cdn.*) в SAN не нужны: серт на них не выдаётся, TLS терминирует
  # CDN. Если они там остались от прежних версий — выкидываем из списка; если
  # из-за этого SAN изменился, cert_issue_line перевыпустит линию без них.
  cert_drop_cdn_fronts || true

  # ── Режим A ──
  if [[ "${CERT_MODE:-A}" == "A" ]]; then
    cert_multi_name_resolve || { warn "cert_batch_flush: домен панели неизвестен"; return 0; }
    cert_domains_load
    if [[ ${#CERT_DOMAINS[@]} -eq 0 ]]; then
      warn "Список доменов (stack-domains.txt) пуст — перевыпуск не требуется"
      return 0
    fi
    local ldir="/etc/letsencrypt/live/$CERT_MULTI_NAME"
    if [[ -f "$ldir/fullchain.pem" ]]; then
      local cur_san want_san left
      cur_san=$(openssl x509 -noout -ext subjectAltName -in "$ldir/fullchain.pem" 2>/dev/null \
                | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr -d ' ' | sort | tr '\n' ',')
      want_san=$(printf '%s\n' "${CERT_DOMAINS[@]}" | sort -u | tr '\n' ',')
      if [[ "${cur_san%,}" == "${want_san%,}" ]]; then
        left=$(( ($(date -d "$(openssl x509 -enddate -noout -in "$ldir/fullchain.pem" 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0) - $(date +%s)) / 86400 ))
        if (( left > 30 )); then
          : # рутина: линия актуальна — молча
          return 0
        fi
        warn "Линия «$CERT_MULTI_NAME»: срок ~$left дн (<=30) — обновляю"
      else
        if cert_san_has_cdn_front "$cur_san"; then
          warn "Линия «$CERT_MULTI_NAME»: в SAN есть CDN-домен (TLS терминирует CDN) — перевыпускаю без него"
        elif cert_san_set_covers "$ldir/fullchain.pem" "${CERT_DOMAINS[@]}"; then
          left=$(( ($(date -d "$(openssl x509 -enddate -noout -in "$ldir/fullchain.pem" 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0) - $(date +%s)) / 86400 ))
          if (( left > 30 )); then
            : # рутина: полностью покрыта текущим сертом — молча
            return 0
          fi
        fi
        warn "Линия «$CERT_MULTI_NAME»: SAN изменился"
        echo "      было:  ${cur_san%,}"
        echo "      стало: ${want_san%,}"
      fi
    else
      log "Линия «$CERT_MULTI_NAME»: серта нет — выпускаю"
      echo "      SAN: $(printf '%s\\n' "${CERT_DOMAINS[@]}" | sort -u | tr '\\n' ',')"
    fi
    cert_multi_issue
    return $?
  fi

  # ── Режим B: обход линий ──
  cert_lines_canon_migrate   # наследие «домен = линия» → в канонические линии
  local pd=""
  pd=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$pd" || "$pd" == "null" ]] && pd="${PANEL_DOMAIN:-}"
  if [[ -n "$pd" ]]; then
    cert_lines_add "$pd"
    cert_line_domains_add "$pd" "$pd"
  fi
  cert_lines_load
  if [[ ${#CERT_LINES[@]} -eq 0 ]]; then
    warn "cert_batch_flush: нет линий (режим B)"
    return 0
  fi
  log "Режим B: линий — ${#CERT_LINES[@]}"
  local rc=0 ln d
  for ln in "${CERT_LINES[@]}"; do
    cert_line_domains_load "$ln"
    if [[ ${#CERT_LINE_DOMAINS[@]} -eq 0 ]]; then
      warn "  Линия «$ln» пуста — пропуск"
      continue
    fi
    cert_issue_line "$ln" || rc=1
  done
  return $rc
}

# Просмотр: список доменов + сведения о сертах
certs_view() {
  cert_mode_load >/dev/null 2>&1 || true
  cert_multi_name_resolve >/dev/null 2>&1 || true
  line; echo -e "${B}   СЕРТИФИКАТЫ — ОБЗОР${N}"; line
  if [[ "${CERT_MODE:-A}" == "B" ]]; then
    echo "  Режим: B — отдельные линии сертификатов по базовым доменам"
    echo -e "${B}▸ Фактические линии и их сертификаты:${N}"
    cert_lines_load >/dev/null 2>&1 || true
    if [[ ${#CERT_LINES[@]} -gt 0 ]]; then
      local _ln _i=1 _d
      for _ln in "${CERT_LINES[@]}"; do
        echo "  Линия $_i: $_ln"
        cert_line_domains_load "$_ln" >/dev/null 2>&1 || true
        if [[ ${#CERT_LINE_DOMAINS[@]} -eq 0 ]]; then
          echo "      (список доменов пуст)"
        else
          for _d in "${CERT_LINE_DOMAINS[@]}"; do
            [[ -n "$_d" ]] && echo "      - $_d"
          done
        fi
        if [[ -f "/etc/letsencrypt/live/$_ln/fullchain.pem" ]]; then
          echo "      Сертификат: установлен"
        else
          echo "      Сертификат: не выпущен"
        fi
        _i=$((_i+1))
      done
    else
      echo "  (линии ещё не сформированы)"
    fi
  else
    echo "  Режим: A — одна SAN-линия"
    echo "  Имя линии (= домен панели): ${CERT_MULTI_NAME:-<домен панели не задан>}"
    echo -e "${B}▸ Домены в SAN-списке ($CERT_DOMAINS_FILE):${N}"
    if [[ -s "$CERT_DOMAINS_FILE" ]]; then
      local i=1 d
      while IFS= read -r d; do
        d="$(printf '%s' "$d" | tr -d '[:space:]')"
        [[ -z "$d" ]] && continue
        printf "  %2d) %s\n" "$i" "$d"; i=$((i+1))
      done < "$CERT_DOMAINS_FILE"
    else
      echo "  (список SAN ещё не создан)"
    fi
  fi
  echo
  local ldir="/etc/letsencrypt/live/$CERT_MULTI_NAME"
  if [[ -f "$ldir/fullchain.pem" ]]; then
    echo -e "${B}▸ Сертификат панели / мультисерт «$CERT_MULTI_NAME»:${N}"
    echo "  Путь:  $ldir"
    local subj end left
    subj=$(openssl x509 -noout -subject -in "$ldir/fullchain.pem" 2>/dev/null | sed 's/^subject= *//')
    end=$(openssl x509 -noout -enddate -in "$ldir/fullchain.pem" 2>/dev/null | cut -d= -f2)
    left=$(( ($(date -d "$end" +%s 2>/dev/null || echo 0) - $(date +%s)) / 86400 ))
    echo "  Subject: $subj"
    echo "  Истекает: $end (~$left дн)"
    echo "  SAN:"
    openssl x509 -noout -ext subjectAltName -in "$ldir/fullchain.pem" 2>/dev/null \
      | tail -n +2 | tr ',' '\n' | sed 's/^ */    /' || true
  else
    echo -e "${B}▸ Мультисерт $CERT_MULTI_NAME:${N}  НЕ выпущен"
  fi
  echo
  echo -e "${B}▸ Все сертификаты в /etc/letsencrypt/live/:${N}"
  certbot certificates 2>/dev/null | sed 's/^/  /' || true
  echo
  le_email_load || true
  echo -e "${B}▸ Email Let's Encrypt:${N} ${EMAIL:-<не задан>}   (файл: $LE_EMAIL_FILE)"
  pause
}

cert_issue() {
  local d="$1"
  # невидимый хвост (пробел/CR из БД или ans-файла) ломает пути live/<домен> —
  # certbot нормализует имя, скрипт ищет файлы по «грязному» пути и не находит
  d="$(printf '%s' "$d" | tr -d '[:space:]')"
  # ЖЁСТКИЙ ЗАПРЕТ: цели чужого reality — НЕ наши домены. Let's Encrypt серт
  # на них не выдаст (HTTP-01/DNS-01 недоступны), а спрашивать пользователя
  # «какой сертификат для www.samsung.com» — баг, какими бы путями домен
  # сюда ни приехал (утёкший serverNames из старой БД и т.п.).
  # Домен, привязанный к внешнему CDN, тоже не наш: TLS для CDN-фронта
  # завершается на стороне CDN, поэтому сертификат Let's Encrypt на него
  # выпускать нельзя. Сертификат нужен только для ORIGIN-домена.
  if cdn_front_domain_is "$d"; then
    warn "cert_issue: «$d» — CDN-домен, TLS завершает CDN; сертификат не выпускается"
    return 1
  fi
  local _rt_x
  for _rt_x in "${REALITY_TARGETS[@]}"; do
    if [[ "$d" == "$_rt_x" ]]; then
      warn "cert_issue: «$d» — цель чужого reality, серт не нужен и невозможен (пропускаю)"
      return 1
    fi
  done

  local dir="/etc/letsencrypt/live/$d" arch="/etc/letsencrypt/archive/$d"

  # self-heal: флаг wildcard мог не загрузиться (source без точки входа)
  if [[ -z "$WILDCARD_DOMAIN" && -f "$WILDCARD_STATE" ]]; then
    WILDCARD_DOMAIN=$(head -n 1 "$WILDCARD_STATE" 2>/dev/null | tr -d '[:space:]' || true)
  fi

  local in_wc_zone=false
  [[ -n "$WILDCARD_DOMAIN" && ( "$d" == "$WILDCARD_DOMAIN" || "$d" == *."$WILDCARD_DOMAIN" ) ]] && in_wc_zone=true

  # email обязателен: пустой --email меняет параметры аккаунта — certbot не
  # переиспользует существующую линию и плодит дубли (-0001, -0002…)
  # ВАЖНО: базу отрезаем только если остаётся ещё точка — иначе для домена
  # вида zone.ru (две метки) получаем admin@ru и отказ ACME-сервера.
  le_email_load || true
  if [[ -z "$EMAIL" && -t 0 && "${STACK_AUTOPILOT:-0}" != 1 ]]; then
    ask EMAIL "Email для Let's Encrypt" "" '^[^@]+@[^@]+\.[^@]+$'
    le_email_save "$EMAIL"
  fi
  [[ -n "$EMAIL" ]] || { err "  cert $d: email Let's Encrypt не задан — укажи EMAIL или задай его в разделе сертификатов"; return 1; }
  le_email_save "$EMAIL" || true

  # --- проверка: сертификат уже установлен → переустанавливать не нужно ---
  if [[ "$in_wc_zone" == true ]]; then
    local wdir="/etc/letsencrypt/live/$WILDCARD_DOMAIN"
    if [[ -f "$wdir/fullchain.pem" && -f "$wdir/privkey.pem" ]]; then
      : # рутина: wildcard уже установлен — молча
      return 0
    fi
  fi
  # --- авто-поиск установленного сертификата по SAN (работает даже без флага wildcard) ---
  # Делать его ДО проверки персональной линии: wildcard должен иметь приоритет
  # для поддоменов, даже если ранее по ошибке уже выпустили персональный cert.
  local hit wcdir wcbase
  hit=$(find_covering_cert "$d") || hit=""
  if [[ -n "$hit" ]]; then
    wcdir="${hit%%|*}"; wcbase="${hit#*|}"
    : # рутина: найден установленный серт по SAN — молча
    cert_mirror_to_certroot "$wcdir" "$d" >/dev/null 2>&1 || true
    if [[ -n "$wcbase" ]]; then
      echo "$wcbase" > "$WILDCARD_STATE" 2>/dev/null || true
      WILDCARD_DOMAIN="$wcbase"
      log "  флаг wildcard восстановлен: *.$wcbase"
    fi
    return 0
  fi
  if [[ -f "$dir/fullchain.pem" && -f "$dir/privkey.pem" ]]; then
    : # рутина: персональный серт уже установлен — молча
    return 0
  fi

  # --- восстановление из archive/ (если live-ссылки потеряны) ---
  if [[ -d "$arch" ]]; then
    log "  cert $d: восстановление из archive/"
    mkdir -p "$dir" 2>/dev/null || true
    local n=""
    n=$(ls -1 "$arch"/fullchain*.pem 2>/dev/null | sed -E 's/.*fullchain([0-9]+)\.pem/\1/' | sort -n | tail -1 || true)
    if [[ -n "$n" ]]; then
      local f
      for f in cert chain fullchain privkey; do
        [[ -f "$arch/$f$n.pem" ]] && ln -sf "../../archive/$d/$f$n.pem" "$dir/$f.pem"
      done
      chmod 700 "$dir" 2>/dev/null || true
      if [[ -f "$dir/fullchain.pem" && -f "$dir/privkey.pem" ]]; then
        log "  восстановлен (v$n)"
        # пути — live/ (единое место)
        cert_mirror_to_certroot "$dir" "$d" >/dev/null 2>&1 || true
        return 0
      fi
    fi
  fi

  # --- Режим линий (A/B): домен живёт в ОДНОЙ линии ---------------------------
  # Раньше cert_issue всегда выпускал персональную линию live/<домен>, даже
  # когда работала логика линий (выбор «4» в мастере = персональные + режим B).
  # Домен оказывался в ДВУХ линиях: своя персональная + SAN линии базы, куда
  # его возвращал cert_domains_sync_from_sni при первом перевыпуске
  # (классический пример — tg web proxy: live/tg.<база> + tg.<база> в SAN
  # линии панели). Теперь домен регистрируется в своей линии и выпускается/
  # обновляется САМА ЛИНИЯ (cert_issue_line идемпотентен). Персональный
  # выпуск ниже — фолбэк (режим не определён/линия не вычислилась/отказ).
  cert_mode_load >/dev/null 2>&1 || true
  local _cline=""
  if [[ -n "${CERT_MODE:-}" ]]; then
    if [[ "$CERT_MODE" == "A" ]]; then
      cert_multi_name_resolve >/dev/null 2>&1 && _cline="$CERT_MULTI_NAME"
    else
      _cline=$(cert_line_for "$d" 2>/dev/null || true)
    fi
  fi
  if [[ -n "$_cline" && "$_cline" != "$d" ]]; then
    if [[ "$CERT_MODE" == "A" ]]; then
      cert_domains_add "$d"
    else
      cert_line_domains_add "$_cline" "$d"
    fi
    if [[ "${CERT_DEFER:-0}" == "1" ]]; then
      log "  cert $d: записан в линию $_cline — выпуск пачкой в конце установки"
      return 0
    fi
    if cert_issue_line "$_cline"; then
      # не-TTY фильтр cert_issue_line мог исключить неразрешимый домен и
      # выпустить линию БЕЗ него — тогда успех здесь был бы ложным
      if cert_san_set_covers "/etc/letsencrypt/live/$_cline/fullchain.pem" "$d"; then
        return 0
      fi
      warn "  cert $d: линия $_cline выпущена без $d (не резолвится?) — фолбэк на персональный"
    else
      warn "  cert $d: выпуск линии $_cline не удался — фолбэк на персональный серт"
    fi
  fi

  # --- выпуск: выбор типа сертификата ---
  # CERT_MODE_CHOICE — выбор запоминается на сессию (1 вопрос на установку,
  # а не на каждый инбаунд). В ans-автоустановках (stdin не TTY) вопрос
  # не задаётся — режим уже выбран вопросом 2b.
  local mode="personal"
  local wbase="${d#*.}"
  [[ "$wbase" != *.* ]] && wbase="$d"   # d — сам базовый домен
  if [[ -n "${CERT_MODE_CHOICE:-}" ]]; then
    mode="$CERT_MODE_CHOICE"
  elif [[ -t 0 && "${STACK_AUTOPILOT:-0}" != 1 && "$security" != "tls" ]]; then
    echo "  Какой сертификат выпустить для $d?"
    echo "   1) Wildcard *.$wbase — Cloudflare DNS-01, покроет $wbase и все поддомены"
    echo "   2) Обычный персональный — только $d (HTTP-01)"
    local cm=""
    ask cm "Выбор [1/2]" "2" '^[12]$'
    if [[ "$cm" == "1" ]]; then
      mode="wildcard"
      CERT_MODE_CHOICE="wildcard"
    else
      CERT_MODE_CHOICE="personal"
    fi
  fi

  if [[ "$mode" == "wildcard" ]]; then
    if cert_wildcard_issue "${WILDCARD_DOMAIN:-$wbase}"; then
      log "  cert $d: используется wildcard *.${WILDCARD_DOMAIN:-$wbase}"
      return 0
    fi
    if [[ "${STACK_AUTOPILOT:-0}" == 1 ]]; then
      err "  ОШИБКА: wildcard для $d не установлен — фолбэк на персональный"
    else
      err "  ОШИБКА: wildcard для $d не установлен. Нажмите Enter для продолжения."
    fi
    cert_error_pause
    warn "  wildcard НЕ выпущен (токен Cloudflare / DNS-01?) — для $d выпускаю персональный"
    warn "  ВАЖНО: остальные серты этой установки тоже пойдут персональными (фолбэк сессии)."
    warn "  Вернуть wildcard потом: меню сертификатов → Wildcard Cloudflare → включить,"
    warn "  затем перепривязать пути (п.10 — пересборка). Причина отказа выше в выводе."
    CERT_MODE_CHOICE="personal"
  fi

  # DNS-проверка (dual-stack): A-запись сверяется с IPv4 сервера, AAAA — с IPv6.
  # Совпадение ЛЮБОЙ пары = OK (ложный mismatch раньше был из-за IPv6-ответа ifconfig.me).
  local nA nAAAA
  nA=$(dig +short A "$d" @8.8.8.8 2>/dev/null | grep -cE '^[0-9]+(\.[0-9]+){3}$' || true)
  nAAAA=$(dig +short AAAA "$d" @8.8.8.8 2>/dev/null | grep -c ':' || true)
  [[ "${nA:-0}" -eq 0 && "${nAAAA:-0}" -eq 0 ]] && { err "  $d не резолвится"; return 1; }

  local ip4_server="" ip6_server="" dns_ok=false
  ip4_server=$(curl -4 -s --max-time 5 ifconfig.me 2>/dev/null | tr -d '[:space:]' || true)
  ip6_server=$(curl -6 -s --max-time 5 ifconfig.me 2>/dev/null | tr -d '[:space:]' || true)
  if [[ -z "$ip4_server" && -z "$ip6_server" ]]; then
    warn "  не удалось определить IP сервера — DNS-проверка пропущена"
  else
    if [[ -n "$ip4_server" ]] && dig +short A "$d" @8.8.8.8 2>/dev/null | grep -Fqx -- "$ip4_server"; then
      dns_ok=true
    fi
    if [[ "$dns_ok" != true && -n "$ip6_server" ]] && dig +short AAAA "$d" @8.8.8.8 2>/dev/null | grep -Fxi -- "$ip6_server"; then
      dns_ok=true
    fi
    if [[ "$dns_ok" != true ]]; then
      warn "  DNS mismatch: $d"
      warn "    A ($nA):    $(dig +short A "$d" @8.8.8.8 2>/dev/null | tr '\n' ' ')"
      warn "    AAAA:      $(dig +short AAAA "$d" @8.8.8.8 2>/dev/null | tr '\n' ' ')"
      warn "    сервер v4: $ip4_server"
      warn "    сервер v6: $ip6_server"
      local continue_anyway
      askyn continue_anyway "Продолжить выпуск несмотря на DNS?" "n"
      [[ "$continue_anyway" == true ]] || return 1
    fi
  fi

  log "  выпуск cert для $d..."
  local out="" nginx_was_active=false
  systemctl is-active --quiet nginx 2>/dev/null && nginx_was_active=true
  # 80 закрыт UFW (наш принцип) — но ACME-сервер стучится снаружи. Открываем
  # временно и закрываем после выпуска (standalone И webroot оба требуют :80 извне).
  local ufw_80_temp=false
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    if ! ufw status 2>/dev/null | grep -qE "^80/tcp[[:space:]]+ALLOW"; then
      ufw allow 80/tcp comment "acme-temp" >/dev/null 2>&1 || true
      ufw_80_temp=true
      log "  UFW: 80/tcp временно открыт для ACME"
    fi
  fi
  mkdir -p /var/www/html 2>/dev/null || true

  if [[ "$nginx_was_active" == true ]]; then
    # nginx держит :80 — используем webroot (ACME-сервер :80 в stack.conf отдаёт /.well-known/acme-challenge/)
    # --keep-until-expiring: если валидный серт с этими доменами уже есть —
    # certbot обязан переиспользовать линию, а не создавать копию -0001
    out=$(certbot certonly --webroot -w /var/www/html --non-interactive --agree-tos --keep-until-expiring --email "$EMAIL" --cert-name "$d" -d "$d" 2>&1 || true)
    if [[ ! -f "$dir/fullchain.pem" || ! -f "$dir/privkey.pem" ]]; then
      warn "  webroot не сработал, пробуем standalone (nginx кратко остановим)"
      systemctl stop nginx 2>/dev/null || true
      out="$out
$(certbot certonly --standalone --non-interactive --agree-tos --keep-until-expiring --email "$EMAIL" --cert-name "$d" -d "$d" 2>&1 || true)"
      systemctl start nginx 2>/dev/null || true
    fi
  else
    out=$(certbot certonly --standalone --non-interactive --agree-tos --keep-until-expiring --email "$EMAIL" --cert-name "$d" -d "$d" 2>&1 || true)
  fi
  if [[ "$ufw_80_temp" == true ]]; then
    ufw delete allow 80/tcp >/dev/null 2>&1 || true
    log "  UFW: 80/tcp закрыт обратно"
  fi
  # certbot мог создать линию с суффиксом (-0001…) — подхватываем фактическую
  if [[ ! -f "$dir/fullchain.pem" || ! -f "$dir/privkey.pem" ]]; then
    local alt=""
    alt=$(ls -d /etc/letsencrypt/live/"$d"-* 2>/dev/null | sort | tail -1 || true)
    if [[ -n "$alt" && -f "$alt/fullchain.pem" && -f "$alt/privkey.pem" ]]; then
      dir="$alt"
      warn "  certbot создал линию с суффиксом: $(basename "$alt") — использую её"
    fi
  fi
  # «not yet due for renewal» = серт УЖЕ существует и валиден (certbot сам
  # проверил) — это УСПЕХ, а не отказ: берём фактическую линию и зеркалим.
  if grep -q "not yet due for renewal" <<<"$out"; then
    if [[ ! -f "$dir/fullchain.pem" ]]; then
      local alt2
      alt2=$(ls -d /etc/letsencrypt/live/"$d"-* 2>/dev/null | sort | tail -1 || true)
      [[ -n "$alt2" ]] && dir="$alt2"
    fi
    if [[ -f "$dir/fullchain.pem" && -f "$dir/privkey.pem" ]]; then
      log "  cert $d: уже действует (certbot: not yet due for renewal) — переустановка не нужна"
      local mline0=""
      mline0=$(cert_mirror_to_certroot "$dir" "$d" 2>/dev/null || true)
      [[ -n "$mline0" ]] && log "  OK (live: /etc/letsencrypt/live/$d/)" || log "  OK"
      return 0
    fi
  fi
  [[ -f "$dir/fullchain.pem" && -f "$dir/privkey.pem" ]] || {
    err "  certbot отказал для $d:"
    echo "$out" | tail -8 | sed 's/^/    /'
    local rl
    rl=$(echo "$out" | grep -oE "retry after [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} UTC" | head -1 || true)
    [[ -n "$rl" ]] && err "  ЛИМИТ LET'S ENCRYPT (5 сертов/168ч): повторить после $rl — это НЕ баг скрипта"
    err "  ИТОГ: серт $d НЕ выпущен — инбаунд с этим доменом не поднимется"
    cert_error_pause
    return 1
  }

  # пути — live/ (единое место)
  local mline=""
  mline=$(cert_mirror_to_certroot "$dir" "$d" 2>/dev/null || true)
  [[ -n "$mline" ]] && log "  OK (live: /etc/letsencrypt/live/$d/)" || log "  OK"
  return 0
}

# =====================================================================
# БЕЗОПАСНОЕ ПРОДЛЕНИЕ (renew) ВСЕХ СЕРТИФИКАТОВ
# =====================================================================
# Проблема: линии, выпущенные standalone (старый x-ui / фолбэк certbot),
# при продлении пытаются занять :80, а там всегда nginx → «Could not bind
# TCP port 80 ... already in use» и все renew падают (в т.ч. по таймеру).
# Решение: перевести renewal-конфиг на webroot (/var/www/html отдаёт
# стандартный :80-блок stack.conf) + pre/post-хуки, временно открывающие
# :80 в UFW (наружу 80 закрыт по принципу стека).
cert_renewal_hooks_install() {
  [[ -d /etc/letsencrypt ]] || return 0
  # deploy-хук (рестарт x-ui/nginx/AdGuard после продления) — тоже часть
  # механизма автопродления: без него сервисы держат старый серт в памяти
  cert_deploy_hook_install 2>/dev/null || true
  local pre=/etc/letsencrypt/renewal-hooks/pre/stack-acme-ufw-open.sh
  local post=/etc/letsencrypt/renewal-hooks/post/stack-acme-ufw-close.sh
  mkdir -p "$(dirname "$pre")" "$(dirname "$post")" 2>/dev/null || true
  if [[ ! -f "$pre" ]]; then
    cat > "$pre" <<'UFWPRE'
#!/usr/bin/env bash
# stack-manager: на время ACME HTTP-01 временно открыть :80 в UFW
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  if ! ufw status 2>/dev/null | grep -qE "^80/tcp[[:space:]]+ALLOW"; then
    ufw allow 80/tcp comment "acme-temp" >/dev/null 2>&1 || true
    : > /run/stack-acme-ufw-temp 2>/dev/null || true
  fi
fi
exit 0
UFWPRE
    chmod +x "$pre" 2>/dev/null || true
  fi
  if [[ ! -f "$post" ]]; then
    cat > "$post" <<'UFWPOST'
#!/usr/bin/env bash
# stack-manager: закрыть :80, открытый pre-хуком stack-acme-ufw-open.sh
if [ -f /run/stack-acme-ufw-temp ]; then
  ufw delete allow 80/tcp >/dev/null 2>&1 || true
  rm -f /run/stack-acme-ufw-temp 2>/dev/null || true
fi
exit 0
UFWPOST
    chmod +x "$post" 2>/dev/null || true
  fi
  return 0
}

# Перевод standalone-линий на webroot (idempotent, с бэкапом renewal-конфигов)
cert_renewal_webroot_migrate() {
  local rdir=/etc/letsencrypt/renewal
  [[ -d "$rdir" ]] || return 0
  local f auth name certp sans d n=0 bak=""
  local -a sans_arr=()
  for f in "$rdir"/*.conf; do
    [[ -f "$f" ]] || continue
    auth=$(awk -F= '/^authenticator[[:space:]]*=/{v=$2} END{gsub(/[[:space:]]/,"",v); print v}' "$f" 2>/dev/null || true)
    [[ "$auth" == "standalone" ]] || continue
    name=$(basename "$f" .conf)
    certp=$(awk -F= '/^cert[[:space:]]*=/{v=$2} END{gsub(/^[[:space:]]+|[[:space:]]+$/,"",v); print v}' "$f" 2>/dev/null || true)
    if [[ -z "$certp" || ! -f "$certp" ]]; then
      warn "  renewal $name: cert-файл не найден — webroot-миграция пропущена"
      continue
    fi
    sans=$(openssl x509 -noout -ext subjectAltName -in "$certp" 2>/dev/null \
           | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr -d ' ' | tr '\n' ' ')
    sans="${sans% }"
    if [[ -z "$sans" ]]; then
      warn "  renewal $name: SAN пуст — webroot-миграция пропущена"
      continue
    fi
    [[ -n "$bak" ]] || bak="/root/stack-backups/renewal-pre-webroot-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$bak" 2>/dev/null || true
    cp -a "$f" "$bak/$name.conf" 2>/dev/null || true
    awk '
      /^\[\[webroot_map\]\]/ { inmap=1; next }
      inmap && /^\[/ { inmap=0 }
      inmap { next }
      /^authenticator[[:space:]]*=/ {
        print "authenticator = webroot"
        print "webroot_path = /var/www/html,"
        next
      }
      { print }
    ' "$f" > "$f.new" 2>/dev/null || { rm -f "$f.new"; continue; }
    read -r -a sans_arr <<< "$sans"
    {
      echo "[[webroot_map]]"
      for d in "${sans_arr[@]}"; do printf '%s = /var/www/html\n' "$d"; done
    } >> "$f.new"
    mv -f "$f.new" "$f"
    n=$((n+1))
    log "  renewal $name: standalone → webroot (бэкап: $bak/$name.conf)"
  done
  (( n > 0 )) && log "Renewal-конфиги переведены на webroot: $n шт."
  return 0
}

# Продление: dry — «dry» для --dry-run, иначе обычный renew.
# Открывает :80 в UFW на время ACME и закрывает обратно.
certs_renew_run() {
  local dry="${1:-}"
  local -a cargs=(renew --non-interactive)
  [[ "$dry" == "dry" ]] && cargs+=(--dry-run)
  cert_renewal_hooks_install
  cert_renewal_webroot_migrate
  mkdir -p /var/www/html/.well-known/acme-challenge 2>/dev/null || true
  chmod 755 /var/www/html /var/www/html/.well-known /var/www/html/.well-known/acme-challenge 2>/dev/null || true
  chown -R www-data:www-data /var/www/html/.well-known 2>/dev/null || true
  # webroot отдаёт nginx на :80 — если он не запущен, продление не пройдёт
  if ! systemctl is-active --quiet nginx 2>/dev/null; then
    log "nginx не запущен — запускаю для webroot-проверки ACME"
    systemctl start nginx 2>/dev/null || true
  fi
  local ufw_open=false
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    if ! ufw status 2>/dev/null | grep -qE "^80/tcp[[:space:]]+ALLOW"; then
      ufw allow 80/tcp comment "acme-temp" >/dev/null 2>&1 || true
      ufw_open=true
      log "UFW: 80/tcp временно открыт для ACME"
    fi
  fi
  local out="" rc=0
  out=$(certbot "${cargs[@]}" 2>&1) || rc=$?
  echo "$out" | tail -n 40 | sed 's/^/  /'
  if [[ "$ufw_open" == true ]]; then
    ufw delete allow 80/tcp >/dev/null 2>&1 || true
    log "UFW: 80/tcp закрыт обратно"
  fi
  if [[ $rc -eq 0 ]]; then
    log "OK: certbot ${cargs[*]}"
  else
    err "certbot ${cargs[*]} завершился с ошибкой (код $rc) — смотри вывод выше"
  fi
  return $rc
}

# =====================================================================
# WILDCART СЕРТИФИКАТ CLOUDFLARE (DNS-01, один на все поддомены)
# =====================================================================
# Поиск УСТАНОВЛЕННОГО сертификата, покрывающего домен, по SAN всех live-сертификатов.
# Не зависит от флага WILDCARD_STATE. Печатает: "<live-dir>|<wcbase>" (wcbase пуст, если совпадение точное).
find_covering_cert() {
  local d="$1" ldir san entry base wcbase
  for ldir in /etc/letsencrypt/live/*/; do
    [[ -f "${ldir}fullchain.pem" && -f "${ldir}privkey.pem" ]] || continue
    san=$(openssl x509 -noout -ext subjectAltName -in "${ldir}cert.pem" 2>/dev/null | tail -n +2 | tr -d ' ' || true)
    [[ "$san" != *DNS:* ]] && continue
    wcbase=""
    while IFS= read -r entry; do
      entry="${entry#DNS:}"
      [[ -z "$entry" ]] && continue
      if [[ "$entry" == "$d" ]]; then
        echo "${ldir%/}|$wcbase"; return 0
      fi
      if [[ "$entry" == \** ]]; then
        base="${entry#\*.}"
        if [[ "$d" == *."$base" || "$d" == "$base" ]]; then
          wcbase="$base"
          echo "${ldir%/}|$wcbase"; return 0
        fi
      fi
    done < <(tr ',\n' '\n\n' <<<"$san")
  done
  return 1
}

# Свежий (>30 дн) установленный сертификат, покрывающий домен, — для пропуска
# избыточных персональных выпусков при живом wildcard/SAN. Печатает hit
# find_covering_cert ("<live-dir>|<wcbase>"); 1 — если ничего свежего нет.
cert_fresh_cover() {
  local d="$1" hit dir
  hit=$(find_covering_cert "$d") || return 1
  dir="${hit%%|*}"
  openssl x509 -noout -checkend 2592000 -in "$dir/cert.pem" >/dev/null 2>&1 || return 1
  printf '%s' "$hit"
  return 0
}

# Печатает "fullchain privkey" для домена: wildcard (если покрывает) → персональный
cert_paths() {
  local d="$1"
  # self-heal: флаг wildcard мог не загрузиться (например, при source без точки входа)
  if [[ -z "$WILDCARD_DOMAIN" && -f "$WILDCARD_STATE" ]]; then
    WILDCARD_DOMAIN=$(head -n 1 "$WILDCARD_STATE" 2>/dev/null | tr -d '[:space:]' || true)
  fi
  if [[ -n "$WILDCARD_DOMAIN" && ( "$d" == "$WILDCARD_DOMAIN" || "$d" == *."$WILDCARD_DOMAIN" ) ]]; then
    local wd="/etc/letsencrypt/live/$WILDCARD_DOMAIN"
    [[ -f "$wd/fullchain.pem" && -f "$wd/privkey.pem" ]] && { echo "$wd/fullchain.pem $wd/privkey.pem"; return 0; }
  fi
  local pd="/etc/letsencrypt/live/$d"
  [[ -f "$pd/fullchain.pem" && -f "$pd/privkey.pem" ]] && { echo "$pd/fullchain.pem $pd/privkey.pem"; return 0; }
  # флаг потерян — ищем покрывающий сертификат по SAN
  local hit wcdir
  hit=$(find_covering_cert "$d") || return 1
  wcdir="${hit%%|*}"
  echo "$wcdir/fullchain.pem $wcdir/privkey.pem"
  return 0
}

# Ожидаемые пути линии для домена (режим A/B), БЕЗ требования существования.
# Нужен при отложенном выпуске (CERT_DEFER=1): инбаунд создаётся раньше, чем
# линия будет выпущена пачкой, а путь live/<линия>/ детерминирован — серт
# появится там после cert_batch_flush. Возвращает 1, если режим/линия неизвестны.
cert_line_paths_expect() {
  local d="$1" ln=""
  [[ -n "${CERT_MODE:-}" ]] || return 1
  if [[ "$CERT_MODE" == "A" ]]; then
    cert_multi_name_resolve >/dev/null 2>&1 || return 1
    ln="$CERT_MULTI_NAME"
  else
    ln=$(cert_line_for "$d" 2>/dev/null || true)
  fi
  [[ -n "$ln" ]] || return 1
  printf '/etc/letsencrypt/live/%s/fullchain.pem /etc/letsencrypt/live/%s/privkey.pem' "$ln" "$ln"
}

# Строгая проверка сертификата и ключа для конкретного hostname.
# Возвращает 0 только если сертификат существует, не истёк, покрывает домен
# и соответствует приватному ключу.
cert_preflight() {
  local d="$1" pair cert key san_end
  [[ "$d" =~ ^[A-Za-z0-9.-]+$ ]] || return 1
  pair=$(cert_paths "$d" 2>/dev/null) || return 1
  cert="${pair%% *}"; key="${pair##* }"
  [[ -s "$cert" && -s "$key" ]] || return 1
  openssl x509 -noout -checkend 86400 -in "$cert" >/dev/null 2>&1 || return 1
  # Не разбираем текст checkhost: в разных версиях OpenSSL успешный вывод
  # отличается ("was found" или "does match"). Код возврата — стабильный API.
  openssl x509 -noout -checkhost "$d" -in "$cert" >/dev/null 2>&1 || return 1
  # Поддерживаем RSA и ECDSA: сравниваем DER публичных ключей, а не modulus.
  local cert_pub key_pub
  cert_pub=$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)
  key_pub=$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)
  [[ -n "$cert_pub" && "$cert_pub" != "$(printf '0%.0s' {1..64})" && "$cert_pub" == "$key_pub" ]] || return 1
  printf '%s %s\n' "$cert" "$key"
}

# --- МУЛЬТИСЕРТ (SAN): один серт на несколько доменов (в т.ч. РАЗНЫХ зон) ---
# Сосуществует с wildcard: cert_paths/find_covering_cert сами выберут wildcard
# для его зоны, а для остальных доменов найдут SAN в линии stack-multi.
# cert_issue при виде домена из списка тоже переиспользует SAN (find_covering_cert).
# Добавить домен в мультисписок вручную
certs_domain_add_manual() {
  cert_mode_load >/dev/null 2>&1 || true
  local newd="" _line=""
  ask newd "Домен для добавления" "" '^[a-zA-Z0-9.-]+$'
  [[ -z "$newd" ]] && { warn "Отменено"; return 0; }
  if [[ "${CERT_MODE:-A}" == "B" ]]; then
    _line=$(cert_line_for "$newd") || true
    [[ -z "$_line" ]] && { err "Не удалось определить линию сертификата для $newd"; pause; return 1; }
    cert_line_domains_load "$_line"
    [[ " ${CERT_LINE_DOMAINS[*]} " == *" $newd "* ]] && { log "Домен уже в линии $_line"; return 0; }
    cert_line_domains_add "$_line" "$newd"
    log "Добавлен в линию сертификата $_line: $newd"
  else
    cert_domains_load
    [[ " ${CERT_DOMAINS[*]} " == *" $newd "* ]] && { log "Домен $newd уже в списке"; return 0; }
    cert_domains_add "$newd" 1
    log "Добавлен в мультисписок: $newd"
  fi
  local r=""
  askyn r "Перевыпустить мультисерт сейчас?" "y"
  [[ "$r" == true ]] && { CERT_DEFER=0; cert_batch_flush; }
  pause
}

# П.11 удаляет домен из списка SAN, но если домен остаётся в SNI-карте nginx,
# cert_domains_sync_from_sni (п.9 / перевыпуск) при следующем батче вернёт его
# в список — «удалённый» домен снова окажется в сертификате. Поэтому при ручном
# удалении чистим и маршрут (иначе removal не имеет эффекта).
cert_removed_domain_purge_sni() {   # <domain>
  local d="$1"
  [[ -z "$d" || ! -f "$SNI_CONF" ]] && return 0
  local be=""
  be=$(awk -v dom="$d" '
    /^[[:space:]]*map[[:space:]]/ { inmap=1; next }
    inmap && /^[[:space:]]*}/ { inmap=0; next }
    inmap && $1 == dom { be=$2; sub(/;$/, "", be); print be; exit }
  ' "$SNI_CONF" 2>/dev/null || true)
  [[ -z "$be" ]] && return 0
  # Служебные маршруты не трогаем: панель/AdGuard нужны сами по себе, а их
  # домены всё равно вернутся в SAN при перевыпуске — честно предупреждаем.
  if [[ "$be" == "panel_backend" || "$be" == "agh_backend" ]]; then
    warn "  $d остаётся в SNI-карте (служебный маршрут $be) — вернётся в SAN при перевыпуске"
    return 0
  fi
  local ans=""
  echo "  Домен найден в SNI-карте nginx (маршрут: $be)."
  askyn ans "Удалить и SNI-маршрут $d? (иначе вернётся в SAN при перевыпуске)" "y"
  if [[ "$ans" == true ]]; then
    sni_map_remove "$d"
    nginx_reload || true
    log "  SNI-маршрут $d удалён из карты"
  else
    warn "  Маршрут оставлен: $d вернётся в SAN при следующем перевыпуске (п.9)"
  fi
  return 0
}

# Удалить домен из мультисписка вручную
certs_domain_remove_manual() {
  cert_mode_load >/dev/null 2>&1 || true
  if [[ "${CERT_MODE:-A}" == "B" ]]; then
    cert_lines_load
    local _all=() _ln _d
    for _ln in "${CERT_LINES[@]}"; do
      cert_line_domains_load "$_ln"
      for _d in "${CERT_LINE_DOMAINS[@]}"; do _all+=("$_ln|$_d"); done
    done
    [[ ${#_all[@]} -eq 0 ]] && { warn "Линии сертификатов пусты"; pause; return 0; }
    echo; echo "Домены линий сертификатов:"
    local i=1 d
    for d in "${_all[@]}"; do printf "  %2d) %s (линия %s)\n" "$i" "${d#*|}" "${d%%|*}"; i=$((i+1)); done
    local pick=""; ask pick "Номер для удаления (0 — отмена)" "0" '^[0-9]+$'
    [[ "$pick" == "0" ]] && return 0
    (( pick < 1 || pick > ${#_all[@]} )) && { err "Нет такого номера"; pause; return 1; }
    local target="${_all[$((pick-1))]}"; cert_line_domains_remove "${target%%|*}" "${target#*|}"
    cert_removed_domain_purge_sni "${target#*|}"
    cert_personal_lineage_drop_ask "${target#*|}"
    log "Удалён из линии ${target%%|*}: ${target#*|}"; pause; return 0
  fi
  cert_domains_load
  cert_multi_name_resolve >/dev/null 2>&1 || true
  [[ ${#CERT_DOMAINS[@]} -eq 0 ]] && { warn "Мультисписок пуст"; pause; return 0; }
  echo
  echo "Домены в мультисписке:"
  local i=1 d
  for d in "${CERT_DOMAINS[@]}"; do
    local mark=""
    [[ -n "$CERT_MULTI_NAME" && "$d" == "$CERT_MULTI_NAME" ]] && mark=" [домен панели — удалять нельзя]"
    printf "  %2d) %s%s\n" "$i" "$d" "$mark"
    i=$((i+1))
  done
  echo
  local pick=""
  ask pick "Номер для удаления (0 — отмена)" "0" '^[0-9]+$'
  [[ "$pick" == "0" ]] && return 0
  (( pick < 1 || pick > ${#CERT_DOMAINS[@]} )) && { err "Нет такого номера"; pause; return 1; }
  local target="${CERT_DOMAINS[$((pick-1))]}"
  if [[ -n "$CERT_MULTI_NAME" && "$target" == "$CERT_MULTI_NAME" ]]; then
    err "Это домен панели (CN серта) — удалить нельзя. Смени домен панели в п.1."
    pause; return 1
  fi
  cert_domains_remove "$target"
  log "Удалён из мультисписка: $target"
  cert_removed_domain_purge_sni "$target"
  cert_personal_lineage_drop_ask "$target"
  local r=""
  askyn r "Перевыпустить мультисерт сейчас (без удалённого домена)?" "y"
  [[ "$r" == true ]] && { CERT_DEFER=0; cert_batch_flush; }
  pause
}


# =====================================================================
# ОЧИСТКА СИРОТ И ДУБЛЕЙ СЕРТОВ
# =====================================================================

# Возвращает список «известных» линий (для проверки, что линия в live/
# действительно нужна). Печатает по строке.
cert_known_lines() {
  cert_mode_load >/dev/null 2>&1 || true
  # Главная линия (домен панели)
  local pd=""
  pd=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$pd" || "$pd" == "null" ]] && pd="${PANEL_DOMAIN:-}"
  [[ -n "$pd" ]] && echo "$pd"
  # Линии из cert-lines.txt (режим B)
  if [[ -f "$CERT_LINES_FILE" ]]; then
    local l
    while IFS= read -r l; do
      l="$(printf '%s' "$l" | tr -d '[:space:]')"
      [[ -n "$l" ]] && echo "$l"
    done < "$CERT_LINES_FILE"
  fi
  # Wildcard
  [[ -f "$WILDCARD_STATE" ]] && head -n1 "$WILDCARD_STATE" 2>/dev/null | tr -d '[:space:]'
}

# Проверяет, используется ли имя линии где-нибудь:
#   - в БД x-ui (webCertFile / subCertFile / в настройках инбаундов)
#   - в nginx (stack.conf, adguard-tls)
#   - в списке известных линий (cert_known_lines)
# Возвращает 0 если используется, иначе 1.
cert_line_is_used() {
  local name="$1"
  [[ -z "$name" ]] && return 1
  # Известные линии
  if cert_known_lines | grep -qxF "$name"; then
    return 0
  fi
  # БД x-ui
  if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    local cnt
    cnt=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
      "SELECT COUNT(*) FROM settings WHERE value LIKE '%/live/$name/%';" 2>/dev/null || echo 0)
    [[ "$cnt" != "0" ]] && return 0
    cnt=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
      "SELECT COUNT(*) FROM inbounds WHERE settings LIKE '%/live/$name/%' OR stream_settings LIKE '%/live/$name/%';" 2>/dev/null || echo 0)
    [[ "$cnt" != "0" ]] && return 0
  fi
  # nginx
  if [[ -f "$STACK_CONF" ]] && grep -q "/live/$name/" "$STACK_CONF" 2>/dev/null; then
    return 0
  fi
  if [[ -f /opt/AdGuardHome/AdGuardHome.yaml ]] && grep -q "/live/$name/" /opt/AdGuardHome/AdGuardHome.yaml 2>/dev/null; then
    return 0
  fi
  return 1
}

# Очистка дублей -0001 / -0002.
# Если есть <base> и <base>-0001:
#   • Если <base> — живая линия (используется) → удаляем <base>-0001.
#   • Если <base> пустая (нет fullchain.pem или его symlink битый) → удаляем
#     <base>, переименовываем <base>-0001 в <base> (через certbot? нет —
#     через mv live/archive + правку renewal.conf).
#   • Если обе живые и не совпадают SAN — показать, не трогать.
cert_dedup_0001() {
  line; echo -e "${B}   ОЧИСТКА ДУБЛЕЙ -0001${N}"; line
  local -a suffix_lines=()
  local ld name base
  for ld in /etc/letsencrypt/live/*/; do
    [[ -d "$ld" ]] || continue
    name=$(basename "$ld")
    [[ "$name" =~ -[0-9]{4}$ ]] && suffix_lines+=("$name")
  done
  if [[ ${#suffix_lines[@]} -eq 0 ]]; then
    log "Дублей -0001 в live/ не найдено"
    pause; return 0
  fi
  echo "Найдены линии с суффиксом:"
  for name in "${suffix_lines[@]}"; do echo "  - $name"; done
  echo
  local did=0
  for name in "${suffix_lines[@]}"; do
    base="${name%-[0-9][0-9][0-9][0-9]}"
    local base_live="/etc/letsencrypt/live/$base"
    local suffix_live="/etc/letsencrypt/live/$name"

    # Случай 1: <base> не существует или пустая → переименовать <base>-NNNN в <base>
    if [[ ! -d "$base_live" ]] || [[ ! -f "$base_live/fullchain.pem" ]]; then
      echo "  ─ $name: базовая линия $base отсутствует → переименовываю"
      local sure=""
      askyn sure "Переименовать $name → $base?" "y"
      if [[ "$sure" == true ]]; then
        # Переименовать live/
        [[ -d "$base_live" ]] && rm -rf "$base_live"
        mv "$suffix_live" "$base_live" 2>/dev/null || true
        # Переименовать archive/
        [[ -d "/etc/letsencrypt/archive/$base" ]] && rm -rf "/etc/letsencrypt/archive/$base"
        [[ -d "/etc/letsencrypt/archive/$name" ]] && mv "/etc/letsencrypt/archive/$name" "/etc/letsencrypt/archive/$base" 2>/dev/null || true
        # Поправить renewal.conf
        local rf="/etc/letsencrypt/renewal/$name.conf"
        if [[ -f "$rf" ]]; then
          sed -i "s|/etc/letsencrypt/live/$name|/etc/letsencrypt/live/$base|g; s|/etc/letsencrypt/archive/$name|/etc/letsencrypt/archive/$base|g; s|cert = $name|cert = $base|; s|^archive_dir = .*$|archive_dir = /etc/letsencrypt/archive/$base|" "$rf" 2>/dev/null || true
          mv "$rf" "/etc/letsencrypt/renewal/$base.conf" 2>/dev/null || true
        fi
        log "    переименовано: $name → $base"
        did=$((did+1))
      fi
      continue
    fi

    # Случай 2: обе линии живые → сравнить SAN
    local san_base san_suffix
    san_base=$(openssl x509 -noout -ext subjectAltName -in "$base_live/fullchain.pem" 2>/dev/null \
               | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr -d ' ' | sort | tr '\n' ',')
    san_suffix=$(openssl x509 -noout -ext subjectAltName -in "$suffix_live/fullchain.pem" 2>/dev/null \
                 | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr -d ' ' | sort | tr '\n' ',')
    echo "  ─ $name"
    echo "      $base        SAN: ${san_base%,}"
    echo "      $name  SAN: ${san_suffix%,}"
    if [[ "${san_base%,}" == "${san_suffix%,}" ]]; then
      local sure=""
      askyn sure "SAN совпадают — удалить дубль $name?" "y"
      if [[ "$sure" == true ]]; then
        certbot delete --cert-name "$name" --non-interactive 2>/dev/null || true
        log "    удалено: $name"
        did=$((did+1))
      fi
    else
      warn "    SAN РАЗНЫЕ — не трогаю (разберись вручную)"
    fi
  done
  [[ $did -eq 0 ]] && log "Ничего не изменено."
  pause
}

# Персональная линия домена могла остаться от прежних версий: cert_issue до
# «линейной» логики выпускал персональный серт live/<домен>, а домен при этом
# ещё и попадал в SAN линии базы (sync_from_sni) — «один домен в двух линиях».
# При удалении домена (п.11) предлагаю снести и персональную линию.
cert_personal_lineage_drop_ask() {   # <domain>
  local d="$1"
  local pl="/etc/letsencrypt/live/$d"
  [[ -n "$d" && -f "$pl/fullchain.pem" ]] || return 0
  local ans=""
  echo "  Найден персональный серт $d (live/$d) — дубль покрытия от прежних версий."
  askyn ans "Удалить и его? (домен исчезнет из ВСЕХ сертификатов)" "y"
  if [[ "$ans" == true ]]; then
    certbot delete --cert-name "$d" --non-interactive 2>&1 | tail -2 | sed 's/^/    /'
    log "  персональный серт $d удалён"
  else
    warn "  персональный серт $d оставлен — он продолжит покрывать домен и продлеваться"
  fi
  return 0
}

# ─── Дубли покрытия: домен в SAN линии + своя персональная линия ─────────────
# Наследие прежнего cert_issue: домен получал персональную линию live/<домен>
# И одновременно попадал в SAN линии базы (cert_domains_sync_from_sni при
# перевыпуске) — «один домен в двух линиях» (типичный случай — tg web proxy).
# Здесь такие домены ищутся по SAN всех live-линий; персональная линия
# удаляется (домен остаётся покрыт линией), а все ссылки
# /etc/letsencrypt/live/<домен>/ перепривязываются на покрывающую линию.
cert_cover_dedup() {
  line; echo -e "${B}   ДУБЛИ ПОКРЫТИЯ СЕРТИФИКАТОВ${N}"; line
  [[ -d /etc/letsencrypt/live ]] || { warn "Нет /etc/letsencrypt/live"; pause; return 0; }
  local pd=""
  pd=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$pd" || "$pd" == "null" ]] && pd="${PANEL_DOMAIN:-}"
  local known=""
  known=$(cert_known_lines 2>/dev/null || true)

  local -a dups=() covers=()
  local ld name other_ld san2 entry2 base2 other found
  for ld in /etc/letsencrypt/live/*/; do
    [[ -d "$ld" ]] || continue
    name=$(basename "$ld")
    [[ "$name" =~ -[0-9]{4}$ ]] && continue       # суффиксы -0001 — это п.16
    [[ "$name" == all.* ]] && continue            # имя линии режима B, не персональный домен
    cert_domain_valid "$name" || continue         # мусорные имена не трогаем
    [[ -n "$pd" && "$name" == "$pd" ]] && continue # линия панели — священна
    grep -qxF "$name" <<<"$known" && continue     # известная линия — не дубль
    # покрыт ли этот домен ДРУГОЙ линией (точное имя или wildcard её зоны)?
    other=""
    for other_ld in /etc/letsencrypt/live/*/; do
      [[ "${other_ld%/}" == "${ld%/}" ]] && continue
      [[ -f "${other_ld}fullchain.pem" ]] || continue
      san2=$(openssl x509 -noout -ext subjectAltName -in "${other_ld}cert.pem" 2>/dev/null | tail -n +2 | tr -d ' ' || true)
      [[ "$san2" != *DNS:* ]] && continue
      found=""
      while IFS= read -r entry2; do
        entry2="${entry2#DNS:}"
        [[ -z "$entry2" ]] && continue
        if [[ "$entry2" == "$name" ]]; then found=1; break; fi
        if [[ "$entry2" == \** ]]; then
          base2="${entry2#\*.}"
          if [[ "$name" == *."$base2" || "$name" == "$base2" ]]; then found=1; break; fi
        fi
      done < <(tr ',\n' '\n\n' <<<"$san2")
      if [[ -n "$found" ]]; then other="${other_ld%/}"; break; fi
    done
    [[ -n "$other" ]] || continue
    dups+=("$name"); covers+=("$other")
  done

  if [[ ${#dups[@]} -eq 0 ]]; then
    log "Дублей покрытия не найдено — у каждого домена одна линия"
    pause; return 0
  fi

  echo "Домены, покрытые одновременно персональной линией и другой линией:"
  local i=0 dn cn
  for dn in "${dups[@]}"; do
    cn="${covers[$i]}"
    echo "  ─ $dn"
    echo "      персональная: live/$dn  SAN: $(openssl x509 -noout -ext subjectAltName -in "/etc/letsencrypt/live/$dn/cert.pem" 2>/dev/null | tail -n +2 | tr -d ' ' | tr '\n' ',' | sed 's/,$//')"
    echo "      покрыта также линией: $(basename "$cn")  SAN: $(openssl x509 -noout -ext subjectAltName -in "$cn/cert.pem" 2>/dev/null | tail -n +2 | tr -d ' ' | tr '\n' ',' | sed 's/,$//')"
    i=$((i+1))
  done
  echo
  echo "  1) Удалить персональные линии ВСЕХ найденных доменов (перепривязать ссылки)"
  echo "  2) Выбирать по одному"
  echo "  0) Отмена"
  local c=""
  read -rp "$(echo -e "${B}Выбор:${N} ")" c || c="0"
  case "$c" in
    1|2) ;;
    *) pause; return 0 ;;
  esac
  local i2=0 did=0 sure
  for dn in "${dups[@]}"; do
    local cn2="${covers[$i2]}"; i2=$((i2+1))
    if [[ "$c" == "2" ]]; then
      askyn sure "Удалить персональную линию «$dn» (покрытие останется: $(basename "$cn2"))?" "y"
      [[ "$sure" == true ]] || continue
    fi
    # 1) перепривязать ссылки ДО удаления (иначе файлы исчезнут из-под ног)
    local old="/etc/letsencrypt/live/$dn/" new="$cn2/"
    if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
      systemctl stop x-ui 2>/dev/null || true
      CERTREBIND_OLD="$old" CERTREBIND_NEW="$new" CERTREBIND_DB="$XUI_DB" python3 - <<'PYRB'
import sqlite3, os
old, new, db = os.environ["CERTREBIND_OLD"], os.environ["CERTREBIND_NEW"], os.environ["CERTREBIND_DB"]
con = sqlite3.connect(db); cur = con.cursor(); n = 0
for k, v in cur.execute("SELECT key, value FROM settings WHERE value LIKE ?", (f"%{old}%",)).fetchall():
    cur.execute("UPDATE settings SET value=? WHERE key=?", (v.replace(old, new), k)); n += 1
for iid, s, st in cur.execute("SELECT id, settings, stream_settings FROM inbounds WHERE settings LIKE ? OR stream_settings LIKE ?", (f"%{old}%", f"%{old}%")).fetchall():
    cur.execute("UPDATE inbounds SET settings=?, stream_settings=? WHERE id=?",
                ((s or '').replace(old, new), (st or '').replace(old, new), iid)); n += 1
con.commit()
print(f"    перепривязано ссылок в БД: {n}")
PYRB
      systemctl start x-ui 2>/dev/null || true
    fi
    local nf
    nf=$(grep -rl "$old" /etc/nginx/ 2>/dev/null | head -10)
    if [[ -n "$nf" ]]; then
      grep -rl "$old" /etc/nginx/ 2>/dev/null | while read -r f; do
        sed -i "s|$old|$new|g" "$f" 2>/dev/null || true
      done
      log "    nginx-конфиги перевязаны на линию"
    fi
    if [[ -f /opt/AdGuardHome/AdGuardHome.yaml ]] && grep -q "$old" /opt/AdGuardHome/AdGuardHome.yaml 2>/dev/null; then
      sed -i "s|$old|$new|g" /opt/AdGuardHome/AdGuardHome.yaml 2>/dev/null || true
      systemctl restart AdGuardHome 2>/dev/null || systemctl restart adguardhome 2>/dev/null || true
      log "    AdGuard перевязан на линию"
    fi
    # 2) удалить персональную линию
    if certbot delete --cert-name "$dn" --non-interactive 2>&1 | tail -2 | sed 's/^/    /'; then
      log "  удалено: $dn (покрытие — линия $(basename "$cn2"))"
      did=$((did+1))
    else
      warn "  не удалось удалить $dn — ссылки уже перевязаны, снеси вручную: certbot delete --cert-name $dn"
    fi
  done
  if [[ $did -gt 0 ]]; then
    nginx -t >/dev/null 2>&1 && nginx_reload || true
    log "Готово: дублей покрытия устранено — $did"
  else
    log "Ничего не изменено."
  fi
  pause
  return 0
}

# Автоочистка сирот: линии в live/, которые не используются.
# Показывает список, спрашивает по каждой, удаляет по certbot delete.
cert_lines_cleanup() {
  line; echo -e "${B}   ОЧИСТКА СИРОТ (линии, которые нигде не используются)${N}"; line
  [[ -d /etc/letsencrypt/live ]] || { warn "Нет /etc/letsencrypt/live"; pause; return 0; }

  local -a orphans=()
  local ld name
  for ld in /etc/letsencrypt/live/*/; do
    [[ -d "$ld" ]] || continue
    name=$(basename "$ld")
    [[ "$name" =~ -[0-9]{4}$ ]] && continue   # -0001 обрабатывает cert_dedup_0001
    if ! cert_line_is_used "$name"; then
      orphans+=("$name")
    fi
  done

  if [[ ${#orphans[@]} -eq 0 ]]; then
    log "Сирот не найдено — всё используется"
    pause; return 0
  fi

  echo "Найдены сироты (не используются нигде):"
  local n=0
  for name in "${orphans[@]}"; do
    n=$((n+1))
    local fc="/etc/letsencrypt/live/$name/fullchain.pem"
    local san="—" exp="—"
    if [[ -f "$fc" ]]; then
      san=$(openssl x509 -noout -ext subjectAltName -in "$fc" 2>/dev/null \
            | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr -d ' ' | tr '\n' ',' | sed 's/,$//')
      exp=$(openssl x509 -noout -enddate -in "$fc" 2>/dev/null | cut -d= -f2)
    fi
    printf "  %2d) %s\n" "$n" "$name"
    echo "      SAN: $san"
    echo "      Истекает: $exp"
  done
  echo
  echo "  1) Удалить ВСЕ найденные сироты (с подтверждением)"
  echo "  2) Выбрать по одной"
  echo "  0) Отмена"
  line
  local c=""
  read -rp "$(echo -e "${B}Выбор:${N} ")" c || c="0"
  case "$c" in
    1)
      local sure=""
      ask sure "Удалить ВСЕ сироты (${#orphans[@]} шт.)? Введи YES" "" '^YES$'
      [[ "$sure" == "YES" ]] || { log "Отменено"; pause; return 0; }
      for name in "${orphans[@]}"; do
        log "Удаляю $name …"
        certbot delete --cert-name "$name" --non-interactive 2>&1 | tail -2 | sed 's/^/    /'
      done
      log "Готово"
      ;;
    2)
      for name in "${orphans[@]}"; do
        local sure=""
        askyn sure "Удалить «$name»?" "n"
        if [[ "$sure" == true ]]; then
          certbot delete --cert-name "$name" --non-interactive 2>&1 | tail -2 | sed 's/^/    /'
          log "  удалено"
        fi
      done
      ;;
    *) pause; return 0 ;;
  esac
  pause
}

# Расширенный аудит для режима B: показывает все линии + их SAN + использование.
cert_lines_audit() {
  line; echo -e "${B}   АУДИТ ЛИНИЙ СЕРТОВ${N}"; line
  cert_mode_load >/dev/null 2>&1 || true
  echo "  Режим: ${CERT_MODE:-A}"
  echo

  cert_lines_load
  if [[ ${#CERT_LINES[@]} -eq 0 ]]; then
    warn "Линии не найдены"
    pause; return 0
  fi
  local ln d n
  for ln in "${CERT_LINES[@]}"; do
    cert_line_domains_load "$ln"
    n=${#CERT_LINE_DOMAINS[@]}
    echo "  ▸ Линия «$ln» ($n дом.)"
    echo "      Домены SAN:"
    for d in "${CERT_LINE_DOMAINS[@]}"; do echo "        $d"; done
    local ldir="/etc/letsencrypt/live/$ln"
    if [[ -f "$ldir/fullchain.pem" ]]; then
      local end left
      end=$(openssl x509 -noout -enddate -in "$ldir/fullchain.pem" 2>/dev/null | cut -d= -f2)
      left=$(( ($(date -d "$end" +%s 2>/dev/null || echo 0) - $(date +%s)) / 86400 ))
      echo "      Серт: есть (~$left дн, до $end)"
      # Проверка: SAN серта == SAN в файле?
      local cur_san want_san
      cur_san=$(openssl x509 -noout -ext subjectAltName -in "$ldir/fullchain.pem" 2>/dev/null \
                | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr -d ' ' | sort | tr '\n' ',')
      want_san=$(printf '%s\n' "${CERT_LINE_DOMAINS[@]}" | sort -u | tr '\n' ',')
      if [[ "${cur_san%,}" == "${want_san%,}" ]]; then
        echo "      SAN совпадает: ✓"
      else
        warn "      SAN РАСХОДИТСЯ:"
        echo "        серт:  ${cur_san%,}"
        echo "        файл:  ${want_san%,}"
      fi
    else
      warn "      Серт: НЕ выпущен"
    fi
    echo
  done
  pause
}

# Аудит сертификатов: какие линии в live/, где используются, какие сироты.
# Ничего не удаляет — только показывает.
cert_audit() {
  line; echo -e "${B}   АУДИТ СЕРТИФИКАТОВ${N}"; line
  [[ -d /etc/letsencrypt/live ]] || { warn "Нет /etc/letsencrypt/live"; pause; return 0; }

  # 1. Активные домены из 3 источников
  local active_domains=""
  # БД x-ui
  local _wd _sd
  _wd=$(xui_get webDomain 2>/dev/null || true); _sd=$(xui_get subDomain 2>/dev/null || true)
  [[ -n "$_wd" && "$_wd" != "null" ]] && active_domains+=" $_wd"
  [[ -n "$_sd" && "$_sd" != "null" && "$_sd" != "$_wd" ]] && active_domains+=" $_sd"

  # stack-domains.txt
  if [[ -s "$CERT_DOMAINS_FILE" ]]; then
    local d
    while IFS= read -r d; do
      d="$(printf '%s' "$d" | tr -d '[:space:]')"
      [[ -n "$d" ]] && active_domains+=" $d"
    done < "$CERT_DOMAINS_FILE"
  fi

  # SNI-карта: домены из блока map (только первое поле строк ВНУТРИ map)
  if [[ -f "$SNI_CONF" ]]; then
    local sd
    while IFS= read -r sd; do
      [[ -n "$sd" && "$sd" != "default" && "$sd" != "_" ]] && active_domains+=" $sd"
    done < <(awk '
      /^map / { inmap=1; next }
      inmap && /^}/ { inmap=0 }
      inmap && /^[[:space:]]/ && NF >= 2 {
        dom = $1
        sub(/;$/, "", dom)
        if (dom != "" && dom != "default") print dom
      }
    ' "$SNI_CONF" 2>/dev/null | sort -u)
  fi

  # server_name в stack.conf
  if [[ -f "$STACK_CONF" ]]; then
    local sn
    while IFS= read -r sn; do
      [[ -n "$sn" && "$sn" != "_" ]] && active_domains+=" $sn"
    done < <(grep -oE '^\s*server_name\s+[^;]+;' "$STACK_CONF" 2>/dev/null | sed 's/server_name//; s/;//; s/^\s*//; s/\s*$//' | tr ' ' '\n' | sort -u)
  fi

  # Уникализация
  active_domains=$(printf '%s\n' "$active_domains" | tr ' ' '\n' | sed '/^$/d' | sort -u | tr '\n' ' ')
  echo -e "${B}▸ Активные домены стека:${N}"
  echo "  $active_domains"
  echo

  # 2. Все линии в live/
  echo -e "${B}▸ Линии в /etc/letsencrypt/live/:${N}"
  local total=0 orphans=0
  local ld
  for ld in /etc/letsencrypt/live/*/; do
    [[ -d "$ld" ]] || continue
    local name
    name=$(basename "$ld")
    (( total++ ))
    local fc="$ld/fullchain.pem"
    [[ -f "$fc" ]] || { warn "  $name — НЕТ fullchain.pem (битая линия)"; continue; }

    # SAN
    local san=""
    san=$(openssl x509 -noout -ext subjectAltName -in "$fc" 2>/dev/null \
          | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr '\n' ',' | sed 's/,$//')

    # Срок
    local end left
    end=$(openssl x509 -noout -enddate -in "$fc" 2>/dev/null | cut -d= -f2)
    left=$(( ($(date -d "$end" +%s 2>/dev/null || echo 0) - $(date +%s)) / 86400 ))

    # Использование
    local used_in=""
    local in_db=0 in_nginx=0 in_sni=0 in_domains=0

    # в БД? Сертификаты sidecar-инбаундов лежат в JSON settings,
    # поэтому ищем не только в таблице settings панели.
    local refs refs_json
    refs=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
      "SELECT COUNT(*) FROM settings WHERE value LIKE '%/live/$name/%';" 2>/dev/null || echo 0)
    refs_json=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
      "SELECT COUNT(*) FROM inbounds WHERE settings LIKE '%/live/$name/%' OR stream_settings LIKE '%/live/$name/%';" 2>/dev/null || echo 0)
    if [[ "$refs" != "0" || "$refs_json" != "0" ]]; then
      in_db=1; used_in+=" БД"
    fi

    # в nginx?
    if [[ -f "$STACK_CONF" ]] && grep -q "/live/$name/" "$STACK_CONF" 2>/dev/null; then
      in_nginx=1; used_in+=" nginx"
    fi

    # в SNI-карте? (по имени как домен). Для wildcard-пути cert-name
    # может отличаться от SNI-домена, поэтому JSON/БД проверяются отдельно.
    if [[ -f "$SNI_CONF" ]] && grep -qE "^[[:space:]]+${name}[[:space:]]+" "$SNI_CONF" 2>/dev/null; then
      in_sni=1; used_in+=" SNI"
    fi
    if [[ "$in_db" == 1 && "$used_in" != *"SNI"* ]]; then
      : # уже отмечено через settings JSON
    fi

    # в stack-domains.txt?
    if [[ -s "$CERT_DOMAINS_FILE" ]] && grep -qxF "$name" "$CERT_DOMAINS_FILE" 2>/dev/null; then
      in_domains=1; used_in+=" domains.txt"
    fi

    # Сан содержит любой активный домен?
    local covers_active=0
    local ad
    for ad in $active_domains; do
      [[ -z "$ad" ]] && continue
      if grep -qE "(^|,)\s*$ad(\s*,|$)" <<<"$(tr ',' '\n' <<<"$san")" 2>/dev/null; then
        covers_active=1; break
      fi
      # wildcard-проверка
      if grep -qE "(^|,)\s*\*\.${ad#*.}(\s*,|$)" <<<"$(tr ',' '\n' <<<"$san")" 2>/dev/null; then
        covers_active=1; break
      fi
    done

    # Вердикт
    local verdict
    if [[ $((in_db + in_nginx + in_sni + in_domains)) -gt 0 ]]; then
      verdict="${G}✓ используется${N} (${used_in# })"
    elif [[ "$covers_active" == "1" ]]; then
      verdict="${Y}? не привязан, но SAN покрывает активный домен${N}"
    else
      verdict="${R}✗ СИРОТА (не используется нигде)${N}"
      (( orphans++ ))
    fi

    echo "  ─ $name"
    echo "      SAN:     $san"
    echo "      Срок:    $end (~$left дн)"
    echo -e "      Статус:  $verdict"
  done

  echo
  echo "  Всего линий: $total · Сирот: $orphans"
  if [[ $orphans -gt 0 ]]; then
    warn "Удалить сирот можно через п.10 → 12 (или вручную: certbot delete --cert-name <name>)"
  fi
  line
  pause
}

# Интерактивное удаление сертов. Показывает список, даёт выбрать, требует
# подтверждения для используемых. Защищает от случайного удаления.
cert_delete_menu() {
  line; echo -e "${B}   УДАЛЕНИЕ СЕРТА${N}"; line
  [[ -d /etc/letsencrypt/live ]] || { warn "Нет /etc/letsencrypt/live"; pause; return 0; }

  local -a lines=()
  local ld
  for ld in /etc/letsencrypt/live/*/; do
    [[ -d "$ld" ]] || continue
    lines+=("$(basename "$ld")")
  done

  [[ ${#lines[@]} -eq 0 ]] && { warn "Сертов нет"; pause; return 0; }

  echo "Доступные линии:"
  local i=1 name
  for name in "${lines[@]}"; do
    local fc="/etc/letsencrypt/live/$name/fullchain.pem"
    local san="" exp=""
    if [[ -f "$fc" ]]; then
      san=$(openssl x509 -noout -ext subjectAltName -in "$fc" 2>/dev/null | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr '\n' ',' | sed 's/,$//')
      exp=$(openssl x509 -noout -enddate -in "$fc" 2>/dev/null | cut -d= -f2)
    fi

    # Использование
    local used=""
    local refs
    refs=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
      "SELECT COUNT(*) FROM settings WHERE value LIKE '%/live/$name/%';" 2>/dev/null || echo 0)
    [[ "$refs" != "0" ]] && used+=" БД"
    [[ -f "$STACK_CONF" ]] && grep -q "/live/$name/" "$STACK_CONF" 2>/dev/null && used+=" nginx"

    local mark=""
    if [[ -n "$used" ]]; then mark="${R}[ИСПОЛЬЗУЕТСЯ:${used# }]${N}"; else mark="${G}[не используется]${N}"; fi

    printf "  %2d) %-30s %s\n" "$i" "$name" "$mark"
    printf "        SAN: %s\n" "${san:-—}"
    printf "        Срок: %s\n" "${exp:-—}"
    i=$((i+1))
  done
  echo
  local pick=""
  ask pick "Номер линии для удаления (0 — отмена)" "0" '^[0-9]+$'
  [[ "$pick" == "0" ]] && return 0
  (( pick < 1 || pick > ${#lines[@]} )) && { err "Нет такого"; pause; return 1; }
  local target="${lines[$((pick-1))]}"

  # Проверка использования → требует YES
  local in_use=""
  local refs
  refs=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
    "SELECT COUNT(*) FROM settings WHERE value LIKE '%/live/$target/%';" 2>/dev/null || echo 0)
  [[ "$refs" != "0" ]] && in_use+=" БД"
  [[ -f "$STACK_CONF" ]] && grep -q "/live/$target/" "$STACK_CONF" 2>/dev/null && in_use+=" nginx"

  echo
  if [[ -n "$in_use" ]]; then
    warn "⚠ Линия «$target» ИСПОЛЬЗУЕТСЯ: ${in_use# }"
    warn "  Удаление сломает TLS для этих сервисов!"
    local sure=""
    ask sure "Для подтверждения введи YES" "" '^YES$'
    [[ "$sure" == "YES" ]] || { log "Отменено"; pause; return 0; }
  else
    local sure=""
    askyn sure "Удалить «$target»?" "n"
    [[ "$sure" == true ]] || { log "Отменено"; pause; return 0; }
  fi

  log "Удаляю $target …"
  if certbot delete --cert-name "$target" --non-interactive 2>&1 | sed 's/^/    /'; then
    log "Линия «$target» удалена"
  else
    err "certbot delete вернул ошибку"
  fi
  pause
}

# статистика decoy-посещений за 24ч (парсинг decoy_ext через python3)
cert_wildcard_issue() {
  le_email_load || true
  if [[ -z "$EMAIL" ]]; then
    ask EMAIL "Email для Let's Encrypt" "" '^[^@]+@[^@]+\.[^@]+$'
    le_email_save "$EMAIL"
  fi
  local base="${1:-}"
  if [[ -z "$base" ]]; then
    ask base "Базовый домен wildcard (напр. example.com)" "${WILDCARD_DOMAIN:-}" '^[a-zA-Z0-9.-]+$'
  fi
  [[ -z "$base" ]] && return 1

  # --- проверка: wildcard уже установлен → переустанавливать не нужно ---
  local wdir="/etc/letsencrypt/live/$base"
  if [[ -f "$wdir/fullchain.pem" && -f "$wdir/privkey.pem" ]]; then
    local exp="" days_left=-1
    exp=$(openssl x509 -enddate -noout -in "$wdir/fullchain.pem" 2>/dev/null | cut -d= -f2 || true)
    [[ -n "$exp" ]] && days_left=$(( ( $(date -d "$exp" +%s 2>/dev/null || echo 0) - $(date +%s) ) / 86400 ))
    if [[ "$days_left" -gt 30 ]]; then
      echo "$base" > "$WILDCARD_STATE" 2>/dev/null || true
      WILDCARD_DOMAIN="$base"
      log "Wildcard *.$base уже выпущен (истекает через $days_left дн.) — переустановка не нужна"
      return 0
    fi
    warn "Wildcard *.$base истекает через $days_left дн. — обновляю"
  fi

  # плагин DNS-01 для Cloudflare
  if ! certbot plugins 2>/dev/null | grep -q dns-cloudflare; then
    log "Установка плагина python3-certbot-dns-cloudflare..."
    apt-get update -y >/dev/null 2>&1 || true
    apt-get install -y python3-certbot-dns-cloudflare >/dev/null 2>&1 \
      || { err "Не удалось установить python3-certbot-dns-cloudflare"; return 1; }
  fi

  # API Token (сохраняется один раз)
  local need_token=true
  if [[ -f "$CF_CREDS" ]] && grep -q 'dns_cloudflare_api_token' "$CF_CREDS" 2>/dev/null; then
    askyn reuse "Использовать сохранённый Cloudflare API Token ($CF_CREDS)?" "y"
    # shellcheck disable=SC2154 # задаётся askyn выше
    [[ "$reuse" == true ]] && need_token=false
  fi
  if [[ "$need_token" == true ]]; then
    echo "Создайте токен: Cloudflare → My Profile → API Tokens → 'Edit zone DNS'"
    echo "Права: Zone / DNS / Edit для зоны $base"
    local token=""
    ask token "Cloudflare API Token" "" '.+'
    mkdir -p "$(dirname "$CF_CREDS")" 2>/dev/null || true
    cat > "$CF_CREDS" <<EOF
# Cloudflare API Token (Zone:DNS:Edit) — для wildcard-сертификатов
dns_cloudflare_api_token = $token
EOF
    chmod 600 "$CF_CREDS" 2>/dev/null || true
  fi

  log "Выпуск wildcard: $base + *.$base (DNS-01 Cloudflare)..."
  local out=""
  out=$(certbot certonly \
    --dns-cloudflare \
    --dns-cloudflare-credentials "$CF_CREDS" \
    --dns-cloudflare-propagation-seconds 30 \
    --non-interactive --agree-tos --email "$EMAIL" \
    --cert-name "$base" \
    -d "$base" -d "*.$base" 2>&1 || true)

  local wdir="/etc/letsencrypt/live/$base"
  if [[ -f "$wdir/fullchain.pem" && -f "$wdir/privkey.pem" ]]; then
    # хук перезагрузки nginx после автопродления
    mkdir -p /etc/letsencrypt/renewal-hooks-deploy 2>/dev/null || true
    cat > /etc/letsencrypt/renewal-hooks-deploy/reload-nginx.sh <<'HOOK'
#!/bin/sh
systemctl reload nginx 2>/dev/null || true
HOOK
    chmod +x /etc/letsencrypt/renewal-hooks-deploy/reload-nginx.sh 2>/dev/null || true
    echo "$base" > "$WILDCARD_STATE" 2>/dev/null || true
    WILDCARD_DOMAIN="$base"
    log "Wildcard cert готов: $wdir"
    log "  покрывает: $base и *.$base — персональные сертификаты больше не нужны"
    return 0
  fi
  err "  certbot отказал:"
  echo "$out" | tail -12 | sed 's/^/    /'
  err "  ИТОГ: wildcard *.$base НЕ выпущен — дальнейшая настройка остановлена."
  cert_error_pause
  return 1
}

wildcard_toggle() {
  echo
  echo "▸ Wildcard Cloudflare: ${WILDCARD_DOMAIN:-выключен}"
  if [[ -n "$WILDCARD_DOMAIN" ]]; then
    echo "  1) отключить (вернуть приоритет персональным сертификатам)"
    echo "  2) сменить базовый домен / перевыпустить"
    echo "  0) Назад"
    local c=""
    ask c "Выбор" "0" '^[0-9]$'
    case "$c" in
      1) rm -f "$WILDCARD_STATE" 2>/dev/null || true; WILDCARD_DOMAIN=""; log "Wildcard отключён" ;;
      2) cert_wildcard_issue ;;
    esac
  else
    local on=false
    askyn on "Включить wildcard — один cert Cloudflare на все поддомены?" "y"
    [[ "$on" == true ]] && cert_wildcard_issue
  fi
}

# =====================================================================
# NGINX ХЕЛПЕРЫ
# =====================================================================
sni_conf_ensure() {
  local d
  d=$(dirname "$SNI_CONF")
  mkdir -p "$d" /etc/nginx/streams-enabled /etc/nginx/streams-available 2>/dev/null || true
  # SNI_CONF уже находится в streams-enabled. Нельзя создавать ссылку
  # /streams-enabled/sni-router.conf -> самому себе: это даёт ELOOP.
  if [[ -L "$SNI_CONF" ]]; then
    local _sni_target=""
    _sni_target=$(readlink -f "$SNI_CONF" 2>/dev/null || true)
    rm -f "$SNI_CONF" 2>/dev/null || true
    # Если старый self-link был единственным объектом, создаём обычный файл.
    [[ -n "$_sni_target" && -f "$_sni_target" && "$_sni_target" != "$SNI_CONF" ]] && cp -f "$_sni_target" "$SNI_CONF" 2>/dev/null || true
  fi
  if [[ ! -s "$SNI_CONF" ]]; then
    cat > "$SNI_CONF" <<'EOF'
map $ssl_preread_server_name $backend {
    default panel_backend;
}
upstream panel_backend { server 127.0.0.1:4443; }
server {
    listen 443;
    proxy_pass $backend;
    ssl_preread on;
    proxy_connect_timeout 5s;
    proxy_timeout 10m;
}
EOF
  fi
  # IPv6: если у сервера есть глобальный IPv6 — слушаем :443 и на [::]
  ipv6_global_present && ipv6_fix_sni_file "$SNI_CONF" >/dev/null 2>&1 || true
}
sni_upstream_add() {
  local name="$1" port="$2"
  sni_conf_ensure
  grep -q "upstream $name " "$SNI_CONF" 2>/dev/null && return 0
  if grep -q "^upstream panel_backend" "$SNI_CONF" 2>/dev/null; then
    sed -i "/^upstream panel_backend/i upstream $name { server 127.0.0.1:$port; }" "$SNI_CONF"
  else
    # нет якоря panel_backend — вставляем в начало файла
    sed -i "1i upstream $name { server 127.0.0.1:$port; }" "$SNI_CONF"
  fi
}
sni_upstream_remove() { sed -i "/^upstream $1 /d" "$SNI_CONF" 2>/dev/null || true; }

sni_conf_repair_map() {
  # Удаляет из map повреждённые строки с лишними параметрами. Такие строки
  # возникают после старых/прерванных запусков CDN и делают nginx -t фатальным.
  [[ -f "$SNI_CONF" && ! -L "$SNI_CONF" ]] || return 0
  awk '
    /^[[:space:]]*map[[:space:]]/ { inmap=1; print; next }
    inmap && /^[[:space:]]*}/ { inmap=0; print; next }
    inmap {
      line=$0; sub(/^[[:space:]]+/,"",line); sub(/[[:space:]]+$/, "", line)
      if (line == "" || line ~ /^#/) next
      n=split(line,a,/[[:space:]]+/)
      if (n == 2) {
        sub(/;$/, "", a[2])
        print "    " a[1] "    " a[2] ";"
      }
      next
    }
    { print }
  ' "$SNI_CONF" > "$SNI_CONF.tmp" && mv "$SNI_CONF.tmp" "$SNI_CONF"
}
sni_map_add() {
  local domain="$1" backend="$2"
  [[ "$domain" =~ ^[A-Za-z0-9._-]+$ && "$backend" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
  sni_conf_ensure
  sni_conf_repair_map
  # В map nginx каждый домен должен встречаться ровно один раз. Если старый
  # запуск оставил дубликаты, удаляем их перед добавлением нового маршрута.
  awk -v dom="$domain" -v be="$backend" '
    BEGIN { inmap=0; kept=0 }
    /^[[:space:]]*map[[:space:]]/ { inmap=1; print; next }
    inmap && /^[[:space:]]*}/ { inmap=0; print; next }
    inmap && $1 == dom {
      if (!kept) { print "    " dom "    " be ";"; kept=1 }
      next
    }
    { print }
  ' "$SNI_CONF" > "$SNI_CONF.tmp" && mv "$SNI_CONF.tmp" "$SNI_CONF"
  if awk -v dom="$domain" '$1 == dom { found=1 } END { exit(found ? 0 : 1) }' "$SNI_CONF" 2>/dev/null; then
    awk -v dom="$domain" -v be="$backend" 'BEGIN{OFS=" "} $1 == dom {$0="    " dom "    " be ";"} {print}' "$SNI_CONF" > "$SNI_CONF.tmp" && mv "$SNI_CONF.tmp" "$SNI_CONF"
    return 0
  fi
  awk -v dom="$domain" -v be="$backend" '
    /^[[:space:]]*map[[:space:]]/ { inmap=1 }
    inmap && /^[[:space:]]*}/ && !done { print "    " dom "    " be ";"; done=1 }
    { print }
  ' "$SNI_CONF" > "$SNI_CONF.tmp" && mv "$SNI_CONF.tmp" "$SNI_CONF"
  sni_conf_repair_map
}
sni_map_remove() { sed -i "/^[[:space:]]*${1}[[:space:]]\+/d" "$SNI_CONF" 2>/dev/null || true; }
# Удаление по backend надёжнее доменного имени: чистит SNI даже если строка
# была отформатирована нестандартно или домен не прочитался из карты.
sni_map_remove_backend() { sed -i "/^[[:space:]]*[A-Za-z0-9.-][A-Za-z0-9.-]*[[:space:]]\+${1};[[:space:]]*$/d" "$SNI_CONF" 2>/dev/null || true; }

nginx_reload() {
  if ! command -v nginx >/dev/null 2>&1; then
    warn "nginx не установлен — проверка/перезагрузка пропущена"
    return 0
  fi
  # СТРИМ-конфиг (443/SNI) обязан быть подключён ДО старта/перезагрузки nginx:
  # если nginx поднимется раньше, чем в nginx.conf появится
  # `include /etc/nginx/streams-enabled/*.conf`, порт 443 не откроется вообще
  # (в логе будет «Nginx запущен», а панель и все домены снаружи недоступны).
  # Сначала — модуль stream: в сборках Ubuntu он динамический, и без
  # load_module директива stream делает конфиг невалидным целиком.
  nginx_stream_module_enable >/dev/null 2>&1 || true
  ensure_stream_include >/dev/null 2>&1 || true
  # Перед каждой проверкой nginx повторно нормализуем map: это также чинит
  # старые повреждённые записи, созданные до обновления скрипта.
  sni_conf_repair_map >/dev/null 2>&1 || true
  if ! nginx -t 2>/dev/null; then
    err "Nginx test failed"; nginx -t 2>&1 | tail -5 | sed 's/^/  /'
    return 1
  fi
  if systemctl is-active --quiet nginx 2>/dev/null; then
    systemctl reload nginx 2>/dev/null && { log "Nginx перезагружен"; return 0; }
  fi
  systemctl start nginx 2>/dev/null && { log "Nginx запущен"; return 0; }
  return 1
}

# ── Модуль stream (SNI-роутер на 443) ──────────────────────────────────
# В сборках Ubuntu/Debian stream собран как ДИНАМИЧЕСКИЙ модуль
# (--with-stream=dynamic) и доступен только после load_module. Откат/демонтаж
# часто уносит /etc/nginx/modules-enabled — тогда блок stream{} в nginx.conf
# делает конфиг невалидным («unknown directive "stream"»), nginx не стартует
# вообще, а панель и все домены становятся недоступны.
NGX_STREAM_SO="/usr/lib/nginx/modules/ngx_stream_module.so"

# Сборка nginx вообще умеет stream?
nginx_stream_resolvable() {
  nginx -V 2>&1 | tr ' ' '\n' | grep -q '^--with-stream'
}

# Директива stream реально доступна этому бинарю.
#   • статическая сборка (--with-stream без =dynamic) — модуль внутри бинаря;
#   • динамическая (--with-stream=dynamic) — нужен load_module, то есть файл
#     в /etc/nginx/modules-enabled, ссылающийся на ngx_stream_module.so.
# ВАЖНО: пакетный 50-mod-stream.conf — СИМЛИНК, а `grep -r` по симлинкам не
# ходит (нужен -R) — из-за этого детектор ошибочно считал модуль отсутствующим.
nginx_stream_loaded() {
  nginx_stream_resolvable || return 1
  nginx -V 2>&1 | grep -q -- '--with-stream=' || return 0
  [[ -f "$NGX_STREAM_SO" ]] || return 1
  local f
  for f in /etc/nginx/modules-enabled/*; do
    [[ -f "$f" ]] || continue          # -f верен и для рабочего симлинка
    grep -qs 'load_module.*stream' "$f" 2>/dev/null && return 0
  done
  return 1
}

# Подключить модуль stream. 0 — доступен, 1 — подключить не удалось.
nginx_stream_module_enable() {
  nginx_stream_loaded && return 0
  nginx_stream_resolvable || return 1
  if [[ ! -f "$NGX_STREAM_SO" ]]; then
    # после отката пакет числится установленным, а файлы могут быть снесены:
    # сначала обновляем списки, потом переустанавливаем пакет целиком
    DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall libnginx-mod-stream >/dev/null 2>&1 || true
  fi
  [[ -f "$NGX_STREAM_SO" ]] || return 1
  mkdir -p /etc/nginx/modules-enabled 2>/dev/null || true
  local _mf="/etc/nginx/modules-enabled/50-mod-stream.conf"
  # Рабочий файл пакета (симлинк) не трогаем; битый/пустой/чужой — заменяем
  # обычным файлом с абсолютным путём к модулю.
  if [[ -f "$_mf" ]] && grep -qs 'load_module.*stream' "$_mf" 2>/dev/null; then
    :
  else
    rm -f "$_mf" 2>/dev/null || true
    printf 'load_module %s;\n' "$NGX_STREAM_SO" > "$_mf" 2>/dev/null || true
  fi
  # nginx.conf обязан подключать modules-enabled — после правок/отката строка
  # могла исчезнуть, и тогда load_module не сработает
  if ! grep -q 'modules-enabled' /etc/nginx/nginx.conf 2>/dev/null; then
    sed -i '1i include /etc/nginx/modules-enabled/*.conf;' /etc/nginx/nginx.conf 2>/dev/null || true
  fi
  nginx_stream_loaded
}

ensure_stream_include() {
  grep -q "streams-enabled" /etc/nginx/nginx.conf 2>/dev/null && return 0
  # Сначала модуль: без него stream{} — фатальная ошибка конфига, nginx не
  # поднимется вообще. Если модуль недоступен — блок НЕ пишем (443/SNI не
  # поднять, но остальной стек остаётся рабочим).
  if ! nginx_stream_module_enable; then
    warn "nginx без модуля stream (libnginx-mod-stream): SNI-роутер (443) не подключить, stream-блок в nginx.conf не добавляю — иначе nginx не стартует"
    return 1
  fi
  local _bak=""
  if [[ -f /etc/nginx/nginx.conf ]]; then
    _bak=$(mktemp /tmp/nginx.conf.bak.XXXXXX 2>/dev/null || true)
    [[ -n "$_bak" ]] && { cp -f /etc/nginx/nginx.conf "$_bak" 2>/dev/null || true; }
  fi
  if ! grep -qE '^\s*stream\s*\{' /etc/nginx/nginx.conf 2>/dev/null; then
    sed -i '/^\s*http\s*{/i stream {\n    include /etc/nginx/streams-enabled/*.conf;\n}\n' /etc/nginx/nginx.conf
  else
    sed -i '/^\s*stream\s*{/a \    include /etc/nginx/streams-enabled/*.conf;' /etc/nginx/nginx.conf
  fi
  # Контроль: битый конфиг откатываем, чтобы nginx остался рабочим
  if ! nginx -t >/dev/null 2>&1; then
    if [[ -n "$_bak" && -f "$_bak" ]]; then
      cp -f "$_bak" /etc/nginx/nginx.conf 2>/dev/null || true
      warn "правка nginx.conf (stream-блок) не прошла nginx -t — конфиг возвращён как был"
    fi
    rm -f "$_bak" 2>/dev/null || true
    return 1
  fi
  rm -f "$_bak" 2>/dev/null || true
  return 0
}

# Фактическая проверка 443/SNI: без него панель и все домены недоступны снаружи,
# поэтому «п.1 завершён» при мёртвом 443 — ложь. Печатает причину и лечение.
nginx_443_check() {   # [quiet]
  local q="${1:-0}" _i=0
  # после reload воркер биндит 443 не мгновенно — даём несколько секунд
  while (( _i < 5 )); do
    if ss -tlnH 'sport = :443' 2>/dev/null | grep -q .; then
      (( q )) || log "443/SNI слушается — панель и домены доступны снаружи"
      return 0
    fi
    sleep 1; _i=$((_i+1))
  done
  err "443/SNI НЕ слушается — панель и все домены недоступны снаружи!"
  if ! nginx_stream_resolvable; then
    err "  причина: nginx собран без модуля stream — установи пакет nginx с модулем stream"
  elif ! nginx_stream_loaded; then
    err "  причина: модуль stream не подключён. Лечение: apt-get update && apt-get install -y --reinstall libnginx-mod-stream, затем повтори п.1"
  elif ! grep -q 'streams-enabled' /etc/nginx/nginx.conf 2>/dev/null; then
    err "  причина: в nginx.conf нет включения SNI-карты (streams-enabled) — повтори п.1"
  elif ! nginx -t >/dev/null 2>&1; then
    err "  причина: конфиг nginx не проходит проверку — смотри вывод nginx -t выше"
  else
    err "  причина: nginx не запущен или не перечитал конфиг — проверь systemctl status nginx"
  fi
  return 1
}

# =====================================================================
# ФАЕРВОЛ
# =====================================================================
save_firewall_state() {
  mkdir -p "$FW_STATE_DIR" 2>/dev/null || true
  if [[ -f "$FW_STATE_DIR/saved" ]]; then
    local _sdt
    _sdt=$(date -r "$FW_STATE_DIR/saved" '+%d.%m.%Y %H:%M' 2>/dev/null || true)
    warn "Снимок уже есть (${_sdt:-дата неизвестна}) — хранит исходное состояние «до стека» и не перезаписывается"
    return 0
  fi
  {
    if command -v ufw >/dev/null 2>&1; then
      echo 'UFW_WAS_INSTALLED=1'
      ufw status 2>/dev/null | grep -q '^Status: active' && echo 'UFW_WAS_ACTIVE=1' || echo 'UFW_WAS_ACTIVE=0'
    else
      echo 'UFW_WAS_INSTALLED=0'; echo 'UFW_WAS_ACTIVE=0'
    fi
  } > "$FW_STATE_DIR/state"
  tar -cpf "$FW_STATE_DIR/ufw-config.tar" /etc/ufw /etc/default/ufw 2>/dev/null || true
  iptables-save  > "$FW_STATE_DIR/iptables.v4" 2>/dev/null || true
  ip6tables-save > "$FW_STATE_DIR/iptables.v6" 2>/dev/null || true
  touch "$FW_STATE_DIR/saved"
  log "Снимок: $FW_STATE_DIR"
}

restore_firewall_state() {
  line; echo -e "${B}   ВОССТАНОВЛЕНИЕ ФАЕРВОЛА${N}"; line
  [[ ! -f "$FW_STATE_DIR/saved" ]] && { warn "Снимок не найден"; pause; return 1; }
  askyn confirm "Восстановить?" "n"
  [[ "$confirm" == true ]] || return 0
  audit "firewall: восстановление состояния из снимка"
  # shellcheck disable=SC1090
  . "$FW_STATE_DIR/state" 2>/dev/null || true
  [[ -f "$FW_STATE_DIR/iptables.v4" ]] && iptables-restore  < "$FW_STATE_DIR/iptables.v4"  2>/dev/null || true
  [[ -f "$FW_STATE_DIR/iptables.v6" ]] && ip6tables-restore < "$FW_STATE_DIR/iptables.v6"  2>/dev/null || true
  if [[ "${UFW_WAS_INSTALLED:-0}" == "1" && -f "$FW_STATE_DIR/ufw-config.tar" ]]; then
    tar -xpf "$FW_STATE_DIR/ufw-config.tar" -C / 2>/dev/null || true
    if [[ "${UFW_WAS_ACTIVE:-0}" == "1" ]]; then
      ufw --force enable >/dev/null 2>&1 || true
    else
      ufw --force disable >/dev/null 2>&1 || true
    fi
  fi
  rm -f "$FW_STATE_DIR/saved"
  log "Восстановлено"; pause
}

# =====================================================================
# DECOY ВЫБОР
# =====================================================================
# ЕДИНЫЙ выбранный шаблон decoy — SELECTED_DECOY_TPL.
# Выбор делается один раз в анкете п.1 (заглушка панели) и/или в вопросах
# CDN/Reality, а применяется ко ВСЕМ доменам стека. Раньше домены, для которых
# шаблон не спрашивали (инбаунды, уже привязанные к SNI), молча получали
# стандартную страницу nginx «Welcome to nginx!» — выбор пользователя
# игнорировался.
# Значение переживает перезапуск скрипта (файл состояния), но применяется
# ТОЛЬКО там, где раньше стоял жёсткий "default": явный выбор в меню главнее.
# Пусто/невалидно → "default" (прежнее поведение, полная совместимость).
DECOY_TPL_STATE="/root/stack-backups/selected-decoy-tpl"
SELECTED_DECOY_TPL="${SELECTED_DECOY_TPL:-}"

# Шаблон реально применим? (файл шаблона существует / папка своего сайта есть)
decoy_tpl_valid() {   # <шаблон>
  local t="${1:-}"
  [[ -z "$t" ]] && return 1
  if [[ "$t" == custom:* ]]; then
    [[ -d "${t#custom:}" ]] && return 0
    return 1
  fi
  [[ "$t" == "redirect" || "$t" == "locked" ]] && return 0
  [[ -f "$DECOY_TPL_DIR/$t.html" || -f "$DECOY_LOGIN_DIR/$t.html" ]] && return 0
  return 1
}

# Запомнить выбор пользователя как общий шаблон для всех доменов.
# Значения-заглушки (stub/adguard/default) общий шаблон не меняют.
decoy_selected_set() {   # <шаблон|значение PDECOY>
  local t="${1:-}"
  case "$t" in
    ""|stub|adguard|adguard-sni|default) return 0 ;;
    tpl:*) t="${t#tpl:}" ;;
  esac
  [[ "$t" == "default" ]] && return 0
  SELECTED_DECOY_TPL="$t"
  mkdir -p "$(dirname "$DECOY_TPL_STATE")" 2>/dev/null || true
  printf '%s\n' "$t" > "$DECOY_TPL_STATE" 2>/dev/null || true
  return 0
}

# Шаблон по умолчанию для домена: выбранный пользователем, иначе "default".
decoy_default_tpl() {
  if [[ -z "${SELECTED_DECOY_TPL:-}" && -s "$DECOY_TPL_STATE" ]]; then
    SELECTED_DECOY_TPL=$(head -n 1 "$DECOY_TPL_STATE" 2>/dev/null | tr -d '[:space:]') || true
  fi
  if decoy_tpl_valid "${SELECTED_DECOY_TPL:-}"; then
    printf '%s' "$SELECTED_DECOY_TPL"
  else
    printf 'default'
  fi
}

# ── Шаблоны decoy ПО ДОМЕНАМ ────────────────────────────────────────────
# Каждому домену можно задать СВОЙ шаблон (каталожный или свой сайт
# custom:/путь) независимо от остальных: домены могут быть настроены одинаково,
# по-разному или на свои сайты. Хранится в файле «домен<TAB>шаблон».
# Приоритет: свой шаблон домена → tpl CDN-профиля (для origin) → общий
# (SELECTED_DECOY_TPL) → "default".
DECOY_TPL_MAP="/root/stack-backups/decoy-templates.tsv"

decoy_tpl_store_get() {   # <domain> → шаблон (пусто, если домену не задан)
  local d="${1:-}"
  [[ -n "$d" && -s "$DECOY_TPL_MAP" ]] || return 1
  awk -F'\t' -v d="$d" '$1==d {print $2; exit}' "$DECOY_TPL_MAP" 2>/dev/null
}

decoy_tpl_store_set() {   # <domain> <шаблон>
  local d="${1:-}" t="${2:-}"
  [[ -n "$d" && -n "$t" ]] || return 1
  mkdir -p "$(dirname "$DECOY_TPL_MAP")" 2>/dev/null || true
  local tmp; tmp=$(mktemp 2>/dev/null) || return 1
  [[ -s "$DECOY_TPL_MAP" ]] && awk -F'\t' -v d="$d" '$1!=d' "$DECOY_TPL_MAP" > "$tmp" 2>/dev/null || true
  printf '%s\t%s\n' "$d" "$t" >> "$tmp"
  mv -f "$tmp" "$DECOY_TPL_MAP" 2>/dev/null || { rm -f "$tmp"; return 1; }
  chmod 600 "$DECOY_TPL_MAP" 2>/dev/null || true
  return 0
}

# Шаблон из действующего decoy-блока домена (маркер: tpl=… root=…)
decoy_tpl_from_block() {   # <domain> → шаблон (custom:/путь для своего сайта)
  local dom="${1:-}" line="" t="" r=""
  [[ -n "$dom" && -f "$STACK_CONF" ]] || return 1
  line=$(grep -m1 -E "# >>> decoy .*domain=${dom//./\\.}([[:space:]]|\$)" "$STACK_CONF" 2>/dev/null || true)
  [[ -n "$line" ]] || return 1
  t=$(grep -oE 'tpl=[^ ]+' <<<"$line" | head -1 | cut -d= -f2-)
  [[ -n "$t" ]] || return 1
  if [[ "$t" == "custom" ]]; then
    r=$(grep -oE 'root=[^ ]+' <<<"$line" | head -1 | cut -d= -f2-)
    [[ -n "$r" ]] && t="custom:$r"
  fi
  printf '%s' "$t"
}

# tpl CDN-ORIGIN из CDN-профиля (поле 6): для origin он главнее общего
cdn_profile_origin_tpl() {   # <domain>
  local d="${1:-}" row f3 f6
  [[ -n "$d" && -s "$CDN_PROFILES" ]] || return 1
  while IFS= read -r row; do
    [[ -n "$row" ]] || continue
    f3=$(printf '%s' "$row" | cut -d'|' -f3)
    [[ "$f3" == "$d" ]] || continue
    f6=$(printf '%s' "$row" | cut -d'|' -f6)
    [[ -n "$f6" ]] && { printf '%s' "$f6"; return 0; }
  done < "$CDN_PROFILES"
  return 1
}

# Итоговый шаблон для домена (используется всеми местами создания decoy).
# Приоритет: сохранённый выбор домена → tpl CDN-профиля (для origin) → шаблон
# действующего decoy-блока (чтобы самолечение не затирало уже настроенный домен
# общим шаблоном) → общий → default.
decoy_tpl_for() {   # <domain>
  local d="${1:-}" t=""
  t=$(decoy_tpl_store_get "$d" 2>/dev/null || true)
  [[ -n "$t" ]] && decoy_tpl_valid "$t" && { printf '%s' "$t"; return 0; }
  t=$(cdn_profile_origin_tpl "$d" 2>/dev/null || true)
  [[ -n "$t" ]] && decoy_tpl_valid "$t" && { printf '%s' "$t"; return 0; }
  t=$(decoy_tpl_from_block "$d" 2>/dev/null || true)
  [[ -n "$t" ]] && decoy_tpl_valid "$t" && { printf '%s' "$t"; return 0; }
  decoy_default_tpl
}

# Что реально стоит на домене сейчас (подсказка по умолчанию в вопросах)
decoy_tpl_current() {   # <domain>
  local d="${1:-}" t=""
  t=$(decoy_tpl_store_get "$d" 2>/dev/null || true)
  [[ -n "$t" ]] && decoy_tpl_valid "$t" && { printf '%s' "$t"; return 0; }
  t=$(decoy_tpl_from_block "$d" 2>/dev/null || true)
  [[ -n "$t" ]] && decoy_tpl_valid "$t" && { printf '%s' "$t"; return 0; }
  decoy_tpl_for "$d"
}

decoy_template_choose_impl() {
  local __result="$1" prompt="${2:-Выберите decoy-шаблон}" default="${3:-default}"
  echo >&2; echo -e "${B}Доступные decoy-шаблоны — страница-ЗАГЛУШКА:${N}" >&2
  echo -e "   (её увидит посторонний, открыв домен в браузере; на работу протокола не влияет)" >&2
  local i=1
  local -a NAMES=()
  local __t
  for __t in "${DECOY_TEMPLATES[@]}"; do
    local __n="${__t%%|*}" __dsc="${__t##*|}"
    printf "  %2d) %-15s %s\n" "$i" "$__n" "$__dsc" >&2
    NAMES+=("$__n"); i=$((i+1))
  done
  local __custom_num=$i
  printf "  %2d) %-15s %s\n" "$__custom_num" "custom" "▶ Свой сайт — папка со статикой (index.html и т.д.)" >&2
  echo >&2
  local __c=""
  while :; do
    if ! ask __c "$prompt" "$default" '^[0-9]+$|^[a-z:_/.-]+$'; then
      # EOF (анс-файл кончился): возвращаем дефолт, но если это не валидное
      # имя шаблона и не custom:* — глобальный дефолтный шаблон, иначе ниже
      # по потоку decoy применит несуществующий шаблон.
      local __eof_default="$default"
      if [[ "$__eof_default" != custom:* ]] && ! decoy_tpl_valid "$__eof_default"; then
        __eof_default="$(decoy_default_tpl)"
        warn "Дефолт «$default» не валиден — использую шаблон «$__eof_default»" >&2
      fi
      printf -v "$__result" '%s' "$__eof_default"
      return 0
    fi
    if [[ "$__c" =~ ^[0-9]+$ ]] && (( __c < 1 || __c > __custom_num )); then
      err "Выбор вне списка. Укажите номер от 1 до $__custom_num."
      continue
    fi
    # Имя шаблона (decoy_tpl_current/дефолт при EOF — всегда ИМЯ, не номер):
    # валидное имя из списка принимаем сразу, иначе ask() на EOF вернёт дефолт-
    # имя, проверка ниже его отвергнет и цикл «EOF → имя → вне списка» станет
    # бесконечным. Заодно чинится Enter на имени-по-умолчанию в интерактиве.
    local __found=""
    local __k
    for __k in "${!NAMES[@]}"; do
      [[ "${NAMES[$__k]}" == "$__c" ]] && { __found=1; break; }
    done
    if [[ -n "$__found" ]]; then
      log "Выбран decoy-шаблон: $__c" >&2
      printf -v "$__result" '%s' "$__c"
      return 0
    fi
    if [[ "$__c" =~ ^[a-z:_/.-]+$ ]] && [[ "$__c" != custom && "$__c" != custom:* ]]; then
      err "Выбор вне списка. Укажите номер шаблона, его имя или custom."
      continue
    fi
    break
  done
  if [[ "$__c" == "custom" || "$__c" == "$__custom_num" || "$__c" == custom:* ]]; then
    local __path=""
    [[ "$__c" == custom:* ]] && __path="${__c#custom:}"
    if [[ -z "$__path" ]]; then
      # Не-TTY: папку выбрать нечем — EOF вернёт дефолт «/var/www/mysite»,
      # которого нет → «Папка не существует → continue» навсегда.
      # Возвращаем безопасный шаблон по умолчанию.
      if [[ ! -t 0 ]]; then
        warn "Не-TTY: custom-путь недоступен — использую шаблон по умолчанию" >&2
        printf -v "$__result" '%s' "$(decoy_default_tpl)"
        return 0
      fi
      local __path_tries=0
      while :; do
        # 3 неудачи подряд (Ctrl+D возвращает тот же дефолт-путь) — не петлим.
        __path_tries=$((__path_tries+1))
        [[ "$__path_tries" -ge 3 ]] && {
          warn "Путь не выбран — использую шаблон по умолчанию" >&2
          printf -v "$__result" '%s' "$(decoy_default_tpl)"
          return 0
        }
        __path=""
        ask __path "Путь к папке сайта (index.html обязателен)" "/var/www/mysite" '^/.+'
        [[ -d "$__path" ]] || { err "Папка $__path не существует"; continue; }
        if [[ ! -f "$__path/index.html" ]]; then
          warn "В $__path нет index.html — nginx отдаст 404"
          local __go=""
          askyn __go "Продолжить всё равно?" "n"
          [[ "$__go" == true ]] || continue
        fi
        break
      done
    fi
    if command -v sudo >/dev/null 2>&1 && ! sudo -u www-data test -r "$__path/index.html" 2>/dev/null; then
      warn "www-data не может читать $__path/index.html — nginx отдаст 403"
      local __fix=""
      askyn __fix "Исправить права (chmod -R o+rX)?" "y"
      if [[ "$__fix" == true ]]; then
        chmod -R o+rX "$__path" 2>/dev/null || true
        log "Права исправлены: $__path"
      fi
    fi
    printf -v "$__result" '%s' "custom:$__path"
    return 0
  fi
  if [[ "$__c" =~ ^[0-9]+$ ]]; then
    if (( __c >= 1 && __c <= ${#NAMES[@]} )); then
      log "Выбран decoy-шаблон: ${NAMES[$((__c-1))]}" >&2
      printf -v "$__result" '%s' "${NAMES[$((__c-1))]}"
    else
      log "Выбор decoy вне списка — используется: $default" >&2
      printf -v "$__result" '%s' "$default"
    fi
  else
    log "Выбран decoy-шаблон: $__c" >&2
    printf -v "$__result" '%s' "$__c"
  fi
}

# Обёртка: любой явный выбор шаблона запоминаем как общий (SELECTED_DECOY_TPL),
# чтобы он применялся и к доменам, для которых вопрос больше не задаётся.
decoy_template_choose() {
  local __var="$1"
  decoy_template_choose_impl "$@"
  decoy_selected_set "${!__var:-}"
}

# =====================================================================
# ЕДИНЫЙ HTTP-КОНФИГ (sites-available/stack.conf)
#   ACME :80 + панель :4443 + все decoy-блоки — в одном файле.
#   Stream-часть (SNI-роутер) обязана жить в streams-enabled/sni-router.conf:
#   в sites-available можно класть только http-контекст.
# =====================================================================
stack_ensure() {
  mkdir -p "$NGINX_SITES_AVAIL" "$NGINX_SITES_DIR" 2>/dev/null || true
  [[ -f "$STACK_CONF" ]] || printf '# stack-manager: единый конфиг (ACME :80, панель :4443, decoy)\n' > "$STACK_CONF"
  # формат лога декоёв: с доменом (host=) — нужен для статистики и бана смотревших
  if ! grep -q "log_format decoy_ext" "$STACK_CONF" 2>/dev/null; then
    sed -i "1i log_format decoy_ext '\$remote_addr [\$time_local] \"\$request\" \$status \"\$http_user_agent\" host=\$host';" "$STACK_CONF"
  fi
  [[ -e "$STACK_LINK" || -L "$STACK_LINK" ]] || ln -sf "$STACK_CONF" "$STACK_LINK"
  return 0
}

# удалить decoy-блок по домену (маркеры # >>> decoy ... domain=X)
stack_del_decoy() {
  local dom="$1" type="${2:-decoy}"   # type: decoy | fallback-plain | all
  [[ -f "$STACK_CONF" ]] || return 0
  local tmp
  tmp=$(mktemp)
  awk -v dom="$dom" -v mode="$type" '
    BEGIN {
      want1 = (mode == "decoy" || mode == "all")
      want2 = (mode == "fallback-plain" || mode == "all")
    }
    !skip && want1 && index($0, "# >>> decoy ") == 1 {
      tail = $0
      sub(/^.* domain=/, "", tail)
      if (tail == dom) { skip = 1; kind = 1; next }
    }
    !skip && want2 && index($0, "# >>> fallback-plain ") == 1 {
      tail = $0
      sub(/^.* domain=/, "", tail)
      if (tail == dom) { skip = 1; kind = 2; next }
    }
    skip && kind == 1 && index($0, "# <<< decoy ") == 1 { skip = 0; next }
    skip && kind == 2 && index($0, "# <<< fallback-plain ") == 1 { skip = 0; next }
    !skip { print }
  ' "$STACK_CONF" > "$tmp" 2>/dev/null && mv "$tmp" "$STACK_CONF"
}

# удалить ВСЕ decoy-блоки
stack_del_all_decoy() {
  [[ -f "$STACK_CONF" ]] || return 0
  local tmp
  tmp=$(mktemp)
  awk '
    index($0, "# >>> decoy ") == 1 || index($0, "# >>> fallback-plain ") == 1 { skip = 1; next }
    skip && (index($0, "# <<< decoy ") == 1 || index($0, "# <<< fallback-plain ") == 1) { skip = 0; next }
    !skip { print }
  ' "$STACK_CONF" > "$tmp" 2>/dev/null && mv "$tmp" "$STACK_CONF"
}

# метаданные decoy по домену:  port root cert key
stack_decoy_meta() {
  local dom="$1" line=""
  [[ -f "$STACK_CONF" ]] || return 1
  local esc="${dom//./\\.}"
  line=$(grep -m1 -E "# >>> decoy .*domain=${esc}([[:space:]]|\$)" "$STACK_CONF" 2>/dev/null || true)
  [[ -z "$line" ]] && return 1
  local port root cert key
  port=$(grep -oE 'port=[0-9]+'   <<<"$line" | head -1 | cut -d= -f2)
  root=$(grep -oE 'root=[^ ]+'    <<<"$line" | head -1 | cut -d= -f2-)
  cert=$(grep -oE 'cert=[^ ]+'    <<<"$line" | head -1 | cut -d= -f2-)
  key=$(grep -oE 'key=[^ ]+'      <<<"$line" | head -1 | cut -d= -f2-)
  echo "$port $root $cert $key"
}

mk_decoy() {
  # $1..$6 как раньше; $7 (необязательно) — opts: "ua404=1 redir=https://..."
  local port="$1" dom="$2" cert="$3" key="$4" root="$5"
  local tpl="${6:-default}" opts="${7:-}"
  local opt_ua404=1 opt_redir="" opt_status404=0
  local _o _k _v
  for _o in $opts; do
    _k="${_o%%=*}"; _v="${_o#*=}"
    case "$_k" in
      ua404) opt_ua404="$_v" ;;
      redir) opt_redir="$_v" ;;
      status404) opt_status404="$_v" ;;
    esac
  done
  # custom:<path> — nginx будет служить прямо из указанной папки
  if [[ "$tpl" == custom:* ]]; then
    root="${tpl#custom:}"
    tpl="custom"
  fi
  mkdir -p "$root" 2>/dev/null || true

  # security-заголовки decoy: сниппет должен существовать до nginx -t
  mkdir -p /etc/nginx/snippets 2>/dev/null || true
  [[ -f /etc/nginx/snippets/decoy-headers.conf ]] || cat > /etc/nginx/snippets/decoy-headers.conf <<'EOF'
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "no-referrer-when-downgrade" always;
EOF

  # index.html: login-реплики из DECOY_LOGIN_DIR, статика из DECOY_TPL_DIR
  if [[ "$tpl" != "custom" ]]; then
    local tpl_src="$DECOY_TPL_DIR/$tpl.html"
    is_login_template "$tpl" && tpl_src="$DECOY_LOGIN_DIR/$tpl.html"
    if [[ -f "$tpl_src" ]]; then
      # Всегда заменяем старую страницу: иначе при смене шаблона
      # старый index.html может остаться незатронутым.
      rm -f "$root/index.html" 2>/dev/null || true
      if ! cp -f "$tpl_src" "$root/index.html" 2>/dev/null; then
        warn "Не удалось применить decoy-шаблон $tpl к $root"
        return 1
      fi
    elif [[ "$tpl" != redirect && "$tpl" != locked ]]; then
      cp -f "$DECOY_TPL_DIR/default.html" "$root/index.html" 2>/dev/null || true
    fi
    chown www-data:www-data "$root/index.html" 2>/dev/null || true
  fi

  # Шаблон отдаётся с HTTP 404 через внутренний переход: прямой
  # server-level return 404 зацикливает error_page и показывает nginx 404.
  local extra=""
  [[ "$opt_status404" == "1" ]] && extra='    error_page 418 =404 @stack_decoy_404;
    return 418;
    location @stack_decoy_404 { try_files /index.html =404; }'
  case "$tpl" in
    redirect)
      [[ -z "$opt_redir" ]] && opt_redir="https://www.google.com/"
      extra="    return 302 $opt_redir;"
      ;;
    locked)
      extra='    add_header WWW-Authenticate "Basic realm=Restricted" always;
    return 401;'
      ;;
  esac

  # UA-свитч: сканерам/ботам — пустая 404 (в лог попадает → банов не миновать)
  local ua_block=""
  if [[ "$opt_ua404" == "1" && "$tpl" != "redirect" && "$tpl" != "locked" ]]; then
    ua_block='    if ($http_user_agent ~* (curl|wget|python|scrapy|httpclient|okhttp|go-http|libwww|zgrab|nikto|dirbuster|gobuster|wfuzz|nuclei|masscan|headless|bot|spider|crawler|scanner)) { return 404; }'
  fi

  # shellcheck disable=SC2154 # \$uri/\$args — переменные nginx, не bash
  local body
  body=$(cat <<EOF
server {
    listen 127.0.0.1:$port ssl;
    server_name $dom;
    ssl_certificate     $cert;
    ssl_certificate_key $key;
    include /etc/nginx/snippets/decoy-headers.conf;
    root $root;
    index index.html;
    access_log $DECOY_LOG_ACCESS decoy_ext;
    error_log  /var/log/nginx/decoy-error.log;
$extra
$ua_block
    location = /robots.txt { return 200 "User-agent: *\nDisallow: /\n"; }
    location ~ ^/(admin|wp-admin|wp-login\.php|\.env|\.git|api/debug|phpmyadmin|configuration\.php|actuator)(/|\$|\?) { return 404; }
    location / { try_files \$uri \$uri/ /index.html; }
    location = /login { limit_except POST { deny all; } return 401; }
}
EOF
)

  stack_ensure
  stack_del_decoy "$dom"   # замена блока того же домена (upsert)
  {
    # ВАЖНО: domain= держим ПОСЛЕДНИМ ключом — парсеры маркера на это рассчитаны
    echo "# >>> decoy port=$port root=$root cert=$cert key=$key tpl=$tpl ua404=$opt_ua404 status404=$opt_status404 domain=$dom"
    echo "$body"
    echo "# <<< decoy port=$port domain=$dom"
  } >> "$STACK_CONF"
}

# Для Xray fallback входящий TLS уже расшифрован, поэтому dest должен быть
# обычным HTTP, а не вторым TLS-соединением. Иначе браузер получает
# ERR_HTTP2_PROTOCOL_ERROR/400. Создаём отдельный plain listener с тем же root.
mk_plain_fallback_decoy() {   # <port> <domain> <root>
  local port="$1" dom="$2" root="$3"
  [[ "$port" =~ ^[0-9]+$ && "$dom" && "$root" ]] || return 1
  stack_ensure
  stack_del_decoy "$dom" "fallback-plain" 2>/dev/null || true
  # shellcheck disable=SC2154 # \\$uri — переменная nginx в heredoc
  {
    echo "# >>> fallback-plain port=$port root=$root domain=$dom"
    cat <<EOF
server {
    listen 127.0.0.1:$port;
    server_name $dom;
    root $root;
    index index.html;
    include /etc/nginx/snippets/decoy-headers.conf;
    access_log $DECOY_LOG_ACCESS decoy_ext;
    error_log /var/log/nginx/decoy-error.log;
    location = /robots.txt { return 200 "User-agent: *\\nDisallow: /\\n"; }
    # Ловушки сканеров — как в ssl-шаблоне decoy (паритет ответов 404)
    location ~ ^/(admin|wp-admin|wp-login\.php|\.env|\.git|api/debug|phpmyadmin|configuration\.php|actuator)(/|\$|\?) { return 404; }
    location / { try_files \$uri \$uri/ /index.html; }
    location = /login { limit_except POST { deny all; } return 401; }
}
EOF
    echo "# <<< fallback-plain port=$port domain=$dom"
  } >> "$STACK_CONF"
  nginx_reload
}

# =====================================================================
# SNI ДЛЯ ИНБАУНДА
# =====================================================================
# Канонический порт decoy для инбаунда: 4444 + id.
# Это же правило используют configure_sni_for_inbound, decoy_ensure_all и
# самолечение (sync_inbound_needs). Раньше п.1 нумеровал
# порты последовательно (4444, 4445, 4446…), из-за чего самолечение каждые
# 2 минуты считало reality-dest сбитым, переписывало decoy-блоки на «свои»
# порты и не перезагружало nginx — конфиг расходился с работающим nginx,
# и заглушки становились недоступны.
decoy_port_for_id() {   # <inbound_id>
  local d="${1:-0}"
  [[ "$d" =~ ^[0-9]+$ ]] || d=0
  printf '%s' "$(( 4444 + d ))"
}

# Канонический домен инбаунда по SNI-карте nginx: строка
# «domain inb_<id>_backend;» в sni-router.conf. Это единственный источник,
# отражающий фактическую маршрутизацию 443: hosts.address может держать
# общий/панельный домен, а serverNames в БД — быть испорчены прошлой починкой.
sni_domain_for_inbound() {   # <inbound_id>
  [[ -n "$1" && -f "$SNI_CONF" ]] || return 1
  local d
  d=$(grep -E "^[[:space:]]+[^[:space:]]+[[:space:]]+inb_${1}_backend;" "$SNI_CONF" 2>/dev/null | awk '{print $1}' | head -1 || true)
  [[ -n "$d" ]] || return 1
  printf '%s' "$d"
}

# Reality dest → локальный decoy nginx (внутренний IP:порт decoy-конфа)
# + синхронизация serverNames с выбранным SNI-доменом.
# Если домен пустой или www.microsoft.com — ничего не меняем (остаётся microsoft).
reality_set_dest() {
  local id="$1" decoy_port="$2" dom="${3:-}" stream=""
  stream=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  grep -qi reality <<<"$stream" || return 0
  db_protect_suspend   # осознанная смена dest — триггеры вернутся на выходе
  local new_stream
  # новые панели (xray 25+) читают «Цель» из target, старые — из dest: пишем ОБА ключа
  new_stream=$(sqlite3 "$XUI_DB" "SELECT json_set(stream_settings,'$.realitySettings.dest','127.0.0.1:$decoy_port','$.realitySettings.target','127.0.0.1:$decoy_port') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  # проверяем, что dest/target действительно заменены; иначе fallback на sed
  if [[ -z "$new_stream" || "$new_stream" == "null" ]] || ! grep -Eq "\"(dest|target)\": ?\"127\.0\.0\.1:$decoy_port\"" <<<"$new_stream"; then
    new_stream=$(sed -E "s/\"(dest|target)\"([[:space:]]*:[[:space:]]*)\"[^\"]*\"/\"\1\"\2\"127.0.0.1:$decoy_port\"/g" <<<"$stream")
  fi
  # если какого-то из ключей вообще не было — вставляем внутрь realitySettings
  grep -Eq "\"dest\": ?\"127\.0\.0\.1:$decoy_port\"" <<<"$new_stream" \
    || new_stream=$(sed -E "s/\"realitySettings\": ?\{/\"realitySettings\":{\"dest\":\"127.0.0.1:$decoy_port\",/" <<<"$new_stream")
  grep -Eq "\"target\": ?\"127\.0\.0\.1:$decoy_port\"" <<<"$new_stream" \
    || new_stream=$(sed -E "s/\"realitySettings\": ?\{/\"realitySettings\":{\"target\":\"127.0.0.1:$decoy_port\",/" <<<"$new_stream")
  grep -Eq "\"(dest|target)\": ?\"127\.0\.0\.1:$decoy_port\"" <<<"$new_stream" || { warn "  не удалось обновить reality dest (инбаунд #$id)"; return 1; }
  # serverNames → выбранный SNI-домен (если он задан и ещё не в списке)
  if [[ -n "$dom" && "$dom" != "www.microsoft.com" ]] && ! grep -q "\"$dom\"" <<<"$new_stream"; then
    new_stream=$(sed -E "s/\"serverNames\"[[:space:]]*:[[:space:]]*\[[^]]*\]/\"serverNames\":[\"$dom\"]/" <<<"$new_stream")
  fi
  panel_journal_capture_row inbounds "$id"   # снимок строки для отката (п.2/п.3)
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" "UPDATE inbounds SET stream_settings='$new_stream' WHERE id=$id;" 2>/dev/null || true
  # КОНТРОЛЬ: значение обязано реально лечь в БД. Раньше триггер защиты молча
  # откатывал запись, скрипт писал «dest → …», а в базе оставалось старое —
  # отсюда вечная «автопочинка» и расхождение decoy-блоков с dest.
  local _stored=""
  _stored=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  if [[ "$_stored" != "127.0.0.1:$decoy_port" ]]; then
    warn "  Reality dest НЕ удержался в БД (#$id: в базе '${_stored:-пусто}', ожидалось 127.0.0.1:$decoy_port) — перепроверь decoy-порт (п.2)"
  fi
  db_protect_resume
  log "  Reality dest → 127.0.0.1:$decoy_port (decoy nginx)"
  return 0
}

# Самопочинка Reality В ПОДКЛЮЧЕНИЯХ: у локального Reality (dest=127.0.0.1:*)
# serverNames[0] обязан совпадать с доменом хоста — иначе клиентская ссылка
# бьётся мимо (SNI клиента не входит в serverNames, xray рвёт handshake).
# История болезни: dest/decoy починены, а serverNames держит старый/чужой
# домен — самопочинка это пропускала. Внешний Reality не трогаем.
reality_sni_repair() {
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || return 0
  local changed=0 id st dom cur
  while IFS='|' read -r id st; do
    [[ -n "$id" ]] || continue
    grep -Eqi '"security"[[:space:]]*:[[:space:]]*"reality"' <<<"$st" || continue
    reality_external_dest "$id" && continue
    # Канонический домен хоста: SNI-карта nginx → hosts.sni → hosts.address →
    # текущий serverNames[0]. SNI-карта — высший приоритет: она отражает
    # фактический маршрут 443, тогда как hosts.address бывает общий/панельный
    # домен — прежняя починка перезаписывала serverNames им и ломала ссылки.
    dom=$(sni_domain_for_inbound "$id" 2>/dev/null || true)
    if [[ -z "$dom" ]]; then
      dom=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
        "SELECT COALESCE((SELECT sni FROM hosts WHERE inbound_id=$id AND port=443 AND COALESCE(sni,'')<>'' LIMIT 1),
                         (SELECT address FROM hosts WHERE inbound_id=$id AND port=443 AND COALESCE(address,'')<>'' LIMIT 1),
                         json_extract(stream_settings,'\$.realitySettings.serverNames[0]'),'')
         FROM inbounds WHERE id=$id;" 2>/dev/null | head -1 || true)
    fi
    [[ -n "$dom" && "$dom" != "www.microsoft.com" ]] || continue
    cur=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.serverNames[0]'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    [[ "$cur" == "$dom" ]] && continue
    if ! grep -Eq '"serverNames"[[:space:]]*:[[:space:]]*\[' <<<"$st"; then
      continue   # битый/нестандартный stream — вслепую не правим
    fi
    db_protect_suspend
    local new_stream
    new_stream=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT json_set(stream_settings,'\$.realitySettings.serverNames',json_array('$dom')) FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    if [[ -n "$new_stream" && "$new_stream" != "null" ]] && grep -q "\"$dom\"" <<<"$new_stream"; then
      panel_journal_capture_row inbounds "$id"
      sqlite3 -cmd ".timeout 3000" "$XUI_DB" "UPDATE inbounds SET stream_settings='$new_stream' WHERE id=$id;" 2>/dev/null || true
      # контроль: обязано удержаться в БД (анти-«вечная починка»)
      local _stored=""
      _stored=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.serverNames[0]'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
      if [[ "$_stored" == "$dom" ]]; then
        log "  Reality #$id: serverNames '${cur:-пусто}' → '$dom' (сверка с хостом)"
        changed=1
      else
        warn "  Reality #$id: serverNames не удержались в БД (защитный триггер?)"
      fi
    fi
    db_protect_resume
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,COALESCE(stream_settings,'') FROM inbounds WHERE enable=1;" 2>/dev/null || true)
  if (( changed )); then
    systemctl restart x-ui 2>/dev/null || true
  fi
  return 0
}

# VLESS/Trojan TCP+TLS fallback → локальный HTTPS-decoy.
# XHTTP TLS также обслуживается локальным nginx frontend: путь XHTTP уходит
# в Xray, обычный браузерный запрос — в HTTPS-decoy.
tls_fallback_set() {   # <inbound_id> <decoy_port>
  local id="$1" decoy_port="$2" proto net sec st new_settings stored
  [[ "$id" =~ ^[0-9]+$ && "$decoy_port" =~ ^[0-9]+$ ]] || return 1
  proto=$(sqlite3 "$XUI_DB" "SELECT protocol FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  [[ "$proto" == "vless" || "$proto" == "trojan" ]] || return 1
  st=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'{}') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  net=$(grep -oE '"network"[[:space:]]*:[[:space:]]*"[^"]+' <<<"$st" | head -1 | sed 's/.*"//')
  sec=$(grep -oE '"security"[[:space:]]*:[[:space:]]*"[^"]+' <<<"$st" | head -1 | sed 's/.*"//')
  [[ "$sec" == "tls" && ( "$net" == "tcp" || "$net" == "xhttp" ) ]] || {
    warn "  #$id: fallback не включён (требуется TCP/XHTTP+TLS; получено ${net:-?}/${sec:-?})"
    return 2
  }
  db_protect_suspend
  new_settings=$(sqlite3 "$XUI_DB" "SELECT json_set(COALESCE(settings,'{}'),'\$.fallbacks',json('[{\"dest\":\"127.0.0.1:$decoy_port\"}]')) FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  [[ -n "$new_settings" && "$new_settings" != "null" ]] || { db_protect_resume; return 1; }
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" "UPDATE inbounds SET settings='$(sql_escape "$new_settings")' WHERE id=$id;" 2>/dev/null || { db_protect_resume; return 1; }
  stored=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.fallbacks[0].dest') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  db_protect_resume
  [[ "$stored" == "127.0.0.1:$decoy_port" ]] || { warn "  #$id: fallback не удержался в БД"; return 1; }
  log "  #$id: TLS fallback → 127.0.0.1:$decoy_port"
  return 0
}


# Восстановить HTTPS-заглушку для уже существующего SNI-маршрута.
# Важно: configure_sni_for_inbound раньше сразу выходил из existing_domain,
# поэтому повторный запуск «Починить инбаунд» пропускал TLS decoy.
tls_decoy_ensure_existing() {   # <id> <domain>
  local id="$1" dom="$2" st proto net sec port cp cert key tpl dport path
  [[ "$id" =~ ^[0-9]+$ && -n "$dom" ]] || return 1
  st=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  proto=$(sqlite3 "$XUI_DB" "SELECT protocol FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  port=$(sqlite3 "$XUI_DB" "SELECT port FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  net=$(grep -oE '"network"[[:space:]]*:[[:space:]]*"[^" ]+' <<<"$st" | head -1 | sed 's/.*"//')
  sec=$(grep -oE '"security"[[:space:]]*:[[:space:]]*"[^" ]+' <<<"$st" | head -1 | sed 's/.*"//')
  [[ "$proto" == vless || "$proto" == trojan ]] || return 0
  [[ "$sec" == tls ]] || return 0
  # XHTTP TLS работает напрямую в Xray через SNI passthrough.
  # Для этого режима decoy не создаём и шаблон не запрашиваем.
  [[ "$net" == xhttp ]] && return 0
  cp=$(cert_paths "$dom" 2>/dev/null || true)
  [[ -n "$cp" ]] || { cert_issue "$dom" >/dev/null 2>&1 || true; cp=$(cert_paths "$dom" 2>/dev/null || true); }
  [[ -n "$cp" ]] || { warn "  #$id: cert для $dom не найден"; return 1; }
  cert="${cp%% *}"; key="${cp##* }"; tpl="$(decoy_tpl_current "$dom")"; tpl="${tpl:-$(decoy_tpl_for "$dom")}"; decoy_tpl_store_set "$dom" "$tpl" >/dev/null 2>&1 || true
  dport=$(decoy_port_for_id "$id")
  while ss -tlnH "sport = :$dport" 2>/dev/null | grep -q .; do dport=$((dport+1)); done
  mk_decoy "$dport" "$dom" "$cert" "$key" "/var/www/decoy-tls-$id" "$tpl" || return 1
  if [[ "$net" == xhttp ]]; then
    path=$(sqlite3 "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.xhttpSettings.path'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    [[ -n "$path" ]] || return 1
    db_protect_suspend
    sqlite3 "$XUI_DB" "UPDATE inbounds SET stream_settings=json_remove(json_set(COALESCE(stream_settings,'{}'),'\$.security','none'),'\$.tlsSettings') WHERE id=$id;" >/dev/null 2>&1 || true
    db_protect_resume
    stack_cdn_upsert "$dom" "$dom" "$path" "$port" "$dport" "$cert" "$key"
    cdn_frontend_ensure "$dom" "$dom"
    log "  #$id: XHTTP TLS переведён на nginx frontend, decoy → 127.0.0.1:$dport"
  elif [[ "$net" == tcp ]]; then
    local pp=$((dport+1)); while ss -tlnH "sport = :$pp" 2>/dev/null | grep -q .; do pp=$((pp+1)); done
    mk_plain_fallback_decoy "$pp" "$dom" "/var/www/decoy-tls-$id" || return 1
    tls_fallback_set "$id" "$pp" || return 1
    log "  #$id: TCP TLS fallback → 127.0.0.1:$pp, decoy → 127.0.0.1:$dport"
  fi
  nginx_reload || true
  return 0
}

# Вставить/обновить запись hosts в панели для TCP-инбаунда (адрес=домен, порт 443).
# МОДЕЛЬ «ОДИН ХОСТ»: одна запись панели — много входящих. В LucX это несколько
# строк hosts с ОБЩИМ group_id (панель склеивает их в одну карточку). Строка
# инбаунда кладётся в общую группу; если группы ещё нет — создаём
# (group_id = 16 символов [a-z0-9], как генерирует панель).
# Нужна ВСЕМ TCP-инбаундам (vless, naive, anytls, trusttunnel, tproxy…) — иначе
# в подписках панели нет ссылок через 443. Таблицы может не быть — пропускаем.
#   $1 = inbound_id, $2 = адрес (домен панели/IP), $3 = SNI (необязателен:
#        нужен ТОЛЬКО чужому reality — dest = внешняя цель ≠ 127.0.0.1; вычисляем
#        сами, такая строка живёт ВНЕ общей группы). У своего reality/decoy и
#        TLS поле SNI пустое — панель на заполненное ругается.
# CDN-инбаунды hosts ведёт hosts_cdn_upsert (адрес/SNI = CDN, security=tls).
# Учёт владения hosts: sm_hosts_owned — реестр строк, созданных скриптом.
#
# LucX multi-node: инбаунды, привязанные к узлу (другая панель), лежат в
# локальной БД с node_id>0 / origin_node_guid<>''. Их hosts принадлежат узлу
# (мастер «усыновляет» их из панели узла) — скрипт НЕ должен их удалять или
# переписывать. У старого 3x-ui таких колонок нет — тогда условия пустые.
_xui_node_cols_cached() {
  if [[ "${_XUI_NODE_COLS_INIT:-0}" != "1" && -n "${XUI_DB:-}" && -f "$XUI_DB" ]]; then
    _XUI_NODE_COLS_INIT=1
    _XUI_NODE_COLS=""
    local _c
    _c=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "PRAGMA table_info(inbounds);" 2>/dev/null | awk -F'|' '{print $2}')
    grep -qx node_id <<<"$_c" && _XUI_NODE_COLS="node_id"
    grep -qx origin_node_guid <<<"$_c" && _XUI_NODE_COLS="${_XUI_NODE_COLS:+$_XUI_NODE_COLS }origin_node_guid"
  fi
  printf '%s' "${_XUI_NODE_COLS:-}"
}

# SQL-предикат «inbounds.<alias> — локальный инбаунд (не узел)».
xui_local_inbound_sql() {   # [alias]
  local p=""
  [[ -n "${1:-}" ]] && p="${1}."
  local cols parts=""
  cols=$(_xui_node_cols_cached)
  [[ "$cols" == *node_id* ]] && parts="COALESCE(${p}node_id,0)=0"
  [[ "$cols" == *origin_node_guid* ]] && parts="${parts:+$parts AND }COALESCE(${p}origin_node_guid,'')=''"
  if [[ -n "$parts" ]]; then printf '(%s)' "$parts"; else printf '1'; fi
}

# SQL-предикат «строка hosts не привязана к узлам» (node_guids пуст).
_xui_host_ng_guard() {   # [alias]
  local p=""
  [[ -n "${1:-}" ]] && p="${1}."
  if [[ -n "${XUI_DB:-}" && -f "$XUI_DB" ]]; then
    if [[ -z "${_XUI_HOST_NG_INIT:-}" ]]; then
      _XUI_HOST_NG_INIT=1
      local _c
      _c=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "PRAGMA table_info(hosts);" 2>/dev/null | awk -F'|' '{print $2}' | tr '\n' ' ')
      if grep -qw node_guids <<<"$_c"; then _XUI_HOST_NG=1; else _XUI_HOST_NG=0; fi
    fi
    if [[ "${_XUI_HOST_NG:-0}" == "1" ]]; then
      printf "(%snode_guids IS NULL OR TRIM(COALESCE(%snode_guids,'')) IN ('','[]'))" "$p" "$p"
      return 0
    fi
  fi
  printf '1'
}

# SQL-предикат «строка hosts принадлежит локальному инбаунду (не узлу)».
xui_local_host_row_sql() {
  printf 'EXISTS (SELECT 1 FROM inbounds i WHERE i.id=hosts.inbound_id AND %s)' "$(xui_local_inbound_sql i)"
}

# 0 — инбаунд принадлежит узлу (node_id>0 / origin_node_guid задан).
xui_inbound_is_node() {   # <id>
  local id="$1" cols parts=""
  [[ "$id" =~ ^[0-9]+$ ]] || return 1
  [[ -z "${XUI_DB:-}" || ! -f "$XUI_DB" ]] && return 1
  cols=$(_xui_node_cols_cached)
  [[ -z "$cols" ]] && return 1
  [[ "$cols" == *node_id* ]] && parts="COALESCE(node_id,0)<>0"
  [[ "$cols" == *origin_node_guid* ]] && parts="${parts:+$parts OR }COALESCE(origin_node_guid,'')<>''"
  local r
  r=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT 1 FROM inbounds WHERE id=$id AND ($parts) LIMIT 1;" 2>/dev/null | tr -d '[:space:]')
  [[ "$r" == "1" ]]
}

hosts_ownership_ensure() {
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || return 1
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" "CREATE TABLE IF NOT EXISTS sm_hosts_owned (inbound_id INTEGER NOT NULL, port INTEGER NOT NULL, address TEXT NOT NULL, sni TEXT NOT NULL DEFAULT '', PRIMARY KEY(inbound_id,port,address,sni));" 2>/dev/null
}
hosts_owned_delete() {
  local id="$1" port="${2:-443}"
  hosts_ownership_ensure || return 0
  local _lh _lng
  _lh=$(xui_local_host_row_sql)
  _lng=$(_xui_host_ng_guard)
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" "DELETE FROM hosts WHERE inbound_id=$id AND port=$port AND $_lh AND $_lng AND EXISTS (SELECT 1 FROM sm_hosts_owned o WHERE o.inbound_id=hosts.inbound_id AND o.port=hosts.port AND o.address=COALESCE(hosts.address,'') AND o.sni=COALESCE(hosts.sni,'')); DELETE FROM sm_hosts_owned WHERE inbound_id=$id AND port=$port;" 2>/dev/null || true
}
hosts_group_pick() {   # <address> → group_id самой большой группы-хоста | ''
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  local _d; _d=$(printf '%s' "$1" | sed "s/'/''/g")
  sqlite3 -cmd ".timeout 3000" -noheader "$XUI_DB" \
    "SELECT COALESCE(group_id,'') FROM hosts WHERE port=443 AND COALESCE(group_id,'')<>'' AND COALESCE(security,'same')='same' AND address='$_d' AND COALESCE(is_disabled,0)=0 GROUP BY group_id ORDER BY COUNT(*) DESC, MIN(id) ASC LIMIT 1;" 2>/dev/null | head -1 || true
}

hosts_upsert() {   # <inbound_id> <address> [sni]
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  local id="$1" dom="$2" sni="${3:-}"
  [[ -z "$id" || -z "$dom" || "$dom" == "null" ]] && return 0
  # Инбаунд узла (другая панель) — его hosts ведёт панель узла/мастер,
  # скрипт их не переписывает и не удаляет.
  xui_inbound_is_node "$id" && return 0
  local has_hosts
  has_hosts=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT name FROM sqlite_master WHERE type='table' AND name='hosts';" 2>/dev/null || true)
  [[ -z "$has_hosts" ]] && return 0
  # Чужой reality: SNI = домен цели обязателен, иначе подписка теряет serverName.
  # Определяем по dest независимо от того, передали ли третий аргумент.
  local _dest=""
  _dest=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
          "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),'') FROM inbounds WHERE id=$id;" 2>/dev/null | tr -d '[:space:]') || true
  if [[ -n "$_dest" && "$_dest" != 127.0.0.1:* ]]; then
    sni="${sni:-${_dest%%:*}}"
  else
    sni=""   # своё reality (decoy) или не-reality — SNI оставляем пустым
  fi
  local cols
  cols=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "PRAGMA table_info(hosts);" 2>/dev/null | awk -F'|' '{print $2}' | tr '\n' ' ')
  db_protect_suspend   # триггеры защиты БД (если включены): пишем осознанно
  hosts_ownership_ensure
  local _dqm; _dqm=$(printf '%s' "$dom" | sed "s/'/''/g")
  local _sqm; _sqm=$(printf '%s' "$sni" | sed "s/'/''/g")
  # Группа-хост только для строк без собственного SNI (чужой reality — вне)
  local gid="" _gid_new=false
  if [[ -z "$sni" ]]; then
    gid=$(hosts_group_pick "$dom")
    if [[ -z "$gid" ]]; then
      gid=$(tr -dc 'a-z0-9' </dev/urandom 2>/dev/null | head -c 16)
      [[ -z "$gid" ]] && gid="grp$(date +%s)"
      _gid_new=true
    fi
  fi
  local _gqm; _gqm=$(printf '%s' "$gid" | sed "s/'/''/g")
  # Идемпотентность: строка уже в нужном виде (группа/адрес/SNI/same) — не трогаем
  local cur
  cur=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
    "SELECT COUNT(*) FROM hosts WHERE inbound_id=$id AND port=443 AND address='$_dqm' AND COALESCE(sni,'')='$_sqm' AND COALESCE(security,'same')='same' AND COALESCE(group_id,'')='$_gqm' AND COALESCE(is_disabled,0)=0;" 2>/dev/null || echo 0)
  if [[ "$cur" =~ ^[0-9]+$ ]] && (( cur >= 1 )); then
    : # рутина: hosts-запись уже на месте — молча
    sqlite3 -cmd ".timeout 3000" "$XUI_DB" "INSERT OR REPLACE INTO sm_hosts_owned(inbound_id,port,address,sni) VALUES($id,443,'$_dqm','$_sqm');" 2>/dev/null || true
    return 0
  fi
  local remark
  remark=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT remark FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  # В общей группе remark единый (имя «хоста», напр. «443») — наследуем от группы.
  # НОВАЯ группа: имя хоста — «443» (внешний вход стека), НЕ имя первого инбаунда.
  if [[ -n "$gid" ]]; then
    if [[ "$_gid_new" == true ]]; then
      remark="443"
    else
      local _gremark
      _gremark=$(sqlite3 -cmd ".timeout 3000" -noheader "$XUI_DB" "SELECT COALESCE(remark,'') FROM hosts WHERE group_id='$_gqm' AND COALESCE(remark,'')<>'' ORDER BY id LIMIT 1;" 2>/dev/null | head -1)
      [[ -n "$_gremark" ]] && remark="$_gremark"
    fi
  fi
  panel_journal_capture_row hosts "$id"   # снимок строки для отката (п.2/п.3)
  hosts_owned_delete "$id" 443
  # Ровно одна строка на инбаунд: прежние (в т.ч. вне группы) заменяем.
  # Строки, привязанные к узлам (node_guids), не трогаем — они не наши.
  local _lng; _lng=$(_xui_host_ng_guard)
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" "DELETE FROM hosts WHERE inbound_id=$id AND port=443 AND $_lng;" 2>/dev/null || true
  local fields="inbound_id,address,port" vals="$id,'$_dqm',443"
  grep -qw group_id    <<<"$cols" && [[ -n "$gid" ]] && { fields+=",group_id";    vals+=",'$_gqm'"; }
  grep -qw remark      <<<"$cols" && { fields+=",remark";      vals+=",'$(printf '%s' "$remark" | sed "s/'/''/g")'"; }
  grep -qw sni         <<<"$cols" && { fields+=",sni";         vals+=",'$_sqm'"; }
  grep -qw security    <<<"$cols" && { fields+=",security";    vals+=",'same'"; }
  grep -qw fingerprint <<<"$cols" && { fields+=",fingerprint"; vals+=",'firefox'"; }
  grep -qw alpn        <<<"$cols" && { fields+=",alpn";        vals+=",'[]'"; }
  grep -qw sort_order  <<<"$cols" && { fields+=",sort_order";  vals+=",0"; }
  grep -qw is_disabled <<<"$cols" && { fields+=",is_disabled"; vals+=",0"; }
  if sqlite3 -cmd ".timeout 3000" "$XUI_DB" "INSERT INTO hosts ($fields) VALUES ($vals);" 2>/dev/null; then
    sqlite3 -cmd ".timeout 3000" "$XUI_DB" "INSERT OR REPLACE INTO sm_hosts_owned(inbound_id,port,address,sni) VALUES($id,443,'$_dqm','$_sqm');" 2>/dev/null || true
    log "  hosts: #$id → $dom:443 ✓${gid:+ (группа $gid)}${sni:+, SNI=$sni (чужой reality)}"
  else
    warn "  hosts: вставка для #$id не прошла — проверь схему таблицы hosts"
  fi
  return 0
}

# Починка hosts (п.6.1): каждый включённый TCP-инбаунд, КРОМЕ CDN-профилей
# (их ведёт hosts_cdn_upsert через cdn_repair), UDP (подписка без hosts) и
# tproxy (его hosts ведёт setup_tproxy_web), получает строку в общей группе
# «один хост» с адресом = домен панели. Нет домена панели — пропуск с warn.
hosts_repair_stack() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  local has_hosts
  has_hosts=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT name FROM sqlite_master WHERE type='table' AND name='hosts';" 2>/dev/null || true)
  [[ -z "$has_hosts" ]] && return 0
  local pd="${PANEL_DOMAIN:-}"
  [[ -z "$pd" ]] && pd=$(xui_get subDomain 2>/dev/null || true)
  if [[ -z "$pd" ]]; then
    warn "  hosts: домен панели неизвестен — hosts-записи не проверял"
    return 0
  fi
  cdn_profiles_load || true
  local id proto n=0 _node_guard
  _node_guard=$(xui_local_inbound_sql)
  while IFS='|' read -r id proto; do
    [[ -z "$id" || -z "$proto" ]] && continue
    is_udp_proto "$proto" && continue                            # UDP/hysteria
    [[ "$proto" == "tproxy" ]] && continue                       # tg web proxy
    [[ " ${CDN_PROFILE_IDS[*]:-} " == *" $id "* ]] && continue   # CDN — отдельно
    hosts_upsert "$id" "$pd" || true
    n=$((n+1))
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol FROM inbounds WHERE enable=1 AND port>0 AND $_node_guard;" 2>/dev/null || true)
  (( n > 0 )) && log "  hosts: проверено инбаундов: $n (общая группа «один хост», CDN исключён)"
  return 0
}

# ЧУЖОЙ реалити за 443 (доктрина «всё за 443»): dest/serverNames = цель,
# SNI-роутер отдаёт имя цели инбаунду, слушаем 127.0.0.1 — tcp-порт
# инбаунда наружу НЕ открываем. Аргументы: <inbound_id> <target> [port]
reality_ext_hide() {
  local id="$1" tdom="$2" port="${3:-}"
  [[ -z "$id" || -z "$tdom" ]] && return 1
  # ВАЖНО: x-ui хранит состояние in-memory — правки БД только при ОСТАНОВЛЕННОЙ
  # панели, иначе при рестарте panel state перетирает dest/serverNames/listen
  local xui_was=""
  if systemctl is-active --quiet x-ui 2>/dev/null; then
    xui_was=1
    systemctl stop x-ui >/dev/null 2>&1 || true
    sleep 1
  fi
  local stream="" new_stream=""
  stream=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  if [[ -n "$stream" ]]; then
    new_stream=$(sed -E "s/\"(dest|target)\": ?\"[^\"]*\"/\"\\1\":\"$tdom:443\"/g; s/\"serverNames\"[[:space:]]*:[[:space:]]*\[[^]]*\]/\"serverNames\":[\"$tdom\"]/" <<<"$stream")
    sqlite3 "$XUI_DB" "UPDATE inbounds SET stream_settings='$new_stream' WHERE id=$id;" 2>/dev/null || true
  fi
  [[ -n "$port" ]] && sni_upstream_add "inb_${id}_backend" "$port"
  sni_map_add "$tdom" "inb_${id}_backend"
  SNI_USED["$tdom"]="inb_${id}_backend"
  # кеш цели = фактическая цель: будущие сборки stream возьмут тот же домен,
  # что и в nginx (иначе клиент получит другой serverNames → таймаут)
  printf '%s' "$tdom" > /tmp/.reality-found-target 2>/dev/null || true
  sqlite3 "$XUI_DB" "UPDATE inbounds SET listen='127.0.0.1' WHERE id=$id;" 2>/dev/null || true
  # подписки: адрес = домен панели (валидный серт), SNI = serverNames ЦЕЛИ
  # (иначе в hosts прописывается SNI панели → подключение не стартует).
  # Домен панели: глобал → subDomain панели → вопрос; IP — последний рубеж.
  local _hp="${PANEL_DOMAIN:-}"
  [[ -z "$_hp" ]] && _hp=$(xui_get subDomain 2>/dev/null || true)
  if [[ -z "$_hp" && -t 0 ]]; then
    ask _hp "Домен панели (адрес для hosts-записи #$id)" "" '^[a-zA-Z0-9.-]+$'
  fi
  [[ -z "$_hp" ]] && _hp=$(curl -4 -s --max-time 6 ifconfig.me 2>/dev/null || true)
  [[ -z "$_hp" ]] && _hp="$tdom"
  hosts_upsert "$id" "$_hp" "$tdom"
  if [[ -n "$xui_was" ]]; then
    systemctl start x-ui >/dev/null 2>&1 || true
    sleep 2
  fi
  nginx_reload || true
  log "#$id: чужой реалити «$tdom» спрятан за 443 — SNI → inb_${id}_backend, слушает 127.0.0.1${port:+:$port} (tcp-порт НЕ открыт)"
  return 0
}

inbound_is_xhttp_tls() {   # <stream_json> → 0, если network=xhttp и security=tls
  local s="$1"
  [[ -z "$s" ]] && return 1
  grep -Eqi '"network"[[:space:]]*:[[:space:]]*"xhttp"' <<<"$s" || return 1
  grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$s" || return 1
  return 0
}

# hosts-запись CDN-профиля: адрес/SNI/Host header = домен CDN, security=tls,
# remark = "CDN_<протокол>" (по образцу hosts_upsert, но с host_header и SNI=CDN)
hosts_cdn_upsert() {   # <inbound_id> <cdn_domain> [proto]
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && return 0
  local id="$1" cdn="$2" proto="${3:-}"
  [[ -z "$id" || -z "$cdn" ]] && return 0
  # hosts узла (другая панель) не трогаем
  xui_inbound_is_node "$id" && return 0
  # защита БД вернула бы прежнюю строку hosts из тени — на время перезаписи off
  db_protect_suspend
  local has_hosts
  has_hosts=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT name FROM sqlite_master WHERE type='table' AND name='hosts';" 2>/dev/null || true)
  [[ -z "$has_hosts" ]] && return 0
  local cols
  cols=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "PRAGMA table_info(hosts);" 2>/dev/null | awk -F'|' '{print $2}' | tr '\n' ' ')
  panel_journal_capture_row hosts "$id"   # снимок строки для отката (п.2/п.3)
  # Для одного inbound должна существовать ровно одна строка hosts: CDN
  # заменяет прежнюю обычную/SNI-запись, иначе панель выдаёт две ссылки.
  # Удаляем только строки этого inbound на 443, чужие inbounds не трогаем.
  local _lng; _lng=$(_xui_host_ng_guard)
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
    "DELETE FROM hosts WHERE inbound_id=$id AND port=443 AND $_lng;" 2>/dev/null || true
  hosts_owned_delete "$id" 443
  # В разных версиях панели hosts имеет обязательные NOT NULL-поля. Сначала
  # заполняем минимальную совместимую строку, затем добавляем опциональные.
  local _remark="CDN"
  [[ -n "$proto" ]] && _remark="CDN_${proto}"
  local fields="inbound_id,address,port" vals="$id,'$cdn',443"
  grep -qw remark      <<<"$cols" && { fields+=",remark";      vals+=",'$_remark'"; }
  grep -qw sni         <<<"$cols" && { fields+=",sni";         vals+=",'$cdn'"; }
  grep -qw host_header <<<"$cols" && { fields+=",host_header"; vals+=",'$cdn'"; }
  # ВАЖНО: TLS терминирует nginx-фронтенд, в инбаунде security=none → 'same'
  # унаследовал бы none и клиент пошёл бы голым HTTP на 443 («HEAD, неизвестная
  # версия»). Поэтому у CDN-хоста security=tls ЯВНО, в отличие от README
  # (там TLS на Xray и 'same' наследует tls).
  grep -qw security    <<<"$cols" && { fields+=",security";    vals+=",'tls'"; }
  grep -qw fingerprint <<<"$cols" && { fields+=",fingerprint"; vals+=",'firefox'"; }
  grep -qw is_disabled <<<"$cols" && { fields+=",is_disabled"; vals+=",0"; }
  grep -qw enable      <<<"$cols" && { fields+=",enable";      vals+=",1"; }
  if sqlite3 -cmd ".timeout 3000" "$XUI_DB" "INSERT INTO hosts ($fields) VALUES ($vals);" 2>/dev/null; then
    sqlite3 -cmd ".timeout 3000" "$XUI_DB" "INSERT OR REPLACE INTO sm_hosts_owned(inbound_id,port,address,sni) VALUES($id,443,'$(printf '%s' "$cdn" | sed "s/'/''/g")','$(printf '%s' "$cdn" | sed "s/'/''/g")');" 2>/dev/null || true
    log "  hosts: #$id → $cdn:443 (адрес/SNI/Host header = CDN, security=tls, remark=$_remark) ✓"
  else
    warn "  hosts: CDN-вставка для #$id не прошла — проверь схему таблицы hosts"
  fi
  return 0
}

# =====================================================================
# CDN-РЕЖИМ XHTTP: общая механика (профили, nginx-фронтенд, маршрутизация)
# =====================================================================
# Кандидат на CDN: ЛЮБОЙ протокол с транспортом xhttp, у которого
# security нет/none (идеальный вход) или tls (существующий, будет переведён).
inbound_was_created_as_tls_xhttp() {   # <inbound_id>
  local id="$1" listed=" ${XHTTP_TLS_CREATED_IDS:-} "
  [[ " $listed " == *" $id "* ]]
}

# TLS/Reality XHTTP никогда не предлагает CDN. Проверяем сохранённую запись,
# а не только временный список ID, который теряется при повторном запуске меню.
inbound_xhttp_has_tls_or_reality() {   # <stream_json>
  local s="$1"
  grep -Eqi '"security"[[:space:]]*:[[:space:]]*"(tls|reality)"' <<<"$s"
}

inbound_is_xhttp_cdn_candidate() {   # <stream_json>
  local s="$1"
  [[ -z "$s" ]] && return 1
  grep -Eqi '"network"[[:space:]]*:[[:space:]]*"xhttp"' <<<"$s" || return 1
  if   grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$s"; then return 0; fi
  if   grep -Eqi '"security"[[:space:]]*:[[:space:]]*"none"' <<<"$s"; then return 0; fi
  grep -Eqi '"security"' <<<"$s" || return 0   # ключа нет вообще = security none
  return 1
}

# «exemple» из origin-домена: ts.exemple.ru → exemple; exemple.ru → exemple
cdn_base_from_origin() {
  local o="${1%%.*}" rest="${1#*.}"
  if [[ "$rest" == *.* ]]; then
    printf '%s' "${rest%%.*}"          # ≥3 меток: база = вторая метка
  else
    printf '%s' "$o"                   # 2 метки: база = первая
  fi
}
cdn_default_path() { printf '/api/stream/%s.m3u8' "$(cdn_base_from_origin "$1")"; }

# Профили CDN: id|proto|origin|cdn|path|tpl|decoy_port
cdn_profiles_load() {
  CDN_PROFILE_IDS=()
  [[ -s "$CDN_PROFILES" ]] || return 0
  local l id
  local -a _stale=()
  while IFS= read -r l; do
    id="${l%%|*}"
    [[ "$id" =~ ^[0-9]+$ ]] || continue
    if [[ -f "$XUI_DB" ]] && [[ "$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE id=$id;" 2>/dev/null || echo 0)" == "0" ]]; then
      _stale+=("$id")
    else
      CDN_PROFILE_IDS+=("$id")
    fi
  done < "$CDN_PROFILES"
  # Удаляем осиротевшие профили после удаления инбаунда, чтобы старый ID
  # не появлялся в меню decoy и не восстанавливался автопочинкой.
  local _sid _srow _sorigin _sdport _tmp
  for _sid in "${_stale[@]}"; do
    _srow=$(grep -m1 -E "^${_sid}\\|" "$CDN_PROFILES" 2>/dev/null || true)
    _sorigin=$(printf '%s' "$_srow" | cut -d'|' -f3)
    _sdport=$(printf '%s' "$_srow" | cut -d'|' -f7)
    [[ -n "$_sorigin" ]] && stack_cdn_del "$_sorigin" 2>/dev/null || true
    [[ "$_sdport" =~ ^[0-9]+$ && "$_sdport" != "0" ]] && stack_del_decoy "$_sorigin" 2>/dev/null || true
    sqlite3 "$XUI_DB" "DELETE FROM hosts WHERE inbound_id=$_sid;" 2>/dev/null || true
    _tmp=$(mktemp)
    grep -vE "^${_sid}\\|" "$CDN_PROFILES" > "$_tmp" 2>/dev/null || true
    mv -f "$_tmp" "$CDN_PROFILES"
    warn "Удалён осиротевший CDN-профиль #$_sid: инбаунд отсутствует"
  done
}
cdn_profile_get() {   # <id> → печатает строку профиля (пусто — нет)
  [[ -s "$CDN_PROFILES" ]] || return 1
  grep -m1 -E "^${1}\|" "$CDN_PROFILES" 2>/dev/null
}
cdn_profile_field() {   # <id> <номер поля 1..8> → значение
  local row; row=$(cdn_profile_get "$1") || return 1
  printf '%s' "$row" | cut -d'|' -f"$2"
}
cdn_profile_provider() {   # <id> → beget|yandex|other|"" (старые профили без поля)
  local row; row=$(cdn_profile_get "$1") || return 1
  printf '%s' "$row" | cut -d'|' -f8
}
cdn_provider_label() {   # <код> → человекочитаемое имя провайдера
  case "$1" in
    beget)  printf 'Beget' ;;
    yandex) printf 'Yandex Cloud' ;;
    other)  printf 'Свой CDN' ;;
    *)      printf 'не указан' ;;
  esac
}
cdn_profile_save_add() {   # <id> <proto> <origin> <cdn> <path> <tpl> <decoy_port> [provider]
  cdn_profile_remove "$1"
  mkdir -p "$(dirname "$CDN_PROFILES")" 2>/dev/null || true
  printf '%s|%s|%s|%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" "$5" "$6" "$7" "${8:-}" >> "$CDN_PROFILES"
}
cdn_profile_remove() {   # <id>
  [[ -s "$CDN_PROFILES" ]] || return 0
  local tmp; tmp=$(mktemp)
  grep -vE "^${1}\|" "$CDN_PROFILES" > "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$CDN_PROFILES"
}

# Домены CDN-фронтов (поле 4 профилей: то, что привязано к внешнему CDN).
# Это НЕ наши домены: серт на них не выпускается (TLS терминирует CDN) и в SAN
# они не включаются. ORIGIN (поле 3) — наш домен, он в SAN идёт как обычно.
cdn_front_domains() {   # домены-фронты из $CDN_PROFILES (4-е поле)
  local f="$CDN_PROFILES" row
  [[ -s "$f" ]] || return 0
  while IFS= read -r row; do
    [[ -n "$row" ]] || continue
    row="${row//$'\r'/}"
    printf '%s\n' "$(printf '%s' "$row" | cut -d'|' -f4)"
  done < "$f"
}

# Является ли домен CDN-фронтом (исключается из SAN)
cdn_front_domain_is() {   # <domain>
  local d="${1:-}" x
  [[ -n "$d" ]] || return 1
  while IFS= read -r x; do
    [[ -n "$x" && "$x" == "$d" ]] && return 0
  done < <(cdn_front_domains)
  return 1
}

# Удалить cdn-блок по домену (маркеры # >>> cdn ... domain=X)
stack_cdn_del() {
  local dom="$1"
  [[ -f "$STACK_CONF" ]] || return 0
  local tmp
  tmp=$(mktemp)
  awk -v dom="$dom" '
    !skip && index($0, "# >>> cdn ") == 1 {
      tail = $0
      sub(/^.* domain=/, "", tail)
      if (tail == dom) { skip = 1; next }
    }
    skip && index($0, "# <<< cdn ") == 1 { skip = 0; next }
    !skip { print }
  ' "$STACK_CONF" > "$tmp" 2>/dev/null && mv "$tmp" "$STACK_CONF"
}

# Upsert cdn-блока: TLS-фронтенд на loopback, запросы строго на транспортный
# путь уходят в xray (голый xhttp), всё остальное — в decoy ORIGIN-домена.
stack_cdn_upsert() {   # <origin> <cdn> <path> <inb_port> <decoy_port> <cert> <key>
  local origin="$1" cdn="$2" path="$3" inb_port="$4" decoy_port="$5" cert="$6" key="$7"
  # Панель/подписки на том же домене, что и CDN-origin: SNI-карта ведёт домен
  # панели на cdn_frontend (этот блок), поэтому path-локации панели ОБЯЗАНЫ
  # жить здесь. Если их оставить только в panel-блоке 4443, панель станет
  # недостижимой по имени — location / отдаст decoy-заглушку (баг 28.10:
  # «https://example.com/vladufqa/ открылась заглушка»).
  local _panel_locs=""
  if [[ -n "${PANEL_DOMAIN:-}" && "$origin" == "$PANEL_DOMAIN" && -n "${PANEL_PORT:-}" && -n "${PANEL_PATH:-}" ]]; then
    _panel_locs=$(cat <<PLOCEOF
    # --- панель/подписки: путь панели на CDN-origin (см. комментарий выше) ---
    location ${PANEL_PATH} {
        proxy_pass https://127.0.0.1:${PANEL_PORT};
        proxy_ssl_verify off;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 86400;
    }
PLOCEOF
)
    if [[ -n "${SUB_PORT:-}" && -n "${SUB_PATH:-}" ]]; then
      _panel_locs+=$(cat <<SLOCEOF
    location ${SUB_PATH} {
        proxy_pass https://127.0.0.1:${SUB_PORT};
        proxy_ssl_verify off;
        proxy_ssl_server_name on;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 86400;
    }
SLOCEOF
)
    fi
  fi
  # префикс для сессионных запросов: xhttp при sessionIDPlacement=path просит
  # $path/<sessionID>?... — ловим префиксом, «$path/» без добавления, если путь
  # сам заканчивается на /
  local loc_prefix="$path/"
  [[ "$path" == */ ]] && loc_prefix="$path"
  stack_ensure
  stack_cdn_del "$origin"
  {
    echo "# >>> cdn origin=$origin cdn=$cdn path=$path inb=$inb_port decoy=$decoy_port domain=$origin"
    cat <<EOF
server {
    listen 127.0.0.1:$CDN_FE_PORT ssl;
    server_name $origin $cdn;
    ssl_certificate     $cert;
    ssl_certificate_key $key;
    include /etc/nginx/snippets/decoy-headers.conf;
    access_log $DECOY_LOG_ACCESS decoy_ext;
    error_log  /var/log/nginx/decoy-error.log;
    location = $path {
        # HEAD/GET без сессионных признаков — «проверка доступности» клиента:
        # отвечаем 200 сами (xray на пустой запрос даёт 404, и клиент
        # помечает профиль «HEAD error / неизвестная версия»)
        if (\$request_method = HEAD) { add_header Content-Type application/vnd.apple.mpegurl always; return 200 ""; }
        proxy_pass http://127.0.0.1:$inb_port;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
    # СЕССИИ xhttp: реальные запросы идут на $path/<sessionID> (sessionIDPlacement=path).
    # Точное совпадение location= их не ловит — без этого блока сессии падали
    # в decoy, клиент получал HTML и ругался «unknown version: 60» ('<'=60).
    location ^~ $loc_prefix {
        proxy_pass http://127.0.0.1:$inb_port;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
$_panel_locs
    location / {
        proxy_pass https://127.0.0.1:$decoy_port;
        proxy_ssl_verify off;
        proxy_set_header Host \$host;
    }
}
EOF
    echo "# <<< cdn domain=$origin"
  } >> "$STACK_CONF"
}

# Stream-роутер: SNI origin и cdn → единый локальный cdn_frontend.
# Reality/TLS-маршруты не трогаются; логика обратимо идемпотентна.
cdn_frontend_ensure() {
  sni_upstream_add "cdn_frontend" "$CDN_FE_PORT"
  local origin="$1" cdn="$2"
  sni_map_add "$origin" "cdn_frontend"
  [[ -n "$cdn" ]] && sni_map_add "$cdn" "cdn_frontend"
}

# Аудит согласованности CDN без исправлений: база, hosts, профиль, nginx,
# decoy и сертификат. Это read-only проверка в стиле desired/runtime state.
cdn_audit_report() {
  line; echo -e "${B}   АУДИТ CDN И DRIFT${N}"; line
  [[ -f "$XUI_DB" ]] || { err "x-ui.db не найден"; return 1; }
  cdn_profiles_load
  if (( ! ${#CDN_PROFILE_IDS[@]} )); then
    log "CDN-профилей нет — проверять нечего"; return 0
  fi
  local id proto origin cdn path tpl dport port st host ipath haddr hsni hhost hsec blk cert key issues=0
  for id in "${CDN_PROFILE_IDS[@]}"; do
    proto=$(cdn_profile_field "$id" 2); origin=$(cdn_profile_field "$id" 3)
    cdn=$(cdn_profile_field "$id" 4); path=$(cdn_profile_field "$id" 5)
    tpl=$(cdn_profile_field "$id" 6); dport=$(cdn_profile_field "$id" 7)
    echo; echo "CDN #$id ($proto, провайдер: $(cdn_provider_label "$(cdn_profile_field "$id" 8)")): origin=$origin cdn=$cdn path=$path"
    if ! sqlite3 "$XUI_DB" "SELECT 1 FROM inbounds WHERE id=$id AND enable=1;" 2>/dev/null | grep -q 1; then
      err "  DRIFT: inbound отсутствует или выключен"; issues=$((issues+1)); continue
    fi
    read -r host ipath port st <<<"$(sqlite3 -separator ' ' "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.xhttpSettings.host'),''),COALESCE(json_extract(stream_settings,'\$.xhttpSettings.path'),''),port,COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)"
    [[ "$host" == "$origin" ]] && log "  DB host: OK" || { err "  DRIFT: DB host=$host (ожидался $origin)"; issues=$((issues+1)); }
    [[ "$ipath" == "$path" ]] && log "  DB path: OK" || { err "  DRIFT: DB path=$ipath (ожидался $path)"; issues=$((issues+1)); }
    IFS='|' read -r haddr hsni hhost hsec <<<"$(sqlite3 -separator '|' "$XUI_DB" "SELECT COALESCE(address,''),COALESCE(sni,''),COALESCE(host_header,''),COALESCE(security,'') FROM hosts WHERE inbound_id=$id AND port=443 LIMIT 1;" 2>/dev/null || true)"
    [[ "$haddr" == "$cdn" && "$hsni" == "$cdn" && "$hhost" == "$cdn" && "$hsec" == "tls" ]] && log "  hosts: OK" || { err "  DRIFT: hosts address/sni/host/security = $haddr/$hsni/$hhost/$hsec"; issues=$((issues+1)); }
    blk=$(sed -n "/# >>> cdn .*domain=${origin//./\.}/,/# <<< cdn/p" "$STACK_CONF" 2>/dev/null || true)
    [[ -n "$blk" && "$blk" == *"location ^~"* ]] && log "  nginx block: OK" || { err "  DRIFT: nginx CDN-блок отсутствует или неполон"; issues=$((issues+1)); }
    stack_decoy_meta "$origin" >/dev/null 2>&1 && log "  decoy $origin: OK" || { err "  DRIFT: decoy $origin отсутствует"; issues=$((issues+1)); }
    cert_preflight "$origin" >/dev/null 2>&1 && log "  certificate $origin: OK (domain/expiry/key)" || { err "  DRIFT: сертификат $origin не прошёл проверку домена/срока/ключа"; issues=$((issues+1)); }
  done
  echo; if (( issues )); then err "Аудит завершён: проблем $issues"; return 1; fi
  log "Аудит завершён: CDN-профили согласованы"
}

# Полный read-only аудит стека: inbound/hosts/SNI/CDN/decoy/certs/services/UFW.
stack_full_audit() {
  line; echo -e "${B}   ПОЛНЫЙ АУДИТ СТЕКА (READ-ONLY)${N}"; line
  local issues=0 id proto port listen en st dom backend cert key exp svc _ss d _crt _left certn dbbad
  [[ -f "$XUI_DB" ]] || { err "x-ui.db не найден"; return 1; }
  echo "[ Inbounds / hosts ]"
  while IFS='|' read -r id proto port listen en st; do
    [[ -n "$id" ]] || continue
    if [[ "$en" != 1 ]]; then warn "#${id} $proto:$port — disabled"; continue; fi
    [[ "$port" =~ ^[0-9]+$ && "$port" != 0 ]] || { err "#${id}: некорректный порт $port"; issues=$((issues+1)); continue; }
    # Публичные UDP-туннели (Hysteria, qwdtt/csqtt, Awg/WireGuard) должны
    # принимать трафик не только с loopback. Для них внешний listen — норма.
    case "$proto" in
      hysteria|hysteria2|qwdtt|csqtt|awg|wireguard|amnezia|amneziawg) ;;
      # tproxy: caddy tg web proxy слушает *:11443 ПО ДИЗАЙНУ; снаружи порт
      # закрыт UFW (доктрина «всё за 443»), внутрь ходит nginx по loopback —
      # не замечание (история 28.10: фальшивые «слушает не loopback»).
      tproxy) ;;
      *)
        if [[ "$port" != 443 && "$listen" != 127.0.0.1 ]]; then
          warn "#${id} $proto:$port — слушает не loopback"; issues=$((issues+1))
        fi
        ;;
    esac
    if grep -Eqi '"security"[[:space:]]*:[[:space:]]*"(tls|reality)"' <<<"$st"; then
      cert=$(grep -oE '"certificateFile"[[:space:]]*:[[:space:]]*"[^"]+"' <<<"$st" | head -1 | sed -E 's/.*"([^"]+)"/\1/')
      key=$(grep -oE '"keyFile"[[:space:]]*:[[:space:]]*"[^"]+"' <<<"$st" | head -1 | sed -E 's/.*"([^"]+)"/\1/')
      if [[ "$st" == *'"security":"tls"'* && ( -z "$cert" || ! -f "$cert" || -z "$key" || ! -f "$key" ) ]]; then
        warn "#${id}: TLS-сертификат/ключ не найден"; issues=$((issues+1))
      fi
      if [[ "$st" == *'"security":"tls"'* ]]; then
        dom=$(grep -oE '"serverName"[[:space:]]*:[[:space:]]*"[^"]+"' <<<"$st" | head -1 | sed -E 's/.*"([^"]+)"/\1/')
        if [[ -n "$dom" ]] && ! cert_preflight "$dom" >/dev/null 2>&1; then
          warn "#${id}: сертификат не прошёл проверку домена/срока/ключа ($dom)"; issues=$((issues+1))
        fi
      fi
    fi
    # hosts-строки в панели — генератор ссылок подписок, НЕ маршрутизация
    # (она живёт в sni-router.conf + stream_settings). Модель пользователя:
    # минимум hosts (одна строка) — отсутствие строки инбаунда не проблема.
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,port,COALESCE(listen,''),enable,COALESCE(stream_settings,'') FROM inbounds ORDER BY id;" 2>/dev/null || true)
  echo "[ SNI / nginx ]"
  if command -v nginx >/dev/null 2>&1; then nginx -t >/dev/null 2>&1 && log "nginx -t: OK" || { err "nginx -t: FAIL"; issues=$((issues+1)); }; fi
  [[ -f "$SNI_CONF" ]] && log "SNI-конфиг: найден" || { warn "SNI-конфиг отсутствует"; issues=$((issues+1)); }
  echo "[ Services ]"
  for svc in nginx x-ui; do
    systemctl is-active --quiet "$svc" 2>/dev/null && log "$svc: active" || warn "$svc: не active"
  done
  echo "[ Listening ports ]"
  while IFS='|' read -r id proto port listen en; do
    [[ "$en" == 1 && "$port" =~ ^[0-9]+$ && "$port" != 0 ]] || continue
    # ss -t видит только TCP: для UDP-протоколов слушателя ищем через -u,
    # иначе здоровый UDP-инбаунд помечается «не слушает».
    _ss="-ltnup"; is_udp_proto "$proto" && _ss="-lnup"
    # До 8 попыток с паузой 2 с (макс. 16 с) — ТОЛЬКО для провалившихся
    # портов: здоровый слушатель находится с первой попытки, прогоны
    # не замедляются. После рестарта x-ui LucX в стартовом окне пересоздаёт
    # хендлеры инбаундов: caddy-sidecar tproxy (11443) и TLS-инбаунды
    # привязываются дольше 6 с (история 28.10: 3×2 с ловили «сокет не
    # слушает» на живых портах 37039/11443; фактически оба слушали).
    local _tries=0 _up=false
    while (( _tries < 8 )); do
      if ss "$_ss" 2>/dev/null | grep -Eq ":${port}[[:space:]]"; then _up=true; break; fi
      _tries=$((_tries+1))
      (( _tries == 1 )) && echo "  … #$id $proto:$port пока не отвечает, перепроверяю (до 16 с)…"
      (( _tries < 8 )) && sleep 2
    done
    if [[ "$_up" != true ]]; then
      warn "#${id} $proto:$port — сокет не слушает"; issues=$((issues+1))
    elif (( _tries > 0 )); then
      log "#${id} $proto:$port — socket OK (поднялся при перепроверке)"
    else
      log "#${id} $proto:$port — socket OK"
    fi
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,port,COALESCE(listen,''),enable FROM inbounds WHERE enable=1 AND port>0;" 2>/dev/null || true)
  echo "[ CDN ]"
  cdn_audit_report || issues=$((issues+1))
  echo "[ CDN profile orphans ]"
  if [[ -s "$CDN_PROFILES" ]]; then
    while IFS='|' read -r id proto origin cdn path tpl dport; do
      [[ "$id" =~ ^[0-9]+$ ]] || continue
      if ! sqlite3 "$XUI_DB" "SELECT 1 FROM inbounds WHERE id=$id;" 2>/dev/null | grep -q 1; then
        warn "orphan CDN profile #$id ($origin → $cdn)"; issues=$((issues+1))
      fi
    done < "$CDN_PROFILES"
  fi
  echo "[ AmneziaWG ]"
  awg_audit
  (( ${AWG_AUDIT_ISSUES:-0} > 0 )) && issues=$((issues+AWG_AUDIT_ISSUES))
  echo "[ Certificates ]"
  if [[ -d /etc/letsencrypt/live ]]; then
    certn=0
    for d in /etc/letsencrypt/live/*; do
      [[ -d "$d" ]] || continue; certn=$((certn+1)); _crt="$d/fullchain.pem"
      [[ -f "$_crt" ]] || { err "$(basename "$d"): fullchain отсутствует"; issues=$((issues+1)); continue; }
      _left=$((($(date -d "$(openssl x509 -enddate -noout -in "$_crt" 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0)-$(date +%s))/86400))
      if (( _left < 0 )); then
        err "$(basename "$d"): сертификат просрочен"; issues=$((issues+1))
      elif (( _left < 14 )); then
        warn "$(basename "$d"): истекает через $_left дн"
      else
        log "$(basename "$d"): $_left дн"
      fi
    done
    (( certn == 0 )) && warn "Сертификатов нет"
  else
    warn "/etc/letsencrypt/live отсутствует"
  fi
  echo "[ DB JSON ]"
  dbbad=$(sqlite3 -readonly -cmd '.timeout 3000' "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE enable=1 AND (port IS NULL OR port<=0 OR (COALESCE(settings,'') <> '' AND json_valid(settings)=0) OR (COALESCE(stream_settings,'') <> '' AND json_valid(stream_settings)=0));" 2>/dev/null || echo -1)
  if [[ "$dbbad" == 0 ]]; then
    log "JSON и порты inbounds валидны"
  elif [[ "$dbbad" == "-1" ]]; then
    warn "не удалось проверить JSON/порты inbounds"; issues=$((issues+1))
  else
    err "проблемные inbounds: $dbbad"; issues=$((issues+1))
  fi
  echo "[ UFW ]"
  if command -v ufw >/dev/null 2>&1; then ufw status | head -1; else warn "ufw не установлен"; fi
  echo; if (( issues )); then err "Полный аудит: проблем $issues"; return 1; fi
  log "Полный аудит: критических проблем не найдено"
}

# Ждём, пока ВСЕ включённые инбаунды начнут слушать (deadline сек, полл 3 с).
# Возвращает 0 — всё слушает, 1 — дедлайн истёк. Нужен после рестарта x-ui:
# перепривязываются не только «мёртвые» порты, но и живые, поэтому сразу
# после рестарта контрольный аудит ловит сокеты в моменте.
stack_wait_ports() {   # [deadline_sec]
  # LucX в стартовом окне пересоздаёт обработчики инбаундов через xray API:
  # порт может подняться и снова исчезнуть (ядро xray при этом не рестартует,
  # в journal это не видно). Поэтому сходимость = ДВА чистых прохода ПОДРЯД.
  # Быстро: полл 1 с, один общий снимок ss на проход (вместо ss на порт).
  local deadline="${1:-60}" waited=0 miss streak=0 _pid _proto _port _snap
  while :; do
    miss=0
    _snap="$(ss -ltnp 2>/dev/null; ss -lnup 2>/dev/null)"
    while IFS='|' read -r _pid _proto _port; do
      [[ -n "$_pid" ]] || continue
      [[ "$_port" =~ ^[0-9]+$ && "$_port" != 0 ]] || continue
      grep -Eq ":${_port}[[:space:]]" <<<"$_snap" || { miss=1; break; }
    done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,port FROM inbounds WHERE enable=1 AND port>0;" 2>/dev/null || true)
    if (( miss == 0 )); then
      (( streak >= 1 )) && return 0
      streak=$((streak+1))
    else
      streak=0
    fi
    (( waited >= deadline )) && return 1
    # Живой прогресс: тишина до 60 с выглядит как зависание (28.10).
    (( waited > 0 && waited % 10 == 0 )) && log "  … всё ещё жду сходимости сокетов (${waited}/${deadline} с)…"
    sleep 1; waited=$((waited+1))
  done
}

# ⚡ ПРОВЕРКА И ПОЧИНКА одним действием: полный read-only аудит → безопасная
# автопочинка найденного → контрольный аудит с дельтой. Принципы:
#   • чиним только детерминированное: упавшие сервисы, серты/decoy инбаундов
#     (sync_inbound_certs), CDN-дрейф (cdn_repair), отсутствующие UDP-правила
#     UFW, пересборку xray-конфига (рестарт x-ui) для мёртвых сокетов;
#   • НЕ выпускаем сертификаты LE (квоты/DNS — раздел 3) и не правим битый
#     nginx-конфиг вслепую — только показываем причину.
stack_check_fix() {
  line; echo -e "${B}   ПРОВЕРКА И ПОЧИНКА (одним действием)${N}"; line
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || { err "x-ui.db не найден — проверять нечего"; return 1; }
  local _a1 _a2 before after
  _a1="$(mktemp /tmp/stack-doctor.XXXXXX)"; _a2="$(mktemp /tmp/stack-doctor.XXXXXX)"
  log "Этап 1/3: полная проверка стека (read-only)…"
  stack_full_audit > "$_a1" 2>&1 || true
  cat "$_a1"
  # Исключаем итоговую строку аудита «[x] Полный аудит: проблем N» —
  # иначе счётчик завышен на 1 («было 5 → осталось 4» при 4 реальных).
  before=$(grep -E '\[!\]|\[x\]' "$_a1" 2>/dev/null | grep -vc 'Полный аудит: проблем' || true)
  before="${before:-0}"
  if (( before == 0 )); then
    rm -f "$_a1" "$_a2"
    log "Проблем не найдено — починка не требуется"
    return 0
  fi
  echo
  # Без промежуточных вопросов: сам пункт меню называется «проверить и починить»,
  # выбор пункта — уже согласие на безопасную автопочинку.
  log "Найдено замечаний: $before — применяю безопасную автопочинку"

  log "Этап 2/3: починка…"
  # Автопилот на время починки (динамическая область видимости: видят все
  # вызываемые функции, на выходе снимается сам). Гарантия: одноразовый поток
  # «проверить и починить» НИКОГДА не останавливается вопросом/Enter —
  # certify-путь (cert_issue/cert_error_pause) молча деградирует в warn.
  local STACK_AUTOPILOT=1
  local svc id proto port row dports="" _ss waited=0 restarted=0
  # 1) Упавшие сервисы
  for svc in nginx x-ui; do
    if ! systemctl is-active --quiet "$svc" 2>/dev/null; then
      systemctl start "$svc" 2>/dev/null || true
      if systemctl is-active --quiet "$svc" 2>/dev/null; then
        log "  сервис $svc поднят"
      else
        err "  сервис $svc не поднимается — смотрите journalctl -u $svc -n 20"
      fi
    fi
  done
  # 2) Серты/decoy инбаундов (молчит, если чинить нечего)
  sync_inbound_certs || true
  # 3) CDN-дрейф (SNI-маршрут, http-блок, hosts, путь; сам делает reload);
  #    quiet=1 — без интерактивных вопросов внутри одноразовой починки
  cdn_repair 1 0 || true
  cdn_repair 1 0 || true
  # 3b) Reality в подключениях: serverNames локального Reality сверяется с
  #     доменом хоста (расхождение = битые клиентские ссылки). Внешний — мимо.
  reality_sni_repair || true
  # 4) UDP-порты без правил UFW
  while IFS='|' read -r id proto port; do
    [[ -n "$id" && "$port" =~ ^[0-9]+$ && "$port" != 0 ]] || continue
    is_udp_proto "$proto" || continue
    if ! ufw status 2>/dev/null | awk -v p="$port" '$0 ~ ("[[:space:]]" p "/udp([[:space:]]|$)") || $0 ~ ("[[:space:]]" p "([[:space:]]|$)") {found=1} END{exit !found}'; then
      fw_allow "$port" udp "udp-инбаунд #$id"
      log "  UDP/$port открыт в UFW (инбаунд #$id $proto)"
    fi
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,port FROM inbounds WHERE enable=1 AND port>0;" 2>/dev/null || true)
  # ВАЖНО: ufw --force enable здесь УБРАН. Если UFW был выключен, enable
  # 5) Мёртвые сокеты → пересборка xray-конфига (рестарт x-ui), затем перепроверка
  local -a dead=() still=() pending=()
  while IFS='|' read -r id proto port; do
    [[ "$port" =~ ^[0-9]+$ && "$port" != 0 ]] || continue
    _ss="-ltnup"; is_udp_proto "$proto" && _ss="-lnup"
    ss "$_ss" 2>/dev/null | grep -Eq ":${port}[[:space:]]" || dead+=("$id|$proto|$port")
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,port FROM inbounds WHERE enable=1 AND port>0;" 2>/dev/null || true)
  if (( ${#dead[@]} )); then
    for row in "${dead[@]}"; do dports+="${row##*|} "; done
    log "  не слушаются порты: ${dports% } — пересобираю конфиг xray (рестарт x-ui)"
    restarted=1
    systemctl restart x-ui 2>/dev/null || true
    # xray с Reality/туннелями поднимает сокеты долго (trusttunnel — до ~15 с):
    # фиксированный sleep 3 ловил момент «раздевания» и давал ложные
    # «сокет не слушает». Ждём до 60 с.
    still=("${dead[@]}")
    while (( ${#still[@]} )) && (( waited < 60 )); do
      sleep 3; waited=$((waited+3))
      pending=()
      for row in "${still[@]}"; do
        IFS='|' read -r id proto port <<<"$row"
        _ss="-ltnup"; is_udp_proto "$proto" && _ss="-lnup"
        if ss "$_ss" 2>/dev/null | grep -Eq ":${port}[[:space:]]"; then
          log "  #$id $proto:$port — поднялся (через ${waited}с)"
        else
          pending+=("$row")
        fi
      done
      still=("${pending[@]}")
    done
    if (( ${#still[@]} )); then
      warn "  не поднялось автоматически (протокол не поддерживается ядром или битый конфиг):"
      for row in "${still[@]}"; do
        IFS='|' read -r id proto port <<<"$row"
        warn "    #$id $proto:$port — причины: journalctl -u x-ui | grep $port"
      done
    fi
  fi
  # 5b) Рестарт перекидывает ВСЕ сокеты, включая живые: ждём сходимости всех
  #     включённых портов, иначе контрольный аудит ловит порт в моменте
  #     («то слушает, то не слушает» между соседними проверками).
  if (( restarted )); then
    log "  жду сходимости всех сокетов (до 60 с, 2 стабильных прохода)…"
    stack_wait_ports 60 || warn "  часть сокетов не поднялась за 60 с — см. контрольный аудит"
  fi
  # 5c) hosts (кроме CDN): общая группа «один хост» — строка есть у каждого
  #     TCP-инбаунда; отсутствующие/оторванные от группы пересоздаются.
  #     CDN-строки не трогаем — их уже починил cdn_repair (шаг 3).
  hosts_repair_stack || true
  # 5d) AmneziaWG: UFW-правила портов; не поднятые kernel-интерфейсы awg<id>
  #     лечатся рестартом x-ui (панель пересоздаёт их из БД сама).
  awg_repair || true
  # 6) Битый nginx-конфиг не чиним вслепую
  if ! nginx -t >/dev/null 2>&1; then
    err "  nginx -t: FAIL — конфиг битый, правится вручную (nginx -T покажет место)"
  fi

  log "Этап 3/3: контрольная проверка…"
  stack_full_audit > "$_a2" 2>&1 || true
  cat "$_a2"
  after=$(grep -E '\[!\]|\[x\]' "$_a2" 2>/dev/null | grep -vc 'Полный аудит: проблем' || true)
  after="${after:-0}"
  rm -f "$_a1" "$_a2"
  echo
  if (( after == 0 )); then
    log "Готово: было замечаний $before → осталось 0"
  elif (( after < before )); then
    log "Готово: было замечаний $before → осталось $after (остаток расшифрован выше)"
  else
    warn "Готово: было замечаний $before → осталось $after (автопочинка здесь не помогает — см. выше)"
  fi
  (( after == 0 ))
}

# Проверка и починка CDN-маршрутизации по профилям: SNI-map, upstream,
# http-блок, decoy. Живой тест: путь → xray (любой HTTP-ответ), остальное → decoy.
#   quiet=1 — без вопросов/логов восстановления (вызов из автопутей)
cdn_repair() {   # [quiet] [noreload]
  # quiet=1    — без вопросов/логов восстановления (вызов из автопутей)
  # noreload=1 — только конфиги, БЕЗ старта/reload nginx (вызов из середины п.1)
  local quiet="${1:-0}" noreload="${2:-0}"
  cdn_profiles_load
  (( ${#CDN_PROFILE_IDS[@]} )) || { (( quiet )) || log "CDN-профилей нет — проверять нечего"; return 0; }
  local fixed=0 id proto origin cdn path tpl dport port cp_line cert key code
  for id in "${CDN_PROFILE_IDS[@]}"; do
    proto=$(cdn_profile_field "$id" 2) ; origin=$(cdn_profile_field "$id" 3)
    cdn=$(cdn_profile_field "$id" 4)   ; path=$(cdn_profile_field "$id" 5)
    tpl=$(cdn_profile_field "$id" 6)   ; dport=$(cdn_profile_field "$id" 7)
    # 1) SNI-маршрут origin/cdn → cdn_frontend
    if ! grep -qE "^[[:space:]]+${origin//./\\.}[[:space:]]+cdn_frontend;" "$SNI_CONF" 2>/dev/null; then
      [[ -f "$SNI_CONF" ]] || { (( quiet )) || err "CDN #$id: нет $SNI_CONF"; continue; }
      cdn_frontend_ensure "$origin" "$cdn"; fixed=1
      (( quiet )) || warn "  CDN #$id: восстановлен SNI-маршрут $origin → cdn_frontend (маршрут отсутствовал!)"
    fi
    grep -q "^upstream cdn_frontend " "$SNI_CONF" 2>/dev/null || { sni_upstream_add "cdn_frontend" "$CDN_FE_PORT"; fixed=1; }
    # 2) http-блок в stack.conf (+ в блоке обязателен location ^~: сессии
    #    xhttp идут на $path/<sessionID> и без него падают в decoy)
    local _blk=""
    _blk=$(sed -n "/# >>> cdn .*domain=${origin//./\\.}/,/# <<< cdn/p" "$STACK_CONF" 2>/dev/null || true)
    if [[ -z "$_blk" || "$_blk" != *"location ^~"* ]]; then
      port=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT port FROM inbounds WHERE id=$id;" 2>/dev/null || true)
      cp_line=$(cert_paths "$origin") || true
      if [[ -z "$port" || -z "$cp_line" ]]; then
        if [[ -n "$_blk" ]]; then
          (( quiet )) || warn "  CDN #$id: блок $origin устарел (нет location ^~ — сессии падали в decoy), но для пересборки нет серта $origin или порта инбаунда"
        else
          (( quiet )) || warn "  CDN #$id: http-блок отсутствует, но нет серта $origin или порта инбаунда — заполни и повтори"
        fi
        continue
      fi
      cert="${cp_line%% *}"; key="${cp_line##* }"
      # decoy: живой блок уже есть? если нет — пересоздаём по профилю
      stack_decoy_meta "$origin" >/dev/null 2>&1 || {
        [[ "$dport" =~ ^[0-9]+$ ]] || dport=$((47000 + id))
        while ss -tlnH "sport = :$dport" 2>/dev/null | grep -q .; do dport=$((dport+1)); done
        mk_decoy "$dport" "$origin" "$cert" "$key" "/var/www/decoy-cdn-$id" "$(decoy_tpl_for "$origin")" >/dev/null 2>&1 || dport=0
      }
      stack_cdn_upsert "$origin" "$cdn" "$path" "$port" "${dport:-0}" "$cert" "$key"
      fixed=1
      if [[ -n "$_blk" ]]; then
        (( quiet )) || warn "  CDN #$id: блок $origin пересобран (добавлен location ^~ — сессии xhttp идут в xray, не в decoy)"
      else
        (( quiet )) || warn "  CDN #$id: восстановлен http-блок $origin (путь $path → 127.0.0.1:$port)"
      fi
      # обновить профиль актуальным decoy-портом
      cdn_profile_save_add "$id" "$proto" "$origin" "$cdn" "$path" "$tpl" "${dport:-0}" "$(cdn_profile_provider "$id")"
    fi
    # 3) hosts-строка: address/sni/host_header = CDN-домен, security=tls явно
    #    (в нашей схеме TLS терминирует nginx; 'same' унаследовал бы none),
    #    remark = CDN_<proto>
    local _ha="" _hs="" _hh="" _hsec=""
    IFS='|' read -r _ha _hs _hh _hsec <<<"$(sqlite3 -cmd '.timeout 3000' -separator '|' "$XUI_DB" \
      "SELECT COALESCE(address,''),COALESCE(sni,''),COALESCE(host_header,''),COALESCE(security,'') FROM hosts WHERE inbound_id=$id AND port=443 ORDER BY id LIMIT 1;" 2>/dev/null || true)"
    if [[ "$_ha" != "$cdn" || "$_hs" != "$cdn" || "$_hh" != "$cdn" || "$_hsec" != "tls" ]]; then
      hosts_cdn_upsert "$id" "$cdn" "$proto"
      fixed=1
      (( quiet )) || warn "  CDN #$id: hosts-запись исправлена → address/sni/host=$cdn, security=tls (было: addr=${_ha:-пусто}, sni=${_hs:-пусто}, sec=${_hsec:-наследуется})"
    fi
    # 4) путь/хост инбаунда обязаны совпадать с профилем: nginx-блок проксирует
    #    ровно $path, а xray отвечает только на свой transport-path
    local _ipath="" _ihost=""
    IFS='|' read -r _ipath _ihost <<<"$(sqlite3 -cmd '.timeout 3000' -separator '|' "$XUI_DB" \
      "SELECT COALESCE(json_extract(stream_settings,'\$.xhttpSettings.path'),''),COALESCE(json_extract(stream_settings,'\$.xhttpSettings.host'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)"
    if [[ "$_ipath" != "$path" || "$_ihost" != "$origin" ]]; then
      local _xw=1; systemctl is-active --quiet x-ui 2>/dev/null || _xw=0
      (( _xw )) && { systemctl stop x-ui >/dev/null 2>&1 || true; sleep 1; }
      sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
        "UPDATE inbounds SET stream_settings=json_set(COALESCE(stream_settings,'{}'),'\$.xhttpSettings.path','$(sql_escape "$path")','\$.xhttpSettings.host','$(sql_escape "$origin")') WHERE id=$id;" 2>/dev/null || true
      (( _xw )) && { systemctl start x-ui >/dev/null 2>&1 || true; sleep 2; }
      fixed=1
      (( quiet )) || warn "  CDN #$id: путь инбаунда приведён к профилю (было: path=${_ipath:-пусто}, host=${_ihost:-пусто} → $path, $origin)"
    fi
    # 5) инбаунд должен быть без security (TLS у nginx)
    if (( ! quiet )); then
      local _sec=""; _sec=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
        "SELECT COALESCE(json_extract(stream_settings,'\$.security'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
      if [[ -n "$_sec" && "$_sec" != "none" ]]; then
        warn "  CDN #$id: в инбаунде security=$_sec — CDN-режим требует none/пусто! TLS у nginx, xray принимает голый HTTP."
        warn "     Исправь: п.2 → 2 (починить инбаунд) или заново ответь на вопрос CDN в п.1."
      fi
      local _ext=""; _ext=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
        "SELECT json_extract(stream_settings,'\$.externalProxy') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
      [[ -n "$_ext" && "$_ext" != "null" ]] && warn "  CDN #$id: в stream есть externalProxy — он уводит трафик мимо nginx-маршрута, должен быть удалён"
    fi
    # 6) живой тест через локальный фронтенд
    if (( ! quiet )); then
      code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 6 "https://127.0.0.1:$CDN_FE_PORT$path" -H "Host: $origin" 2>/dev/null || true)
      code="${code:-000}"
      if [[ "$code" == "000" || "$code" == "502" || "$code" == "503" ]]; then
        warn "  CDN #$id: ПУТЬ $path → ${code} — xray не принял соединение. Причины:"
        warn "     • в инбаунде #$id остался security=tls (должен быть none/пусто) — прогони п.2 → 2 (починить) или пункт 1"
        warn "     • x-ui/xray не активен, или инбаунд #$id не слушает порт"
      else
        : # рутина: путь отвечает xray — молча
      fi
      # ГЛАВНЫЙ тест: сессия $path/<sid> обязана уходить в xray, а не в decoy.
      # Если в ответ HTML (начинается с '<' = 60) — клиент увидит «unknown version: 60».
      local _sess_url="https://127.0.0.1:$CDN_FE_PORT${path%/}/sm-selfcheck-0000"
      local _sess_code="" _sess_head=""
      _sess_code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 6 "$_sess_url" -H "Host: $origin" 2>/dev/null || true)
      _sess_code="${_sess_code:-000}"
      _sess_head=$(curl -sk --max-time 6 "$_sess_url" -H "Host: $origin" 2>/dev/null | head -c 15 || true)
      if [[ "$_sess_code" == "200" && "$_sess_head" == "<"* ]]; then
        warn "  CDN #$id: запрос СЕССИИ ($path/<sid>) получает HTML decoy — НЕ доходит до xray!"
        warn "     В блоке нет location ^~ $path/ — прогони «Сверить и починить» (п.2 → 4 → 1)"
      elif [[ "$_sess_code" == "000" || "$_sess_code" == "502" || "$_sess_code" == "503" ]]; then
        warn "  CDN #$id: сессия $path/<sid> → $_sess_code — xray не принял (проверь x-ui и порт инбаунда)"
      else
        : # рутина: сессия доходит до xray — молча
      fi
      code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 6 "https://127.0.0.1:$CDN_FE_PORT/ne-pyt" -H "Host: $origin" 2>/dev/null || true)
      code="${code:-000}"
      # 404 от decoy — норма: UA-блок отдаёт пустую 404 сканерам (curl/wget)
      if [[ "$code" == "200" || "$code" == "301" || "$code" == "302" || "$code" == "401" || "$code" == "403" || "$code" == "404" ]]; then
        : # рутина: прочие пути уходят в decoy — молча
      else
        warn "  CDN #$id: прочие пути → $code (ожидался decoy) — проверь decoy-блок $origin"
      fi
    fi
  done
  # noreload=1 — вызов из середины п.1: nginx там ещё остановлен, а поднимать его
  # обязан штатный шаг ПОСЛЕ ensure_stream_include и всех правок конфигов, иначе
  # stream-секция (443/SNI-роутер) не загрузится и снаружи всё будет недоступно.
  if (( ! noreload )); then
    (( fixed )) && nginx_reload || true
  fi
  return 0
}

# Проверить, не занят ли домен ORIGIN существующей настройкой панели:
# hosts-записями и SNI/host-полями активных инбаундов. skip_id нужен
# при редактировании текущего CDN-инбаунда, чтобы он не конфликтовал сам с собой.
cdn_origin_in_panel() {   # <domain> [skip_inbound_id]
  local domain="${1,,}" skip_id="${2:-0}"
  [[ -n "$domain" && -f "$XUI_DB" ]] || return 1
  sqlite3 "$XUI_DB" "
    SELECT 1 FROM hosts
      WHERE lower(COALESCE(address,''))='$domain'
         OR lower(COALESCE(sni,''))='$domain'
         OR lower(COALESCE(host_header,''))='$domain'
    UNION ALL
    SELECT 1 FROM inbounds
      WHERE enable=1 AND id!=$skip_id AND (
        lower(COALESCE(json_extract(stream_settings,'$.tlsSettings.serverName'),''))='$domain'
        OR lower(COALESCE(json_extract(stream_settings,'$.xhttpSettings.host'),''))='$domain'
        OR EXISTS (SELECT 1 FROM json_each(COALESCE(json_extract(stream_settings,'$.realitySettings.serverNames'),'[]'))
                   WHERE lower(value)='$domain')
      ) LIMIT 1;" 2>/dev/null | grep -q 1
}

# Вопросы CDN-профиля: домены + путь + шаблон decoy. Заполняет глобальные
# CDN_ORIGIN/CDN_DOM/CDN_PATH/CDN_TPL. Не-TTY → детерминированные дефолты.
# Провайдер CDN — кто терминирует TLS от клиентов перед нашим nginx:
#   beget | yandex | other. Влияет на подсказки настройки у провайдера,
#   сохраняется 8-м полем CDN-профиля. CDN_PRE_PROVIDER задаёт ответ заранее
#   (неинтерактивные сценарии), пусто/не-TTY → other.
cdn_ask_provider() {   # → CDN_PROVIDER
  if [[ -n "${CDN_PRE_PROVIDER:-}" ]]; then
    CDN_PROVIDER="$CDN_PRE_PROVIDER"
    return 0
  fi
  if [[ ! -t 0 ]]; then
    CDN_PROVIDER="other"
    return 0
  fi
  local pv=""
  echo
  echo "  Провайдер CDN (кто принимает TLS от клиентов перед сервером):"
  echo "   1) Beget"
  echo "   2) Yandex Cloud"
  echo "   3) Другой / свой"
  ask pv "Выбор [1/2/3]" "1" '^[123]$'
  case "$pv" in
    2) CDN_PROVIDER="yandex" ;;
    3) CDN_PROVIDER="other" ;;
    *) CDN_PROVIDER="beget" ;;
  esac
}

cdn_ask_profile() {   # <id> <proto>
  local id="$1" proto="$2" base="${PANEL_DOMAIN:-$(xui_get webDomain 2>/dev/null || true)}"
  [[ "$base" == *.example.* ]] && base="exemple.com"
  cdn_ask_provider
  case "$CDN_PROVIDER" in
    beget)
      echo "  Beget: в панели Beget включи CDN для cdn-домена (CNAME на их edge),"
      echo "  origin = ORIGIN-домен, HTTPS к origin на порт 443, кэш выключи"
      echo "  (правило «не кэшировать»), POST/uploads разрешены (packet-up)."
      ;;
    yandex)
      echo "  Yandex Cloud: создай CDN-ресурс — origin = ORIGIN-домен (HTTPS, порт 443),"
      echo "  дополнительный домен = cdn-домен (CNAME → *.edgecdn.ru), сертификат на стороне"
      echo "  Яндекса (LE от Яндекса или свой), кэш выключи, Host/SNI к origin = ORIGIN."
      ;;
  esac
  if [[ -n "${CDN_PRE_CDN:-}" && -n "${CDN_PRE_ORIGIN:-}" ]]; then
    CDN_DOM="$CDN_PRE_CDN"; CDN_ORIGIN="$CDN_PRE_ORIGIN"
  else
    echo
    echo -e "${B}CDN-профиль #$id ($proto, transport=xhttp):${N}"
    ask CDN_DOM   "Домен, привязанный к CDN (например cdn.$base)"  "cdn.$base"  '^[a-zA-Z0-9.-]+$'
    ask CDN_ORIGIN "ORIGIN-домен (A-запись → этот сервер)"          "$base"   '^[a-zA-Z0-9.-]+$'
  fi
  # ORIGIN не должен совпадать ни с одним доменом, уже занятым панелью.
  if cdn_origin_in_panel "$CDN_ORIGIN"; then
    warn "ORIGIN $CDN_ORIGIN уже используется в настройках панели/инбаундов. Выбери отдельный свободный домен, иначе существующий SNI/маршрут может сломаться."
    return 1
  fi
  local def_path; def_path=$(cdn_default_path "$CDN_ORIGIN")
  if [[ -n "${CDN_PRE_PATH:-}" ]]; then
    CDN_PATH="$CDN_PRE_PATH"
  else
    local pm=""
    if [[ -t 0 ]]; then
      echo
      echo "  Путь транспорта (секретный маршрут xray):"
      echo "   1) По домену: $def_path"
      echo "   2) Сгенерировать автоматически"
      echo "   3) Ввести вручную"
      ask pm "Выбор [1/2/3]" "1" '^[123]$'
    else
      pm="1"
    fi
    case "$pm" in
      2) CDN_PATH="/api/stream/$(gen_hex 6).m3u8" ;;
      3) ask CDN_PATH "Путь (начинается с /)" "$def_path" '^/[A-Za-z0-9._/-]+$' ;;
      *) CDN_PATH="$def_path" ;;
    esac
  fi
  CDN_TPL="${CDN_PRE_TPL:-${SELECTED_DECOY_TPL:-corporate}}"
  if [[ -t 0 && -z "${CDN_PRE_TPL:-}" ]]; then
    # по умолчанию предлагаем общий шаблон, выбранный ранее в анкете п.1
    decoy_template_choose CDN_TPL "Decoy для ORIGIN $CDN_ORIGIN (всё, кроме пути транспорта)" "${SELECTED_DECOY_TPL:-corporate}"
  fi
}

# Вопрос про CDN + настройка CDN-профиля. Возвращает:
#   0 — инбаунд настроен как CDN (вызвавшему пункту дальше ничего делать не надо)
#   1 — не xhttp-кандидат или пользователь ответил «нет» (продолжить обычную логику)
# CDN-вариант создаётся как VLESS+XHTTP с security=none (HTTP к Xray за nginx).
# XHTTP+TLS и XHTTP+Reality остаются отдельными режимами.
xhttp_cdn_setup() {   # <inbound_id> <proto> <port>
  local id="$1" proto="$2" port="$3"
  [[ "$proto" != "vless" ]] && return 1
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" || -z "$id" ]] && return 1
  local stream=""
  stream=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  inbound_is_xhttp_cdn_candidate "$stream" || return 1
  # Защитная проверка ДО меню: TLS/Reality не переводим в CDN/plain.
  inbound_xhttp_has_tls_or_reality "$stream" && return 1
  inbound_was_created_as_tls_xhttp "$id" && return 1
  # Любой реальный TLS/Reality в stream_settings исключает CDN-вопрос.
  # Исключение по временному ID нужно для TLS-конфигураций LucX, где security
  # может не сериализоваться как ожидается сразу после создания.
  inbound_xhttp_has_tls_or_reality "$stream" && return 1
  inbound_was_created_as_tls_xhttp "$id" && return 1
  local _was_tls=false
  # XHTTP TLS — отдельный режим. CDN для него не предлагаем и не переводим
  # security=tls в security=none: TLS должен оставаться на Xray.
  [[ "$_was_tls" == true ]] && return 1
  echo
  echo -e "${B}Инбаунд #$id ($proto): transport=xhttp${N}"
  local use_cdn=""
  if [[ -n "${CDN_PRE_ANSWER:-}" ]]; then
    use_cdn="$CDN_PRE_ANSWER"
  elif [[ "$_was_tls" == true && -t 0 ]]; then
    warn "  Сейчас в инбаунде security=tls (TLS терминирует Xray)."
    warn "  CDN-режим переведёт его в security=none: TLS будет терминировать nginx,"
    warn "  xray останется голым на 127.0.0.1 — клиенты, у которых прошлая ссылка,"
    warn "  после этого подключаются только через nginx/CDN-маршрут."
    askyn use_cdn "Это соединение будет работать через CDN?" "n"
  else
    askyn use_cdn "Это соединение будет работать через CDN?" "n"
  fi
  if [[ "$use_cdn" != true ]]; then
    log "  CDN не используется — обычная настройка (адрес/SNI = SNI-домен)"
    return 1
  fi

  # --- вопросы: CDN/ORIGIN-домены, путь транспорта, шаблон decoy ---
  cdn_ask_profile "$id" "$proto"
  local cdn_dom="$CDN_DOM" origin_dom="$CDN_ORIGIN" new_path="$CDN_PATH" _cdn_tpl="$CDN_TPL"

  # --- серт для ORIGIN: TLS терминирует nginx ---
  local cp_line="" cert="" key=""
  cp_line=$(cert_paths "$origin_dom") || true
  # Для ORIGIN=домена панели используем уже настроенный сертификат панели.
  # cert_paths может не видеть его из-за разных записей в LucX, поэтому
  # берём пару путей непосредственно из webDomain/settings.
  local _panel_dom="${PANEL_DOMAIN:-}"
  [[ -z "$_panel_dom" ]] && _panel_dom=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$_panel_dom" ]] && _panel_dom=$(xui_get subDomain 2>/dev/null || true)
  if [[ -z "$cp_line" && -n "$_panel_dom" && "$origin_dom" == "$_panel_dom" ]]; then
    cert=$(xui_get webCertFile 2>/dev/null || true)
    key=$(xui_get webKeyFile 2>/dev/null || true)
    [[ -z "$key" ]] && key=$(xui_get subKeyFile 2>/dev/null || true)
    [[ -f "$cert" && -f "$key" ]] && cp_line="$cert $key"
  fi
  if [[ -z "$cp_line" ]]; then
    cert_issue "$origin_dom" >/dev/null 2>&1 || true
    cp_line=$(cert_paths "$origin_dom") || true
  fi
  if [[ -z "$cp_line" ]]; then
    warn "  серт для $origin_dom не выпущен — nginx-фронтенд не настраиваю."
    warn "  Выпиши серт (Сертификаты → обновить) и повтори пункт; инбаунд не менялся."
    return 1
  fi
  if ! cert_preflight "$origin_dom" >/dev/null 2>&1 && [[ "$origin_dom" != "$_panel_dom" ]]; then
    warn "  сертификат ORIGIN $origin_dom не прошёл строгую проверку — CDN не применён"
    return 1
  fi
  [[ -z "$cert" ]] && cert="${cp_line%% *}"
  [[ -z "$key" ]] && key="${cp_line##* }"
  cert="${cp_line%% *}"; key="${cp_line##* }"

  # --- правки БД — только при остановленной панели ---
  local xui_was=""
  if systemctl is-active --quiet x-ui 2>/dev/null; then
    xui_was=1
    systemctl stop x-ui >/dev/null 2>&1 || true
    sleep 1
  fi
  panel_journal_capture_row inbounds "$id"   # снимок строки для отката (п.2/п.3)
  audit "cdn:inbound=$id proto=$proto origin=$origin_dom cdn=$cdn_dom path=$new_path"
  db_protect_suspend   # осознанный перевод инбаунда в CDN-режим
  # 1) security → none, tlsSettings/externalProxy → удалить (TLS теперь у nginx,
  #    externalProxy увёл бы трафик мимо nginx-маршрута), xhttp-параметры — по README CDN:
  # Уведомление о удалении externalProxy, если оно было
  if grep -q 'externalProxy' <<<""; then
    warn "  CDN #: externalProxy удалён из stream settings (требуется для CDN-режима, чтобы трафик шёл через nginx)."
  fi
  # Уведомление о удалении externalProxy, если оно было
  if grep -q ""externalProxy"" <<<""; then
    warn "  CDN #: externalProxy удалён из stream settings (требуется для CDN-режима, чтобы трафик шёл через nginx)."
  fi
  local sql="UPDATE inbounds SET stream_settings=json_set(json_remove(stream_settings,'\$.security','\$.tlsSettings','\$.externalProxy'),"
  sql+="'\$.security','none',"
  sql+="'\$.xhttpSettings.host','$origin_dom',"
  sql+="'\$.xhttpSettings.path','$new_path',"
  sql+="'\$.xhttpSettings.mode','packet-up',"
  sql+="'\$.xhttpSettings.uplinkHTTPMethod','GET',"
  sql+="'\$.xhttpSettings.uplinkChunkSize',2048,"
  sql+="'\$.xhttpSettings.uplinkDataPlacement','header',"
  sql+="'\$.xhttpSettings.uplinkDataKey','X-Data',"
  sql+="'\$.xhttpSettings.xPaddingBytes','100-1000',"
  sql+="'\$.xhttpSettings.xPaddingPlacement','queryInHeader',"
  sql+="'\$.xhttpSettings.xPaddingHeader','X-Cache',"
  sql+="'\$.xhttpSettings.xPaddingKey','_dc',"
  sql+="'\$.xhttpSettings.xPaddingMethod','tokenish',"
  sql+="'\$.xhttpSettings.xPaddingObfsMode',json('true'),"
  sql+="'\$.xhttpSettings.xmux',json('{\"maxConnections\":2,\"hKeepAliveMs\":30000,\"h2KeepAliveIdleMs\":1000,\"h2KeepAliveIntervalMs\":1000}'),"
  sql+="'\$.xhttpSettings.scMaxBufferedPosts',30)"
  sql+=" WHERE id=$id;"
  local err_out
  err_out=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "$sql" 2>&1) || {
    err "SQL: $err_out"; [[ "$xui_was" == 1 ]] && systemctl start x-ui >/dev/null 2>&1; return 1;
  }
  db_set_listen "$id" '127.0.0.1' direct 2>/dev/null || true
  db_protect_resume   # защищённые ключи (security/dest/xhttp-путь) записаны — вернуть защиту

  # 2) decoy ORIGIN-домена: всё, что не транспортный путь, — сюда
  local _cdn_decoy_port=$((47000 + id))
  while ss -tlnH "sport = :$_cdn_decoy_port" 2>/dev/null | grep -q .; do _cdn_decoy_port=$((_cdn_decoy_port+1)); done
  mk_decoy "$_cdn_decoy_port" "$origin_dom" "$cert" "$key" "/var/www/decoy-cdn-$id" "$_cdn_tpl" >/dev/null 2>&1 || _cdn_decoy_port=""
  if [[ -z "$_cdn_decoy_port" ]]; then
    warn "  decoy $origin_dom не создался — весь трафик origin пойдёт в xray-маршрут (путь) или 404"
  fi

  # 3) nginx: единый TLS-фронтенд + cdn-блок (путь → xray, остальное → decoy)
  cdn_frontend_ensure "$origin_dom" "$cdn_dom"
  stack_cdn_upsert "$origin_dom" "$cdn_dom" "$new_path" "$port" "${_cdn_decoy_port:-0}" "$cert" "$key"

  # 4) старая SNI-привязка инбаунда больше не нужна: вход только через cdn_frontend
  sed -i "/^upstream inb_${id}_backend /d" "$SNI_CONF" 2>/dev/null || true
  sed -i "/^\s*[^[:space:]]\+[[:space:]]\+inb_${id}_backend;/d" "$SNI_CONF" 2>/dev/null || true
  unset "SNI_USED[inb_${id}_backend]" 2>/dev/null || true

  # 5) hosts: адрес/SNI/Host header = CDN, security=tls (для клиента «TLS есть»)
  hosts_cdn_upsert "$id" "$cdn_dom" "$proto"
  cdn_profile_save_add "$id" "$proto" "$origin_dom" "$cdn_dom" "$new_path" "$_cdn_tpl" "${_cdn_decoy_port:-0}" "$CDN_PROVIDER"

  [[ "$xui_was" == 1 ]] && { systemctl start x-ui >/dev/null 2>&1 || true; sleep 2; }
  nginx_reload || true
  # 6) самопроверка маршрутизации (map/блок/decoy + живой curl)
  cdn_repair
  echo
  log "CDN-профиль инбаунда #$id ($proto) настроен:"
  log "  ORIGIN: $origin_dom — nginx TLS (серт origin) → путь $new_path в xray, остальное → decoy ($_cdn_tpl)"
  log "  CDN:    $cdn_dom — hosts: адрес/SNI/Host header = CDN, security=tls"
  log "  Инбаунд: security=none, listen=127.0.0.1:$port, mode=packet-up, GET+X-Data"
  log "  hosts: адрес/SNI/Host header = $cdn_dom, security=tls"
  return 0
}

# Снять CDN-режим с инбаунда: nginx-блок, decoy, SNI-маршруты origin/cdn,
# hosts-запись, профиль. Сам инбаунд остаётся (security=none — для обычного
# SNI-режима потом прогнать «Починить инбаунд»).
cdn_disable_for_inbound() {   # <id>
  local id="$1"
  local row; row=$(cdn_profile_get "$id" 2>/dev/null)
  [[ -z "$row" ]] && { warn "У инбаунда #$id нет CDN-профиля"; return 1; }
  local origin cdn dport
  origin=$(printf '%s' "$row" | cut -d'|' -f3)
  cdn=$(printf '%s' "$row" | cut -d'|' -f4)
  dport=$(printf '%s' "$row" | cut -d'|' -f7)
  stack_cdn_del "$origin"
  [[ "$dport" =~ ^[0-9]+$ && "$dport" != "0" ]] && stack_del_decoy "$origin"
  sni_map_remove "$origin"
  [[ -n "$cdn" && "$cdn" != "$origin" ]] && sni_map_remove "$cdn"
  cdn_profile_remove "$id"
  if [[ ! -s "$CDN_PROFILES" ]]; then
    sed -i "/^upstream cdn_frontend /d" "$SNI_CONF" 2>/dev/null || true
  fi
  local _lh _lng
  _lh=$(xui_local_host_row_sql)
  _lng=$(_xui_host_ng_guard)
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" "DELETE FROM hosts WHERE inbound_id=$id AND port=443 AND $_lh AND $_lng;" 2>/dev/null || true
  hosts_owned_delete "$id" 443
  nginx_reload || true
  audit "cdn:removed inbound=$id origin=$origin cdn=$cdn"
  log "CDN-режим снят с #$id (origin=$origin, cdn=$cdn)"
  warn "Инбаунд #$id остался с security=none — для обычного SNI-режима прогони «Починить инбаунд» (п.2 → 4)."
  return 0
}

# Сменить decoy CDN ORIGIN без изменения CDN-доменов и пути.
cdn_change_decoy() {   # <id>
  local id="$1" row proto origin cdn path oldtpl dport port tpl cp cert key ndport
  row=$(cdn_profile_get "$id" 2>/dev/null) || return 1
  [[ -n "$row" ]] || { err "У #$id нет CDN-профиля"; return 1; }
  proto=$(printf '%s' "$row" | cut -d'|' -f2); origin=$(printf '%s' "$row" | cut -d'|' -f3)
  cdn=$(printf '%s' "$row" | cut -d'|' -f4); path=$(printf '%s' "$row" | cut -d'|' -f5)
  oldtpl=$(printf '%s' "$row" | cut -d'|' -f6); dport=$(printf '%s' "$row" | cut -d'|' -f7)
  port=$(sqlite3 -noheader "$XUI_DB" "SELECT port FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  decoy_template_choose_impl tpl "Decoy для ORIGIN $origin" "$oldtpl" || return 1
  tpl="${tpl:-$oldtpl}"
  cp=$(cert_paths "$origin" 2>/dev/null || true)
  [[ -z "$cp" && "$origin" == "$(xui_get webDomain 2>/dev/null || true)" ]] && cp="$(xui_get webCertFile) $(xui_get webKeyFile)"
  cert="${cp%% *}"; key="${cp##* }"
  [[ -f "$cert" && -f "$key" ]] || { err "Серт ORIGIN $origin не найден"; return 1; }
  [[ "$dport" =~ ^[0-9]+$ ]] || dport=$((47000 + id))
  ndport="$dport"
  while ss -tlnH "sport = :$ndport" 2>/dev/null | grep -q .; do ndport=$((ndport+1)); done
  [[ "$ndport" != "$dport" ]] && dport="$ndport"
  mk_decoy "$dport" "$origin" "$cert" "$key" "/var/www/decoy-cdn-$id" "$tpl" || return 1
  stack_cdn_upsert "$origin" "$cdn" "$path" "$port" "$dport" "$cert" "$key"
  cdn_profile_save_add "$id" "$proto" "$origin" "$cdn" "$path" "$tpl" "$dport" "$(printf '%s' "$row" | cut -d'|' -f8)"
  nginx_reload || true
  log "CDN ORIGIN $origin: decoy обновлён ($tpl)"
}

# Мини-меню для инбаунда, у которого CDN-профиль уже есть.
cdn_existing_menu() {   # <id>
  local id="$1"
  log "Инбаунд #$id уже в CDN-режиме ($(cdn_provider_label "$(cdn_profile_provider "$id")")): $(cdn_profile_field "$id" 3) → $(cdn_profile_field "$id" 4)"
  echo "   1) Сверить и починить (маршрут/блок/hosts/путь)"
  echo "   2) Перенастроить (домены/путь/шаблон decoy)"
  echo "   3) Снять CDN-режим (инбаунд останется)"
  echo "   0) Ничего не делать"
  local a=""
  ask a "Выбор" "1" '^[0-3]$'
  case "$a" in
    1) cdn_repair ;;
    2) cdn_change_profile "$id" ;;
    3) cdn_disable_for_inbound "$id" ;;
  esac
  return 0
}

# Перенастройка существующего CDN-профиля: домены/путь/шаблон. Инбаунд тот же,
# клиенты получают новую ссылку из hosts (адрес = CDN-домен).
cdn_change_profile() {   # <id>
  local id="$1"
  local row; row=$(cdn_profile_get "$id" 2>/dev/null)
  [[ -z "$row" ]] && { err "У инбаунда #$id нет CDN-профиля"; return 1; }
  local proto origin cdn path tpl dport port
  proto=$(printf '%s' "$row" | cut -d'|' -f2)
  origin=$(printf '%s' "$row" | cut -d'|' -f3)
  cdn=$(printf '%s' "$row" | cut -d'|' -f4)
  path=$(printf '%s' "$row" | cut -d'|' -f5)
  tpl=$(printf '%s' "$row" | cut -d'|' -f6)
  dport=$(printf '%s' "$row" | cut -d'|' -f7)
  port=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT port FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  echo "  Профиль #$id: $proto · origin=$origin · cdn=$cdn · путь=$path · decoy=${dport:-0} · шаблон=$tpl · провайдер=$(cdn_provider_label "$(printf '%s' "$row" | cut -d'|' -f8)")"
  echo
  echo "   1) Сменить домены (CDN и/или origin)"
  echo "   2) Сменить путь"
  echo "   3) Сменить шаблон decoy"
  echo "   4) Всё заново (полные вопросы)"
  echo "   0) Отмена"
  local a=""
  ask a "Выбор" "0" '^[0-4]$'
  [[ "$a" == "0" ]] && return 0
  local n_origin="$origin" n_cdn="$cdn" n_path="$path" n_tpl="$tpl"
  local n_prov; n_prov=$(printf '%s' "$row" | cut -d'|' -f8)
  case "$a" in
    1)
      ask n_cdn    "Новый домен, привязанный к CDN" "$cdn" '^[a-zA-Z0-9.-]+$'
      ask n_origin "Новый ORIGIN-домен (A-запись → этот сервер)" "$origin" '^[a-zA-Z0-9.-]+$'
      ;;
    2)
      ask n_path "Новый путь (начинается с /)" "$(cdn_default_path "$(cdn_base_from_origin "$origin")")" '^/[A-Za-z0-9._/-]+$'
      ;;
    3)
      ask n_tpl "Шаблон decoy (имя каталога или custom:/путь/к/сайту)" "$tpl" '.+'
      ;;
    4)
      CDN_PRE_CDN=""; CDN_PRE_ORIGIN=""; CDN_PRE_ANSWER=""
      cdn_ask_profile "$id" "$proto"
      n_cdn="$CDN_DOM"; n_origin="$CDN_ORIGIN"; n_path="$CDN_PATH"; n_tpl="$CDN_TPL"; n_prov="$CDN_PROVIDER"
      ;;
  esac
  # При редактировании разрешаем сохранить текущий ORIGIN этого профиля,
  # но блокируем домены, используемые любыми другими panel/inbound-настройками.
  if cdn_origin_in_panel "$n_origin" "$id"; then
    err "ORIGIN $n_origin уже используется настройками панели/другого инбаунда. Укажи свободный отдельный домен, чтобы не нарушить существующий SNI/маршрут."
    return 1
  fi
  [[ "$n_origin" == "$origin" && "$n_cdn" == "$cdn" && "$n_path" == "$path" && "$n_tpl" == "$tpl" ]] && {
    warn "Ничего не изменилось"; return 0; }

  # серты под новый origin
  if [[ "$n_origin" != "$origin" ]] && ! cert_paths "$n_origin" >/dev/null 2>&1; then
    log "Сёрта для $n_origin нет — выпускаю (certbot)"
    cert_issue "$n_origin" || { err "Серт $n_origin не выпущен — CDN-блок не собрать"; return 1; }
  fi
  local cp_line cert="" key=""
  cp_line=$(cert_paths "$n_origin") || true
  [[ -n "$cp_line" ]] && { cert="${cp_line%% *}"; key="${cp_line##* }"; }
  [[ -z "$cert" ]] && { err "Нет серта для $n_origin — выпусти через п.10 и повтори"; return 1; }

  echo "  План: $origin/$cdn → $n_origin/$n_cdn · путь → $n_path · decoy → $n_tpl"
  local go=""
  askyn go "Применить? (панель кратко остановится)" "y"
  [[ "$go" == true ]] || return 0
  auto_backup_stack >/dev/null 2>&1 || true

  # 1) снять старую nginx-обвязку
  stack_cdn_del "$origin"
  [[ "$dport" =~ ^[0-9]+$ && "$dport" != "0" ]] && stack_del_decoy "$origin"
  sni_map_remove "$origin"
  [[ "$cdn" != "$n_cdn" ]] && sni_map_remove "$cdn"

  # 2) путь/хост в инбаунде (панель стоп)
  local xui_was=1
  systemctl is-active --quiet x-ui 2>/dev/null || xui_was=0
  (( xui_was )) && { systemctl stop x-ui >/dev/null 2>&1 || true; sleep 1; }
  sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
    "UPDATE inbounds SET stream_settings=json_set(COALESCE(stream_settings,'{}'),'\$.xhttpSettings.path','$(sql_escape "$n_path")','\$.xhttpSettings.host','$(sql_escape "$n_origin")') WHERE id=$id;" 2>/dev/null || true
  (( xui_was )) && { systemctl start x-ui >/dev/null 2>&1 || true; sleep 2; }

  # 3) decoy под новый origin (если живого нет)
  if ! stack_decoy_meta "$n_origin" >/dev/null 2>&1; then
    local ndport="$dport"
    [[ "$ndport" =~ ^[0-9]+$ ]] || ndport=$((47000 + id))
    while ss -tlnH "sport = :$ndport" 2>/dev/null | grep -q .; do ndport=$((ndport+1)); done
    mk_decoy "$ndport" "$n_origin" "$cert" "$key" "/var/www/decoy-cdn-$id" "$n_tpl" >/dev/null 2>&1 || ndport=0
    dport="$ndport"
  fi

  # 4) блок + маршрут + hosts + профиль
  cdn_frontend_ensure "$n_origin" "$n_cdn"
  stack_cdn_upsert "$n_origin" "$n_cdn" "$n_path" "$port" "${dport:-0}" "$cert" "$key"
  hosts_cdn_upsert "$id" "$n_cdn" "$proto"
  cdn_profile_save_add "$id" "$proto" "$n_origin" "$n_cdn" "$n_path" "$n_tpl" "${dport:-0}" "$n_prov"
  nginx_reload || true
  audit "cdn:reprofiled inbound=$id: $origin/$cdn → $n_origin/$n_cdn path=$n_path"
  log "CDN-профиль #$id перенастроен: $n_origin → $n_cdn, путь $n_path"
  cdn_repair   # живая проверка
  return 0
}

configure_sni_for_inbound() {
  local id="$1" proto="$2" port="$3" panel_domain="$4" pre_domain="${5:-}" pre_tpl="${6:-}"
  is_udp_proto "$proto" && { warn "UDP ($proto) не маршрутизируется через SNI."; return 0; }
  [[ ! -f "$SNI_CONF" ]] && { err "$SNI_CONF не найден — сначала выполните 'Первичную настройку SNI-роутера' (пункт 1)."; return 1; }
  sni_used_load
  [[ -n "$panel_domain" ]] && SNI_USED["$panel_domain"]="${SNI_USED[$panel_domain]:-panel_backend}"

  # === VLESS XHTTP без security: единственный режим с предложением CDN.
  # Если пользователь ответил «да» — инбаунд полностью настроен как CDN-профиль
  # (nginx TLS-фронтенд, hosts с доменом CDN) и обычная логика не нужна.
  # Уже настроенный CDN-профиль повторно не спрашиваем и не ломаем,
  # но предлагаем сверку/перенастройку/снятие.
  if [[ -n "$(cdn_profile_get "$id" 2>/dev/null)" ]]; then
    cdn_existing_menu "$id"
    return 0
  fi
  # Только VLESS+XHTTP без TLS/Reality может получить предложение CDN.
  # Выбранный вариант «VLESS XHTTP TLS» всегда сохраняет TLS на Xray.
  # Этот флажок нужен, потому что после вставки записи в SQLite исходная
  # переменная security больше не передаётся в configure_sni_for_inbound.
  local _skip_xhttp_cdn_prompt=false
  inbound_was_created_as_tls_xhttp "$id" && _skip_xhttp_cdn_prompt=true
  # CDN спрашиваем только у XHTTP без TLS: это отдельный CDN-режим.
  # XHTTP+TLS из меню — обычный TLS-инбаунд и не должен неожиданно
  # предлагать CDN; CDN-вариант выбирается отдельным пунктом.
  local _xhttp_stream=""
  _xhttp_stream=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  if [[ "$proto" == "vless" && "$_skip_xhttp_cdn_prompt" != true ]] && \
     grep -Eqi '"network"[[:space:]]*:[[:space:]]*"xhttp"' <<<"$_xhttp_stream" && \
     grep -Eqi '"security"[[:space:]]*:[[:space:]]*"none"' <<<"$_xhttp_stream"; then
    if xhttp_cdn_setup "$id" "$proto" "$port"; then
      return 0
    fi
  fi
  # При ручной настройке не-CDN XHTTP+TLS продолжаем обычную ветку,
  # чтобы спросить SNI и шаблон decoy, а не завершать настройку молча.

  local existing_domain=""
  existing_domain=$(grep -E "^\s+\S+\s+inb_${id}_backend" "$SNI_CONF" 2>/dev/null | awk '{print $1}' || true)
  if [[ -n "$existing_domain" ]]; then
    log "Инбаунд #$id уже в SNI: $existing_domain"
    grep -qE "^upstream inb_${id}_backend" "$SNI_CONF" 2>/dev/null || { sni_upstream_add "inb_${id}_backend" "$port"; nginx_reload || true; }

    # если это Reality с чужим/пустым dest (не 127.0.0.1:*) — чиним автоматически:
    # создаём decoy и проставляем dest = 127.0.0.1:<порт decoy>
    local stream_chk=""
    stream_chk=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    local _policy=""
    _policy=$(decoy_policy_classify "$id" "$proto" "$stream_chk")
    if [[ "$_policy" == reality-external ]]; then
      log "  Reality (#$id) имеет внешний dest — не трогаю"
      return 0
    fi
    if [[ "$_policy" == reality-local ]] && ! grep -Eq "\"dest\": ?\"127\.0\.0\.1:" <<<"$stream_chk"; then
      # Чужой реалити (dest = внешняя цель из списка) — это НЕ поломка:
      # инбаунд спрятан за 443 по SNI цели, decoy/серт ему не нужны
      warn "  Reality dest локальный/пустой — чиню (decoy + dest)"
      local tls_port=$(( 4444 + id ))
      while ss -tlnH "sport = :$tls_port" 2>/dev/null | grep -q .; do tls_port=$((tls_port+1)); done
      local cp_line="" c="" k=""
      cp_line=$(cert_paths "$existing_domain") || true
      if [[ -z "$cp_line" ]]; then
        cert_issue "$existing_domain" || true
        cp_line=$(cert_paths "$existing_domain") || true
      fi
      if [[ -n "$cp_line" ]]; then
        c="${cp_line%% *}"; k="${cp_line##* }"
        local _dtpl=""
        [[ -t 0 ]] && decoy_template_choose_impl _dtpl "Decoy-заглушка для $existing_domain (страница этого домена)" "$(decoy_tpl_current "$existing_domain")"
        _dtpl="${_dtpl:-$(decoy_tpl_for "$existing_domain")}"
        decoy_tpl_store_set "$existing_domain" "$_dtpl" >/dev/null 2>&1 || true
        mk_decoy "$tls_port" "$existing_domain" "$c" "$k" "/var/www/decoy-$id" "$_dtpl"
        reality_set_dest "$id" "$tls_port" "$existing_domain"
        nginx_reload || true
        systemctl restart x-ui >/dev/null 2>&1 || true
        log "  Reality dest (#$id) исправлен → 127.0.0.1:$tls_port"
      else
        warn "  cert для $existing_domain недоступен — Reality dest не обновлён"
      fi
    fi
    # Existing SNI не означает, что decoy/fallback действительно есть.
    # Повторный запуск должен восстанавливать их идемпотентно.
    if [[ "$proto" == vless || "$proto" == trojan ]]; then
      tls_decoy_ensure_existing "$id" "$existing_domain" || warn "  #$id: TLS decoy не удалось восстановить"
    fi
    return 0
  fi

  local def="svc-$id.example.com"
  case "$proto" in
    vless) def="r.example.com";;
    anytls) def="at.example.com";;
    mtproto) def="tg.example.com";;
  esac
  local domain="$existing_domain" HIDE_EXT_443=false
  if [[ -n "$pre_domain" ]]; then
    # домен выбран до создания инбаунда — проверяем и используем без повторного вопроса
    local pre_owner=""
    pre_owner=$(sni_domain_owner "$pre_domain" "$id")
    if [[ -n "$pre_owner" ]]; then
      err "Домен $pre_domain уже занят ($pre_owner) — SNI для #$id не настроен."
      return 1
    fi
    domain="$pre_domain"
    SNI_USED["$domain"]="inb_${id}_backend"
  else
    # Reality: «найти цели» (как кнопка в панели) или свой SNI-домен
    local stream_pre=""
    stream_pre=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    if grep -qi '"security": *"reality"' <<<"$stream_pre" || grep -qi '"security":"reality"' <<<"$stream_pre"; then
      echo
      echo -e "${B}Reality «найти цели» — кандидаты (нужен TLS 1.3 + h2):${N}"
      local _i=1 _c
      for _c in "${REALITY_TARGETS[@]}"; do
        printf "  %2d) %s\n" "$_i" "$_c"; _i=$((_i+1))
      done
      printf "  %2d) Свой SNI-домен (нужен сертификат + decoy)\n" "$_i"
      local rt=""
      ask rt "Выбор таргета (1-$_i)" "1" '^[0-9]+$'
      if (( rt >= 1 && rt <= ${#REALITY_TARGETS[@]} )); then
        REALITY_EXT_TARGET="${REALITY_TARGETS[$((rt-1))]}"
        printf '%s' "$REALITY_EXT_TARGET" > /tmp/.reality-found-target 2>/dev/null || true
        log "  #$id: внешний таргет → $REALITY_EXT_TARGET (спрячу за 443 по SNI цели, tcp-порт не открываю)"
      else
        ask_sni_domain domain "$id" "$def"
      fi
    else
      ask_sni_domain domain "$id" "$def"
    fi
  fi

  # Мусор из старой установки: «свой» домен оказался целью чужого reality —
  # SNI-маршрут/серт/decoy на чужой домен строить нельзя
  local _rt_y
  for _rt_y in "${REALITY_TARGETS[@]}"; do
    if [[ "$domain" == "$_rt_y" ]]; then
      warn "  «$domain» — цель чужого reality, а не твой домен (артефакт старой установки)."
      warn "  Инбаунд #$id пересоздай: панель → удалить → создать заново с нормальным доменом."
      return 1
    fi
  done

  # Внешний таргет «найти цели» — доктрина «всё за 443»: чужой реалити прячем
  # по SNI цели, слушаем 127.0.0.1, tcp-порт инбаунда НЕ открываем.
  if [[ -z "$domain" ]]; then
    local ext_dom="${REALITY_EXT_TARGET:-$(reality_find_target "$id")}"
    reality_ext_hide "$id" "$ext_dom" "$port" || warn "  не удалось спрятать #$id за 443"
    systemctl restart x-ui >/dev/null 2>&1 || true
    return 0
  fi

  sni_upstream_add "inb_${id}_backend" "$port"
  sni_map_add "$domain" "inb_${id}_backend"

  hosts_upsert "$id" "${panel_domain:-$domain}" "$domain"   # адрес=панель, SNI=свой домен
  systemctl restart x-ui >/dev/null 2>&1 || true

  local is_reality=false stream=""
  stream=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  [[ "$proto" == "vless" || "$proto" == "trojan" ]] && grep -q '"security": *"reality"' <<<"$stream" && is_reality=true

  if [[ "$is_reality" == true ]]; then
    cert_issue "$domain" || return 1
    local cp_line="" cert="" key=""
    cp_line=$(cert_paths "$domain") || true
    if [[ -n "$cp_line" ]]; then
      cert="${cp_line%% *}"; key="${cp_line##* }"
    else
      cert="/etc/letsencrypt/live/$domain/fullchain.pem"
      key="/etc/letsencrypt/live/$domain/privkey.pem"
    fi
    local tls_port=$(( 4444 + id ))
    while ss -tlnH "sport = :$tls_port" 2>/dev/null | grep -q .; do tls_port=$((tls_port+1)); done
    if [[ -z "$pre_tpl" && -t 0 ]]; then
      decoy_template_choose_impl pre_tpl "Decoy-заглушка для $domain (страница на этом домене)" "$(decoy_tpl_current "$domain")"
    fi
    pre_tpl="${pre_tpl:-$(decoy_tpl_for "$domain")}"; decoy_tpl_store_set "$domain" "$pre_tpl" >/dev/null 2>&1 || true
    mk_decoy "$tls_port" "$domain" "$cert" "$key" "/var/www/decoy-$id" "$pre_tpl"
    reality_set_dest "$id" "$tls_port" "$domain"
    systemctl restart x-ui >/dev/null 2>&1 || true
    log "  + decoy (Reality) на порту $tls_port ($pre_tpl)"
  elif [[ "$proto" == "vless" || "$proto" == "trojan" ]] && grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$stream"; then
    # Для VLESS/Trojan TCP+TLS, включая XHTTP+TLS, HTTPS-заглушка обязательна.
    # Для VLESS TLS пользователь должен иметь такой же явный выбор шаблона,
    # как и для собственного Reality. В неинтерактивном режиме используем
    # сохранённый/безопасный шаблон без остановки автоматической установки.
    local cp_line="" cert="" key="" tls_port tpl
    cp_line=$(cert_paths "$domain" 2>/dev/null || true)
    [[ -z "$cp_line" ]] && cert_issue "$domain" >/dev/null 2>&1 || true
    cp_line=$(cert_paths "$domain" 2>/dev/null || true)
    cert="${cp_line%% *}"; key="${cp_line##* }"
    tpl="$(decoy_tpl_current "$domain")"
    if [[ -t 0 ]]; then
      decoy_template_choose_impl tpl "Decoy-заглушка для $domain (страница на этом домене)" "$tpl"
      tpl="${tpl:-$(decoy_tpl_for "$domain")}"
      decoy_tpl_store_set "$domain" "$tpl" >/dev/null 2>&1 || true
    fi
    if [[ -f "$cert" && -f "$key" ]]; then
      tls_port=$((47000 + id)); while ss -tlnH "sport = :$tls_port" 2>/dev/null | grep -q .; do tls_port=$((tls_port+1)); done
      mk_decoy "$tls_port" "$domain" "$cert" "$key" "/var/www/decoy-tls-$id" "$tpl" >/dev/null 2>&1 || true
      log "  + HTTPS-decoy для TLS создан автоматически"
    fi
  fi

  nginx_reload || true
  log "SNI настроен: $domain -> inb_${id}_backend"
}

# =====================================================================
# ПЕРВИЧНАЯ НАСТРОЙКА
# =====================================================================
initial_setup() {
  # Сохраняем полный вывод п.1, чтобы ошибка не исчезала при возврате в меню.
  local _setup_log="/tmp/stack-initial-setup.log"
  : > "$_setup_log" 2>/dev/null || true
  exec 3>&1 4>&2
  # Логирование выполняется вызывающим меню через tee; здесь сохраняем маркер.
  line; echo -e "${B}   ПЕРВИЧНАЯ НАСТРОЙКА SNI-РОУТЕРА${N}"; line
  # Откат/демонтаж мог выполниться в этом же процессе меню и удалить nginx
  # уже после стартовой проверки зависимостей. Перед п.1 проверяем повторно,
  # иначе сборка SNI продолжается без nginx и выглядит как «п.1 ничего не сделал».
  ensure_deps
  if ! command -v nginx >/dev/null 2>&1 || [[ ! -f /etc/nginx/nginx.conf ]]; then
    err "nginx не установлен или /etc/nginx/nginx.conf отсутствует — п.1 остановлен"
    err "Проверь apt-get install nginx и запусти п.1 повторно"
    pause
    return 1
  fi
  # Предохранитель: стек уже собран? Повторный прогон может перезаписать
  # работающие настройки — по умолчанию отказываемся.
  if [[ -f "$STACK_CONF" ]] && { [[ -f /etc/nginx/streams-available/sni-router.conf ]] || [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; }; then
    # файлы могли пересоздаться при полу-сборке (например после отката карта
    # пустая) — fuse обязан это увидеть и не пугать ложным «уже выполнено»
    local _map_n=0 _fuse_dflt="n"
    _map_n=$(grep -cE '^[[:space:]]+[^[:space:]]+[[:space:]]+[a-z][a-z0-9_]*_backend;' /etc/nginx/streams-available/sni-router.conf 2>/dev/null || true)
    _map_n=${_map_n:-0}
    if (( _map_n == 0 )); then
      warn "НО: SNI-карта пуста (маршрутов нет) — инбаунды не привязаны к 443, стек полу-собранный."
      _fuse_dflt="y"
    fi
    warn "Похоже, первичная настройка уже выполнена:"
    echo "    ✓ $STACK_CONF"
    echo "    ✓ SNI-роутер (:443, streams-available/sni-router.conf)"
    [[ -n "$XUI_DB" && -f "$XUI_DB" ]] && echo "    ✓ панель установлена (x-ui.db)"
    echo "  Точечные изменения — через п.2/п.4 (инбаунды, decoy), п.11 (файрвол), п.21 (гигиена)."
    local rerun=""
    # В автоматическом вызове ответы уже подготовлены вызывающим мастером.
    # Нельзя добавлять сюда вопрос: он сдвигает поток ответов (email
    # становится ответом y/n, а затем Reality получает EOF).
    if [[ ! -t 0 ]]; then
      rerun=true
      log "Автоматический режим: повторная первичная настройка разрешена"
    else
      askyn rerun "Всё равно запустить первичную настройку заново?" "$_fuse_dflt"
    fi
    [[ "$rerun" == true ]] || { log "Отменено — конфигурация не тронута."; return 0; }
    warn "Повторная настройка: ответы на вопросы нужно будет дать заново."
  fi
  # ПЕРЕУСТАНОВКА (п.17 → сюда): таймер самолечения лезет в x-ui каждые 2 мин
  # и рушит схему «стоп → правка БД → старт». Гасим до начала, вернём в конце.
  # === ФАЗА А: анкета и план — НИКАКИХ изменений до подтверждения ===
  local PLAN_INSTALL=true PLAN_CREATE=true PLAN_FW=true
  local PLAN_EMAIL_DONE=0 PLAN_CREDS_DONE=0 PLAN_ADG_DONE=0
  if [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]]; then
    if [[ -z "$PANEL_DOMAIN" || "$PANEL_DOMAIN" == "panel.example.com" ]]; then
      # Переезд на новый сервер: домен обычно уже лежит в бэкапе стека —
      # предлагаем его по умолчанию (Enter = принять). Спрашиваем только
      # если бэкапа на сервере нет.
      local bk_dom=""
      bk_dom=$(backup_peek_panel_domain) || bk_dom=""
      [[ -n "$bk_dom" ]] && log "Найден бэкап стека — домен панели из бэкапа: $bk_dom (Enter — принять)"
      local pd0=""
      ask pd0 "Домен панели (A-запись → этот сервер)" "${bk_dom:-${PANEL_DOMAIN:-panel.example.com}}" '^[a-zA-Z0-9.-]+$'
      PANEL_DOMAIN="$pd0"
    fi
    askyn PLAN_INSTALL "Ставить панель LucX UI сейчас?" "y"
    if [[ "$PLAN_INSTALL" != true ]]; then
      err "Без панели стек не собирается — отмена."
      return 1
    fi
  fi
  le_email_load || true
  [[ "$EMAIL" == "none" || ! "$EMAIL" =~ ^[^@]+@[^@]+\.[^@]+$ ]] && EMAIL=""
  if [[ ! -t 0 ]]; then
    # Авто-режим (запуск с файлом автоответов): ровно ОДНА строка анкеты —
    # email. Сохранённый email — значение по умолчанию. Раньше при наличии
    # сохранённого email сперва спрашивался «Использовать сохранённый?» (y/n),
    # что сдвигало все авто-ответы на одну строку и ломало всю анкету.
    ask EMAIL "Email для Let's Encrypt" "$EMAIL" '^[^@]+@[^@]+\.[^@]+$'
    le_email_save "$EMAIL"
  elif [[ -n "$EMAIL" ]]; then
    local _keep_le_email=false
    askyn _keep_le_email "Использовать сохранённый email Let's Encrypt: $EMAIL? (n — указать другой)" "y"
    if [[ "$_keep_le_email" != true ]]; then
      ask EMAIL "Новый email для Let's Encrypt" "" '^[^@]+@[^@]+\.[^@]+$'
      le_email_save "$EMAIL"
    fi
  else
    ask EMAIL "Email для Let's Encrypt" "" '^[^@]+@[^@]+\.[^@]+$'
    le_email_save "$EMAIL"
  fi
  PLAN_EMAIL_DONE=1
  # Тип сертификата выбирается явно в анкете п.1, до создания инбаундов.
  # Без force: auto_full_setup уже спросил его перед вызовом п.1.
  cert_type_ask
  if [[ -t 0 ]]; then
    ask_panel_creds || return 1
    PLAN_CREDS_DONE=1
  fi
  ask_adguard_and_decoy               # AdGuard да/нет → пароль → где → заглушка
  PLAN_ADG_DONE=1
  if [[ ! -t 0 ]]; then
    # Авто-режим: вызывающий мастер уже создал инбаунды сам и сам применит
    # файрвол (firewall_apply). Эти вопросы в анкете НЕ участвуют — иначе
    # позиции авто-ответов сдвигаются.
    PLAN_CREATE=false; PLAN_FW=false
    log "Авто-режим: инбаунды/файрвол — на стороне вызывающего мастера"
  else
    askyn PLAN_CREATE "В конце создать инбаунды (мастер создания)?" "y"
    askyn PLAN_FW "В конце настроить файрвол (только нужные порты)?" "y"
  fi
  echo
  line
  echo -e "${B}   ПЛАН НАСТРОЙКИ${N}"; line
  local _pan_state="уже установлена"
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && _pan_state="будет установлена (LucX UI)"
  echo "  • панель: $PANEL_DOMAIN — $_pan_state"
  echo "  • email LE: ${EMAIL:-<не задан>}"
  echo "  • AdGuard: ${ADG_PRESENT:-false} · размещение: ${ADG_PLACEMENT:--} · decoy панели: ${PDECOY:--}"
  echo "  • инбаунды в конце: $([[ "$PLAN_CREATE" == true ]] && echo да || echo нет)"
  echo "  • файрвол в конце: $([[ "$PLAN_FW" == true ]] && echo да || echo нет)"
  line
  local go_apply=""
  if [[ ! -t 0 ]]; then
    go_apply=true   # авто-режим: вызывающий мастер уже получил согласие пользователя
  else
    askyn go_apply "План верный — применять?" "y"
    [[ "$go_apply" == true ]] || { warn "Отменено — ничего не изменено"; return 0; }
  fi
  # === ФАЗА Б: применение (вопросы выше пропускаются по PLAN_*-флагам) ===
  # Шаблоны должны быть готовы ДО создания первых decoy в этой же первичной
  # установке. Раньше они инициализировались только поздними пунктами меню,
  # поэтому п.1 мог выбрать шаблон, но mk_decoy не находил его; после п.2
  # шаблоны уже существовали и всё внезапно начинало работать.
  decoy_templates_init || true
  decoy_login_templates_init || true
  systemctl stop stack-heal.timer 2>/dev/null || true
  systemctl disable stack-heal.timer 2>/dev/null || true
  # Панели нет? НЕ валимся — ставим прямо здесь (первоначальная установка
  # должна работать и после удаления панели через п.17).
  if [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]]; then
    warn "Панель LucX UI не установлена (x-ui.db не найден)."
    if [[ -z "$PANEL_DOMAIN" || "$PANEL_DOMAIN" == "panel.example.com" ]]; then
      local bk_dom2=""
      bk_dom2=$(backup_peek_panel_domain) || bk_dom2=""
      [[ -n "$bk_dom2" ]] && log "Найден бэкап стека — домен панели из бэкапа: $bk_dom2 (Enter — принять)"
      local pd_ask=""
      ask pd_ask "Домен панели (A-запись → этот сервер)" "${bk_dom2:-${PANEL_DOMAIN:-panel.example.com}}" '^[a-zA-Z0-9.-]+$'
      PANEL_DOMAIN="$pd_ask"
    fi
    install_now=false
    [[ "$PLAN_INSTALL" == true ]] && install_now=true
    if [[ "$install_now" != true ]]; then
      err "Без панели работа невозможна."
      return 1
    fi
    install_lucx_panel || { err "Не удалось установить панель LucX UI."; return 1; }
  fi

  local inb_count=0
  inb_count=$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE enable=1;" 2>/dev/null || echo 0)
  if [[ "$inb_count" -eq 0 ]]; then
    warn "Нет активных инбаундов — создадим их в КОНЦЕ п.1, когда SNI-стек уже собран (иначе нет ни SNI_CONF, ни сертов, ни домена)."
  fi

  local panel_port panel_path sub_port sub_path
  local PANEL_PORT PANEL_PATH SUB_PORT SUB_PATH
  panel_port=$(xui_get webPort); panel_port="${panel_port:-2053}"
  panel_path=$(xui_get webBasePath); panel_path="/${panel_path#/}"; panel_path="${panel_path%/}/"
  sub_port=$(xui_get subPort); sub_port="${sub_port:-2096}"
  sub_path=$(xui_get subPath); sub_path="/${sub_path#/}"; sub_path="${sub_path%/}/"

  if [[ "${PLAN_EMAIL_DONE:-0}" == 1 ]]; then
    log "Email для Let's Encrypt: $EMAIL (из анкеты)"
  else
  le_email_load || true
  if [[ -n "$EMAIL" ]]; then
    log "Email для Let's Encrypt: $EMAIL (сохранён)"
    if [[ -t 0 ]]; then
      local _keep_email=""
      askyn _keep_email "Оставить этот email? (n — указать новый)" "y"
      if [[ "$_keep_email" != true ]]; then
        ask EMAIL "Новый Email для Let's Encrypt" "$EMAIL" '^[^@]+@[^@]+\.[^@]+$'
        le_email_save "$EMAIL"
      fi
    fi
  else
    ask EMAIL "Email для Let's Encrypt" "" '^[^@]+@[^@]+\.[^@]+$'
    le_email_save "$EMAIL"
  fi
  fi
  # Если панель уже установлена, сначала берём её фактический домен из БД.
  # webDomain приоритетнее subDomain; вопрос показываем только если оба пусты.
  if [[ -z "$PANEL_DOMAIN" || "$PANEL_DOMAIN" == "panel.example.com" ]]; then
    local _existing_panel_domain=""
    _existing_panel_domain=$(xui_get webDomain 2>/dev/null || true)
    [[ -z "$_existing_panel_domain" || "$_existing_panel_domain" == "null" ]] && \
      _existing_panel_domain=$(xui_get subDomain 2>/dev/null || true)
    if [[ "$_existing_panel_domain" =~ ^[a-zA-Z0-9.-]+$ && "$_existing_panel_domain" != "panel.example.com" ]]; then
      PANEL_DOMAIN="$_existing_panel_domain"
      log "Домен панели взят из уже установленной панели: $PANEL_DOMAIN"
    else
      local bk_dom3=""
      bk_dom3=$(backup_peek_panel_domain) || bk_dom3=""
      ask PANEL_DOMAIN "Домен панели" "${bk_dom3:-panel.example.com}" '^[a-zA-Z0-9.-]+$'
    fi
  else
    log "Домен панели: $PANEL_DOMAIN (задан ранее)"
  fi
  sni_used_load
  SNI_USED["$PANEL_DOMAIN"]="panel_backend"   # домен панели тоже занят — инбаунды не могут его использовать

  # ЕДИНЫЙ ПУТЬ (тот же, что в авто-подъёме):
  # пароль+порты — только в TTY; в ans-режиме всё уже в глобальных (U_*)
  if [[ "${PLAN_CREDS_DONE:-0}" != 1 ]]; then
    if [[ -t 0 ]]; then
      ask_panel_creds || return 1
    fi
  fi
  if [[ "${PLAN_ADG_DONE:-0}" != 1 ]]; then
    ask_adguard_and_decoy               # AdGuard да/нет → пароль → где → заглушка
  fi
  local panel_decoy="$PDECOY"
  if [[ "$ADG_PRESENT" == true && "$ADG_PLACEMENT" == "panel" ]]; then
    panel_decoy="adguard"
    log "AdGuard будет настроен за панелью: TLS+серт панели, порт, nginx-локация"
    # сторонний AdGuard мог слушать :80/:443 — nginx не сможет забиндиться
    local p80_owner=""
    p80_owner=$(ss -tlnpH "sport = :80" 2>/dev/null | grep -oE '\("[^"]+"' | head -1 | tr -d '("')
    if [[ -n "$p80_owner" && "$p80_owner" != "nginx" ]]; then
      warn ":80 занят процессом '$p80_owner' — nginx не сможет слушать 80 (нужен для ACME webroot)."
      warn "Освободи порт или переведи тот сервис (AdGuard) на другой порт перед п.1."
    fi
  fi
  if [[ "$ADG_PLACEMENT" == "sni" ]]; then
    local abase="${PANEL_DOMAIN#*.}"
    [[ "$abase" != *.* ]] && abase="$PANEL_DOMAIN"
    ADG_MODE_SNI_DOM="adguard.${abase:-example.com}"
    panel_decoy="stub"
    log "AdGuard: отдельный домен $ADG_MODE_SNI_DOM (настрою сразу после SNI-роутера)"
  fi
  log "Decoy панели: $panel_decoy"

  if [[ -n "$U_PANEL_PORT$U_SUB_PORT$U_PANEL_PATH$U_SUB_PATH" ]]; then
    PANEL_PORT="$U_PANEL_PORT"; PANEL_PATH="$U_PANEL_PATH"
    SUB_PORT="$U_SUB_PORT";     SUB_PATH="$U_SUB_PATH"
    log "Порты/пути: панель $PANEL_PORT $PANEL_PATH · подписки $SUB_PORT $SUB_PATH"
  else
    PANEL_PORT=$(make_port); PANEL_PATH="/$(gen_random_string 12)/"
    SUB_PORT=$(make_port);   SUB_PATH="/$(gen_random_string 10)/"
    log "Автогенерация: панель $PANEL_PORT $PANEL_PATH · подписки $SUB_PORT $SUB_PATH"
  fi

  if [[ "$PANEL_PORT" == "$SUB_PORT" ]]; then
    err "Порт панели и порт подписок совпадают ($PANEL_PORT) — укажите разные."
    return 1
  fi

  declare -A INB_PROTO INB_PORT INB_STREAM
  local -a INB_IDS=()
  local id proto port stream _node_guard
  _node_guard=$(xui_local_inbound_sql)
  # Инбаунды узлов (другая панель, LucX multi-node) локально не исполняются:
  # их nginx-маршруты/decoy/hosts/порт/SNI ведёт панель узла — пропускаем.
  while IFS='|' read -r id proto port stream; do
    [[ -z "$id" ]] && continue
    INB_IDS+=("$id")
    INB_PROTO[$id]="$proto"; INB_PORT[$id]="$port"; INB_STREAM[$id]="$stream"
  done < <(sqlite3 "$XUI_DB" "SELECT id, protocol, port, COALESCE(stream_settings,'') FROM inbounds WHERE enable=1 AND port>0 AND $_node_guard;" 2>/dev/null || true)

  declare -A DOMAIN HIDE TLS_PORT DECOY_TPL REALITY_EXT_TARGET_BYID
  for id in "${INB_IDS[@]}"; do
    proto="${INB_PROTO[$id]}"; port="${INB_PORT[$id]}"
    if is_udp_proto "$proto"; then
      : # UDP прячется своим механизмом — молча (не вопрос, а констатация)
      HIDE[$id]=false; continue
    fi
    if [[ "$proto" == "tproxy" ]]; then
      # tg web proxy прячется СВОИМ механизмом (hosts: address=панель, sni=tg-домен;
      # маршрут в SNI_CONF ведёт setup_tproxy_web с бэкендом tg_backend) —
      # вопросы «Скрыть/SNI-домен» к нему не относятся
      log "#$id tproxy ($port) — прячется своим механизмом (tg web proxy за 443), повторно не спрашиваю"
      HIDE[$id]=false; continue
    fi

    # CDN-профили обслуживаются только для VLESS+XHTTP без безопасности.
    if [[ "$proto" == "vless" ]] && grep -Eqi '"network"[[:space:]]*:[[:space:]]*"xhttp"' <<<"${INB_STREAM[$id]}"; then
      if [[ -n "$(cdn_profile_get "$id" 2>/dev/null)" ]]; then
        log "#$id ($proto) уже в CDN-режиме ($(cdn_profile_field "$id" 3)) — сверяю CDN-настройку"
      fi
      if inbound_is_xhttp_cdn_candidate "${INB_STREAM[$id]}"; then
        if xhttp_cdn_setup "$id" "$proto" "$port"; then
          HIDE[$id]=true
          continue
        fi
      fi
    fi

    # уже привязан к SNI (создан в п.2/п.16 или ранее) — НЕ спрашиваем второй раз
    local existing_dom=""
    existing_dom=$(grep -E "^\s+\S+\s+inb_${id}_backend" "$SNI_CONF" 2>/dev/null | awk '{print $1}' | head -1 || true)
    if [[ -n "$existing_dom" ]]; then
      log "#$id ($proto/$port) уже в SNI: $existing_dom — повторно не спрашиваю"
      HIDE[$id]=true
      DOMAIN[$id]="$existing_dom"
      local meta=""
      meta=$(stack_decoy_meta "$existing_dom") || true
      # Порт decoy — канонический (4444 + id), см. decoy_port_for_id. Если блок
      # уже стоял на другом порту, он будет пересоздан на каноническом: только
      # так совпадают decoy-блок, reality-dest и ожидания самолечения.
      TLS_PORT[$id]=$(decoy_port_for_id "$id")
      if [[ -n "$meta" && "${meta%% *}" != "${TLS_PORT[$id]}" ]]; then
        warn "  #$id: decoy $existing_dom переносится на канонический порт ${TLS_PORT[$id]} (был ${meta%% *})"
      fi
      local is_reality=false
      grep -qi reality <<<"${INB_STREAM[$id]}" && is_reality=true
      if [[ "$is_reality" == true ]]; then
        # Шаблон домена: по умолчанию — тот, что стоит сейчас (из decoy-блока
        # или сохранённого выбора), поэтому Enter ничего не меняет, но домен
        # можно перевести на свой/другой шаблон независимо от остальных.
        local _cur="" _dt=""
        _cur=$(decoy_tpl_current "$existing_dom")
        if [[ -t 0 ]]; then
          decoy_template_choose_impl _dt "Decoy для $existing_dom (страница этого домена)" "$_cur"
          _dt="${_dt:-$_cur}"
        else
          _dt="$_cur"
        fi
        DECOY_TPL[$id]="$_dt"
        decoy_tpl_store_set "$existing_dom" "$_dt" >/dev/null 2>&1 || true
      else
        DECOY_TPL[$id]=""
      fi
      continue
    fi

    echo; echo -e "${Y}── #$id $proto на $port ──${N}"
    local h_hide=""
    local _auto_ans=false
    if [[ -t 0 ]]; then
      askyn h_hide "Скрыть за 443?" "y"
    else
      # Не-TTY (автоподъём → initial_setup < ansf): НЕ читаем позиции анс-файла.
      # Позиционный файл разъезжается с фактическими вопросами (мастер и здесь
      # спрашивают разное: режим Reality, decoy) — линии сдвигаются, каскад
      # «Авто-ответ не распознан» и вечный EOF-цикл на decoy-выборе. Мастер уже
      # собрал ответы в A_DOM/REALITY_DECOY_TPL_BYID — берём их.
      if [[ -n "${A_DOM[$id]:-}" ]]; then h_hide=true; else h_hide=false; fi
      _auto_ans=true
      log "  авто: скрыть=$h_hide${A_DOM[$id]:+ домен=${A_DOM[$id]}}"
    fi
    HIDE[$id]="$h_hide"
    [[ "${HIDE[$id]}" == true ]] || continue

    # Авто-ответ мастера: домен уже выбран → свой SNI (для Reality — режим 2),
    # decoy-шаблон тоже из выбора мастера. Вопросы здесь не задаём вовсе.
    if [[ "$_auto_ans" == true ]]; then
      DOMAIN[$id]="${A_DOM[$id]}"
      local _m_is_rel=false
      grep -qi '"security"[[:space:]]*:[[:space:]]*"reality"' <<<"${INB_STREAM[$id]}" && _m_is_rel=true
      if [[ "$_m_is_rel" == true ]]; then
        REALITY_MODE["$id"]="2"
        local _m_tpl="${REALITY_DECOY_TPL_BYID[$id]:-$(decoy_tpl_current "${A_DOM[$id]}")}"
        DECOY_TPL[$id]="$_m_tpl"
        decoy_tpl_store_set "${A_DOM[$id]}" "$_m_tpl" >/dev/null 2>&1 || true
        TLS_PORT[$id]=$(decoy_port_for_id "$id")   # канонический порт decoy
      else
        DECOY_TPL[$id]=""
        TLS_PORT[$id]=""
      fi
      continue
    fi

    local def="svc-$id.example.com"
    local is_reality=false
    grep -qi '"security"[[:space:]]*:[[:space:]]*"reality"' <<<"${INB_STREAM[$id]}" && is_reality=true
    case "$proto" in
      anytls) def="at.example.com";;
      trusttunnel|trust-tunnel) def="tt.example.com";;
      naive|naiveproxy) def="n.example.com";;
      mtproto) def="tg.example.com";;
      vless) def="r.example.com";;
    esac
    local d_new=""
    if [[ "$is_reality" == true ]]; then
      echo "  Reality #$id:"
      echo "   1) Найти внешнюю цель (без своего сертификата/decoy)"
      echo "   2) Указать свой SNI-домен (сертификат + decoy)"
      local rmode_new=""
      ask rmode_new "Режим Reality [1/2]" "2" '^[12]$'
      if [[ "$rmode_new" == "1" ]]; then
        local tgt_new=""
        reality_target_menu tgt_new "#$id"
        # В этом цикле transport не заполняется: ключуем режим по ID,
        # иначе Bash воспринимает vless- как арифметическое выражение.
        REALITY_MODE["$id"]="1"
        REALITY_EXT_TARGET_BYID["$id"]="$tgt_new"
        # Для генерации map нужен сам внешний SNI-домен. Decoy не создаётся,
        # но маршрут по этому имени должен попасть в SNI-карту.
        DOMAIN[$id]="$tgt_new"
        HIDE[$id]=true
        DECOY_TPL[$id]=""
        continue
      fi
      ask_sni_domain d_new "$id" "$def" "SNI-домен для Reality #$id (домен будет использоваться клиентом)"
    else
      ask_sni_domain d_new "$id" "$def"
    fi
    DOMAIN[$id]="$d_new"

    # Для Reality явно выбираем страницу, которая будет показана при
    # открытии SNI в браузере; это отдельная decoy-заглушка, не протокол.
    if [[ "$is_reality" == true ]]; then
      local dtpl="" _dom_new="${DOMAIN[$id]}"
      decoy_template_choose_impl dtpl "Decoy-заглушка для $_dom_new (страница на этом домене)" "$(decoy_tpl_current "$_dom_new")"
      DECOY_TPL[$id]="${dtpl:-$(decoy_tpl_for "$_dom_new")}"
      decoy_tpl_store_set "$_dom_new" "${DECOY_TPL[$id]}" >/dev/null 2>&1 || true
      TLS_PORT[$id]=$(decoy_port_for_id "$id")   # канонический порт (см. decoy_port_for_id)
    else
      DECOY_TPL[$id]=""
      TLS_PORT[$id]=""
    fi
  done


  local nginx_was_running=false xui_was_running=false adg_was_running=false
  systemctl is-active --quiet nginx 2>/dev/null && { nginx_was_running=true; systemctl stop nginx 2>/dev/null || true; }
  systemctl is-active --quiet x-ui  2>/dev/null && { xui_was_running=true;   systemctl stop x-ui  2>/dev/null || true; }
  if [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]] && systemctl is-active --quiet "$ADG_SERVICE" 2>/dev/null; then
    adg_was_running=true; systemctl stop "$ADG_SERVICE" 2>/dev/null || true
  fi
  sleep 2

  restore_running_services() {
    [[ "$xui_was_running" == true ]] && systemctl start x-ui 2>/dev/null || true
    [[ "$adg_was_running" == true && -n "$ADG_SERVICE" ]] && systemctl start "$ADG_SERVICE" 2>/dev/null || true
    [[ "$nginx_was_running" == true ]] && systemctl start nginx 2>/dev/null || true
  }

  local pc="" pk="" cp_line="" db_line=""
  # ПРИОРИТЕТ №1: серт, ВПИСАННЫЙ в настройки x-ui (в т.ч. выпущенный через меню x-ui)
  db_line=$(panel_cert_from_db) || true
  if [[ -n "$db_line" ]]; then
    pc="${db_line%% *}"; pk=$(echo "$db_line" | awk '{print $2}')
    log "Панель: используется вписанный серт x-ui → $pc"
  fi
  # Приоритет №2: cert_paths (wildcard/персональный по домену)
  if [[ -z "$pc" ]]; then
    cp_line=$(cert_paths "$PANEL_DOMAIN") || true
    [[ -n "$cp_line" ]] && { pc="${cp_line%% *}"; pk="${cp_line##* }"; }
  fi
  if [[ -z "$pc" ]]; then
    log "Выпуск сертификата панели: $PANEL_DOMAIN"
    if ! cert_issue "$PANEL_DOMAIN"; then
      err "Не удалось выпустить cert"; restore_running_services; return 1
    fi
    cp_line=$(cert_paths "$PANEL_DOMAIN") || true
    if [[ -z "$cp_line" ]]; then
      # certbot мог выпустить серт под другим именем линии (суффикс -0001,
      # режим линий A/B) — ищем фактический серт по SAN, иначе после успешного
      # выпуска панель оставалась без сертификата («выпущен, но не вписан»)
      local _fc=""
      _fc=$(find_covering_cert "$PANEL_DOMAIN") || true
      if [[ -n "$_fc" ]]; then
        cp_line="${_fc%%|*}/fullchain.pem ${_fc%%|*}/privkey.pem"
        warn "cert_paths пуст, серт найден по SAN: ${_fc%%|*} — использую его"
      fi
    fi
    if [[ -n "$cp_line" ]]; then pc="${cp_line%% *}"; pk="${cp_line##* }"; fi
  fi
  if [[ -z "$pc" || ! -f "$pc" || ! -f "$pk" ]]; then
    err "Сертификат панели не найден"; restore_running_services; return 1
  fi

  # СЕРТ ПАНЕЛИ ОБЯЗАН БЫТЬ ВПИСАН В НАСТРОЙКИ x-ui: без него панель слушает
  # HTTP, а nginx проксирует по https → 502 Bad Gateway. Вписываем всегда,
  # независимо от того, откуда пришёл серт (x-ui меню / cert_paths / выпуск).
  # ПУТИ — из /etc/letsencrypt/live/<домен>/ (единое место, без зеркала).
  local cr_line=""
  cr_line=$(cert_mirror_to_certroot "$(dirname "$pc")" "$PANEL_DOMAIN" 2>/dev/null || true)
  [[ -n "$cr_line" ]] && { pc="${cr_line%% *}"; pk="${cr_line##* }"; }
  xui_set_setting webDomain   "$PANEL_DOMAIN"
  xui_set_setting webCertFile "$pc"
  xui_set_setting webKeyFile  "$pk"
  xui_set_setting subCertFile "$pc"
  xui_set_setting subKeyFile  "$pk"
  xui_set_setting subDomain   "$PANEL_DOMAIN"
  xui_set_setting subURI      "$(suburi_build "$PANEL_DOMAIN")"
  log "Серт панели вписан в настройки x-ui (HTTPS-режим): $pc"

  # Серты инбаундов/CDN-ориджинов при режиме линий (A/B) НЕ выпускаем по
  # одному: cert_issue лишь регистрирует домен в его линии (CERT_DEFER=1),
  # а выпускает линии одной пачкой cert_batch_flush ниже — иначе каждый
  # TLS-инбаунд переиспускал бы линию заново (лимит LE 5 сертов/неделю).
  # Серт панели выше выпущен сразу — он нужен для webCertFile/stack.conf.
  CERT_DEFER=1
  for id in "${INB_IDS[@]}"; do
    [[ "${HIDE[$id]}" == true ]] || continue
    [[ -z "${DECOY_TPL[$id]}" ]] && continue
    local _cert_proto="${INB_PROTO[$id]:-unknown}"
    cert_issue "${DOMAIN[$id]}" || warn "  ИТОГ: серт ${DOMAIN[$id]} НЕ выпущен — #$id ($_cert_proto) не поднимется (причина выше)"
  done

  # CDN: ORIGIN-домену серт нужен ровно так же, как доменам инбаундов (TLS
  # терминирует nginx) — обрабатываем и печатаем его в том же виде, чтобы в логе
  # было видно его состояние, а не «тишина». Домен CDN-фронта (cdn.*) в SAN НЕ
  # входит: он принадлежит внешнему CDN, серт там терминируется самим CDN.
  cdn_profiles_load
  local _cid _corigin
  for _cid in "${CDN_PROFILE_IDS[@]}"; do
    _corigin=$(cdn_profile_field "$_cid" 3) || continue
    [[ -n "$_corigin" ]] || continue
    cert_issue "$_corigin" || warn "  ИТОГ: серт ${_corigin} НЕ выпущен — CDN-ORIGIN #$_cid не поднимется (причина выше)"
  done
  CERT_DEFER=0
  if (( ${#CDN_PROFILE_IDS[@]} > 0 )); then
    local _cfr=""
    _cfr=$(cdn_front_domains | tr '\n' ' ')
    [[ -n "${_cfr// /}" ]] && log "CDN-домены вне SAN (серт выдаёт CDN, не мы): ${_cfr% }"
  fi
  # пути сертификатов → в settings инбаундов (naive/anytls/trusttunnel/tproxy/hysteria)
  # режим выпуска сертов (A/B) + мультисерт по всем доменам стека
  cert_mode_ask
  # До этого места SNI-карта ещё не записана, поэтому одной синхронизации
  # cert_domains_sync_from_sni недостаточно: при первой установке домены из
  # анкеты находятся только в массиве DOMAIN[]. Регистрируем их в линиях
  # заранее, иначе режим B создаёт только панельную линию, а для остальных
  # позже пытается найти несуществующую all.<база>.
  local _setup_id _setup_dom _setup_line
  for _setup_id in "${INB_IDS[@]}"; do
    [[ "${HIDE[$_setup_id]}" == true ]] || continue
    _setup_dom="${DOMAIN[$_setup_id]:-}"
    [[ -n "$_setup_dom" ]] || continue
    # Внешний Reality использует SNI-цель третьей стороны — сертификат для
    # неё не выпускаем. Для всех остальных скрытых инбаундов (включая
    # VLESS TCP/XHTTP TLS без выбранного шаблона) домен должен попасть в линию.
    [[ "${REALITY_MODE[$_setup_id]:-}" == "1" ]] && continue
    if [[ "${CERT_MODE:-A}" == "B" ]]; then
      _setup_line=$(cert_line_for "$_setup_dom" 2>/dev/null || true)
      [[ -n "$_setup_line" ]] && cert_line_domains_add "$_setup_line" "$_setup_dom"
    else
      cert_domains_add "$_setup_dom"
    fi
  done
  # ORIGIN CDN — наш домен, ему тоже нужна запись в SAN-линии.
  cdn_profiles_load
  local _setup_cid _setup_origin
  for _setup_cid in "${CDN_PROFILE_IDS[@]}"; do
    _setup_origin=$(cdn_profile_field "$_setup_cid" 3 2>/dev/null || true)
    [[ -n "$_setup_origin" ]] || continue
    if [[ "${CERT_MODE:-A}" == "B" ]]; then
      _setup_line=$(cert_line_for "$_setup_origin" 2>/dev/null || true)
      [[ -n "$_setup_line" ]] && cert_line_domains_add "$_setup_line" "$_setup_origin"
    else
      cert_domains_add "$_setup_origin"
    fi
  done
  CERT_DEFER=0
  cert_batch_flush || warn "Мультисерт не выпущен — часть доменов может не работать (проверь DNS и п.10)"

  mkdir -p "$NGINX_STREAM_DIR" /etc/nginx/streams-available 2>/dev/null || true
  {
    echo "map \$ssl_preread_server_name \$backend {"
    echo "    default                       panel_backend;"
    # Один SNI в nginx stream map может иметь только одно значение. Сначала
    # резервируем домен панели: если старый/повторный запуск случайно выдал
    # его инбаунду, панельный маршрут сохраняется, а дубликат не печатается.
    local -A _sni_emitted=()
    if [[ -n "${PANEL_DOMAIN:-}" ]]; then
      echo "    $PANEL_DOMAIN                 panel_backend;"
      _sni_emitted["$PANEL_DOMAIN"]="panel_backend"
    fi
    for id in "${INB_IDS[@]}"; do
      # Не выводим пустой SNI: иначе получается строка только с backend,
      # и nginx сообщает «invalid number of the map parameters».
      local _sni_dom="${DOMAIN[$id]:-}"
      [[ "${HIDE[$id]}" == true && -n "$_sni_dom" ]] || continue
      if [[ -n "${_sni_emitted[$_sni_dom]+x}" ]]; then
        warn "SNI $_sni_dom уже занят (${_sni_emitted[$_sni_dom]}) — маршрут inb_${id}_backend не добавлен"
        continue
      fi
      echo "    $_sni_dom    inb_${id}_backend;"
      _sni_emitted["$_sni_dom"]="inb_${id}_backend"
    done
    # CDN-профили: SNI origin/cdn → локальный TLS-фронтенд (xhttp-инбаунды
    # без security входят через nginx). Карта перегенерируется — маршруты держим здесь.
    cdn_profiles_load
    local _cp_row _cp_origin _cp_cdn
    while IFS= read -r _cp_row; do
      _cp_origin=$(printf '%s' "$_cp_row" | cut -d'|' -f3)
      _cp_cdn=$(printf '%s' "$_cp_row" | cut -d'|' -f4)
      if [[ -n "$_cp_origin" ]]; then
        if [[ -z "${_sni_emitted[$_cp_origin]+x}" ]]; then
          echo "    $_cp_origin    cdn_frontend;"
          _sni_emitted["$_cp_origin"]="cdn_frontend"
        else
          warn "SNI $_cp_origin уже занят (${_sni_emitted[$_cp_origin]}) — CDN origin не добавлен"
        fi
      fi
      if [[ -n "$_cp_cdn" ]]; then
        if [[ -z "${_sni_emitted[$_cp_cdn]+x}" ]]; then
          echo "    $_cp_cdn    cdn_frontend;"
          _sni_emitted["$_cp_cdn"]="cdn_frontend"
        else
          warn "SNI $_cp_cdn уже занят (${_sni_emitted[$_cp_cdn]}) — CDN domain не добавлен"
        fi
      fi
    done < "$CDN_PROFILES" 2>/dev/null || true
    echo "}"
    echo
    echo "upstream panel_backend { server 127.0.0.1:4443; }"
    if [[ -s "$CDN_PROFILES" ]]; then
      echo "upstream cdn_frontend { server 127.0.0.1:$CDN_FE_PORT; }"
    fi
    for id in "${INB_IDS[@]}"; do
      [[ "${HIDE[$id]}" == true ]] && echo "upstream inb_${id}_backend { server 127.0.0.1:${INB_PORT[$id]}; }"
    done
    echo
    echo "server {"
    echo "    listen 443;"
    ipv6_global_present && echo "    listen [::]:443;"
    echo "    proxy_pass \$backend;"
    echo "    ssl_preread on;"
    echo "    proxy_connect_timeout 5s;"
    echo "    proxy_timeout 10m;"
    echo "}"
  } > "$SNI_CONF"
  # Единый источник истины: доступный файл — ссылка на реально включённый.
  # Так fuse/status/rollback и nginx смотрят на одну и ту же карту.
  mkdir -p /etc/nginx/streams-available 2>/dev/null || true
  rm -f /etc/nginx/streams-available/sni-router.conf 2>/dev/null || true
  ln -s "$SNI_CONF" /etc/nginx/streams-available/sni-router.conf 2>/dev/null || \
    cp -f "$SNI_CONF" /etc/nginx/streams-available/sni-router.conf 2>/dev/null || true

  # ПРОВЕРКА: SNI-записи домена панели в nginx — без неё decoy панели (4443)
  # недостижим по домену (сработает только default). Самолечение при наличии.
  if grep -qE "^[[:space:]]*${PANEL_DOMAIN//./\\.}[[:space:]]+panel_backend;" "$SNI_CONF" 2>/dev/null; then
    log "SNI-запись панели в nginx: $PANEL_DOMAIN → panel_backend ✓"
  else
    sed -i "0,/^[[:space:]]*default[[:space:]]\+panel_backend;/s||    $PANEL_DOMAIN                 panel_backend;\n&|" "$SNI_CONF" 2>/dev/null || true
    if grep -qE "^[[:space:]]*${PANEL_DOMAIN//./\\.}[[:space:]]+panel_backend;" "$SNI_CONF"; then
      warn "SNI-запись панели отсутствовала — добавлена: $PANEL_DOMAIN → panel_backend"
    else
      err "Не удалось добавить SNI-запись панели в $SNI_CONF — проверь вручную"
    fi
  fi

  # AdGuard на ОТДЕЛЬНОМ SNI-домене (режим 2): серт + TLS 3002 + маршрут.
  # nginx сейчас остановлен — карта подхватится финальным стартом nginx.
  if [[ -n "${ADG_MODE_SNI_DOM:-}" ]]; then
    adg_setup_sni_domain "$ADG_MODE_SNI_DOM" || warn "AdGuard SNI-домен не настроился — перезапусти п.1"
  fi

  mkdir -p "$NGINX_SITES_DIR" 2>/dev/null || true
  rm -f "$NGINX_SITES_DIR"/default 2>/dev/null || true
  # миграция: старые отдельные конфиги больше не нужны — всё будет в stack.conf
  rm -f "$NGINX_SITES_DIR"/decoy-*.conf 2>/dev/null || true
  rm -f "$NGINX_SITES_DIR"/panel.conf "$NGINX_SITES_DIR"/http80.conf 2>/dev/null || true
  stack_ensure
  stack_del_all_decoy
  printf '# stack-manager: единый конфиг (ACME :80, панель :4443, decoy)\n' > "$STACK_CONF"

  local decoy_block=""
  if [[ "$panel_decoy" == "adguard" ]]; then
    [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]] && { systemctl start "$ADG_SERVICE" 2>/dev/null || true; sleep 1; }
    # фактический порт AdGuard (после configure может измениться — скорректируем ниже)
    local adg_port_build=""
    adg_port_build=$(adg_config_port)
    ADG_WEB_PORT="$adg_port_build"
    decoy_block=$(cat <<EOF
    location / {
        proxy_pass https://127.0.0.1:$ADG_WEB_PORT;
        proxy_ssl_verify off;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 86400;
    }
EOF
)
  else
    local panel_try='try_files /index.html =404;'
    if [[ "$panel_decoy" == tpl:custom:* ]]; then
      local custom_path="${panel_decoy#tpl:custom:}"
      if [[ -d "$custom_path" ]]; then
        PANEL_DECOY_DIR="$custom_path"
        panel_try='try_files $uri $uri/ /index.html;'
        log "Decoy панели: свой сайт из $custom_path"
      else
        warn "Папка $custom_path не найдена — стандартная заглушка"
        panel_decoy_stub_init
      fi
    else
      panel_decoy_stub_init
      # decoy-шаблон из каталога (tpl:ИМЯ) — кладём его как index.html панели
      if [[ "$panel_decoy" == tpl:* ]]; then
        local tpl_name="${panel_decoy#tpl:}"
        local tpl_src="$DECOY_TPL_DIR/$tpl_name.html"
        is_login_template "$tpl_name" && tpl_src="$DECOY_LOGIN_DIR/$tpl_name.html"
        if [[ -f "$tpl_src" ]]; then
          cp -f "$tpl_src" "$PANEL_DECOY_DIR/index.html" 2>/dev/null || true
          chown www-data:www-data "$PANEL_DECOY_DIR/index.html" 2>/dev/null || true
          log "Decoy панели: шаблон «$tpl_name»"
        else
          warn "Шаблон «$tpl_name» не найден — остаётся стандартная заглушка"
        fi
      fi
    fi
    decoy_block=$(cat <<EOF
    location / {
        root $PANEL_DECOY_DIR;
        $panel_try
    }
EOF
)
  fi

  { cat >> "$STACK_CONF" <<EOF
server {
    listen 127.0.0.1:4443 ssl;
    server_name $PANEL_DOMAIN;
    ssl_certificate     $pc;
    ssl_certificate_key $pk;
    set_real_ip_from 127.0.0.1;

    location $PANEL_PATH {
        proxy_pass https://127.0.0.1:$PANEL_PORT;
        proxy_ssl_verify off;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 86400;
    }

    location $SUB_PATH {
        proxy_pass https://127.0.0.1:$SUB_PORT;
        proxy_ssl_verify off;
        proxy_ssl_server_name on;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 86400;
    }

$decoy_block
}
EOF
  }

  { cat >> "$STACK_CONF" <<'EOF'
server {
    listen 80 default_server;
    server_name _;
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 302 https://$host$request_uri; }
}
EOF
  }
  # IPv6: если у сервера есть глобальный IPv6 — слушаем :80 и на [::]
  ipv6_global_present && ipv6_fix_http_file "$STACK_CONF" >/dev/null 2>&1 || true

  for id in "${INB_IDS[@]}"; do
    [[ "${HIDE[$id]}" == true ]] || continue
    if [[ -n "${REALITY_EXT_TARGET_BYID[$id]:-}" ]]; then
      reality_ext_hide "$id" "${REALITY_EXT_TARGET_BYID[$id]}" "${INB_PORT[$id]}" || warn "  #$id: внешний Reality не спрятан за 443"
      continue
    fi
    [[ -z "${DECOY_TPL[$id]}" ]] && continue
    local dom="${DOMAIN[$id]}" cp_line="" c="" k=""
    cp_line=$(cert_paths "$dom") || true
    if [[ -n "$cp_line" ]]; then
      c="${cp_line%% *}"; k="${cp_line##* }"
      local _dpl="${DECOY_TPL[$id]:-$(decoy_tpl_for "$dom")}"
      mk_decoy "${TLS_PORT[$id]}" "$dom" "$c" "$k" "/var/www/decoy-$id" "$_dpl"
      decoy_tpl_store_set "$dom" "$_dpl" >/dev/null 2>&1 || true
      reality_set_dest "$id" "${TLS_PORT[$id]}" "$dom"   # dest = внутренний IP decoy nginx + serverNames = домен
    else
      warn "  cert для $dom не найден — decoy пропущен"
    fi
  done

  # CDN: выше stack.conf пересобран с нуля (stack_del_all_decoy + перезапись),
  # поэтому http-блоки cdn_frontend (listen 127.0.0.1:$CDN_FE_PORT) снесены.
  # Восстанавливаем их СРАЗУ — до nginx -t и штатного старта nginx; иначе
  # CDN-соединение оживает только со второго прогона «Починить инбаунд».
  # noreload=1: nginx поднимает штатный шаг ниже, уже после ensure_stream_include.
  cdn_repair 1 1

  cp -n "$XUI_DB" "${XUI_DB}.bak.$(date +%s)" 2>/dev/null || true

  xui_set_setting webListen   '127.0.0.1'
  xui_set_setting webPort     "$PANEL_PORT"
  xui_set_setting webBasePath "$PANEL_PATH"
  xui_set_setting subListen   '127.0.0.1'
  xui_set_setting subPort     "$SUB_PORT"
  xui_set_setting subPath     "$SUB_PATH"
  xui_set_setting subDomain   "$PANEL_DOMAIN"
  # URL обратного прокси для подписок: иначе share-ссылки получают порт панели
  xui_set_setting subURI      "$(suburi_build "$PANEL_DOMAIN" "$SUB_PATH")"

  # самопроверка: указанные порты обязаны лечь в 3x-ui (панель остановлена —
  # запись пройдёт; снаружи всё закрывается nginx'ом на 443)
  local _chk_p _chk_s
  _chk_p=$(xui_get webPort); _chk_s=$(xui_get subPort)
  if [[ "$_chk_p" == "$PANEL_PORT" && "$_chk_s" == "$SUB_PORT" ]]; then
    log "Порты применены в 3x-ui: панель $PANEL_PORT, подписки $SUB_PORT (слушают 127.0.0.1, наружу — только 443 через nginx)"
  else
    err "Порты НЕ применились в 3x-ui (в базе panel=$_chk_p sub=$_chk_s, ожидалось $PANEL_PORT/$SUB_PORT)"
  fi

  local _id _proto _sec _dest
  while IFS='|' read -r _id _proto _sec _dest; do
    [[ -z "$_id" || -z "$_proto" ]] && continue
    # tproxy — прямой туннель без SNI-скрытия: всегда 0.0.0.0
    if is_udp_proto "$_proto" || [[ "$_proto" == "tproxy" ]]; then
      sqlite3 "$XUI_DB" "UPDATE inbounds SET listen='0.0.0.0' WHERE id=$_id;" 2>/dev/null || true
    elif [[ "$_proto" == "vless" && "$_sec" == "reality" && "$_dest" != 127.0.0.1:* ]]; then
      # Reality с внешним таргетом («найти цели»): доктрина «всё за 443» —
      # маршрут по SNI цели + hosts, слушаем 127.0.0.1, tcp-порт НЕ открываем
      local _dt="${_dest%%:*}"
      if [[ -n "$_dt" && "$_dt" != "127.0.0.1" ]]; then
        local _p_rt=""
        _p_rt=$(sqlite3 "$XUI_DB" "SELECT port FROM inbounds WHERE id=$_id;" 2>/dev/null || true)
        reality_ext_hide "$_id" "$_dt" "$_p_rt" || warn "  #$_id: не удалось спрятать за 443"
      else
        sqlite3 "$XUI_DB" "UPDATE inbounds SET listen='127.0.0.1' WHERE id=$_id;" 2>/dev/null || true
      fi
    else
      sqlite3 "$XUI_DB" "UPDATE inbounds SET listen='127.0.0.1' WHERE id=$_id;" 2>/dev/null || true
    fi
  done < <(sqlite3 "$XUI_DB" "SELECT id, protocol, COALESCE(json_extract(stream_settings,'\$.security'),''), COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),'') FROM inbounds WHERE enable=1 AND port>0;" 2>/dev/null || true)

  local has_hosts=""
  has_hosts=$(sqlite3 "$XUI_DB" "SELECT name FROM sqlite_master WHERE type='table' AND name='hosts';" 2>/dev/null || true)
  if [[ -n "$has_hosts" ]]; then
    cdn_profiles_load   # CDN-инбаунды исключаются из стандартной перезаписи hosts
    # SNI не занят инбаундом (не скрываем за 443) — hosts-запись («SNI включён») не нужна
    for id in "${INB_IDS[@]}"; do
      [[ "${HIDE[$id]}" == true ]] && continue
      [[ "${INB_PROTO[$id]}" == "tproxy" ]] && continue   # tg web proxy: hosts ведёт setup_tproxy_web
      # спрятан за 443 (свой домен ИЛИ чужой реалити по SNI цели) — hosts не трогаем
      grep -qE "^upstream inb_${id}_backend" "$SNI_CONF" 2>/dev/null && continue
      hosts_owned_delete "$id" 443
    done
    for id in "${INB_IDS[@]}"; do
      [[ "${HIDE[$id]}" == true ]] || continue
      # CDN-инбаунд: hosts ведёт hosts_cdn_upsert (адрес/SNI = CDN-домен,
      # security=tls) — стандартная запись панели затёрла бы его
      [[ " ${CDN_PROFILE_IDS[*]:-} " == *" $id "* ]] && continue
      # общая группа «один хост»: адрес = домен панели, security=same
      hosts_upsert "$id" "$PANEL_DOMAIN"
    done
  fi

  ensure_stream_include
  if ! nginx -t 2>/dev/null; then
    err "nginx -t упал:"; nginx -t 2>&1 | tail -5 | sed 's/^/  /'
    restore_running_services
    return 1
  fi

  if [[ "$panel_decoy" == "adguard" && -n "$ADG_SERVICE" ]]; then
    local adg_cred_pass=""
    adg_cred_pass=$(grep "Пароль" /root/adguard-credentials.txt 2>/dev/null | awk '{print $2}' | head -1 || true)
    if configure_adguard_doh "$adg_cred_pass" "$pc" "$pk"; then
      log "AdGuard Home добавлен в SNI-маршрут: https://$PANEL_DOMAIN/ (UI без пути) + /dns-query (DoH)"
    else
      warn "Не удалось настроить AdGuardHome.yaml для DoH"
    fi
    # configure мог сменить порт AdGuard — корректируем proxy_pass в stack.conf
    local adg_port_now=""
    adg_port_now=$(adg_config_port)
    if [[ -n "$adg_port_now" && "$adg_port_now" != "$adg_port_build" ]]; then
      sed -i "s|proxy_pass https://127.0.0.1:$adg_port_build;|proxy_pass https://127.0.0.1:$adg_port_now;|" "$STACK_CONF" 2>/dev/null || true
      nginx_reload || true
      log "AdGuard порт скорректирован в nginx: $adg_port_build → $adg_port_now"
    fi
    # визард не пройден (users пуст) — создаём админа автоматически и показываем пароль
    if grep -qE '^users: ?\[\]?' "$ADG_CONFIG" 2>/dev/null; then
      local adg_user="${U_ADG_USER:-admin}" adg_pass=""
      if [[ -n "${U_ADG_PASS:-}" ]]; then
        adg_pass="$U_ADG_PASS"   # пароль задан при установке
      else
        adg_pass=$(openssl rand -base64 18 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 16)
        [[ -z "$adg_pass" ]] && adg_pass="AdG$(date +%s)"
      fi
      if adg_set_admin "$adg_user" "$adg_pass"; then
        {
          echo "AdGuard Home — $(date '+%F %T')"
          echo "  URL:    https://$PANEL_DOMAIN/"
          echo "  DoH:    https://$PANEL_DOMAIN/dns-query"
          echo "  Логин:  $adg_user"
          echo "  Пароль: $adg_pass"
        } > /root/adguard-credentials.txt 2>/dev/null || true
        chmod 600 /root/adguard-credentials.txt 2>/dev/null || true
        echo
        log "AdGuard UI:    https://$PANEL_DOMAIN/"
        log "AdGuard логин: $adg_user   пароль: $adg_pass  (сохранено в /root/adguard-credentials.txt)"
      fi
    fi
  fi

  systemctl start x-ui 2>/dev/null || true
  systemctl start nginx 2>/dev/null || true
  # 443/SNI обязан реально слушаться: без него панель и домены недоступны
  # снаружи, и «п.1 завершён» было бы ложью. Если модуль stream не был
  # подключён — пытаемся подключить и перезапустить nginx прямо здесь.
  if ! nginx_443_check 1; then
    if nginx_stream_module_enable; then
      ensure_stream_include >/dev/null 2>&1 || true
      nginx_reload >/dev/null 2>&1 || true
    fi
    nginx_443_check
  fi
  [[ "$adg_was_running" == true && -n "$ADG_SERVICE" ]] && systemctl start "$ADG_SERVICE" 2>/dev/null || true
  udp_inbound_firewall_check

  # tg web proxy: доводим tproxy-инбаунд до рабочего (hostname+серт+сайт+маршрут)
  setup_tproxy_web

  # --- Инбаунды на чистой установке: создаём ПОСЛЕ сборки стека.
  #     SNI_CONF готов, домен панели/email известны — вопросы в том же виде,
  #     что и в авто-подъёме (reality: свой/чужой → цель/домен → порт).
  inb_count=$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE enable=1 AND port>0;" 2>/dev/null || echo 0)
  if [[ "$inb_count" -eq 0 ]]; then
    local do_create=false
    [[ "$PLAN_CREATE" == true ]] && do_create=true
    if [[ "$do_create" == true ]]; then
      echo
      line; echo -e "${B}   СОЗДАНИЕ ИНБАУНДОВ${N}"; line
      echo "  Активных пользовательских inbounds нет — запускаю мастер создания."
      create_inbounds_menu
    fi
  elif [[ "$PLAN_CREATE" == true ]]; then
    log "Активные инбаунды уже есть ($inb_count) — существующие не трогаю."
    if [[ -t 0 ]]; then
      local add_more=false
      askyn add_more "Запустить мастер и добавить новые инбаунды?" "n"
      [[ "$add_more" == true ]] && create_inbounds_menu
    else
      log "Добавить новые можно через раздел 1 → управление инбаундами."
    fi
  fi

  # --- Стелс-контроль п.1: TCP-инбаунды, не попавшие за 443 ---
  # После отката/восстановления инбаунды остаются в БД, а п.1 создаёт свои
  # только при пустой БД (не трогать боевые). Честно показать непрятанные
  # и предложить починку сразу — иначе это всплывёт только в п.15.
  local _hid _proto _port _remark _miss=()
  while IFS='|' read -r _hid _proto _port _remark; do
    [[ -z "$_hid" ]] && continue
    is_udp_proto "$_proto" && continue
    # CDN-инбаунд: TLS терминирует nginx (SNI origin/cdn → cdn_frontend), сам
    # xray слушает 127.0.0.1 — записи inb_<id>_backend в SNI-карте ему НЕ нужны.
    # Без этой проверки CDN-инбаунд попадал в «непрятанные» и тянул за собой
    # ложный прогон «Починить инбаунд» сразу после п.1.
    [[ -n "$(cdn_profile_get "$_hid" 2>/dev/null)" ]] && continue
    if [[ "$_proto" == "tproxy" ]]; then
      # спец-бэкенды tproxy: tg_backend (setup_tproxy_web) / "tproxy" (меню)
      grep -qE '^\s+\S+\s+(tproxy|tg_backend);' "$SNI_CONF" 2>/dev/null && continue
      _miss+=("${_hid}|${_proto}|${_port}|${_remark}")
      continue
    fi
    # CDN/XHTTP считается скрытым по ORIGIN-маршруту даже если hosts
    # содержит CDN-домен, а не отдельный обычный SNI.
    local _ist=""
    _ist=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$_hid;" 2>/dev/null || true)
    if inbound_is_xhttp_tls "$_ist" && grep -qE "^[[:space:]]+[^[:space:]]+[[:space:]]+inb_${_hid}_backend;" "$SNI_CONF" 2>/dev/null; then
      continue
    fi
    grep -qE "inb_${_hid}_backend;" "$SNI_CONF" 2>/dev/null && continue
    _miss+=("${_hid}|${_proto}|${_port}|${_remark}")
  done < <(sqlite3 "$XUI_DB" "SELECT id, protocol, port, remark FROM inbounds WHERE enable=1;" 2>/dev/null || true)
  if [[ ${#_miss[@]} -gt 0 ]]; then
    echo
    warn "TCP-инбаунды НЕ за 443 (в SNI-карте их нет — снаружи при закрытом UFW не работают):"
    local _r
    for _r in "${_miss[@]}"; do
      IFS='|' read -r _hid _proto _port _remark <<<"$_r"
      echo "    • #$_hid ${_remark:-без-имени} $_proto:$_port"
    done
    if [[ -t 0 ]]; then
      local _fix=false
      askyn _fix "Прогнать «Починить инбаунд» для каждого сейчас?" "y"
      if [[ "$_fix" == true ]]; then
        for _r in "${_miss[@]}"; do
          IFS='|' read -r _hid _proto _port _remark <<<"$_r"
          if [[ "$_proto" == "tproxy" ]]; then
            setup_tproxy_web   # у tproxy своя ветка: hostname+серт+сайт+маршрут
          else
            fix_inbound "$_hid"
          fi
        done
      fi
    else
      warn "  (не-интерактивный режим) спрячьте вручную: п.19 → инбаунд → «Починить», затем п.11 заново"
    fi
  fi

  log "Первичная настройка завершена."
  if [[ "$panel_decoy" == "adguard" ]]; then
    echo
    log "DoH доступен:  https://$PANEL_DOMAIN/dns-query"
    log "AdGuard UI:    https://$PANEL_DOMAIN/"
  fi
  echo
  # Переустановка: сброс старых правил прошлой установки (лишние TCP-порты)
  local fw_now=false
  [[ "$PLAN_FW" == true ]] && fw_now=true
  [[ "$fw_now" == true ]] && firewall_apply
  # Первичная настройка пересоздала SNI-карту и stack.conf с нуля — CDN-маршруты,
  # http-блоки, hosts-записи и путь инбаунда приводим к профилю. Это ТА ЖЕ
  # «Сверить и починить» (п.2 → 4 → 1), но выполненная ВНУТРИ п.1 и с живыми
  # проверками (путь/сессия/decoy) — повторный прогон обработчика не нужен.
  # Идемпотентно: при верном состоянии ничего не меняется, nginx не перезагружается.
  cdn_repair
}

# =====================================================================
# ЗАПОЛНЕНИЕ tunnel-инбаунда (naive/anytls/trusttunnel): домен + ключи + креды
# =====================================================================
tunnel_inbound_fill() {
  local id="$1" proto="$2" port="$3"
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; return 1; }

  # снупет-поле настроек под протокол
  local sn_col="domain"
  [[ "$proto" == "anytls" ]] && sn_col="sni"
  [[ "$proto" == "trusttunnel" || "$proto" == "trust-tunnel" ]] && sn_col="hostname"

  # домен: из настроек → из маршрута nginx → спросить
  local domain=""
  domain=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.${sn_col}') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  [[ -z "$domain" || "$domain" == "null" ]] && domain=""
  if [[ -z "$domain" ]]; then
    domain=$(grep -E "^\s+\S+\s+inb_${id}_backend" "$SNI_CONF" 2>/dev/null | awk '{print $1}' | head -1 || true)
  fi
  if [[ -z "$domain" ]]; then
    local def="n.example.com"
    [[ "$proto" == "anytls" ]] && def="at.example.com"
    [[ "$proto" == "trusttunnel" || "$proto" == "trust-tunnel" ]] && def="tt.example.com"
    ask_sni_domain domain "$id" "$def"
  fi
  [[ -z "$domain" || "$domain" == "null" ]] && { err "Домен не указан"; return 1; }
  local owner=""
  owner=$(sni_domain_owner "$domain" "$id") || true
  [[ -n "$owner" ]] && { err "Домен $domain занят ($owner)"; return 1; }

  sni_upstream_add "inb_${id}_backend" "$port"
  sni_map_add "$domain" "inb_${id}_backend"
  SNI_USED["$domain"]="inb_${id}_backend"

  # сертификат
  cert_issue "$domain" || return 1
  local cp_line="" cert="" key=""
  cp_line=$(cert_paths "$domain") || true
  [[ -z "$cp_line" ]] && { err "cert для $domain не найден"; return 1; }
  cert="${cp_line%% *}"; key="${cp_line##* }"

  # текущие значения — генерируем только пустые
  local cur_user="" cur_pass="" cur_seed="" cur_pw="" cur_prefix="" cur_clients=""
  # Sidecar-инбаунды слушают только локальный backend: снаружи доступны
  # через nginx SNI на 443. Не оставляем старый/публичный listen — иначе
  # панель может занять внешний порт или закрывать TLS-соединение.
  sqlite3 "$XUI_DB" "UPDATE inbounds SET listen='127.0.0.1', enable=1 WHERE id=$id;" 2>/dev/null || true
  cur_user=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.authUser') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  cur_pass=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.authPass') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  cur_seed=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.authSeed') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  cur_pw=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.password') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  cur_prefix=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.clientRandomPrefix') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  cur_clients=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.clients') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  [[ -z "$cur_user" || "$cur_user" == "null" ]] && cur_user=$(gen_hex 4)
  [[ -z "$cur_pass" || "$cur_pass" == "null" ]] && cur_pass=$(gen_b64)
  [[ -z "$cur_seed" || "$cur_seed" == "null" ]] && cur_seed=$(gen_hex 32)
  [[ -z "$cur_pw" || "$cur_pw" == "null" ]] && cur_pw=$(gen_b64)
  [[ -z "$cur_prefix" || "$cur_prefix" == "null" ]] && cur_prefix="$(gen_hex 4)/ffffffff"

  # --- json_set поверх текущего settings (ничего не затираем) ---
  local upd="UPDATE inbounds SET settings=json_set(CASE WHEN json_valid(settings) THEN settings ELSE '{}' END,
    '\$.${sn_col}','$domain','\$.certFile','$cert','\$.keyFile','$key','\$.authSeed','$cur_seed'"
  local new_settings
  case "$proto" in
    naive)
      upd+=",'\$.authUser','$cur_user','\$.authPass','$cur_pass','\$.port',$port,'\$.useAcme',json('false'),'\$.behindCover',json('false'),'\$.hideOn443',json('false'),'\$.routeThroughXray',json('false')"
      [[ -z "$cur_clients" || "$cur_clients" == "null" ]] && upd+=",'\$.clients',json('[{\"email\":\"user\",\"enable\":true}]')"
      ;;
    anytls)
      upd+=",'\$.password','$cur_pw','\$.enabled',json('true'),'\$.port',$port"
      ;;
    trusttunnel|trust-tunnel)
      upd+=",'\$.port',$port,'\$.clientRandomPrefix','$cur_prefix','\$.upstreamProtocol','http2','\$.listenPreset','fast','\$.clientDns',COALESCE(json_extract(settings,'\$.clientDns'),'1.1.1.1'),'\$.routeThroughXray',json('false')"
      [[ -z "$cur_clients" || "$cur_clients" == "null" ]] && upd+=",'\$.clients',json('[{\"email\":\"user\",\"enable\":true}]')"
      ;;
  esac
  upd+=") , listen=CASE WHEN COALESCE(listen,'')='' THEN '127.0.0.1' ELSE listen END WHERE id=$id;"
  local err_out
  err_out=$(sqlite3 "$XUI_DB" "$upd" 2>&1) || { err "SQL: $err_out"; return 1; }

  # cred-файл пользователю
  umask 077
  {
    echo "=== $proto #$id — ЗАПОЛНЕНО ==="
    echo "Домен (SNI): $domain"
    echo "Порт: $port (панель слушает 127.0.0.1:$port, снаружи https://$domain:443)"
    if [[ "$proto" == "naive" ]]; then
      echo "Сервисный логин: $cur_user"
      echo "Сервисный пароль: $cur_pass"
      echo "URL: naive+https://$cur_user:$cur_pass@$domain:443"
    elif [[ "$proto" == "anytls" ]]; then
      echo "Пароль: $cur_pw"
      echo "URL: anytls://$cur_pw@$domain:443/?sni=$domain"
    else
      echo "Клиентские tt:// ссылки с логином/паролем — в панели (инбаунд → share)"
    fi
    echo "authSeed: $cur_seed"
  } > "/root/.lucx-$proto-info"
  chmod 600 "/root/.lucx-$proto-info" 2>/dev/null || true
  umask 022

  # проверка из БД
  local chk_dom
  chk_dom=$(sqlite3 "$XUI_DB" "SELECT json_extract(settings,'\$.${sn_col}') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  if [[ "$chk_dom" == "$domain" ]]; then
    log "Заполнено: $proto #$id → $domain, ключи из wildcard, креды в /root/.lucx-$proto-info"
  else
    err "Проверка не прошла: settings.$sn_col = '$chk_dom'"
  fi
  nginx_reload || true
  systemctl restart x-ui >/dev/null 2>&1 || true
  log "Панель перезапущена — сервис $proto должен подняться (смотрите journalctl -u x-ui | grep tunnel)"
  return 0
}

# =====================================================================
# ПОЧИНКА ИНБАУНДА: SNI + сертификат + Reality dest (каноническая перезапись)
# =====================================================================
fix_inbound() {
  # $1 (необязательно) — ID инбаунда; без аргумента спрашивает
  local _arg_id="${1:-}"
  line; echo -e "${B}   ПОЧИНИТЬ ИНБАУНД (SNI + CERT + DEST)${N}"; line
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; return 1; }
  [[ ! -f "$SNI_CONF" ]] && { err "Нет $SNI_CONF — сначала выполните п.1"; return 1; }
  db_protect_suspend
  sqlite3 -header -column "$XUI_DB" "SELECT id, protocol, port, remark FROM inbounds WHERE enable=1;" 2>/dev/null || true
  echo
  local id=""
  if [[ -n "$_arg_id" ]]; then
    id="$_arg_id"
    log "Инбаунд: #$id"
  else
    ask id "ID инбаунда" "" '^[0-9]+$'
  fi
  local proto="" port="" stream=""
  while IFS='|' read -r p po st; do proto="$p"; port="$po"; stream="$st"; done \
    < <(sqlite3 "$XUI_DB" "SELECT protocol, port, COALESCE(stream_settings,'') FROM inbounds WHERE id=$id AND enable=1;" 2>/dev/null || true)
  [[ -z "$proto" ]] && { err "Инбаунд #$id не найден"; return 1; }
  # --- типы, с которыми скрипт не работает / которые не нужно трогать ---
  if is_udp_proto "$proto"; then
    warn "С данным типом подключения скрипт не работает: #$id — $proto (UDP). SNI-скрытие за 443 применимо только к TCP (TLS/Reality)."
    return 0
  fi
  if [[ "$proto" == "tproxy" ]]; then
    warn "#$id tproxy — это tg web proxy: за 443 ведёт свой маршрут (setup_tproxy_web), отдельная настройка не нужна."
    return 0
  fi
  # VLESS XHTTP без security — кандидат на CDN:
  # вопрос задаётся ниже, отказ от CDN с голым xhttp всё равно не спрятать за SNI
  if [[ "$proto" != "vless" ]] && ! grep -Eqi '"security": ?"tls"|"security":"tls"|reality' <<<"$stream" \
     && [[ "$proto" != naive* && "$proto" != "anytls" && "$proto" != trust* ]]; then
    if ! grep -Eqi '"network"[[:space:]]*:[[:space:]]*"xhttp"' <<<"$stream"; then
      warn "С данным типом подключения скрипт не работает: #$id ($proto, TLS/Reality не найдены в stream_settings)."
      return 0
    fi
    warn "#$id ($proto) — xhttp без security: за SNI-роутер напрямую не прячется, только CDN-режим (nginx TLS)."
  fi

  # === VLESS XHTTP без security: единственный режим с предложением CDN.
  # Важно: без этого хука ветка TLS ниже переписала бы xhttp-инбаунд в голый tcp.
  if [[ "$proto" == "vless" ]] && grep -Eqi '"network"[[:space:]]*:[[:space:]]*"xhttp"' <<<"$stream"; then
    if [[ -n "$(cdn_profile_get "$id" 2>/dev/null)" ]]; then
      cdn_existing_menu "$id"
      pause
      return 0
    fi
  fi
  if xhttp_cdn_setup "$id" "$proto" "$port"; then
    pause
    return 0
  fi

  # tunnel-инбаунды LucX: заполняем settings (домен, ключи, креды), не stream
  case "$proto" in
    naive|anytls|trusttunnel|trust-tunnel)
      tunnel_inbound_fill "$id" "$proto" "$port"
      return $?
      ;;
  esac

  sni_stale_purge_quiet    # инбаунд могли удалить в панели — чистим хвосты SNI
  sni_used_load 2>/dev/null || true
  local panel_domain="${PANEL_DOMAIN:-}"
  [[ -z "$panel_domain" ]] && panel_domain=$(xui_get subDomain)
  [[ -z "$panel_domain" ]] && ask panel_domain "Домен панели" "panel.example.com" '^[a-zA-Z0-9.-]+$'
  [[ -n "$panel_domain" ]] && SNI_USED["$panel_domain"]="panel_backend"

  # --- vless reality: выбираем режим КАК при создании (свой/чужой) ---
  local is_reality=false
  if [[ "$proto" == "vless" ]] && { grep -qi '"security": *"reality"' <<<"$stream" || grep -qi '"security":"reality"' <<<"$stream"; }; then
    is_reality=true
  fi
  if [[ "$is_reality" == true ]]; then
    local cur_dest="" cur_sni=""
    cur_dest=$(sqlite3 "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    cur_sni=$(sqlite3 "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.serverNames[0]'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    echo
    echo "  #$id vless reality — текущая цель: ${cur_sni:-не задана}, dest: ${cur_dest:-нет}"
    echo "   1) Чужой реалити «найти цели» — за 443 по SNI цели, серт НЕ нужен"
    echo "   2) Свой SNI-домен — нужен серт + decoy"
    local rmode=""
    local def_mode="2"
    [[ -n "$cur_dest" && "$cur_dest" != 127.0.0.1:* ]] && def_mode="1"
    ask rmode "Выбор [1/2]" "$def_mode" '^[12]$'
    if [[ "$rmode" == "1" ]]; then
      local tgt=""
      reality_target_menu tgt "#$id"
      REALITY_EXT_TARGET="$tgt"
      reality_ext_hide "$id" "$tgt" "$port" || warn "  не удалось спрятать #$id за 443 по цели"
      systemctl restart x-ui >/dev/null 2>&1 || true
      nginx_reload || true
      return 0
    fi
  fi

  # домен: из существующего маршрута, иначе спросить
  local domain=""
  domain=$(grep -E "^\s+\S+\s+inb_${id}_backend" "$SNI_CONF" 2>/dev/null | awk '{print $1}' | head -1 || true)
  if [[ -z "$domain" ]]; then
    local def="r.example.com"; [[ "$proto" == "anytls" ]] && def="at.example.com"
    ask_sni_domain domain "$id" "$def"
  fi
  local owner=""
  owner=$(sni_domain_owner "$domain" "$id") || true
  [[ -n "$owner" ]] && { err "Домен $domain занят ($owner)"; return 1; }
  SNI_USED["$domain"]="inb_${id}_backend"

  sni_upstream_add "inb_${id}_backend" "$port"
  sni_map_add "$domain" "inb_${id}_backend"

  # сертификат
  cert_issue "$domain" || return 1
  local cp_line="" cert="" key=""
  cp_line=$(cert_paths "$domain") || true
  [[ -z "$cp_line" ]] && { err "cert для $domain не найден"; return 1; }
  cert="${cp_line%% *}"; key="${cp_line##* }"

  # Reality и VLESS/Trojan TCP TLS получают браузерную decoy-страницу.
  # XHTTP TLS намеренно исключён: он работает напрямую в Xray.
  local tls_port="" rdtpl="default"
  if grep -qi reality <<<"$stream" || \
     { [[ "$proto" == "vless" || "$proto" == "trojan" ]] && grep -Eqi '"network"[[:space:]]*:[[:space:]]*"tcp"' <<<"$stream" && grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$stream"; }; then
    decoy_template_choose_impl rdtpl "Decoy-заглушка для $domain (страница на этом домене)" "$(decoy_tpl_current "$domain")"
    rdtpl="${rdtpl:-$(decoy_tpl_for "$domain")}"
    decoy_tpl_store_set "$domain" "$rdtpl" >/dev/null 2>&1 || true
    tls_port=$(( 4444 + id ))
    while ss -tlnH "sport = :$tls_port" 2>/dev/null | grep -q .; do tls_port=$((tls_port+1)); done
    mk_decoy "$tls_port" "$domain" "$cert" "$key" "/var/www/decoy-$id" "$rdtpl"
     if grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$stream" && grep -Eqi '"network"[[:space:]]*:[[:space:]]*"tcp"' <<<"$stream"; then
       local plain_port=$((tls_port + 1))
        while ss -tlnH "sport = :$plain_port" 2>/dev/null | grep -q .; do plain_port=$((plain_port+1)); done
        mk_plain_fallback_decoy "$plain_port" "$domain" "/var/www/decoy-$id" || warn "  #$id: plain fallback-decoy не создан"
        tls_fallback_set "$id" "$plain_port" || warn "  #$id: fallback не включён"
     fi
     log "  + decoy (TLS fallback/Reality) на порту $tls_port ($rdtpl)"
  else
    log "  decoy не нужен ($proto — не Reality)"
  fi
   # XHTTP TLS остаётся TLS passthrough через SNI в Xray.
   # HTTP-frontend и decoy для этого режима не создаются.

   # hosts (подписки): строка в общей группе «один хост» (адрес=домен панели).
   # hosts_upsert сам определяет группу/SNI (чужой reality) и идемпотентен.
  hosts_upsert "$id" "$panel_domain"

  # --- каноническая перезапись stream_settings ---
  local new_stream=""
  if grep -qi reality <<<"$stream"; then
    local priv pub short_id keys xh_path transport="tcp" tr_settings=""
    priv=$(sqlite3 "$XUI_DB" "SELECT json_extract(stream_settings,'\$.realitySettings.privateKey') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    pub=$(sqlite3 "$XUI_DB" "SELECT json_extract(stream_settings,'\$.realitySettings.settings.publicKey') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    short_id=$(sqlite3 "$XUI_DB" "SELECT json_extract(stream_settings,'\$.realitySettings.shortIds[0]') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    xh_path=$(sqlite3 "$XUI_DB" "SELECT json_extract(stream_settings,'\$.xhttpSettings.path') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    if [[ -z "$priv" || "$priv" == "null" ]]; then
      keys=$(gen_reality_keys); priv="${keys%%|*}"; pub="${keys##*|}"
    fi
    [[ -z "$pub" || "$pub" == "null" ]] && pub=""
    [[ -z "$short_id" || "$short_id" == "null" ]] && short_id=$(gen_hex 8)
    if grep -qi '"network": *"xhttp"' <<<"$stream" || grep -qi '"network":"xhttp"' <<<"$stream"; then
      transport="xhttp"
      [[ -z "$xh_path" || "$xh_path" == "null" ]] && xh_path="/$(gen_hex 6)"
      tr_settings="\"xhttpSettings\":{\"path\":\"$xh_path\",\"host\":\"\",\"mode\":\"auto\"}"
    else
      tr_settings="\"tcpSettings\":{\"acceptProxyProtocol\":false,\"header\":{\"type\":\"none\"}}"
    fi
    new_stream="{\"network\":\"$transport\",\"security\":\"reality\",\"realitySettings\":{\"show\":false,\"xver\":0,\"dest\":\"127.0.0.1:$tls_port\",\"target\":\"127.0.0.1:$tls_port\",\"serverNames\":[\"$domain\"],\"privateKey\":\"$priv\",\"shortIds\":[\"$short_id\"],\"settings\":{\"publicKey\":\"$pub\",\"fingerprint\":\"firefox\",\"serverName\":\"\",\"spiderX\":\"/\"},\"fingerprint\":\"firefox\"},$tr_settings}"
  elif grep -Eq '"security": ?"tls"' <<<"$stream" || [[ "$proto" == naive* || "$proto" == "anytls" || "$proto" == trust* ]]; then
    new_stream="{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"$domain\",\"minVersion\":\"1.2\",\"certificates\":[{\"certificateFile\":\"$cert\",\"keyFile\":\"$key\"}]},\"tcpSettings\":{\"acceptProxyProtocol\":false,\"header\":{\"type\":\"none\"}}}"
  else
    warn "Инбаунд #$id не Reality/TLS — stream_settings не менял (SNI/decoy/hosts обновлены)"
  fi

  [[ -n "$new_stream" ]] && sqlite3 "$XUI_DB" "UPDATE inbounds SET stream_settings='$new_stream' WHERE id=$id;" 2>/dev/null || true

  # --- проверка результата прямо из БД ---
  local chk="" ok=false
  chk=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  grep -Eq "\"dest\": ?\"127\.0\.0\.1:$tls_port\"" <<<"$chk" && ok=true
  grep -q "certificateFile\":\"$cert\"" <<<"$chk" && ok=true
  echo
  if [[ "$ok" == true ]]; then
    log "Готово — инбаунд #$id записан:"
  else
    err "Проверка не прошла — строка stream_settings:"
  fi
  echo "  ${chk:0:600}"
  nginx_reload || true
  systemctl restart x-ui >/dev/null 2>&1 || true
  log "В панели: Цель (dest) = 127.0.0.1:$tls_port · SNI = $domain · uTLS = firefox"
  pause
}

# =====================================================================
# ДОБАВИТЬ / ПРОВЕРИТЬ INBOUND
# =====================================================================
add_inbound() {
  line; echo -e "${B}   ДОБАВИТЬ / ПРОВЕРИТЬ INBOUND${N}"; line
  sqlite3 -header -column "$XUI_DB" "SELECT id, protocol, port, enable, remark FROM inbounds WHERE enable=1;" 2>/dev/null || true
  echo

  # Автодетект: TCP-инбаунды, созданные руками в панели и НЕ спрятанные за 443.
  # При активном файрволе (allowlist) их порт снаружи закрыт — они не работают.
  local -a UNHID=()
  local _id _proto _port _st
  while IFS='|' read -r _id _proto _port; do
    [[ -z "$_id" || -z "$_proto" ]] && continue
    is_udp_proto "$_proto" && continue
    if [[ "$_proto" == "tproxy" ]]; then
      # tproxy прячется через спец-бэкенды (tg_backend от setup_tproxy_web
      # или "tproxy"), а не inb_<id>_backend — проверяем их, иначе
      # спрятанный tproxy вечно попадает в «непрятанные»
      grep -qE '^\s+\S+\s+(tproxy|tg_backend);' "$SNI_CONF" 2>/dev/null && continue
      UNHID+=("$_id|$_proto|$_port")
      continue
    fi
    grep -qE "^[[:space:]]+[^[:space:]]+[[:space:]]+inb_${_id}_backend;[[:space:]]*$" "$SNI_CONF" 2>/dev/null && continue
    # LucX sidecar-инбаунды должны скрываться автоматически сразу после
    # создания: не показываем пользователю повторное окно «Спрятать за 443?».
    if [[ "$_proto" == "naive" || "$_proto" == "anytls" || "$_proto" == "trusttunnel" || "$_proto" == "trust-tunnel" ]]; then
      local _side_pd="${PANEL_DOMAIN:-$(xui_get subDomain 2>/dev/null || true)}"
      configure_sni_for_inbound "$_id" "$_proto" "$_port" "$_side_pd" >/dev/null 2>&1 || true
      grep -qE "^[[:space:]]+[^[:space:]]+[[:space:]]+inb_${_id}_backend;[[:space:]]*$" "$SNI_CONF" 2>/dev/null && continue
    fi
    # CDN-инбаунд спрятан через cdn_frontend (nginx TLS), а не inb_N — не «непрятанный»
    cdn_profiles_load
    [[ " ${CDN_PROFILE_IDS[*]:-} " == *" $_id "* ]] && continue
    # чужой reality (dest = внешняя цель) уже спрятан за 443 по SNI цели
    _st=$(sqlite3 "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$_id;" 2>/dev/null || true)
    grep -qi '"security": *"reality"' <<<"$_st" && ! grep -Eq '"dest": *"127\.0\.0\.1:' <<<"$_st" && continue
    UNHID+=("$_id|$_proto|$_port")
  done < <(sqlite3 "$XUI_DB" "SELECT id, protocol, port FROM inbounds WHERE enable=1 AND port>0;" 2>/dev/null || true)
  if [[ ${#UNHID[@]} -gt 0 ]]; then
    warn "TCP-инбаунды НЕ за 443 — при включённом файрволе снаружи они НЕ работают:"
    local _u
    for _u in "${UNHID[@]}"; do echo "    • #${_u%%|*} ${_u#*|}"; done
    echo "    (UDP-инбаунды за 443 не прячутся — после создания примени п.11 заново)"
    local hide_all=""
    askyn hide_all "Спрятать их за 443 (по очереди спросит домен)?" "y"
    if [[ "$hide_all" == true ]]; then
      local pd0="${PANEL_DOMAIN:-$(xui_get subDomain 2>/dev/null || true)}"
      for _u in "${UNHID[@]}"; do
        IFS='|' read -r _id _proto _port <<<"$_u"
        configure_sni_for_inbound "$_id" "$_proto" "$_port" "$pd0" || warn "  #$_id: не удалось — см. п.2 → 2"
      done
      return 0
    fi
  fi

  echo "  1) Проверить все инбаунды в SNI"
  echo "  2) Настроить конкретный инбаунд"
  echo "  3) Создать новый инбаунд (VLESS Reality/TLS, anytls, naive, AWG...)"
  echo "  4) Починить/заполнить инбаунд (домен+ключи+креды; Reality dest)"
  echo "  0) Назад"
  local mode=""
  ask mode "Выбор" "1" '^[0-9]$'
  [[ "$mode" == "0" ]] && return 0
  if [[ "$mode" == "3" ]]; then
    create_inbounds_menu
    return 0
  fi
  if [[ "$mode" == "4" ]]; then
    fix_inbound
    return 0
  fi

  local panel_domain="${PANEL_DOMAIN:-}"
  [[ -z "$panel_domain" ]] && panel_domain=$(xui_get subDomain)
  [[ -z "$panel_domain" ]] && ask panel_domain "Домен панели" "panel.example.com" '^[a-zA-Z0-9.-]+$'

  if [[ "$mode" == "1" ]]; then
    local id proto port stream count=0 _node_guard
    _node_guard=$(xui_local_inbound_sql)
    while IFS='|' read -r id proto port stream; do
      [[ -z "$id" || -z "$proto" ]] && continue
      is_udp_proto "$proto" && continue
      local existing=""
      existing=$(grep -E "^\s+\S+\s+inb_${id}_backend" "$SNI_CONF" 2>/dev/null | awk '{print $1}' || true)
      if [[ -n "$existing" ]]; then
         # Для любого XHTTP без TLS предложить CDN так же, как при создании VLESS XHTTP.
         if [[ "$proto" == "vless" ]] && inbound_is_xhttp_cdn_candidate "$stream" && [[ -z "$(cdn_profile_get "$id" 2>/dev/null)" ]]; then
           xhttp_cdn_setup "$id" "$proto" "$port" || true
         fi
        log "#$id ($proto/$port) → SNI: $existing ✓"
        # hosts-строку НЕ создаём: модель «минимум hosts» — строки нужны
        # только генератору ссылок подписок, на маршрутизацию не влияют
      else
        warn "#$id ($proto/$port) → НЕ в SNI"
        askyn do_it "Настроить #$id сейчас?" "y"
        # shellcheck disable=SC2154 # задаётся askyn выше
        [[ "$do_it" == true ]] && configure_sni_for_inbound "$id" "$proto" "$port" "$panel_domain"
      fi
      count=$((count+1))
    done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id, protocol, port, COALESCE(stream_settings,'') FROM inbounds WHERE enable=1 AND port>0 AND $_node_guard;" 2>/dev/null || true)
    # hosts-строки локальных инбаундов, ссылающиеся на несуществующие/выключенные, — мусор.
    # hosts узлов (другая панель) НЕ трогаем: они принадлежат узлу.
    local _lh _lng
    _lh=$(xui_local_host_row_sql)
    _lng=$(_xui_host_ng_guard)
    sqlite3 "$XUI_DB" "DELETE FROM hosts WHERE inbound_id NOT IN (SELECT id FROM inbounds WHERE enable=1) AND $_lh AND $_lng;" 2>/dev/null || true
    log "Проверено: $count"
    sni_cleanup_stale   # убрать SNI-записи, не занятые инбаундами
    return 0
  fi

  local id=""
  ask id "ID инбаунда" "" '^[0-9]+$'
  local proto="" port=""
  while IFS='|' read -r p po; do proto="$p"; port="$po"; done < <(sqlite3 "$XUI_DB" "SELECT protocol, port FROM inbounds WHERE id=$id AND enable=1;" 2>/dev/null || true)
  [[ -z "$proto" ]] && { err "Инбаунд #$id не найден"; return 1; }
  if xui_inbound_is_node "$id"; then
    err "Инбаунд #$id привязан к узлу (другая панель) — его hosts/SNI управляются на узле, здесь не трогаю"
    return 1
  fi
  configure_sni_for_inbound "$id" "$proto" "$port" "$panel_domain"
}

# =====================================================================
# УДАЛИТЬ INBOUND
# =====================================================================
remove_inbound() {
  line; echo -e "${B}   УДАЛИТЬ INBOUND${N}"; line
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; return 1; }
  sni_used_load 2>/dev/null || true

  # список: ВСЕ инбаунды панели (и UDP тоже); SNI-привязка — пометкой,
  # домен панели помечен как неудаляемый здесь
  local -A SNI_BY_ID=()
  while IFS='|' read -r dom be iid; do
    [[ -n "$iid" ]] && SNI_BY_ID["$iid"]="$dom|$be"
  done < <(sni_map_domains)

  local iid proto port found=0 dom be
  while IFS='|' read -r iid proto port; do
    [[ -z "$iid" ]] && continue
    dom=""; be=""
    [[ -n "${SNI_BY_ID[$iid]:-}" ]] && IFS='|' read -r dom be <<<"${SNI_BY_ID[$iid]}"
    if [[ "$be" == "panel_backend" ]]; then
      printf "  #%-3s %-10s порт %-6s %s — домен ПАНЕЛИ (здесь не удалять)\n" "$iid" "${proto:-?}" "${port:-?}" "$dom"
    else
      printf "  #%-3s %-10s порт %-6s %s\n" "$iid" "${proto:-?}" "${port:-?}" "${dom:+[SNI: $dom]}"
    fi
    found=$((found+1))
  done < <(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT id, protocol, port FROM inbounds ORDER BY id;" 2>/dev/null || true)
  [[ $found -eq 0 ]] && warn "Инбаундов в панели нет"

  echo
  local id=""
  ask id "ID инбаунда" "" '^[0-9]+$'

  local dom="" be=""
  while IFS='|' read -r d b i; do
    [[ "$i" == "$id" ]] && { dom="$d"; be="$b"; }
  done < <(sni_map_domains)

  local exists
  exists=$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE id=$id;" 2>/dev/null || echo 0)
  [[ "$exists" == "0" && -z "$dom" ]] && { err "Инбаунд #$id не найден ни в SNI, ни в панели"; return 1; }
  if [[ "$exists" != "0" ]] && xui_inbound_is_node "$id"; then
    err "Инбаунд #$id привязан к узлу (другая панель) — его hosts/SNI управляются на узле, здесь не удаляю"
    return 1
  fi

  # защита: домен панели удалять нельзя
  if [[ "$be" == "panel_backend" ]]; then
    err "«$dom» — домен ПАНЕЛИ. Удалять его здесь нельзя (п.17 убирает только устаревшие записи панели)."
    return 1
  fi

  # Что доступно: SNI-привязка / сам инбаунд / (для CDN — снятие CDN-режима)
  local has_sni=false has_inb=false has_cdn=false
  [[ -n "$dom" ]] && has_sni=true
  [[ "$exists" != "0" ]] && has_inb=true
  [[ -n "$(cdn_profile_get "$id" 2>/dev/null)" ]] && has_cdn=true
  # tproxy (tg web proxy) никогда не бывает в CDN-режиме: не предлагаем
  # «снять только CDN-режим» и не упоминаем CDN в вопросе/подтверждении
  local _rm_proto=""
  _rm_proto=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT protocol FROM inbounds WHERE id=$id;" 2>/dev/null | tr -d '[:space:]') || true
  [[ "$_rm_proto" == "tproxy" ]] && has_cdn=false

  echo
  echo "  Что делать с #$id${dom:+ (SNI: $dom)}${has_cdn:+ (CDN-режим)}?"
  local a_sni="" a_inb="" a_cdn="" n=0
  if [[ "$has_cdn" == true ]]; then
    n=$((n+1)); a_cdn="$n"
    echo "   $n) Снять ТОЛЬКО CDN-режим (nginx-блок/decoy/SNI/hosts/профиль; инбаунд остаётся)"
  fi
  if [[ "$has_sni" == true ]]; then
    n=$((n+1)); a_sni="$n"
    echo "   $n) Удалить ТОЛЬКО SNI-привязку (инбаунд остаётся, уходит с 443)"
  fi
  if [[ "$has_inb" == true ]]; then
    n=$((n+1)); a_inb="$n"
    if [[ "$has_sni" == true ]]; then
      echo "   $n) Удалить инбаунд из панели + его SNI-привязку"
    else
      echo "   $n) Удалить инбаунд из панели"
    fi
  fi
  echo "   0) Отмена"
  line
  local action=""
  ask action "Выбор" "0" '^[0-9]+$'
  [[ "$action" == "0" ]] && return 0

  local do_sni=false do_inb=false do_cdn=false
  [[ -n "$a_sni" && "$a_sni" == "$action" ]] && do_sni=true
  [[ -n "$a_inb" && "$a_inb" == "$action" ]] && { do_inb=true; do_sni=true; }
  [[ -n "$a_cdn" && "$a_cdn" == "$action" ]] && do_cdn=true
  [[ "$do_sni" == false && "$do_inb" == false && "$do_cdn" == false ]] && { err "Нет такого выбора"; return 1; }

  # подтверждение
  local what=""
  if [[ "$do_inb" == false && "$do_cdn" == true ]]; then
    what="только CDN-режим #$id (nginx-блок/decoy/SNI-маршруты/hosts/профиль) — инбаунд останется с security=none"
  elif [[ "$do_inb" == false && "$do_sni" == true ]]; then
    what="SNI-привязку ($dom) для #$id — инбаунд останется, но tcp-порт уйдёт с 443"
  elif [[ "$do_inb" == true && "$do_sni" == true && -n "$dom" ]]; then
    what="SNI-привязку${dom:+ ($dom)} И сам инбаунд #$id из панели"
  else
    what="инбаунд #$id из панели"
  fi
  # CDN-профиль инбаунда удаляется вместе с любым из действий
  local _cdn_row=""
  [[ "$do_cdn" == true || "$do_inb" == true ]] && _cdn_row=$(cdn_profile_get "$id" 2>/dev/null || true)
  if [[ -n "$_cdn_row" ]]; then
    local _o _c; _o=$(printf '%s' "$_cdn_row" | cut -d'|' -f3); _c=$(printf '%s' "$_cdn_row" | cut -d'|' -f4)
    what="CDN-профиль #${id} (${_o}/${_c}) и ${what/#и /}"
  fi
  local confirm=""
  askyn confirm "Удалить $what?" "y"
  [[ "$confirm" == true ]] || return 0

  # 0) CDN-очистка: nginx-блок, decoy, SNI-маршруты, hosts, профиль
  if [[ -n "$_cdn_row" ]]; then
    cdn_disable_for_inbound "$id"
  fi

  # 1) SNI-привязка
  if [[ "$do_sni" == true ]]; then
    [[ -n "$dom" ]] && sni_map_remove "$dom"
    [[ -n "$be" && "$be" != "panel_backend" ]] && { sni_map_remove_backend "$be"; sni_upstream_remove "$be"; }
    unset "SNI_USED[$dom]" 2>/dev/null || true
    stack_del_decoy "$dom"   # decoy-блок в stack.conf
    local _qd; _qd=$(sql_escape "$dom")
    local _lh _lng
    _lh=$(xui_local_host_row_sql)
    _lng=$(_xui_host_ng_guard)
    sqlite3 "$XUI_DB" "DELETE FROM hosts WHERE (sni='$_qd' AND $_lh AND $_lng) OR (inbound_id=$id AND port=443 AND (COALESCE(sni,'')='' OR sni='$_qd') AND $_lng);" 2>/dev/null || true
    log "SNI-привязка снята: $dom → #$id"
  fi

  # 2) сам инбаунд. Панель держит in-memory reconcile, а защита БД может
  # вернуть строку при работающем x-ui. Поэтому останавливаем панель,
  # временно приостанавливаем защитные триггеры и удаляем связанные строки.
  if [[ "$do_inb" == true && "$exists" != "0" ]]; then
    cp -n "$XUI_DB" "${XUI_DB}.bak.$(date +%Y%m%d%H%M%S)" 2>/dev/null || true
    local _xui_was=false
    systemctl is-active --quiet x-ui 2>/dev/null && { _xui_was=true; systemctl stop x-ui >/dev/null 2>&1 || true; sleep 1; }
    db_protect_suspend >/dev/null 2>&1 || true
    sqlite3 -cmd ".timeout 3000" "$XUI_DB" "
      DELETE FROM client_inbounds WHERE inbound_id=$id;
      DELETE FROM hosts WHERE inbound_id=$id;
      DELETE FROM inbounds WHERE id=$id;
    " 2>/dev/null || true
    db_protect_resume >/dev/null 2>&1 || true
    local _left
    _left=$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE id=$id;" 2>/dev/null || echo 0)
    if [[ "$_left" == "0" ]]; then
      log "Инбаунд #$id удалён из панели (x-ui.db)"
    else
      err "Инбаунд #$id не удалился из x-ui.db — проверь права/защиту БД"
    fi
    [[ "$_xui_was" == true ]] && systemctl start x-ui >/dev/null 2>&1 || true
  fi

  nginx_reload || true
  # При удалении inbound x-ui уже был остановлен и запущен выше.
  # Повторный немедленный restart создаёт гонку с его дочерними tunnel-процессами
  # и может привести к failed/start-limit-hit. Для остальных действий restart нужен.
  if [[ "${do_inb:-false}" != true ]]; then
    systemctl restart x-ui >/dev/null 2>&1 || true
  fi
  log "Готово."
}

# =====================================================================
# ОЧИСТКА SNI: оставляем только записи, занятые инбаундами
# =====================================================================
sni_map_domains() {
  [[ -f "$SNI_CONF" ]] || return 0
  local line
  local _re='^[[:space:]]+([A-Za-z0-9.-]+)[[:space:]]+inb_([0-9]+)_backend;'
  # Hysteria2 SNI-маршрут «домен → hysteria_N_web»: раньше такие строки не
  # парсились → после удаления инбаунда запись в карте оставалась и
  # «Домен X уже занят» блокировал повторное использование домена.
  local _re_h='^[[:space:]]+([A-Za-z0-9.-]+)[[:space:]]+hysteria_([0-9]+)_web;'
  # tg web proxy: backend называется «tproxy» (п.3 создание) или «tg_backend»
  # (setup_tproxy_web). Раньше такие строки не парсились → после удаления
  # tg-инбаунда запись оставалась в nginx-конфе и не удалялась.
  local _re_tg='^[[:space:]]+([A-Za-z0-9.-]+)[[:space:]]+(tg_backend|tproxy);'
  while IFS= read -r line; do
    if [[ "$line" =~ $_re ]]; then
      echo "${BASH_REMATCH[1]}|inb_${BASH_REMATCH[2]}_backend|${BASH_REMATCH[2]}"
    elif [[ "$line" =~ $_re_h ]]; then
      echo "${BASH_REMATCH[1]}|hysteria_${BASH_REMATCH[2]}_web|${BASH_REMATCH[2]}"
    elif [[ "$line" =~ $_re_tg ]]; then
      # ВАЖНО: захватываем группы СРАЗУ — любая проверка вида [[ =~ ]]
      # между матчем и echo затирает BASH_REMATCH (regex без скобок
      # оставляет [1]/[2] пустыми), и домен терялся → строка не удалялась.
      local tdom="${BASH_REMATCH[1]}" tbe="${BASH_REMATCH[2]}"
      # id привязываем к живому tproxy-инбаунду из БД; «0» — инбаунда нет
      # (запись считается мёртвой и уходит в очистку); пусто — БД недоступна
      # (перестраховка: запись не трогаем).
      local _tid=""
      if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
        _tid=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
               "SELECT COALESCE((SELECT id FROM inbounds WHERE protocol='tproxy' ORDER BY id LIMIT 1),0);" 2>/dev/null | tr -d '[:space:]') || _tid=""
      fi
      [[ "$_tid" =~ ^[0-9]+$ ]] || _tid=""
      echo "${tdom}|${tbe}|${_tid}"
    fi
  done < "$SNI_CONF"
}

sni_cleanup_stale() {
  line; echo -e "${B}   ОЧИСТКА SNI — ОСТАВИТЬ ТОЛЬКО ЗАНЯТОЕ${N}"; line
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; return 1; }
  [[ ! -f "$SNI_CONF" ]] && { warn "$SNI_CONF не найден — чистить нечего"; return 0; }

  local -a dead_map=() dead_hosts=() dead_upstreams=()
  local tg_route_broken=0
  local row dom be iid cnt decoy pdom cur_panel uline uname
  cur_panel=$(xui_get subDomain)

  # 1) SNI-записи (map), за которыми нет живого инбаунда
  while IFS='|' read -r dom be iid; do
    [[ -z "$dom" ]] && continue
    # Разбор id не удался — перестраховка: запись не трогаем
    [[ ! "$iid" =~ ^[0-9]+$ ]] && continue
    # Читаем БД с таймаутом: x-ui периодически держит блокировку (трафик-статы),
    # без .timeout чтение падает с «database is locked» и даёт ПУСТОЙ ответ,
    # который раньше трактовался как «инбаунда нет» → ложное удаление.
    local cnt=""
    cnt=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
          "SELECT COUNT(*) FROM inbounds WHERE id=$iid;" 2>/dev/null | tr -d '[:space:]') || true
    if [[ -z "$cnt" ]]; then
      warn "  #$iid: БД не ответила (блокировка?) — SNI-запись «$dom» сохраняю (перестраховка)"
      continue
    fi
    if [[ "$cnt" == "0" ]]; then
      warn "  #$iid: в $XUI_DB инбаунда нет — SNI-запись «$dom» на удаление"
      dead_map+=("$dom|$be|$iid")
      continue
    fi
    # инбаунд есть; выключенный (enable=0) — тоже «есть»: запись сохраняем
    local en=""
    en=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
         "SELECT COALESCE(enable,'1') FROM inbounds WHERE id=$iid;" 2>/dev/null | tr -d '[:space:]') || true
    if [[ "$en" == "0" ]]; then
      log "  #$iid: инбаунд выключен (enable=0) — SNI-запись «$dom» сохраняю (включишь — заработает сразу)"
      continue
    fi
    # tproxy (tg web proxy) обслуживается ТОЛЬКО через tg_backend (setup_tproxy_web).
    # Любые «домен → inb_<id>_backend» для него — мусор прошлых багов (svc-N.example.com).
    local tproto=""
    tproto=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
             "SELECT protocol FROM inbounds WHERE id=$iid;" 2>/dev/null | tr -d '[:space:]') || true
    if [[ "$tproto" == "tproxy" && "$be" != "tg_backend" && "$be" != "tproxy" ]]; then
      warn "  #$iid tproxy: маршрут «$dom → $be» лишний (tg ведёт tg_backend/tproxy) — на удаление"
      tg_route_broken=1
      dead_map+=("$dom|$be|$iid")
      continue
    fi
    # Чужой таргет reality, который инбаунд УЖЕ не использует → лишний SNI:
    # клиент берёт serverNames из инбаунда, домен в nginx должен СОВПАДАТЬ,
    # иначе соединение уходит в default и виснет по таймауту.
    local t tgt="" dst=""
    for t in "${REALITY_TARGETS[@]}"; do [[ "$dom" == "$t" ]] && { tgt=1; break; }; done
    if [[ -n "$tgt" ]]; then
      dst=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),'') FROM inbounds WHERE id=$iid;" 2>/dev/null || true)
      dst="${dst%%:*}"
      dst="$(printf '%s' "$dst" | tr -d '[:space:]')"
      if [[ -z "$dst" ]]; then
        warn "  #$iid: не смог сверить dest из БД — SNI-запись «$dom» сохраняю (перестраховка)"
      elif [[ "$dst" != "$dom" ]]; then
        dead_map+=("$dom|$be|$iid")
      fi
    fi
  done < <(sni_map_domains)

  # 2) старые домены панели в map (не совпадают с текущим subDomain панели)
  local _pre='^[[:space:]]+([A-Za-z0-9.-]+)[[:space:]]+panel_backend;'
  while IFS= read -r pdom; do
    [[ -z "$pdom" ]] && continue
    [[ "$pdom" == "default" ]] && continue
    [[ -z "$cur_panel" ]] && continue            # не знаем актуальный домен — не трогаем
    [[ "$pdom" == "$cur_panel" ]] && continue
    dead_map+=("$pdom|panel_backend|")
  done < <(grep -E "$_pre" "$SNI_CONF" 2>/dev/null | awk '{print $1}' || true)

  # 3) hosts-записи (порт 443 = «SNI включён») у инбаундов, которых нет в SNI.
  # Только ЛОКАЛЬНЫЕ инбаунды и только строки без привязки к узлам (node_guids
  # пуст): hosts узлов (другая панель) не являются нашим SNI-флагом — их нельзя
  # удалять, даже если локального маршрута inb_N нет.
  cdn_profiles_load
  local _host_guard
  _host_guard=$(xui_local_inbound_sql i)
  while IFS='|' read -r iid dom; do
    [[ -z "$iid" ]] && continue
    # CDN-инбаунд: его hosts (sni=CDN-домен) живёт через cdn_frontend, не inb_N
    [[ " ${CDN_PROFILE_IDS[*]:-} " == *" $iid "* ]] && continue
    grep -qE "^[[:space:]]+[A-Za-z0-9.-]+[[:space:]]+inb_${iid}_backend;" "$SNI_CONF" 2>/dev/null || dead_hosts+=("$iid|$dom")
  done < <(sqlite3 "$XUI_DB" "SELECT h.inbound_id, COALESCE(h.sni,'') FROM hosts h JOIN inbounds i ON i.id=h.inbound_id WHERE h.port=443 AND $_host_guard AND $(_xui_host_ng_guard h);" 2>/dev/null || true)

  # 4) upstream-ы, на которые не ссылается ни одна map-запись
  local _ure='^upstream ([A-Za-z0-9_-]+) \{'
  while IFS= read -r uline; do
    [[ "$uline" =~ $_ure ]] || continue
    uname="${BASH_REMATCH[1]}"
    [[ "$uname" == "panel_backend" ]] && continue
    # cdn_frontend нужен, пока есть хотя бы один CDN-профиль (даже без map — починит cdn_repair)
    [[ "$uname" == "cdn_frontend" && ${#CDN_PROFILE_IDS[@]} -gt 0 ]] && continue
    grep -qE "[[:space:]]${uname};" "$SNI_CONF" 2>/dev/null || dead_upstreams+=("$uname")
  done < <(grep -E '^upstream ' "$SNI_CONF" 2>/dev/null || true)

  if [[ ${#dead_map[@]} -eq 0 && ${#dead_hosts[@]} -eq 0 && ${#dead_upstreams[@]} -eq 0 ]]; then
    log "Все SNI-записи заняты инбаундами — чистить нечего."
    return 0
  fi

  echo "▸ Будет удалено (не занято инбаундами / неактуально):"
  for row in "${dead_map[@]}"; do
    IFS='|' read -r dom be iid <<<"$row"
    if [[ -n "$iid" ]]; then
      if [[ "$be" == "inb_${iid}_backend" ]]; then
        echo "  map/upstream: $dom → $be (инбаунда #$iid нет)"
      elif [[ "$be" == "hysteria_${iid}_web" ]]; then
        echo "  map/upstream: $dom → $be (инбаунда #$iid нет)"
      elif [[ "$be" == "tg_backend" || "$be" == "tproxy" ]]; then
        echo "  map/upstream: $dom → $be (tg-инбаунда #$iid нет)"
      else
        echo "  map: $dom → $be (у tproxy #$iid должен использоваться tg_backend/tproxy)"
      fi
    else
      echo "  map: $dom → $be (не текущий домен панели${cur_panel:+, сейчас: $cur_panel})"
    fi
  done
  for row in "${dead_hosts[@]}"; do
    IFS='|' read -r iid dom <<<"$row"
    echo "  hosts (SNI-флаг): инбаунд #$iid, домен ${dom:-—}"
  done
  for uname in "${dead_upstreams[@]}"; do
    echo "  upstream: $uname (нет ссылок в map)"
  done
  echo
  askyn confirm "Удалить?" "y"
  [[ "$confirm" == true ]] || return 0

  local _lh _lng
  _lh=$(xui_local_host_row_sql)
  _lng=$(_xui_host_ng_guard)
  for row in "${dead_map[@]}"; do
    IFS='|' read -r dom be iid <<<"$row"
    sni_map_remove "$dom"
    [[ -n "$be" && "$be" != "panel_backend" ]] && sni_upstream_remove "$be"
    unset "SNI_USED[$dom]" 2>/dev/null || true
    if [[ -n "$iid" ]]; then
      stack_del_decoy "$dom"
      sqlite3 "$XUI_DB" "DELETE FROM hosts WHERE inbound_id=$iid AND port=443 AND $_lh AND $_lng;" 2>/dev/null || true
      sqlite3 "$XUI_DB" "DELETE FROM hosts WHERE sni='$dom' AND $_lh AND $_lng;" 2>/dev/null || true
    fi
    log "Удалено из SNI: $dom"
  done
  for row in "${dead_hosts[@]}"; do
    IFS='|' read -r iid dom <<<"$row"
    sqlite3 "$XUI_DB" "DELETE FROM hosts WHERE inbound_id=$iid AND port=443 AND $_lh AND $_lng;" 2>/dev/null || true
    log "Очищен SNI-флаг hosts: инбаунд #$iid"
  done
  for uname in "${dead_upstreams[@]}"; do
    sni_upstream_remove "$uname"
    log "Удалён upstream: $uname"
  done

  # Если удаляли лишний tproxy-маршрут — канонический tg-мап мог отсутствовать
  # (нарушение = tg без маршрута). Пересобираем: setup_tproxy_web идемпотентен,
  # вернёт upstream tg_backend + «tg-домен → tg_backend».
  if [[ "$tg_route_broken" == 1 ]]; then
    log "Восстанавливаю tg-маршрут (tg_backend + домен tproxy)…"
    setup_tproxy_web || warn "  пересборка tg-маршрута не прошла — запусти setup_tproxy_web вручную"
  fi

  nginx_reload || true
  systemctl restart x-ui >/dev/null 2>&1 || true
  log "Готово — остались только записи, занятые инбаундами."
}

# =====================================================================
# СМЕНА DECOY
# =====================================================================
# ── Раздать decoy всем SNI-инбаундам (кроме TG WEB-PROXY) ───────────────
#   Свой Reality   → nginx-декой (маркер stack.conf) + dest=127.0.0.1:<порт>
#   VLESS+TLS (tcp)→ fallback → 127.0.0.1:80 (браузер видит заглушку)
#   TG WEB-PROXY   → пропуск: сам проксирует живую цель
#   Чужой Reality  → пропуск: спрятан за SNI цели, декой не нужен
decoy_ensure_all() {
  line; echo -e "${B}   DECOY: РАЗДАТЬ ВСЕМ SNI-ИНБАУНДАМ${N}"; line
  stack_ensure
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || { err "x-ui.db не найден"; pause; return 1; }
  local used_ports
  used_ports=$(grep -oE 'port=[0-9]+' "$STACK_CONF" 2>/dev/null | cut -d= -f2 | sort -u)
  local tls_cur=8443 _free=0
  while (( _free < 1 )); do
    if grep -qx "$tls_cur" <<<"$used_ports" || port_in_use "$tls_cur"; then tls_cur=$((tls_cur+1)); else _free=1; fi
  done
  local id dom be proto dest dport line_ok=0
  local hport hmeta hcp hc hk hroot
  local -a done_ids=()
  while IFS='|' read -r dom be; do
    if [[ "$be" =~ ^inb_([0-9]+)_backend$ || "$be" =~ ^hysteria_([0-9]+)_web$ ]]; then
      id="${BASH_REMATCH[1]}"
      [[ -z "$id" ]] && id="${BASH_REMATCH[2]}"
    else
      continue
    fi
    [[ " ${done_ids[*]} " == *" $id "* ]] && continue
    done_ids+=("$id")
    proto=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT protocol FROM inbounds WHERE id=$id AND enable=1;" 2>/dev/null || true)
    [[ -z "$proto" ]] && continue
    if [[ "$proto" == "tproxy" ]]; then
      echo "  #$id $dom — TG WEB-PROXY: пропуск (живая цель, декой не нужен)"
      continue
    fi
    local st
    st=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    dest=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
      "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),json_extract(stream_settings,'\$.realitySettings.target'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    dest="${dest%%:*}"
    if [[ "$proto" == "hysteria" || "$proto" == "hysteria2" ]]; then
      hmeta=$(stack_decoy_meta "$dom" 2>/dev/null || true)
      if [[ -z "$hmeta" ]]; then
        hcp=$(cert_paths "$dom" 2>/dev/null || true)
        if [[ -n "$hcp" ]]; then
          hc="${hcp%% *}"; hk="${hcp##* }"; hport=$((47000 + id))
          while ss -tlnH "sport = :$hport" 2>/dev/null | grep -q .; do hport=$((hport+1)); done
          mk_decoy "$hport" "$dom" "$hc" "$hk" "/var/www/decoy-hysteria-$id" "$(decoy_tpl_for "$dom")" || continue
          sni_upstream_add "hysteria_${id}_web" "$hport"
          sni_map_add "$dom" "hysteria_${id}_web"
          line_ok=1
        else
          warn "  #$id $dom — сертификат не найден, TCP-decoy отложен"
        fi
      fi
      continue
    fi
    local policy=""
    policy=$(decoy_policy_classify "$id" "$proto" "$st")
    if [[ "$policy" == reality-external ]]; then
      echo "  #$id $dom — внешний Reality: пропуск (decoy не применяется)"
      continue
    fi
    if [[ "$policy" == reality-local ]]; then
      local meta="" cp_line c="" k=""
      meta=$(stack_decoy_meta "$dom" 2>/dev/null || true)
      if [[ -n "$meta" ]]; then
        dport="${meta%% *}"
      else
        cp_line=$(cert_paths "$dom") || true
        if [[ -z "$cp_line" ]]; then
          warn "  #$id $dom — серта нет, декой отложен (п.10 → пересборка, затем повторить)"
          continue
        fi
        c="${cp_line%% *}"; k="${cp_line##* }"
        dport="$tls_cur"; tls_cur=$((tls_cur+1))
        mk_decoy "$dport" "$dom" "$c" "$k" "/var/www/decoy-$id" "$(decoy_tpl_for "$dom")"
      fi
      db_protect_suspend
      reality_set_dest "$id" "$dport" "$dom"
      log "  #$id $dom — декой на 127.0.0.1:$dport, Reality dest выставлен"
      line_ok=1
      continue
    fi
    # VLESS/Trojan TCP TLS получают тот же HTTPS-decoy через Xray fallback.
    if [[ "$proto" == "vless" || "$proto" == "trojan" ]] && grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$st" && grep -Eqi '"network"[[:space:]]*:[[:space:]]*"(tcp|xhttp)"' <<<"$st"; then
      local tmeta tcp cpk tc tk trt
      tmeta=$(stack_decoy_meta "$dom" 2>/dev/null || true)
      if [[ -n "$tmeta" ]]; then
        tcp="${tmeta%% *}"
        local plain_tcp=$((tcp + 1))
        while ss -tlnH "sport = :$plain_tcp" 2>/dev/null | grep -q .; do plain_tcp=$((plain_tcp+1)); done
        mk_plain_fallback_decoy "$plain_tcp" "$dom" "/var/www/decoy-$id" || true
        tls_fallback_set "$id" "$plain_tcp" && line_ok=1
        echo "  #$id $dom — TLS fallback → 127.0.0.1:$tcp"
      else
        cpk=$(cert_paths "$dom" 2>/dev/null || true)
        if [[ -n "$cpk" ]]; then
          tc="${cpk%% *}"; tk="${cpk##* }"; tcp=$(decoy_port_for_id "$id"); trt=$(decoy_tpl_for "$dom")
          mk_decoy "$tcp" "$dom" "$tc" "$tk" "/var/www/decoy-$id" "$trt" && mk_plain_fallback_decoy "$((tcp + 1))" "$dom" "/var/www/decoy-$id" && tls_fallback_set "$id" "$((tcp + 1))" && line_ok=1
          echo "  #$id $dom — HTTPS-decoy + TLS fallback на $tcp"
        else
          warn "  #$id $dom — сертификат не найден, TLS fallback отложен"
        fi
      fi
    else
      echo "  #$id $dom ($proto) — decoy не назначается"
    fi
  done < <(awk '
    /^map / { inmap=1; next }
    inmap && /^}/ { inmap=0 }
    inmap && /^[[:space:]]/ && NF >= 2 {
      dom = $1; sub(/;$/, "", dom); be = $2; sub(/;$/, "", be)
      if (dom != "" && dom != "default" && ((be ~ /_backend$/ && be !~ /^(panel|agh)_backend$/) || be ~ /^hysteria_[0-9]+_web$/)) print dom "|" be
    }' "$SNI_CONF" 2>/dev/null)
  if (( line_ok )); then
    nginx_reload || true
  fi
  log "Готово: декой гарантирован для всех применимых SNI-инбаундов (TG WEB-PROXY исключён)."
  pause
}

# ── Выборочный decoy: выбрать SNI-инбаунд → его заглушка ────────────────
#   Свой Reality     → выбор шаблона (создать/сменить), dest обновится
#   VLESS/Trojan+TLS → вкл/выкл fallback на 127.0.0.1:80
#   TG WEB-PROXY     → отказ (инбаунд сам проксирует живую цель)
#   Чужой Reality    → отказ (спрятан за SNI цели)
#   naive/anytls/trusttunnel  → отказ: TLS терминирует sidecar LucX,
#       nginx-декой в цепочку не вставить (сломает протокол)
decoy_pick_inbound() {
  stack_ensure
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || { err "x-ui.db не найден"; pause; return 1; }
  local -a L=()
  local dom be id proto port mark
  local preset_id="${1:-}" preset_dom="${2:-}" preset_port=""
  if [[ -n "$preset_id" ]]; then
    id="$preset_id"; dom="$preset_dom"
    proto=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT protocol FROM inbounds WHERE id=$id AND enable=1;" 2>/dev/null || true)
    preset_port=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT port FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  else
  echo
  echo -e "${B}▸ SNI-инбаунды:${N}"
  while IFS='|' read -r dom be; do
    if [[ "$be" =~ ^inb_([0-9]+)_backend$ ]]; then
      id="${BASH_REMATCH[1]}"
    elif [[ "$be" =~ ^hysteria_([0-9]+)_web$ ]]; then
      id="${BASH_REMATCH[1]}"
    else
      continue
    fi
    proto=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT protocol FROM inbounds WHERE id=$id AND enable=1;" 2>/dev/null || true)
    [[ -z "$proto" ]] && continue
    st=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    # В меню смены decoy показываем собственный Reality и Hysteria TCP-decoy.
    port=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT port FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    if [[ "$proto" == "hysteria" || "$proto" == "hysteria2" ]]; then
      L+=("$dom|$id|$proto|$port")
      mark="декой есть"
      stack_decoy_meta "$dom" >/dev/null 2>&1 || mark="декоя нет"
      printf "  %2d) #%-3s %-30s %-9s :%-5s %s\n" "${#L[@]}" "$id" "$dom" "$proto" "$port" "$mark"
      continue
    fi
    [[ "$proto" == "vless" ]] || continue
    grep -qi '"security": *"reality"' <<<"$st" || continue
    port=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT port FROM inbounds WHERE id=$id;" 2>/dev/null || true)
    mark="декоя нет"
    stack_decoy_meta "$dom" >/dev/null 2>&1 && mark="декой есть"
    L+=("$dom|$id|$proto|$port")
    printf "  %2d) #%-3s %-30s %-9s :%-5s %s\n" "${#L[@]}" "$id" "$dom" "$proto" "$port" "$mark"
  done < <(awk '
    /^map / { inmap=1; next }
    inmap && /^}/ { inmap=0 }
    inmap && /^[[:space:]]/ && NF >= 2 {
      dom = $1; sub(/;$/, "", dom); be = $2; sub(/;$/, "", be)
      if (dom != "" && dom != "default" && ((be ~ /_backend$/ && be !~ /^(panel|agh)_backend$/) || be ~ /^hysteria_[0-9]+_web$/)) print dom "|" be
    }' "$SNI_CONF" 2>/dev/null)
    # Добавляем Hysteria даже при старом/отсутствующем SNI-map.
    while IFS='|' read -r hid hproto hport hdom; do
      [[ -n "$hid" ]] || continue
      [[ -z "$hdom" ]] && hdom="__missing_sni__"
      local already=false item
      for item in "${L[@]}"; do [[ "${item%%|*}" == "$hdom" ]] && already=true; done
      [[ "$already" == true ]] && continue
      L+=("$hdom|$hid|$hproto|$hport")
      mark="декоя нет"; stack_decoy_meta "$hdom" >/dev/null 2>&1 && mark="декой есть"
      printf "  %2d) #%-3s %-30s %-9s :%-5s %s\n" "${#L[@]}" "$hid" "$hdom" "$hproto" "$hport" "$mark"
    done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,port FROM inbounds WHERE port>0 AND lower(protocol) LIKE '%hysteria%' ORDER BY id;" 2>/dev/null | while IFS='|' read -r hid hproto hport; do
      [[ -n "$hid" ]] || continue
      hdom=$(sqlite3 -noheader "$XUI_DB" "SELECT COALESCE((SELECT sni FROM hosts WHERE inbound_id=$hid AND port=443 LIMIT 1),(SELECT address FROM hosts WHERE inbound_id=$hid AND port=443 LIMIT 1),json_extract(stream_settings,'\$.tlsSettings.serverName'),json_extract(settings,'\$.tlsSettings.serverName'),json_extract(stream_settings,'\$.serverName'),json_extract(settings,'\$.serverName'),json_extract(stream_settings,'\$.hysteriaSettings.serverName'),json_extract(settings,'\$.hysteriaSettings.serverName'),json_extract(stream_settings,'\$.realitySettings.serverNames[0]'),'') FROM inbounds WHERE id=$hid;" 2>/dev/null | head -1 || true)
      [[ -z "$hdom" || "$hdom" == "null" ]] && hdom="__missing_sni__"
      printf '%s|%s|%s|%s\n' "$hid" "$hproto" "$hport" "$hdom"
    done)
  fi
  if [[ -n "$preset_id" ]]; then
    L=("$dom|$id|$proto|$preset_port")
  fi
  [[ ${#L[@]} -eq 0 ]] && { warn "Собственных Reality-инбаундов не найдено"; pause; return 1; }
  local pick=""
  if [[ -n "$preset_id" ]]; then
    pick=1
  else
    echo
    ask pick "Номер Reality-инбаунда (0 — отмена)" "0" '^[0-9]+$'
    [[ "$pick" == "0" ]] && return 0
  fi
  (( pick > ${#L[@]} )) && { err "Нет такого номера"; pause; return 1; }
  IFS='|' read -r dom id proto port <<<"${L[$((pick-1))]}"
  local st
  st=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  local dest
  dest=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
    "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),json_extract(stream_settings,'\$.realitySettings.target'),'') FROM inbounds WHERE id=$id;" 2>/dev/null || true)
  dest="${dest%%:*}"
  if [[ "$proto" == "tproxy" ]]; then
    warn "TG WEB-PROXY ($dom): decoy не ставится — инбаунд сам проксирует живую цель."
    pause; return 0
  fi
  if [[ -n "$dest" && "$dest" != "127.0.0.1" ]]; then
    warn "Чужой Reality ($dom → $dest): decoy не нужен — домен спрятан за SNI цели."
    pause; return 0
  fi
  if [[ "$proto" == "hysteria" || "$proto" == "hysteria2" ]]; then
    local tpl="" meta dport="" c="" k="" root="" hcp hport
    decoy_template_choose_impl tpl "Decoy для Hysteria #$id ($dom)" "$(decoy_tpl_current "$dom")"
    tpl="${tpl:-$(decoy_tpl_for "$dom")}"
    decoy_tpl_store_set "$dom" "$tpl" >/dev/null 2>&1 || true
    hcp=$(cert_paths "$dom" 2>/dev/null || true)
    if [[ -z "$hcp" && "$dom" != "__missing_sni__" ]]; then
      # Wildcard может использоваться панелью, даже если маркер wildcard
      # скрипта потерян после восстановления backup. Берём фактические пути
      # сертификата панели и проверяем их наличие — новый ACME-серт не нужен.
      local _wc _wk
      _wc=$(xui_get webCertFile 2>/dev/null || true)
      _wk=$(xui_get webKeyFile 2>/dev/null || true)
      if [[ -f "$_wc" && -f "$_wk" ]]; then
        hcp="$_wc $_wk"
        log "Использую действующий сертификат панели для $dom (включая wildcard)"
      fi
    fi
    if [[ -z "$hcp" && "$dom" != "__missing_sni__" ]]; then
      warn "Сертификат $dom не найден — пытаюсь выпустить его для HTTPS-decoy"
      cert_issue "$dom" || true
      hcp=$(cert_paths "$dom" 2>/dev/null || true)
    fi
    [[ -z "$hcp" ]] && { err "Серта $dom нет — decoy отложен; сначала выпусти сертификат в разделе «Сертификаты»"; pause; return 1; }
    c="${hcp%% *}"; k="${hcp##* }"
    meta=$(stack_decoy_meta "$dom" 2>/dev/null || true)
    if [[ -n "$meta" ]]; then read -r dport root _ _ <<<"$meta"; else
      dport=$((47000 + id)); while ss -tlnH "sport = :$dport" 2>/dev/null | grep -q .; do dport=$((dport+1)); done
      root="/var/www/decoy-hysteria-$id"
    fi
    mk_decoy "$dport" "$dom" "$c" "$k" "$root" "$tpl"
    sni_upstream_add "hysteria_${id}_web" "$dport"
    sni_map_add "$dom" "hysteria_${id}_web"
    nginx_reload || true
    log "Hysteria #$id: TCP-decoy обновлён, UDP-инбаунд не изменён"
    pause; return 0
  fi
  if grep -qi '"security"[[:space:]]*:[[:space:]]*"reality"' <<<"$st" || \
     { [[ "$proto" == "vless" || "$proto" == "trojan" ]] && grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$st"; }; then
    local tpl="" meta dport="" c="" k="" root=""
    decoy_template_choose_impl tpl "Decoy для #$id ($dom)" "$(decoy_tpl_current "$dom")"
    tpl="${tpl:-$(decoy_tpl_for "$dom")}"
    decoy_tpl_store_set "$dom" "$tpl" >/dev/null 2>&1 || true
    meta=$(stack_decoy_meta "$dom" 2>/dev/null || true)
    if [[ -n "$meta" ]]; then
      read -r dport root c k <<<"$meta"
      mk_decoy "$dport" "$dom" "$c" "$k" "$root" "$tpl"
    else
      local cp_line
      cp_line=$(cert_paths "$dom") || true
      [[ -z "$cp_line" ]] && { cert_issue "$dom" || true; cp_line=$(cert_paths "$dom") || true; }
      [[ -z "$cp_line" ]] && { err "Серта $dom нет — decoy отложен (п.10, затем повторить)"; pause; return 1; }
      c="${cp_line%% *}"; k="${cp_line##* }"
      dport=$(( 4444 + id ))
      while ss -tlnH "sport = :$dport" 2>/dev/null | grep -q .; do dport=$((dport+1)); done
      mk_decoy "$dport" "$dom" "$c" "$k" "/var/www/decoy-$id" "$tpl"
    fi
    if grep -Eqi '"security"[[:space:]]*:[[:space:]]*"reality"' <<<"$st"; then
      db_protect_suspend
      reality_set_dest "$id" "$dport" "$dom" || { err "Не удалось записать Reality dest для #$id"; pause; return 1; }
    fi
    nginx_reload || { err "Decoy создан, но nginx не перезагрузился"; pause; return 1; }
    log "Decoy #$id ($dom): «$tpl» на 127.0.0.1:$dport"
    pause; return 0
  fi
  # Обычный TLS/туннельный инбаунд без поддерживаемого decoy не попадает в список.
  # Штатная схема меню — только собственный Reality и панель.
  case "$proto" in
    naive|anytls|trusttunnel|trust-tunnel|hy2|hysteria)
      warn "$proto ($dom): TLS терминирует sidecar LucX — nginx-декой в цепочку не вставить (сломает протокол)."
      warn "Посторонний вид уже даёт сам sidecar (отвечает, а не молчит)."
      ;;
    *)
      warn "$proto ($dom): decoy-механика для этого протокола не применяется."
      ;;
  esac
  pause; return 0
}

# ── Убрать decoy инбаундов: вернуть как изначально ─────────────────────
#   Исходная доктрина: decoy-вхост только у Reality-инбаундов и панели.
#   П.4.1 мог раздать decoy всем — здесь снимается всё «лишнее»:
#     • decoy-блоки stack.conf у не-Reality SNI-доменов удаляются
#     • vless/trojan+TLS: decoy-fallback (dest = 127.0.0.1:80 или 80)
#       снимается целиком; боевой fallback (другой dest) не трогается
#     • свой Reality — decoy остаётся (заглушка обязательна)
#     • TG WEB-PROXY — пропуск (decoy ему не ставится)

# ── Шаблоны decoy по доменам: свой шаблон (или свой сайт) каждому домену ──
# Меню: задать шаблон каждому домену (или один на всех), сбросить к общему.

change_decoy() {
  line; echo -e "${B}   DECOY: ДОСТУПНЫЕ ОБЪЕКТЫ ДЛЯ СМЕНЫ${N}"; line
  # change_decoy может вызываться из главного меню без предварительного
  # detect_env; без него XUI_DB пуст и fallback-поиск Hysteria не выполняется.
  detect_env
  stack_ensure
  local panel_dom=""
  panel_dom=$(xui_get subDomain 2>/dev/null || true)
  [[ -z "$panel_dom" || "$panel_dom" == "null" ]] && panel_dom=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$panel_dom" || "$panel_dom" == "null" ]] && { err "Домен панели не найден — сначала п.1"; pause; return 1; }
  echo "  Доступные объекты:"
  local _panel_tpl=""
  _panel_tpl=$(decoy_tpl_current "$panel_dom" 2>/dev/null || true)
  [[ -z "$_panel_tpl" ]] && _panel_tpl="default"
  printf "   1) Панель — %-30s (decoy=%s)\n" "$panel_dom" "$_panel_tpl"
  local -a _decoy_rows=() _decoy_row
  # Hysteria выводится напрямую из БД независимо от наличия SNI-map.
  # Это важно после восстановления старого бэкапа: nginx-конфигов может не быть.
  local _hid _hproto _hport _hjson _hdom
  while IFS='|' read -r _hid _hproto _hport _hjson; do
    [[ -n "$_hid" ]] || continue
    _hdom=$(grep -oE '"serverName"[[:space:]]*:[[:space:]]*"[^" ]+"' <<<"$_hjson" | head -1 | sed -E 's/.*"serverName"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || true)
    [[ -z "$_hdom" ]] && _hdom="__missing_sni__"
    _decoy_rows+=("$_hdom|$_hid|$_hport")
    _decoy_row="${#_decoy_rows[@]}"
    local _h_tpl="$(decoy_tpl_current "$_hdom" 2>/dev/null || true)"; [[ -z "$_h_tpl" ]] && _h_tpl="default"
    printf "   %s) Hysteria #%-3s — %-30s :%s (decoy=%s)\n" "$((_decoy_row+1))" "$_hid" "$_hdom" "$_hport" "$_h_tpl"
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,port,COALESCE(stream_settings,'') FROM inbounds WHERE port>0 AND lower(protocol) LIKE '%hysteria%' ORDER BY id;" 2>/dev/null || true)
  local _d_dom _d_be _d_id _d_proto _d_st _d_port
  while IFS='|' read -r _d_dom _d_be; do
    [[ "$_d_be" =~ ^inb_([0-9]+)_backend$ ]] || continue
    _d_id="${BASH_REMATCH[1]}"
    _d_proto=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT protocol FROM inbounds WHERE id=$_d_id AND enable=1;" 2>/dev/null || true)
    _d_st=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$_d_id;" 2>/dev/null || true)
    # Только XHTTP+TLS не имеет decoy. XHTTP+Reality, напротив, оставляем:
    # для Reality decoy является dest и его можно менять.
    if grep -Eqi '"network"[[:space:]]*:[[:space:]]*"xhttp"' <<<"$_d_st" && \
       grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$_d_st"; then
      continue
    fi
    # В список попадают только реально поддерживаемые объекты:
    # собственный Reality, VLESS/Trojan TCP+TLS и Hysteria TCP-decoy.
    # Чужой Reality (внешний dest) исключаем: у него decoy не применяется.
    [[ "$_d_proto" == "vless" || "$_d_proto" == "trojan" ]] || continue
    local _d_is_reality=false _d_is_tls=false _d_dest=""
    grep -Eqi '"security"[[:space:]]*:[[:space:]]*"reality"' <<<"$_d_st" && _d_is_reality=true
    grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$_d_st" && _d_is_tls=true
    if [[ "$_d_is_reality" == true ]]; then
      _d_dest=$(sqlite3 -noheader "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),json_extract(stream_settings,'\$.realitySettings.target'),'') FROM inbounds WHERE id=$_d_id;" 2>/dev/null || true)
      _d_dest="${_d_dest%%:*}"
      [[ -n "$_d_dest" && "$_d_dest" != "127.0.0.1" ]] && continue
    elif [[ "$_d_is_tls" != true ]]; then
      continue
    fi
    _d_port=$(sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT port FROM inbounds WHERE id=$_d_id;" 2>/dev/null || true)
    _decoy_rows+=("$_d_dom|$_d_id|$_d_port")
    _decoy_row="${#_decoy_rows[@]}"
    local _d_tpl="$(decoy_tpl_current "$_d_dom" 2>/dev/null || true)"; [[ -z "$_d_tpl" ]] && _d_tpl="default"
    if [[ "$_d_is_tls" == true ]]; then
      printf "   %s) %s TLS #%-3s — %-30s :%s (decoy=%s)\n" "$((_decoy_row+1))" "${_d_proto^^}" "$_d_id" "$_d_dom" "$_d_port" "$_d_tpl"
    else
      printf "   %s) Reality #%-3s — %-30s :%s (decoy=%s)\n" "$((_decoy_row+1))" "$_d_id" "$_d_dom" "$_d_port" "$_d_tpl"
    fi
  done < <(awk '
    /^map / { inmap=1; next }
    inmap && /^}/ { inmap=0 }
    inmap && /^[[:space:]]/ && NF >= 2 {
      dom=$1; sub(/;$/, "", dom); be=$2; sub(/;$/, "", be)
      if (dom != "" && dom != "default" && (be ~ /^inb_[0-9]+_backend$/ || be ~ /^hysteria_[0-9]+_web$/)) print dom "|" be
    }' "$SNI_CONF" 2>/dev/null)
  # Восстановление из БД для TCP/TLS может понадобиться после старого backup;
  # XHTTP+TLS здесь намеренно не показывается — у него нет decoy.
  while IFS='|' read -r _tid _tproto _tport _tst; do
    [[ "$_tproto" == "vless" || "$_tproto" == "trojan" ]] || continue
    grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$_tst" || continue
    # Исключаем только XHTTP+TLS; XHTTP+Reality имеет decoy через Reality dest.
    if grep -Eqi '"network"[[:space:]]*:[[:space:]]*"xhttp"' <<<"$_tst" && \
       grep -Eqi '"security"[[:space:]]*:[[:space:]]*"tls"' <<<"$_tst"; then
      continue
    fi
    _tdom=$(sqlite3 -noheader "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.tlsSettings.serverName'),json_extract(settings,'\$.tlsSettings.serverName'),'') FROM inbounds WHERE id=$_tid;" 2>/dev/null | head -1 || true)
    [[ -z "$_tdom" || "$_tdom" == "null" ]] && continue
    local _tid_seen=false _trow
    for _trow in "${_decoy_rows[@]}"; do
      [[ "${_trow#*|}" == "$_tid|"* ]] && _tid_seen=true
    done
    [[ "$_tid_seen" == true ]] && continue
    _decoy_rows+=("$_tdom|$_tid|$_tport")
    _decoy_row="${#_decoy_rows[@]}"
    local _t_tpl="$(decoy_tpl_current "$_tdom" 2>/dev/null || true)"; [[ -z "$_t_tpl" ]] && _t_tpl="default"
    printf "   %s) %s TLS #%-3s — %-30s :%s (decoy=%s)\\n" "$((_decoy_row+1))" "${_tproto^^}" "$_tid" "$_tdom" "$_tport" "$_t_tpl"
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,port,COALESCE(stream_settings,'') FROM inbounds WHERE enable=1 AND port>0 AND (protocol='vless' OR protocol='trojan') ORDER BY id;" 2>/dev/null || true)
  # Hysteria может быть в БД, но ещё не иметь SNI-map (например, после
  # восстановления старого бэкапа). Добавляем её напрямую из stream_settings.
  while IFS='|' read -r _hid _hproto _hport; do
    [[ -n "$_hid" ]] || continue
    _d_dom=$(sqlite3 -noheader "$XUI_DB" "SELECT COALESCE(json_extract(stream_settings,'\$.tlsSettings.serverName'),json_extract(settings,'\$.tlsSettings.serverName'),'') FROM inbounds WHERE id=$_hid;" 2>/dev/null | head -1 || true)
    if [[ -z "$_d_dom" || "$_d_dom" == "null" ]]; then
      _d_dom=$(sqlite3 -noheader "$XUI_DB" "SELECT COALESCE(stream_settings,'') FROM inbounds WHERE id=$_hid;" 2>/dev/null | grep -oE '"serverName"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"serverName"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || true)
    fi
    [[ -z "$_d_dom" || "$_d_dom" == "null" ]] && _d_dom="__missing_sni__"
    local _seen=false _row
    for _row in "${_decoy_rows[@]}"; do [[ "${_row%%|*}" == "$_d_dom" ]] && _seen=true; done
    [[ "$_seen" == true ]] && continue
    _decoy_rows+=("$_d_dom|$_hid|$_hport")
    _decoy_row="${#_decoy_rows[@]}"
    local _hm_tpl="$(decoy_tpl_current "$_d_dom" 2>/dev/null || true)"; [[ -z "$_hm_tpl" ]] && _hm_tpl="default"
    printf "   %s) Hysteria #%-3s — %-30s :%s (decoy=%s)\n" "$((_decoy_row+1))" "$_hid" "$_d_dom" "$_hport" "$_hm_tpl"
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT id,protocol,port FROM inbounds WHERE port>0 AND lower(protocol) LIKE '%hysteria%' ORDER BY id;" 2>/dev/null || true)
  # CDN-инбаунд не попадает в SNI-map: его decoy обслуживается ORIGIN-доменом
  # через nginx CDN-фронтенд. Показываем ORIGIN в этом меню отдельно.
  local -a _cdn_decoy_ids=()
  local _cid _cproto _corigin _ccdn _cpath _ctpl _cdport
  cdn_profiles_load
  while IFS='|' read -r _cid _cproto _corigin _ccdn _cpath _ctpl _cdport; do
    [[ -n "$_cid" && -n "$_corigin" ]] || continue
    _decoy_rows+=("$_corigin|$_cid|${_cdport:-0}")
    _cdn_decoy_ids+=("$_cid")
    _decoy_row="${#_decoy_rows[@]}"
    local _cdn_tpl="${_ctpl:-$(decoy_tpl_current "$_corigin" 2>/dev/null || true)}"; [[ -z "$_cdn_tpl" ]] && _cdn_tpl="default"
    printf "   %s) CDN ORIGIN #%-3s — %-30s :%s (decoy=%s)\n" "$((_decoy_row+1))" "$_cid" "$_corigin" "${_cdport:-0}" "$_cdn_tpl"
  done < <(cat "$CDN_PROFILES" 2>/dev/null)
  echo "   0) Назад"
  local m=""
  ask m "Объект" "1" '^[0-9]+$'
  [[ "$m" == "0" ]] && return 0
  if (( m > 1 )); then
    local _ri=$((m-2))
    (( _ri >= 0 && _ri < ${#_decoy_rows[@]} )) || { err "Нет такого объекта"; pause; return 1; }
    IFS='|' read -r _pick_dom _pick_id _pick_port <<<"${_decoy_rows[$_ri]}"
    if [[ -n "$(cdn_profile_get "$_pick_id" 2>/dev/null)" ]]; then
      cdn_change_decoy "$_pick_id"
      return $?
    fi
    decoy_pick_inbound "$_pick_id" "$_pick_dom"
    return $?
  fi
  # ── 1) decoy домена панели ──
  local panel_conf="$STACK_CONF"
  local panel_dom=""
  panel_dom=$(xui_get subDomain 2>/dev/null || true)
  [[ -z "$panel_dom" || "$panel_dom" == "null" ]] && panel_dom=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$panel_dom" || "$panel_dom" == "null" ]] && { err "Домен панели не найден — сначала п.1"; pause; return 1; }
  local domain="$panel_dom"
  log "Домен панели: $domain"

  # Корень панели = прокси на AdGuard? Смену decoy ЗАПРЕЩАЕМ:
  # шаблон заменит прокси и сломает AdGuard UI/DoH.
  # Проверяем фактический proxy_pass и сохранённый режим установки.
  local pd_any="" adg_port_now="" adg_panel_root=false
  pd_any=$(sed -n '/listen 127\.0\.0\.1:4443/,/^}/p' "$panel_conf" 2>/dev/null \
           | grep -oE 'proxy_pass https://127\.0\.0\.1:[0-9]+' || true)
  adg_port_now=$(adg_config_port 2>/dev/null || true)
  if [[ -n "$adg_port_now" ]] && grep -q ":$adg_port_now$" <<<"$pd_any"; then
    adg_panel_root=true
  fi
  if [[ "${ADG_PLACEMENT:-}" == "panel" ]] && [[ "${ADG_PRESENT:-false}" == true ]]; then
    adg_panel_root=true
  fi
  if [[ "$adg_panel_root" == true ]]; then
    warn "Корень домена панели обслуживает AdGuard Home."
    warn "Смена decoy ЗАПРЕЩЕНА: будет сломан AdGuard UI/DoH."
    warn "Сначала перенеси AdGuard через п.1 на отдельный SNI-домен или в локальный режим."
    pause; return 0
  fi
    local tpl=""
    decoy_template_choose tpl "Новый decoy панели" "corporate"
    if [[ "$tpl" == custom:* ]]; then
      local custom_path="${tpl#custom:}"
      if [[ -d "$custom_path" ]]; then
        if panel_decoy_apply custom "$custom_path"; then
          log "Decoy панели: свой сайт из $custom_path"
        else
          warn "Не удалось обновить stack.conf — смотри ошибки выше"
        fi
      else
        err "Папка $custom_path не найдена"
      fi
      pause; return 0
    fi
    # если сейчас PANEL_DECOY_DIR — symlink/каталог от прошлого custom, пересоздаём
    if [[ -L "$PANEL_DECOY_DIR" ]]; then
      rm -f "$PANEL_DECOY_DIR"
      panel_decoy_apply stub >/dev/null 2>&1 || true
    fi
    mkdir -p "$PANEL_DECOY_DIR" 2>/dev/null || true
    local tpl_src="$DECOY_TPL_DIR/$tpl.html"
    is_login_template "$tpl" && tpl_src="$DECOY_LOGIN_DIR/$tpl.html"
    if [[ -f "$tpl_src" ]]; then
      cp -f "$tpl_src" "$PANEL_DECOY_DIR/index.html" 2>/dev/null || true
      chown www-data:www-data "$PANEL_DECOY_DIR/index.html" 2>/dev/null || true
      # Одной замены index.html недостаточно: после удаления AdGuard или
      # прежней смены decoy в stack.conf мог остаться return 302 /404.html.
      # Пересобираем только корневой location панели, сохраняя webBasePath
      # и subPath подписки.
      panel_decoy_apply stub "$PANEL_DECOY_DIR" || {
        warn "Не удалось применить корневой location decoy панели"
        return 1
      }
      nginx_reload || true
      log "Decoy панели сменён на «$tpl»"
    else
      err "Шаблон «$tpl» не найден (ищу $tpl_src). Доступны:"
      ls -1 "$DECOY_TPL_DIR" 2>/dev/null | sed 's/^/    /'
    fi
    pause; return 0
}

# =====================================================================
# СТАТУС
# =====================================================================
show_status() {
  line; echo -e "${B}   СТАТУС${N}"; line
  echo "  nginx:    $(systemctl is-active nginx 2>/dev/null || echo unknown)"
  echo "  x-ui:     $(systemctl is-active x-ui 2>/dev/null || echo unknown)"
  [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]] && echo "  $ADG_SERVICE: $(systemctl is-active "$ADG_SERVICE" 2>/dev/null || echo unknown)"
  echo "  fail2ban: $(systemctl is-active fail2ban 2>/dev/null || echo unknown)"
  echo "  xray bin: ${XRAY_BIN:-не найден}"

  # ── Доступы: URL панели / AdGuard / DoH + логины-пароли из cred-файлов
  local pdom="" ppath="" adg_url="" doh_url=""
  pdom=$(xui_get webDomain 2>/dev/null || true)
  [[ -z "$pdom" || "$pdom" == "null" ]] && pdom="${PANEL_DOMAIN:-}"
  ppath=$(xui_get webBasePath 2>/dev/null || true)
  [[ "$ppath" == "null" ]] && ppath=""
  echo; echo "▸ Доступы:"
  if [[ -n "$pdom" ]]; then
    echo "  Панель:  https://$pdom$ppath"
  else
    echo "  Панель:  домен не задан"
  fi
  if [[ "$ADG_PRESENT" == true ]]; then
    # Сервис числится установленным, но не активен — честно говорим об этом,
    # а не рисуем URL, по которому всё равно 502.
    if [[ -n "$ADG_SERVICE" ]] && ! systemctl is-active --quiet "$ADG_SERVICE" 2>/dev/null; then
      echo "  AdGuard: сервис '$ADG_SERVICE' не активен (переустановка — раздел 7-2)"
    else
    # режим AdGuard: за панелью (прокси в 4443-блоке) / отдельный SNI-домен / локально
    if grep -q "listen 127.0.0.1:4443" "$STACK_CONF" 2>/dev/null && \
       sed -n '/listen 127\.0\.0\.1:4443/,/^}/p' "$STACK_CONF" 2>/dev/null | grep -q "proxy_pass https://127.0.0.1:"; then
      adg_url="https://$pdom/"
    elif grep -qE "^[[:space:]]+[A-Za-z0-9.-]+[[:space:]]+agh_backend;" "$SNI_CONF" 2>/dev/null; then
      local adom=""
      adom=$(grep -E "^[[:space:]]+[A-Za-z0-9.-]+[[:space:]]+agh_backend;" "$SNI_CONF" 2>/dev/null | awk '{print $1}' | head -1)
      [[ -n "$adom" ]] && adg_url="https://$adom/"
    fi
    if [[ -n "$adg_url" ]]; then
      doh_url="${adg_url}dns-query"
    else
      local aport=""
      aport=$(adg_config_port 2>/dev/null || true)
      adg_url="http://127.0.0.1:${aport:-3000} (локально, SSH-туннель)"
      doh_url="— (AdGuard локально)"
    fi
    echo "  AdGuard: $adg_url"
    echo "  DoH:     $doh_url"
    fi
  fi
  # ── Креды: cred-файлы — это СНИМОК пароля на момент установки/смены,
  # а не живые данные: пароль часто меняют позже, и дамп содержимого
  # вводит в заблуждение. Показываем путь и дату снимка, не сам пароль.
  local cf cdate
  cf=/root/panel-credentials.txt
  if [[ -f "$cf" ]]; then
    cdate=$(grep -m1 -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' "$cf" 2>/dev/null || true)
    echo "  Креды панели:  $cf (снимок ${cdate:-без даты}; пароль меняли — используйте свой)"
  fi
  if [[ "$ADG_PRESENT" == true && -f /root/adguard-credentials.txt ]]; then
    cdate=$(grep -m1 -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' /root/adguard-credentials.txt 2>/dev/null || true)
    echo "  Креды AdGuard: /root/adguard-credentials.txt (снимок ${cdate:-без даты})"
  fi

  echo; echo "▸ SNI:"
  grep -E '^\s+[a-zA-Z0-9.-]+\.|^upstream' "$SNI_CONF" 2>/dev/null | sed 's/^/  /' || true
  echo; echo "▸ Inbounds:"
  sqlite3 -header -column "$XUI_DB" "SELECT id, protocol, port, listen, enable, remark FROM inbounds ORDER BY id;" 2>/dev/null || true
  # баны: в шапке меню — сумма по всем jail'ам, детали — в п.7; здесь не дублируем
  pause
}


# =====================================================================
# ─────────────────────────────────────────────────────────────────────────────
# 🤖 TG-БОТ — ВЫХОД В TELEGRAM И УПРАВЛЕНИЕ БОТОМ
# Бот встроен в stack-manager (режим --bot), отдельного tg-stack-bot.sh больше нет.
# Меню «TG-выход» из бота убрано: режим ведётся ТОЛЬКО отсюда (SSH).
# State: /root/.tg-stack-bot-out.env — бот читает его на лету (по mtime,
# рестарт бота не нужен). Правки делаются в xrayTemplateConfig (переживают
# пересборку config.json панелью): локальный socks-инбаунд tgbot-in на
# 127.0.0.1:<порт> + правило роутинга на выбранный аутбаунд. Перед каждой
# правкой — бэкап config.json и БД в /root/stack-backups. Включение — только
# после живой проверки (HTTP 204 через локальный socks), иначе полный откат.
# ─────────────────────────────────────────────────────────────────────────────
BOT_OUT_FILE="/root/.tg-stack-bot-out.env"
BOT_ENV_FILE="/root/.tg-stack-bot.env"   # env-файл юнита бота: BOT_TOKEN/ADMIN_CHAT_ID (EnvironmentFile)
BOT_SVC="tg-stack-bot"
BOT_SM="/root/stack-manager.sh"           # бот встроен: юнит запускает этот скрипт в режиме --bot
BOT_SOCKS_IN="tgbot-in"
BOT_SOCKS_OUT="tgbot-out"
BOT_XRAY_CFG="/usr/local/x-ui/bin/config.json"

botout_state_load() { # state бота → BO_MODE/BO_TAG/BO_PORT/BO_SOCKS/BO_OURS
  BO_MODE="direct"; BO_TAG=""; BO_PORT=""; BO_SOCKS=""; BO_OURS=0
  [[ -f "$BOT_OUT_FILE" ]] || return 0
  BO_MODE=$(grep -a '^TG_OUT_MODE=' "$BOT_OUT_FILE" | tail -1 | cut -d= -f2-)
  BO_TAG=$(grep -a '^TG_OUT_TAG=' "$BOT_OUT_FILE" | tail -1 | cut -d= -f2-)
  BO_PORT=$(grep -a '^TG_OUT_PORT=' "$BOT_OUT_FILE" | tail -1 | cut -d= -f2-)
  BO_SOCKS=$(grep -a '^TG_SOCKS_B64=' "$BOT_OUT_FILE" | tail -1 | cut -d= -f2-)
  BO_OURS=$(grep -a '^TG_OURS=' "$BOT_OUT_FILE" | tail -1 | cut -d= -f2-)
  [[ "$BO_MODE" =~ ^(direct|socks|outbound)$ ]] || BO_MODE="direct"
  [[ "$BO_OURS" =~ ^[01]$ ]] || BO_OURS=0
}
botout_state_write() { # атомарно, 600 — бот подхватит по mtime без рестарта
  local tmp="${BOT_OUT_FILE}.tmp"
  printf 'TG_OUT_MODE=%s\nTG_OUT_TAG=%s\nTG_OUT_PORT=%s\nTG_SOCKS_B64=%s\nTG_OURS=%s\n' \
    "$BO_MODE" "$BO_TAG" "$BO_PORT" "$BO_SOCKS" "$BO_OURS" > "$tmp"
  chmod 600 "$tmp" 2>/dev/null || true
  mv "$tmp" "$BOT_OUT_FILE"
}
botout_tpl_get() { # шаблон из БД — ПЕРВАЯ строка ключа (панель читает её через GORM First()); дубликаты ключа игнорируем
  [[ -n "${XUI_DB:-}" && -f "$XUI_DB" ]] || detect_env >/dev/null 2>&1 || true
  [[ -n "${XUI_DB:-}" && -f "$XUI_DB" ]] || { err "БД панели (x-ui.db) не найдена"; return 1; }
  local t v
  t=$(sqlite3 -cmd ".timeout 1000" "$XUI_DB" "SELECT value FROM settings WHERE key='xrayTemplateConfig' ORDER BY id ASC LIMIT 1;" 2>/dev/null)
  if [[ -z "$t" ]]; then
    warn "xrayTemplateConfig отсутствует — создаю из рабочего config.json (инбаунды из БД убираются, api остаётся)"
    t=$(jq -c '.inbounds = [.inbounds[] | select(.tag=="api")]' "$BOT_XRAY_CFG" 2>/dev/null) || { err "не удалось прочитать $BOT_XRAY_CFG"; return 1; }
    [[ -n "$t" ]] || { err "пустой шаблон из config.json"; return 1; }
    v=$(printf '%s' "$t" | sed "s/'/''/g")
    sqlite3 -cmd ".timeout 2000" "$XUI_DB" "INSERT OR REPLACE INTO settings (key,value) VALUES ('xrayTemplateConfig','$v');" 2>/dev/null \
      || { err "не удалось записать созданный шаблон в БД"; return 1; }
    log "xrayTemplateConfig создан из текущего конфига"
  fi
  printf '%s' "$t"
}
botout_backup() { # бэкап конфига и БД перед правкой шаблона
  local ts; ts=$(date +%Y%m%d-%H%M%S)
  mkdir -p "$BACKUP_DIR" 2>/dev/null || true
  cp -a "$BOT_XRAY_CFG" "$BACKUP_DIR/xray-config.pre-botout-$ts.json" || return 1
  [[ -n "${XUI_DB:-}" && -f "$XUI_DB" ]] && cp -a "$XUI_DB" "$BACKUP_DIR/x-ui.pre-botout-$ts.db"
  return 0
}
botout_free_port() { # первый свободный из 10808-10810 → stdout
  local p
  for p in 10808 10809 10810; do
    if ! ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE ":${p}$"; then printf '%s' "$p"; return 0; fi
  done
  return 1
}
botout_apply() { # $1=add|remove $2=tag $3=port(add) $4=ours $5=outboundJSON(""=существующий тег)
  local op=$1 tag=$2 port=$3 ours=${4:-0} objson=${5:-} newc v obArgs=(--argjson ob null)
  botout_backup || { err "не удалось сделать бэкап перед правкой — отменяю"; return 1; }
  [[ -n "$objson" ]] && obArgs=(--argjson ob "$objson")
  if [[ "$op" == "add" ]]; then
    newc=$(botout_tpl_get | jq -c --arg inb "$BOT_SOCKS_IN" --arg out "$tag" --argjson port "$port" "${obArgs[@]}" '
      del(.inbounds[] | select(.tag == $inb))
      | .routing.rules = ((.routing.rules // []) | map(select(((.inboundTag // []) | index($inb)) | not)))
      | if $ob != null then
          .outbounds = (((.outbounds // []) | map(select(.tag != $out))) + [($ob | .tag = $out)])
        else . end
      | .inbounds += [{listen:"127.0.0.1", port:$port, protocol:"socks", tag:$inb, settings:{auth:"noauth", udp:false}}]
      | .routing.rules = ([{type:"field", inboundTag:[$inb], outboundTag:$out}] + .routing.rules)
    ') || { err "jq не смог изменить шаблон"; return 1; }
  else
    if [[ "$ours" == "1" && -n "$tag" ]]; then
      newc=$(botout_tpl_get | jq -c --arg inb "$BOT_SOCKS_IN" --arg out "$tag" '
        del(.inbounds[] | select(.tag == $inb))
        | del(.outbounds[] | select(.tag == $out))
        | .routing.rules = ((.routing.rules // []) | map(select(((.inboundTag // []) | index($inb)) | not)))
      ') || { err "jq не смог изменить шаблон"; return 1; }
    else
      newc=$(botout_tpl_get | jq -c --arg inb "$BOT_SOCKS_IN" '
        del(.inbounds[] | select(.tag == $inb))
        | .routing.rules = ((.routing.rules // []) | map(select(((.inboundTag // []) | index($inb)) | not)))
      ') || { err "jq не смог изменить шаблон"; return 1; }
    fi
  fi
  [[ -n "$newc" ]] || { err "пустой результат после правки шаблона — БД не менял"; return 1; }
  printf '%s\n' "$newc" | jq -e '.inbounds and .outbounds and .routing' >/dev/null 2>&1 \
    || { err "невалидный шаблон после правки — БД не менял"; return 1; }
  v=$(printf '%s' "$newc" | sed "s/'/''/g")
  # Пишем В ПЕРВУЮ строку ключа (её читает панель — GORM First()) и вычищаем
  # дубликаты: старый бот-код делал INSERT OR REPLACE без UNIQUE по key и надувал
  # ключ «склейками» шаблонов; одна строка сходится при любой семантике чтения.
  local chg dup
  chg=$(sqlite3 -cmd ".timeout 2000" "$XUI_DB" \
    "UPDATE settings SET value='$v' WHERE id=(SELECT MIN(id) FROM settings WHERE key='xrayTemplateConfig'); SELECT changes();" 2>/dev/null | tail -1)
  if [[ "$chg" == "0" ]]; then
    sqlite3 -cmd ".timeout 2000" "$XUI_DB" "INSERT INTO settings (key,value) VALUES ('xrayTemplateConfig','$v');" >/dev/null 2>&1 \
      || { err "Не удалось записать шаблон в БД"; return 1; }
  fi
  dup=$(sqlite3 -cmd ".timeout 2000" "$XUI_DB" \
    "DELETE FROM settings WHERE key='xrayTemplateConfig' AND id > (SELECT MIN(id) FROM settings WHERE key='xrayTemplateConfig'); SELECT changes();" 2>/dev/null | tail -1)
  [[ "${dup:-0}" =~ ^[0-9]+$ && "$dup" != "0" ]] && log "Вычищено дубликатов xrayTemplateConfig: $dup (панель работает с одной строкой)"
  log "Перезапускаю x-ui (Xray пересоберёт конфиг из шаблона)…"
  systemctl restart x-ui >/dev/null 2>&1 || true
  sleep 3
  return 0
}
botout_verify() { # $1=port → 0, если socks слушается и через него есть выход (204); до 3 попыток
  local port=$1 code try
  for try in 1 2 3; do
    if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE ":${port}$"; then
      code=$(curl -sk -m 12 --proxy "socks5h://127.0.0.1:${port}" -o /dev/null -w '%{http_code}' "https://www.google.com/generate_204" 2>/dev/null)
      [[ "$code" == "204" ]] && return 0
    fi
    sleep 3
  done
  return 1
}
botout_bot_note() { # бот забирает state сам (mtime); сообщаем только о нестандартных случаях
  if systemctl is-active --quiet "$BOT_SVC" 2>/dev/null; then
    log "Бот подхватит выход на лету (state $BOT_OUT_FILE), рестарт не нужен"
  else
    warn "Бот ($BOT_SVC) сейчас не запущен — применит режим при старте"
  fi
}
bot_svc_installed() { systemctl cat "$BOT_SVC" >/dev/null 2>&1; }
bot_unit_migrate() { # старый юнит (отдельный tg-stack-bot.sh / Restart=on-failure) → встроенный режим (stack-manager --bot, Restart=always); с бэкапом
  local uf="/etc/systemd/system/${BOT_SVC}.service" ts changed=0
  ts=$(date +%Y%m%d-%H%M%S); mkdir -p /root/stack-backups
  cp -a "$uf" "/root/stack-backups/${BOT_SVC}.unit.pre-embed-$ts"
  if grep -q '^Restart=on-failure' "$uf" 2>/dev/null; then
    sed -i -e 's/^Restart=on-failure/Restart=always/' -e 's/^RestartSec=5/RestartSec=3/' "$uf"
    grep -q '^StartLimitIntervalSec=' "$uf" || sed -i '/^After=network-online.target/a StartLimitIntervalSec=0' "$uf"
    changed=1
  fi
  if grep -q 'ExecStart=.*tg-stack-bot\.sh' "$uf" 2>/dev/null; then
    sed -i "s|^ExecStart=.*|ExecStart=/usr/bin/env bash ${BOT_SM} --bot|" "$uf"
    log "Старый /root/tg-stack-bot.sh больше не используется — можно удалить"
    changed=1
  fi
  [[ "$changed" == 1 ]] || { log "Юнит $BOT_SVC уже актуален — не трогаю"; rm -f "/root/stack-backups/${BOT_SVC}.unit.pre-embed-$ts"; return 0; }
  systemctl daemon-reload
  ok "Юнит $BOT_SVC обновлён: ${BOT_SM} --bot + Restart=always/3с (бэкап: /root/stack-backups/${BOT_SVC}.unit.pre-embed-$ts)"
}
bot_install() { # установка бота: юнит запускает ЭТОТ ЖЕ скрипт в режиме --bot; качать ничего не нужно
  local yn="n"
  askyn yn "Юнита $BOT_SVC нет на этом сервере. Установить бота? (systemd-юнит → пустой env; бот встроен в stack-manager, токен затем вводится в п.6)" "y"
  [[ "$yn" == "true" ]] || { warn "Отменено — бот не установлен"; return 1; }
  if ! systemctl cat "$BOT_SVC" >/dev/null 2>&1; then
    cat > "/etc/systemd/system/${BOT_SVC}.service" <<UNIT
[Unit]
Description=Stack Manager TG bot (embedded)
After=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/bin/env bash ${BOT_SM} --bot
EnvironmentFile=${BOT_ENV_FILE}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    ok "Юнит /etc/systemd/system/${BOT_SVC}.service создан (Restart=always; запускает ${BOT_SM} --bot)"
  else
    bot_unit_migrate
  fi
  if [[ ! -f "$BOT_ENV_FILE" ]]; then
    : > "$BOT_ENV_FILE"
    chmod 600 "$BOT_ENV_FILE"
    log "Создан пустой $BOT_ENV_FILE (600) — без токена бот в Telegram не пишет"
  fi
  ok "Бот установлен. Дальше: п.6 — токен и ID владельца, затем п.5 — включить"
  return 0
}
bot_toggle() { # вкл/выкл самого бота: enable --now / disable --now; без юнита — предложение установки
  if ! bot_svc_installed; then
    err "Юнит $BOT_SVC.service не найден — бот не установлен"
    bot_install || return 1
  fi
  local yn="n"
  if systemctl is-active --quiet "$BOT_SVC" 2>/dev/null; then
    askyn yn "Выключить бота? (systemctl disable --now $BOT_SVC — останов сейчас + без автозапуска при ребуте; режим TG-выхода сохранится)" "n"
    [[ "$yn" == "true" ]] || { warn "Отменено — бот продолжает работать"; return 1; }
    if systemctl disable --now "$BOT_SVC" >/dev/null 2>&1; then
      ok "Бот выключен (stop + disable). State $BOT_OUT_FILE не тронут — включишь через этот же пункт"
    else
      err "Не удалось остановить $BOT_SVC — смотри journalctl -u $BOT_SVC"
      return 1
    fi
  else
    botenv_load
    if [[ -z "$BE_TOK" ]]; then
      askyn yn "Токен бота не задан (п.6 «Токен и ID владельца»). Всё равно включить? (без токена бот не сможет работать с Telegram)" "n"
      [[ "$yn" == "true" ]] || { warn "Отменено — задай токен в п.6 и включай снова"; return 1; }
    fi
    askyn yn "Включить бота? (systemctl enable --now $BOT_SVC — старт сейчас + автозапуск при ребуте)" "n"
    [[ "$yn" == "true" ]] || { warn "Отменено — бот остаётся выключенным"; return 1; }
    bot_unit_migrate
    if ! systemctl enable --now "$BOT_SVC" >/dev/null 2>&1; then
      err "Не удалось запустить $BOT_SVC — последние строки журнала:"
      journalctl -u "$BOT_SVC" -n 10 --no-pager 2>/dev/null | sed 's/^/    /'
      return 1
    fi
    local i
    for i in 1 2 3 4 5; do systemctl is-active --quiet "$BOT_SVC" 2>/dev/null && break; sleep 1; done
    if systemctl is-active --quiet "$BOT_SVC" 2>/dev/null; then
      ok "Бот запущен (start + enable)"
      botenv_test_msg || true
      botout_bot_note
    else
      warn "Юнит стартовал и сразу упал — последние строки журнала:"
      journalctl -u "$BOT_SVC" -n 10 --no-pager 2>/dev/null | sed 's/^/    /'
      return 1
    fi
  fi
}
# ── Токен бота и ID владельца ────────────────────────────────────────────────
# Юнит бота читает BOT_TOKEN/ADMIN_CHAT_ID из EnvironmentFile=/root/.tg-stack-bot.env
# только при старте, поэтому после записи нужен рестарт бота. Токен проверяется
# живым getMe через тот же TG-выход, что использует бот (state BOT_OUT_FILE);
# на экран токен показывается замаскированным, в бэкапах — только до правки.
botenv_load() { # BE_TOK/BE_CHAT из env-файла юнита
  BE_TOK=""; BE_CHAT=""
  [[ -f "$BOT_ENV_FILE" ]] || return 0
  BE_TOK=$(grep -a '^BOT_TOKEN=' "$BOT_ENV_FILE" | tail -1 | cut -d= -f2-)
  BE_CHAT=$(grep -a '^ADMIN_CHAT_ID=' "$BOT_ENV_FILE" | tail -1 | cut -d= -f2-)
}
botenv_mask_tok() { # 123456789:AA••••x4yz — полный токен наружу не печатаем
  local t=$1 id sfx
  [[ -z "$t" ]] && { printf '<не задан>'; return; }
  id=${t%%:*}; sfx=${t#*:}
  (( ${#sfx} > 6 )) && sfx="••••${sfx: -4}" || sfx="••••"
  printf '%s:%s' "$id" "$sfx"
}
botenv_tg_api() { # curl к api.telegram.org через текущий TG-выход бота (как у самого бота)
  local pa=() u
  botout_state_load
  case "$BO_MODE" in
    outbound) [[ -n "$BO_PORT" ]] && pa=(--proxy "socks5h://127.0.0.1:${BO_PORT}") ;;
    socks)    u=$(printf '%s' "$BO_SOCKS" | base64 -d 2>/dev/null); [[ -n "$u" ]] && pa=(--proxy "$u") ;;
  esac
  curl -s --max-time 14 "${pa[@]}" "$@"
}
botenv_write() { # атомарно, 600; чужие строки/комментарии сохраняем, токен/ID переписываем
  local tok=$1 chat=$2 tmp="${BOT_ENV_FILE}.tmp" line k
  : > "$tmp"
  if [[ -f "$BOT_ENV_FILE" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      k=${line%%=*}
      [[ "$k" == "BOT_TOKEN" || "$k" == "ADMIN_CHAT_ID" ]] && continue
      printf '%s\n' "$line" >> "$tmp"
    done < "$BOT_ENV_FILE"
  fi
  [[ -n "$tok" ]]  && printf 'BOT_TOKEN=%s\n' "$tok" >> "$tmp"
  [[ -n "$chat" ]] && printf 'ADMIN_CHAT_ID=%s\n' "$chat" >> "$tmp"
  chmod 600 "$tmp" 2>/dev/null || true
  mv "$tmp" "$BOT_ENV_FILE"
}
botenv_restart_note() { # env читается только при старте — предложить рестарт
  systemctl is-active --quiet "$BOT_SVC" 2>/dev/null || return 0
  local yn="n" i
  askyn yn "Перезапустить бота сейчас, чтобы он прочитал новые значения? (env юнита применяется только при старте)" "y"
  [[ "$yn" == "true" ]] || { warn "Бот работает со старыми значениями до следующего рестарта"; return 0; }
  systemctl restart "$BOT_SVC" >/dev/null 2>&1 || true
  for i in 1 2 3 4 5; do systemctl is-active --quiet "$BOT_SVC" 2>/dev/null && break; sleep 1; done
  if systemctl is-active --quiet "$BOT_SVC" 2>/dev/null; then
    ok "Бот перезапущен с новыми значениями"
  else
    warn "Бот не поднялся — последние строки журнала:"
    journalctl -u "$BOT_SVC" -n 10 --no-pager 2>/dev/null | sed 's/^/    /'
  fi
}
botenv_test_msg() { # тестовое сообщение владельцу (creds из env юнита) — вызывается после включения бота
  local r desc
  botenv_load
  if [[ -z "$BE_TOK" || -z "$BE_CHAT" ]]; then
    warn "Токен/ID владельца не заданы — тест не отправлен (настрой в п.6 «Токен и ID владельца»)"
    return 1
  fi
  r=$(botenv_tg_api "https://api.telegram.org/bot${BE_TOK}/sendMessage" \
    --data-urlencode "chat_id=${BE_CHAT}" \
    --data-urlencode "text=✅ tg-stack-bot запущен — тестовое сообщение из stack-manager") || r=""
  if printf '%s' "$r" | jq -e '.ok == true' >/dev/null 2>&1; then
    ok "Тестовое сообщение доставлено владельцу (${BE_CHAT})"
  else
    desc=$(printf '%s' "$r" | jq -r '.description // "нет ответа"' 2>/dev/null)
    warn "Тест не доставлен (${desc}). Частая причина: владелец не нажал /start у бота или не задан ID"
    return 1
  fi
}
botenv_creds_set() { # просмотр/ввод токена бота и ID владельца
  local newtok="" newchat="" r desc bname yn="n" fin_tok fin_chat ts
  botenv_load
  echo
  echo -e "${B}Текущие значения (${BOT_ENV_FILE}):${N}"
  echo "  Токен бота:    $(botenv_mask_tok "$BE_TOK")"
  echo "  ID владельца:  ${BE_CHAT:-<не задан — бот в режиме обучения>}"
  echo
  echo "Вставь новое значение или просто Enter — оставить как есть."
  ask newtok "Токен бота (вида 123456789:AA…)" "" ''
  if [[ -n "$newtok" ]]; then
    [[ "$newtok" =~ ^[0-9]{6,12}:[A-Za-z0-9_-]{30,}$ ]] \
      || { err "Не похоже на токен (цифры, двоеточие, ~35 символов) — отмена"; return 1; }
    log "Проверяю токен через Telegram (getMe, тем же выходом, что и бот)…"
    r=$(botenv_tg_api "https://api.telegram.org/bot${newtok}/getMe") || r=""
    if printf '%s' "$r" | jq -e '.ok == true' >/dev/null 2>&1; then
      bname=$(printf '%s' "$r" | jq -r '.result.username // "?"' 2>/dev/null)
      ok "Токен валиден — это бот @${bname}"
    elif printf '%s' "$r" | grep -q '"ok":false'; then
      desc=$(printf '%s' "$r" | jq -r '.description // "отклонён"' 2>/dev/null)
      askyn yn "Telegram отклонил токен (${desc}). Всё равно сохранить?" "n"
      [[ "$yn" == "true" ]] || { warn "Отменено"; return 1; }
    else
      askyn yn "До Telegram не достучались (сеть/выход бота). Сохранить без проверки?" "n"
      [[ "$yn" == "true" ]] || { warn "Отменено"; return 1; }
    fi
  fi
  while :; do
    ask newchat "ID владельца (число, узнать: @userinfobot; Enter — оставить)" "" ''
    [[ -z "$newchat" || "$newchat" =~ ^[0-9]{3,}$ ]] && break
    err "ID должен быть числом (например 123456789)"
  done
  [[ -z "$newtok" && -z "$newchat" ]] && { warn "Ничего не менял"; return 0; }
  fin_tok=${newtok:-$BE_TOK}; fin_chat=${newchat:-$BE_CHAT}
  if [[ -n "$fin_tok" && -n "$fin_chat" ]]; then
    askyn yn "Отправить тестовое сообщение владельцу? (нужно, чтобы владелец нажал /start у бота)" "y"
    if [[ "$yn" == "true" ]]; then
      r=$(botenv_tg_api "https://api.telegram.org/bot${fin_tok}/sendMessage" \
        --data-urlencode "chat_id=${fin_chat}" \
        --data-urlencode "text=✅ Проверка связи из stack-manager: токен и ID владельца применены.") || r=""
      if printf '%s' "$r" | jq -e '.ok == true' >/dev/null 2>&1; then
        ok "Тестовое сообщение доставлено"
      else
        desc=$(printf '%s' "$r" | jq -r '.description // "нет ответа"' 2>/dev/null)
        warn "Не доставлено (${desc}). Частая причина: владелец не нажал /start — значения всё равно сохранятся"
      fi
    fi
  fi
  askyn yn "Записать в ${BOT_ENV_FILE}? (текущий файл будет забэкаплен в ${BACKUP_DIR})" "y"
  [[ "$yn" == "true" ]] || { warn "Отменено — ничего не записано"; return 1; }
  ts=$(date +%Y%m%d-%H%M%S)
  mkdir -p "$BACKUP_DIR" 2>/dev/null || true
  [[ -f "$BOT_ENV_FILE" ]] && cp -a "$BOT_ENV_FILE" "$BACKUP_DIR/tg-bot-env.pre-creds-$ts"
  botenv_write "$fin_tok" "$fin_chat"
  ok "Сохранено: токен $(botenv_mask_tok "$fin_tok"), ID ${fin_chat:-не задан}"
  botenv_restart_note
}
botout_enable_outbound() { # $1=tag $2=outboundJSON(""=существующий тег) — вкл только после проверки 204
  local tag=$1 ob=${2:-} port
  port=$(botout_free_port) || { err "нет свободного локального порта (10808-10810)"; return 1; }
  botout_apply add "$tag" "$port" 1 "$ob" || { err "правка шаблона не прошла — выход не изменён"; return 1; }
  if botout_verify "$port"; then
    BO_MODE="outbound"; BO_TAG="$tag"; BO_PORT="$port"; BO_SOCKS=""
    [[ "$tag" == "$BOT_SOCKS_OUT" ]] && BO_OURS=1 || BO_OURS=0
    botout_state_write
    ok "TG-выход: аутбаунд «$tag» (локальный socks 127.0.0.1:$port), проверка 204 пройдена"
    botout_bot_note
    return 0
  fi
  warn "Через аутбаунд выхода в интернет нет (проверка 204 не прошла) — откатываю правки"
  botout_apply remove "$tag" "" 1 "" >/dev/null 2>&1 || true
  err "Выход не изменён — бот работает как работал. Проверь аутбаунд: адрес, порт, UUID, TLS/SNI"
  return 1
}
botout_disable() { # убрать наши правки из шаблона (если были) и вернуть прямой
  botout_state_load
  if [[ "$BO_MODE" == "outbound" || "$BO_OURS" == "1" ]]; then
    botout_apply remove "$BO_TAG" "" "$BO_OURS" "" || { err "правки не убраны — state не менял"; return 1; }
  fi
  BO_MODE="direct"; BO_TAG=""; BO_PORT=""; BO_SOCKS=""; BO_OURS=0
  botout_state_write
  ok "TG-выход: прямой (наши правки из Xray убраны)"
  botout_bot_note
}
botout_set_socks() { # свой SOCKS — включается только после живой проверки
  local u="" code
  ask u "URL прокси (socks5h://user:pass@зарубежный-сервер:1080)" "" '^(socks5h?|https?)://[^[:space:]]+$'
  code=$(curl -sk -m 12 --proxy "$u" -o /dev/null -w '%{http_code}' "https://www.google.com/generate_204" 2>/dev/null)
  if [[ "$code" == "204" ]]; then
    BO_MODE="socks"; BO_SOCKS=$(printf '%s' "$u" | base64 -w0 2>/dev/null || printf '%s' "$u" | base64)
    BO_TAG=""; BO_PORT=""; BO_OURS=0
    botout_state_write
    ok "TG-выход: SOCKS $u — проверка 204 пройдена"
    botout_bot_note
  else
    err "Через этот SOCKS выхода нет (код: ${code:-нет ответа}) — режим не изменён"
  fi
}
botout_pick_existing() { # список аутбаундов из шаблона (кроме freedom/blackhole) → OUT_TAG
  local t tag proto i=1
  declare -a _btags=() _bprotos=()
  t=$(botout_tpl_get) || return 1
  echo
  echo -e "${B}Аутбаунды в конфиге Xray:${N}"
  while IFS=$'\t' read -r tag proto; do
    [[ -z "$tag" ]] && continue
    [[ "$proto" == "freedom" || "$proto" == "blackhole" ]] && continue
    _btags+=("$tag"); _bprotos+=("$proto")
    printf '  %2d) %-24s (%s)\n' "$i" "$tag" "$proto"; i=$((i+1))
  done < <(printf '%s' "$t" | jq -r '.outbounds[]? | [(.tag // ""), (.protocol // "")] | @tsv' 2>/dev/null)
  if (( ${#_btags[@]} == 0 )); then
    warn "Подходящих аутбаундов нет (только freedom/blackhole) — добавь свой через п.2"
    return 1
  fi
  local c=""; ask c "Через какой аутбаунд направить бота" "1" '^[0-9]+$'
  (( c >= 1 && c <= ${#_btags[@]} )) || { err "Нет такого пункта"; return 1; }
  OUT_TAG="${_btags[$((c-1))]}"
}
botout_add_json() { # свой аутбаунд из JSON (тег станет tgbot-out)
  local src="" ob="" ojt yn="n"
  echo "Вставь JSON аутбаунда ОДНОЙ строкой или укажи путь к файлу (/root/out.json)."
  ask src "JSON или путь к файлу" "" ''
  [[ -z "$src" ]] && { warn "Пусто — отмена"; return 1; }
  if [[ -f "$src" ]]; then
    ob=$(cat "$src")
    log "Читаю JSON из файла $src"
  else
    ob="$src"
  fi
  printf '%s' "$ob" | jq -e '.tag and .protocol and .settings' >/dev/null 2>&1 \
    || { err "Это не валидный JSON аутбаунда (нужны tag, protocol, settings)"; return 1; }
  ojt=$(printf '%s' "$ob" | jq -r '.tag')
  echo "Тег «$ojt» будет заменён на $BOT_SOCKS_OUT; добавится локальный socks 127.0.0.1:<порт> и правило роутинга."
  askyn yn "Продолжить? (бэкап → правка шаблона → рестарт x-ui → проверка 204)" "n"
  [[ "$yn" == "true" ]] || { warn "Отменено"; return 1; }
  botout_enable_outbound "$BOT_SOCKS_OUT" "$ob"
}
botout_status() { # однострочный статус + состояние сервиса бота
  botout_state_load
  local m
  case "$BO_MODE" in
    outbound) m="📡 аутбаунд «$BO_TAG» · локальный socks 127.0.0.1:$BO_PORT" ;;
    socks)    m="🔌 свой SOCKS $(printf '%s' "$BO_SOCKS" | base64 -d 2>/dev/null)" ;;
    *)        m="✅ прямой (без прокси)" ;;
  esac
  echo "Режим: $m"
  if systemctl is-active --quiet "$BOT_SVC" 2>/dev/null; then
    echo "Бот: 🟢 запущен (правки подхватывает на лету)"
  else
    echo "Бот: 🔴 не запущен"
  fi
}
bot_out_menu() {
  while :; do
    line; echo -e "${B}   🤖 TG-БОТ — ВЫХОД В TELEGRAM${N}"; line
    botout_status
    echo
    echo "  1) Через существующий аутбаунд (список из конфига)"
    echo "  2) Добавить свой аутбаунд (JSON)"
    echo "  3) Свой SOCKS-прокси (URL)"
    echo "  4) Напрямую (убрать правки из Xray)"
    if systemctl is-active --quiet "$BOT_SVC" 2>/dev/null; then
      echo "  5) 🔴 Выключить бота (stop + disable)"
    else
      echo "  5) 🟢 Включить бота (start + enable)"
    fi
    echo "  6) 🔑 Токен бота и ID владельца (ввод/смена)"
    echo "  0) Назад"
    local c=""; ask c "Выбор" "1" '^[0-6]$'
    case "$c" in
      1)
        if botout_pick_existing; then
          local t="$OUT_TAG" yn="n"
          askyn yn "Направить Telegram-трафик бота через «$t»? (бэкап → правка шаблона → рестарт x-ui, кратко; клиенты переподключатся)" "n"
          [[ "$yn" == "true" ]] && botout_enable_outbound "$t" ""
        fi
        pause ;;
      2) botout_add_json; pause ;;
      3) botout_set_socks; pause ;;
      4)
        local yn="n"
        askyn yn "Убрать локальный socks-инбаунд и правки из шаблона Xray, вернуть прямой выход?" "n"
        [[ "$yn" == "true" ]] && botout_disable
        pause ;;
      5) bot_toggle; pause ;;
      6) botenv_creds_set; pause ;;
      0) return 0 ;;
    esac
  done
}

# ════════════════════════════════════════════════════════════════════
# 🤖 TG-БОТ — движок, встроенный в stack-manager (режим запуска --bot)
# Отдельного файла tg-stack-bot.sh больше нет: юнит tg-stack-bot.service
# запускает этот же скрипт: ExecStart=/usr/bin/env bash /root/stack-manager.sh --bot
# BOT_TOKEN/ADMIN_CHAT_ID — из EnvironmentFile=/root/.tg-stack-bot.env.
# «TG-выход» — state /root/.tg-stack-bot-out.env (пишет п.7 → 🤖 TG-бот),
# бот подхватывает правки на лету (по mtime), меню в боте нет.
# Переименовано относительно старого tg-stack-bot.sh: log → bot_log,
# fmt_bytes → bot_fmt_bytes (не пересекаться с функциями stack-manager).
# ════════════════════════════════════════════════════════════════════
bot_log() { echo "[$(date '+%F %T')] $*"; } # журнал бота (в старом tg-stack-bot.sh называлось log())
bot_init() { # конфиг, проверки и синглтон — ТОЛЬКО в режиме --bot
BOT_TOKEN="${BOT_TOKEN:-}"
ADMIN_CHAT_ID="${ADMIN_CHAT_ID:-}"
STACK_SCRIPT="$(readlink -f "$0")"  # бот встроен: источник = этот же скрипт
XUI_DB="/etc/x-ui/x-ui.db"
API="https://api.telegram.org/bot${BOT_TOKEN}"
TG_PROXY="${TG_PROXY:-}"   # legacy: статический SOCKS из env (если state не задан — используется он)
TG_PROXY_CUR="${TG_PROXY:-}" # фактический выход бота (state-файл ведёт stack-manager.sh, п.7 → TG-выход)
tgc() { # curl для Telegram API: через TG_PROXY_CUR, если задан; локальные вызовы (панель, nginx) идут напрямую
  if [[ -n "$TG_PROXY_CUR" ]]; then curl --proxy "$TG_PROXY_CUR" "$@"; else curl "$@"; fi
}
PENDING=""; PENDING_TS=0
OFFSET=0
WINDOW_MID=""; CUR_MENU="main"
CARD_FLAG="/run/tg-stack-card.flag"
CARD_PID=""
API_TOKEN_FILE="/root/.tg-api-token"
OUT_FILE="/root/.tg-stack-bot-out.env"   # state «TG-выход»: TG_OUT_MODE/TG_OUT_TAG/TG_OUT_PORT/TG_SOCKS_B64/TG_OURS — пишет stack-manager.sh, бот только читает
TG_OUT_MODE="direct"; TG_OUT_TAG=""; TG_OUT_PORT=""; TG_SOCKS_B64=""; TG_OURS=0
OUT_MTIME="0"                             # mtime state-файла: бот подхватывает правки из SSH-скрипта без рестарта
WIZ_STATE="/run/tg-stack-bot-wiz.env"
WIZ_MID=""; NEW_STEP=""; NEW_IN=""; NEW_GB=-1; NEW_DAYS=0; NEW_EMAIL=""; NEW_SUBID=""
E_EMAIL=""; E_STEP=""; E_IN=""; E_MID=""   # карточка клиента (просмотр/правка)
CL_PAGE=1; CL_PER=10  # пагинация списка клиентов (страница / клиентов на странице)

set -o errtrace
trap '[[ "$BASH_COMMAND" == *jq* ]] && bot_log "DEBUG: jq упал на строке $LINENO: $(awk "NR==$LINENO" "$0" 2>/dev/null | head -c 120)"' ERR
[[ -n "$BOT_TOKEN" ]] || { bot_log "BOT_TOKEN не задан — выходим"; exit 0; }
command -v jq >/dev/null || { bot_log "jq не найден"; exit 1; }
command -v flock >/dev/null || { bot_log "flock не найден (util-linux)"; exit 1; }

# ── отказоустойчивость: один экземпляр + курсор апдейтов ────────────────────
exec 9>/run/tg-stack-bot.lock   # синглтон: два экземпляра ловят 409 Conflict у Telegram
flock -n 9 || { bot_log "бот уже запущен (lock /run/tg-stack-bot.lock) — второй экземпляр не нужен"; exit 0; }
OFFSET_FILE="/run/tg-stack-bot.offset"  # курсор getUpdates переживает рестарт — старые нажатия кнопок не переигрываются
}
offset_save() { printf '%s' "$OFFSET" > "${OFFSET_FILE}.tmp" 2>/dev/null && mv -f "${OFFSET_FILE}.tmp" "$OFFSET_FILE" 2>/dev/null; }

# ── базовая отправка ────────────────────────────────────────────────────────
tg_send() { # $1=chat $2=text — служебное сообщение, всегда с кнопкой «🗑 Скрыть»
  local text="${2:-}" json
  (( ${#text} > 3500 )) && text="…${text: -3500}"
  json=$(jq -n --arg c "$1" --arg t "$text" --argjson kb "$KB_HIDE" \
    '{chat_id:$c,text:$t,reply_markup:{inline_keyboard:$kb}}')
  tgc -s --max-time 40 -X POST "$API/sendMessage" -H 'Content-Type: application/json' -d "$json" >/dev/null
}
tg_send_kb() { # $1=chat $2=text $3=inline_keyboard — возвращает message_id (пусто при ошибке)
  local json resp
  json=$(jq -n --arg c "$1" --arg t "$2" --argjson kb "$3" \
    '{chat_id:$c,text:$t,parse_mode:"HTML",reply_markup:{inline_keyboard:$kb}}')
  resp=$(tgc -s --max-time 40 -X POST "$API/sendMessage" -H 'Content-Type: application/json' -d "$json")
  jq -r '.result.message_id // empty' <<<"$resp" 2>/dev/null
}
tg_edit() { # $1=chat $2=mid $3=text(HTML) $4=inline_keyboard → 0/1 (not modified = успех)
  local json resp desc
  json=$(jq -n --arg c "$1" --arg m "$2" --arg t "$3" --argjson kb "$4" \
    '{chat_id:$c,message_id:($m|tonumber),text:$t,parse_mode:"HTML",reply_markup:{inline_keyboard:$kb}}')
  resp=$(tgc -s --max-time 40 -X POST "$API/editMessageText" -H 'Content-Type: application/json' -d "$json")
  [[ "$(jq -r '.ok // false' <<<"$resp" 2>/dev/null)" == "true" ]] && return 0
  desc=$(jq -r '.description // ""' <<<"$resp" 2>/dev/null)
  [[ "$desc" == *"not modified"* ]]
}
tg_confirm() { # $1=action $2=chat $3=question
  local json
  json=$(jq -n --arg c "$2" --arg t "⚠ $3" \
    '{chat_id:$c,text:$t,reply_markup:{inline_keyboard:[[
      {text:"✅ Подтвердить",callback_data:("confirm:"+$a)},
      {text:"❌ Отмена",callback_data:"cancel"}],
      [{"text":"🗑 Скрыть","callback_data":"hide"}]]}}' --arg a "$1")
  tgc -s --max-time 40 -X POST "$API/sendMessage" -H 'Content-Type: application/json' -d "$json" >/dev/null
}
tg_answer_cb() { tgc -s --max-time 15 "$API/answerCallbackQuery" -d "callback_query_id=$1" >/dev/null; }
tg_del() { tgc -s --max-time 15 "$API/deleteMessage" -d "chat_id=$1" -d "message_id=$2" >/dev/null; }
KB_HIDE='[[{"text":"🗑 Скрыть","callback_data":"hide"}]]'
hesc() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' <<<"$1"; }

# ── источник истины: stack-manager ──────────────────────────────────────────
strip_ansi() { sed -r 's/\x1b\[[0-9;]*[A-Za-z]//g; s/\r//g'; } # Telegram не понимает ANSI из stack-manager
run_stack() { timeout 300 bash -c "source '$STACK_SCRIPT'; detect_env; $1" 2>&1 | strip_ansi; }
run_check()  { timeout 300 bash "$STACK_SCRIPT" --check 2>&1 | strip_ansi; }

# ── форматирование ──────────────────────────────────────────────────────────
bot_fmt_bytes() { awk -v b="${1:-0}" 'BEGIN{u=b;s="Б";if(b>=1073741824){u=b/1073741824;s="ГБ"}else if(b>=1048576){u=b/1048576;s="МБ"}else if(b>=1024){u=b/1024;s="КБ"}printf "%.1f %s",u,s}'; }
fmt_age() { local s=${1:-0}
  if (( s < 90 )); then printf '%sс' "$s"
  elif (( s < 5400 )); then printf '%sм' $(( s/60 ))
  elif (( s < 172800 )); then printf '%sч' $(( s/3600 ))
  else printf '%sд' $(( s/86400 )); fi; }

# ── данные ──────────────────────────────────────────────────────────────────
panel_domain() { local d; d=$(sqlite3 "$XUI_DB" "SELECT value FROM settings WHERE key='subDomain';" 2>/dev/null); [[ -z "$d" ]] && d=$(hostname -f 2>/dev/null); printf '%s' "$d"; }
panel_base() { local p; p=$(sqlite3 "$XUI_DB" "SELECT value FROM settings WHERE key='webBasePath';" 2>/dev/null); printf '%s' "${p:-/vladufqa/}"; }
api_call() { # $1=method $2=path $3=json_body → тело ответа
  local tok dom bp url
  tok=$(cat "$API_TOKEN_FILE" 2>/dev/null)
  dom=$(panel_domain); bp=$(panel_base); bp=${bp%/}
  url="https://127.0.0.1:2904$bp$2"
  if [[ -n "${3:-}" ]]; then
    curl -sk --max-time 30 -X "$1" -H "Host: $dom" -H "Authorization: Bearer $tok" -H "Content-Type: application/json" -d "$3" "$url"
  else
    curl -sk --max-time 30 -X "$1" -H "Host: $dom" -H "Authorization: Bearer $tok" "$url"
  fi
}

render_card() {
  local xui="🔴" ngx="🔴" up l1 l2 l3 cores ram_u ram_t ram_p du dt dp conns awg="" ifc hs now age rx tx dom tgp
  systemctl is-active -q x-ui  2>/dev/null && xui="🟢"
  systemctl is-active -q nginx 2>/dev/null && ngx="🟢"
  up=$(uptime -p 2>/dev/null | sed 's/^up //;s/^ *//')
  read -r l1 l2 l3 _ < /proc/loadavg 2>/dev/null
  cores=$(nproc 2>/dev/null); cores=${cores:-1}
  read -r _ ram_t ram_u _ < <(free -m 2>/dev/null | awk '/^Mem:/')
  if [[ "${ram_t:-0}" -gt 0 ]]; then ram_p=$(( ram_u*100/ram_t )); else ram_p=0; fi
  read -r du dt < <(df -BM / 2>/dev/null | awk 'NR==2{gsub(/M/,"",$3);gsub(/M/,"",$2);print $3,$2}')
  if [[ "${dt:-0}" -gt 0 ]]; then dp=$(( du*100/dt )); else dp=0; fi
  conns=$(ss -tnH 'sport = :443' 2>/dev/null | grep -c .); conns=${conns:-0}
  now=$(date +%s)
  while read -r ifc; do
    hs=$(awg show "$ifc" latest-handshakes 2>/dev/null | awk '{print $2}' | sort -nr | head -1)
    if [[ -n "$hs" && "$hs" != "0" ]]; then age=$(( now - hs )); (( age < 0 )) && age=0; awg+="${awg:+ · }<code>$ifc</code>👋$(fmt_age $age)"
    else awg+="${awg:+ · }<code>$ifc</code>👋—"; fi
  done < <(awg show 2>/dev/null | awk '/^interface:/{print $2}')
  [[ -z "$awg" ]] && awg="нет интерфейсов"
  read -r rx tx < <(awk 'NR>2 && $1!~/lo:/ {rx+=$2; tx+=$10} END{print rx+0, tx+0}' /proc/net/dev 2>/dev/null)
  dom=$(hostname -f 2>/dev/null); dom=${dom:-$(hostname)}
  tgp="прямой"; [[ -n "$TG_PROXY_CUR" ]] && tgp="прокси <code>$(hesc "$TG_PROXY_CUR")</code>"
  printf '🖥 <b>%s</b> — сервер\n%s x-ui   %s nginx\n⏱ аптайм: %s\n📊 load: <code>%s %s %s</code> (%s ядер)\n🧠 RAM: <code>%s/%s МБ (%s%%)</code>\n💾 Диск: <code>%sM/%sM (%s%%)</code>\n🌐 443: <code>%s</code> активных соединений\n📡 AWG: %s\n📥 RX: <code>%s</code> · 📤 TX: <code>%s</code> (с загрузки)\n📤 TG-выход: %s\n🔄 %s · автообновление 10с' \
    "$dom" "$xui" "$ngx" "${up:-?}" "${l1:-?}" "${l2:-?}" "${l3:-?}" "$cores" "${ram_u:-?}" "${ram_t:-?}" "$ram_p" "${du:-?}" "${dt:-?}" "$dp" "$conns" "$awg" "$(bot_fmt_bytes "${rx:-0}")" "$(bot_fmt_bytes "${tx:-0}")" "$tgp" "$(date '+%H:%M:%S')"
}

render_main() {
  local xui="🔴" ngx="🔴" nc in_n dom pb
  systemctl is-active -q x-ui  2>/dev/null && xui="🟢"
  systemctl is-active -q nginx 2>/dev/null && ngx="🟢"
  nc=$(sqlite3 "$XUI_DB" 'SELECT count(*) FROM clients;' 2>/dev/null); nc=${nc:-0}
  in_n=$(sqlite3 "$XUI_DB" 'SELECT count(*) FROM inbounds;' 2>/dev/null); in_n=${in_n:-0}
  dom=$(panel_domain); pb=$(panel_base)
  printf '🖥 <b>Панель стека</b> › Главное\n🔗 хост: <a href="https://%s%s">%s</a>\n%s x-ui   %s nginx\n👥 клиентов: %s · 📡 Инбаунды: %s\nВыбери раздел:' "$dom" "$pb" "$dom" "$xui" "$ngx" "$nc" "$in_n"
}

render_clients() { # только заголовок: клиенты — кнопки в клавиатуре (kb_clients)
  local tot pages
  tot=$(sqlite3 "$XUI_DB" 'SELECT count(*) FROM clients;' 2>/dev/null); tot=${tot:-0}
  if (( tot == 0 )); then CL_PAGE=1; printf '👥 <b>Клиенты</b>\nВ панели нет клиентов.'; return 0; fi
  pages=$(( (tot + CL_PER - 1) / CL_PER )); (( pages < 1 )) && pages=1
  (( CL_PAGE > pages )) && CL_PAGE=$pages; (( CL_PAGE < 1 )) && CL_PAGE=1
  printf '👥 <b>Клиенты</b> · всего %s · стр %s/%s\nНажми клиента — откроется карточка (подписка, QR, лимиты, инбаунды).' "$tot" "$CL_PAGE" "$pages"
}

render_traffic() {
  local rows email up down tot out="" dom rx tx sum_u=0 sum_d=0
  read -r rx tx < <(awk 'NR>2 && $1!~/lo:/ {rx+=$2; tx+=$10} END{print rx+0, tx+0}' /proc/net/dev 2>/dev/null)
  rows=$(sqlite3 -separator '|' "$XUI_DB" \
    "SELECT COALESCE(email,''),COALESCE(up,0),COALESCE(down,0),COALESCE(total,0)
     FROM client_traffics ORDER BY id;" 2>/dev/null)
  if [[ -n "$rows" ]]; then
    while IFS='|' read -r email up down tot; do
      sum_u=$((sum_u+up)); sum_d=$((sum_d+down))
      local lim=""
      (( tot > 0 )) && lim=" / лимит $(bot_fmt_bytes "$tot")"
      out="${out}<code>$(hesc "$email")</code> ↑$(bot_fmt_bytes "${up:-0}") ↓$(bot_fmt_bytes "${down:-0}")${lim}"$'\n'
    done <<<"$rows"
    out="${out}"$'\n'"Итого по клиентам: ↑$(bot_fmt_bytes $sum_u) ↓$(bot_fmt_bytes $sum_d)"$'\n'
  fi
  printf '🚦 <b>Трафик</b>\n📥 RX: <code>%s</code> · 📤 TX: <code>%s</code> (с загрузки сервера)\n\n%s' \
    "$(bot_fmt_bytes "${rx:-0}")" "$(bot_fmt_bytes "${tx:-0}")" "${out:-По клиентам данных нет.}"
}

render_maint() {
  printf '🛠 <b>Обслуживание</b>\nДействия выполняются после ✅ подтверждения.\nАудит и инбаунды приходят отдельным сообщением.'
}

render_bksched() {
  local cal next mon ivm
  cal=$(systemctl cat xui-db-backup.timer 2>/dev/null | grep '^OnCalendar=' | head -1 | cut -d= -f2-)
  next=$(systemctl list-timers xui-db-backup.timer --no-pager 2>/dev/null | awk 'NR==2{printf "%s %s",$1,$2}')
  ivm=$(( MON_IV / 60 )); (( ivm < 1 )) && ivm=1
  mon="🔴 выключен"; (( MON_ON == 1 )) && mon="🟢 включён · каждые ${ivm} мин"
  printf '⏰ <b>Расписание</b>\n\n💾 <b>Бэкап БД</b>\nТекущее: <code>%s</code>\nСледующий запуск: %s\nБэкап присылается документом в этот чат.\n\n🕵️ <b>Мониторинг</b>: %s\nАлерты приходят в этот чат.\n✅/❌ на кнопке = событие вкл/выкл (у CPU/RAM повторное нажатие меняет порог):' \
    "${cal:-—}" "${next:-выключен}" "$mon"
}

# ── клавиатуры экранов ──────────────────────────────────────────────────────
kb_main='[[{"text":"🖥 Сервер","callback_data":"nav:server"},{"text":"👥 Клиенты","callback_data":"nav:clients"}],[{"text":"🚦 Трафик","callback_data":"nav:traffic"},{"text":"🛠 Обслуживание","callback_data":"nav:maint"}],[{"text":"🔄 Обновить","callback_data":"refresh"}]]'
kb_server='[[{"text":"🔄 Обновить","callback_data":"refresh"},{"text":"⏯ Авто","callback_data":"auto"}],[{"text":"⬅️ Меню","callback_data":"nav:main"}]]'
kb_traffic='[[{"text":"🔄 Обновить","callback_data":"refresh"}],[{"text":"⬅️ Меню","callback_data":"nav:main"}]]'
kb_maint_fn() { # динамическое меню обслуживания: AdGuard — только если юнит есть; кнопки журналов ошибок
  # запятые ВКЛЮЧЕНЫ в вставки (ведущая у ряда, у кнопки — ведущая), чтобы пустой AdGuard не ломал JSON
  local adg_row="," adg_err=""
  if systemctl cat AdGuardHome.service >/dev/null 2>&1; then
    adg_row=',[{"text":"🔁 Перезагрузить AdGuard","callback_data":"askrestart:AdGuardHome"}]'
    adg_err=',{"text":"📜 adg","callback_data":"err:adg"}'
  fi
  printf '[[{"text":"⚡ Починить","callback_data":"askfix"},{"text":"🔎 Аудит","callback_data":"doaudit"}],[{"text":"🔁 Перезагрузить AWG","callback_data":"askawg"},{"text":"🔁 Перезагрузить X-ui","callback_data":"askrestart:x-ui"}],[{"text":"🔁 Перезагрузить Nginx","callback_data":"askrestart:nginx"},{"text":"🔁 Перезагрузить Xray","callback_data":"askrestart:xray"}]%s[{"text":"📡 Инбаунды","callback_data":"doinb"},{"text":"💾 Бэкап БД","callback_data":"askbackup"}],[{"text":"📜 Ошибки x-ui","callback_data":"err:xui"},{"text":"nginx","callback_data":"err:nginx"},{"text":"f2b","callback_data":"err:f2b"}%s],[{"text":"⏰ Расписание","callback_data":"nav:bksched"}],[{"text":"⬅️ Меню","callback_data":"nav:main"}]]' \
    "$adg_row" "$adg_err"
}
kb_sched() { # динамическая клавиатура расписания (мониторинг: ✅/❌ по состоянию)
  local o ou xr nd nu c r l sw
  (( EV_OUT   == 1 )) && o="✅ "   || o="❌ "
  (( EV_OUTUP == 1 )) && ou="✅ "  || ou="❌ "
  (( EV_XRAY  == 1 )) && xr="✅ "  || xr="❌ "
  (( EV_NODE  == 1 )) && nd="✅ "  || nd="❌ "
  (( EV_NODEUP== 1 )) && nu="✅ "  || nu="❌ "
  (( EV_CPU   == 1 )) && c="✅ "   || c="❌ "
  (( EV_RAM   == 1 )) && r="✅ "   || r="❌ "
  (( EV_LOGIN == 1 )) && l="✅ "   || l="❌ "
  sw="▶️ Включить мониторинг"; (( MON_ON == 1 )) && sw="⏸ Выключить мониторинг"
  local n2="❌ " a2="❌ " d2="❌ " ce="❌ " bf="❌ "
  (( EV_NGINX == 1 )) && n2="✅ "
  (( EV_ADG   == 1 )) && a2="✅ "
  (( EV_DISK  == 1 )) && d2="✅ "
  (( EV_CERT  == 1 )) && ce="✅ "
  (( EV_BKFAIL== 1 )) && bf="✅ "
  printf '[[{"text":"⏰ Бэкап: каждый час","callback_data":"bkset:hourly"},{"text":"Каждые 6ч","callback_data":"bkset:6h"}],[{"text":"Каждые 12ч","callback_data":"bkset:12h"},{"text":"Раз в день (04:00)","callback_data":"bkset:daily"}],[{"text":"⏸ Бэкап выключить","callback_data":"bkset:off"}],[{"text":"%s","callback_data":"mon:sw"}],[{"text":"⏱ 1 мин","callback_data":"moniv:60"},{"text":"⏱ 5 мин","callback_data":"moniv:300"},{"text":"⏱ 15 мин","callback_data":"moniv:900"}],[{"text":"%sИсходящие ⛔","callback_data":"mon:out"},{"text":"%sИсходящие ↩️","callback_data":"mon:outup"}],[{"text":"%sСбой Xray","callback_data":"mon:xray"}],[{"text":"%sУзел недоступен","callback_data":"mon:node"},{"text":"%sУзел ↩️","callback_data":"mon:nodeup"}],[{"text":"%sCPU ≥%s%%","callback_data":"mon:cpu"},{"text":"%sRAM ≥%s%%","callback_data":"mon:ram"}],[{"text":"%sNginx упал","callback_data":"mon:nginx"},{"text":"%sAdGuard упал","callback_data":"mon:adg"}],[{"text":"%sДиск ≥%s%%","callback_data":"mon:disk"},{"text":"%sСерты ≤7д","callback_data":"mon:cert"},{"text":"%sБэкап упал","callback_data":"mon:bkfail"}],[{"text":"%sПопытка входа","callback_data":"mon:login"}],[{"text":"⬅️ Обслуживание","callback_data":"nav:maint"}]]' \
    "$sw" "$o" "$ou" "$xr" "$nd" "$nu" "$c" "$CPU_TH" "$r" "$RAM_TH" "$n2" "$a2" "$d2" "$DISK_TH" "$ce" "$bf" "$l"
}

kb_clients() { # кнопки клиентов ТЕКУЩЕЙ страницы (один клиент — один ряд) + пагинация + действия
  # ВАЖНО: ряды кнопок идут верхним уровнем массива rows — вложенный массив в ряду
  # Telegram не рендерит (была кнопка-«…» на весь ряд).
  local total pages start n email sep="" rows=""
  total=$(sqlite3 "$XUI_DB" 'SELECT count(*) FROM clients;' 2>/dev/null); total=${total:-0}
  if (( total == 0 )); then
    printf '[[{"text":"➕ Создать","callback_data":"new:start"}],[{"text":"⬅️ Меню","callback_data":"nav:main"}]]'
    return 0
  fi
  pages=$(( (total + CL_PER - 1) / CL_PER ))
  (( CL_PAGE > pages )) && CL_PAGE=$pages; (( CL_PAGE < 1 )) && CL_PAGE=1
  start=$(( (CL_PAGE - 1) * CL_PER ))
  n=$start
  while IFS='|' read -r email st; do
    n=$((n+1))
    rows+="${sep}[$(jq -n --arg e "$email" --arg st "$st" --arg n "$n" '{text:($st+" "+$e),callback_data:("copen:"+$n)}')]"; sep=","
  done < <(sqlite3 -separator '|' "$XUI_DB" "SELECT COALESCE(c.email,'клиент'),CASE c.enable WHEN 1 THEN '✅' ELSE '⛔' END FROM clients c ORDER BY c.id LIMIT ${CL_PER} OFFSET ${start};" 2>/dev/null)
  local pg=""
  if (( pages > 1 )); then
    pg="[{\"text\":\"◀️\",\"callback_data\":\"clpage:$((CL_PAGE-1))\"},{\"text\":\"$CL_PAGE / $pages\",\"callback_data\":\"clpage:$CL_PAGE\"},{\"text\":\"▶️\",\"callback_data\":\"clpage:$((CL_PAGE+1))\"}],"
  fi
  # пагинация — ВНИЗУ списка (после клиентов), действия — в самом низу
  printf '[%s%s%s[{"text":"➕ Создать","callback_data":"new:start"},{"text":"📋 Все ссылки","callback_data":"subsall"}],[{"text":"⬅️ Меню","callback_data":"nav:main"}]]' "$rows" "${rows:+,}" "$pg"
}

screen_text() { # $1=menu → текст экрана (HTML)
  case "$1" in
    server)  render_card ;;
    clients) render_clients ;;
    traffic) render_traffic ;;
    maint)   render_maint ;;
    bksched) render_bksched ;;
    client)  client_card_render ;;
    *)       render_main ;;
  esac
}
screen_kb() { # $1=menu → inline_keyboard JSON
  case "$1" in
    server)  printf '%s' "$kb_server" ;;
    clients) kb_clients ;;
    traffic) printf '%s' "$kb_traffic" ;;
    maint)   kb_maint_fn ;;
    bksched) printf '%s' "$(kb_sched)" ;;
    client)  kb_client_card ;;
    *)       printf '%s' "$kb_main" ;;
  esac
}

# ── окно: показать/обновить экран ───────────────────────────────────────────
start_autoloop() { # цикл автообновления, если ещё не живёт
  if ! kill -0 "$CARD_PID" 2>/dev/null; then
    window_loop "$ADMIN_CHAT_ID" "$WINDOW_MID" &
    CARD_PID=$!
  fi
}
show_screen() { # $1=chat $2=menu
  local chat=$1 menu=$2 text kb
  CUR_MENU=$menu
  text=$(screen_text "$menu"); kb=$(screen_kb "$menu")
  if [[ -n "$WINDOW_MID" ]] && tg_edit "$chat" "$WINDOW_MID" "$text" "$kb"; then
    : # окно обновилось на месте
  else
    WINDOW_MID=$(tg_send_kb "$chat" "$text" "$kb")
  fi
  if [[ "$menu" == "server" ]]; then
    printf '%s server' "$WINDOW_MID" > "$CARD_FLAG"; start_autoloop
  else
    rm -f "$CARD_FLAG"
  fi
}

window_loop() { # $1=chat $2=mid — фоном, пока окно=server и жив CARD_FLAG
  local chat=$1 mid=$2 i m
  for (( i=0; i<60; i++ )); do
    sleep 10
    [[ -f "$CARD_FLAG" ]] || return 0
    read -r m menu < "$CARD_FLAG"
    [[ "$m" != "$mid" ]] && return 0
    [[ "${menu:-}" == "server" ]] || continue
    tg_edit "$chat" "$mid" "$(render_card)" "$kb_server" || return 0
  done
  rm -f "$CARD_FLAG"
}

# ── действия ────────────────────────────────────────────────────────────────
cmd_inbounds() {
  sqlite3 -separator ' | ' "$XUI_DB" \
    "SELECT id,COALESCE(remark,''),listen,CASE enable WHEN 1 THEN 'on' ELSE 'OFF' END
     FROM inbounds ORDER BY enable DESC, id;" 2>/dev/null
}
cmd_subs() {
  local dom rows out="" email sid en
  dom=$(panel_domain)
  rows=$(sqlite3 -separator '|' "$XUI_DB" \
    "SELECT COALESCE(email,''),COALESCE(sub_id,''),CASE enable WHEN 1 THEN 'on' ELSE 'OFF' END
     FROM clients ORDER BY id;" 2>/dev/null)
  [[ -z "$rows" ]] && { printf 'Клиентов в панели нет.'; return 0; }
  while IFS='|' read -r email sid en; do
    [[ -z "$sid" ]] && continue
    out="${out}$en $(hesc "$email")"$'\n'"https://${dom}/podpiska/${sid}"$'\n\n'
  done <<<"$rows"
  [[ -z "$out" ]] && out="У клиентов нет sub_id."
  printf '%s' "$out"
}
sub_url_for() { # $1=email_or_n → url
  local dom rows email sid n=0
  dom=$(panel_domain)
  rows=$(sqlite3 -separator '|' "$XUI_DB" \
    "SELECT COALESCE(email,''),COALESCE(sub_id,'') FROM clients ORDER BY id;" 2>/dev/null)
  while IFS='|' read -r email sid; do
    n=$((n+1))
    if [[ "$1" == "$email" || "$1" == "$n" ]]; then
      [[ -z "$sid" ]] && return 1
      printf 'https://%s/podpiska/%s' "$dom" "$sid"; return 0
    fi
  done <<<"$rows"
  return 1
}
send_client_pack() { # $1=chat $2=n — ссылка + QR клиента (обе с кнопкой 🗑)
  local url png="/tmp/tg-stack-qr.png" email
  email=$(sqlite3 "$XUI_DB" "SELECT COALESCE(email,'клиент') FROM clients ORDER BY id LIMIT 1 OFFSET $(( $2 - 1 ));" 2>/dev/null)
  url=$(sub_url_for "$2") || { tg_send "$1" "У клиента ${email} нет sub_id."; return 0; }
  qrencode -o "$png" -s 10 -m 2 "$url" 2>/dev/null
  tgc -s --max-time 40 -F "chat_id=$1" -F "photo=@${png}" -F "reply_markup={\"inline_keyboard\":$KB_HIDE}" "$API/sendPhoto" >/dev/null
  rm -f "$png"
  tg_send_kb "$1" "🔗 ${email}"$'\n'"$url" "$KB_HIDE" >/dev/null
}
cmd_awg_restart() {
  local ifaces if_ out=""
  mapfile -t ifaces < <(awg show 2>/dev/null | grep '^interface:' | awk '{print $2}')
  if (( ${#ifaces[@]} == 0 )); then printf 'AWG интерфейсов нет.'; return 0; fi
  for if_ in "${ifaces[@]}"; do
    awg-quick down "$if_" >/dev/null 2>&1
    if awg-quick up "$if_" >/dev/null 2>&1; then out="${out}$if_: перезапущен ✓"$'\n'
    else out="${out}$if_: ОШИБКА подъёма (awg-quick up)"$'\n'; fi
  done
  printf '%s' "$out"
}
# ── мастер создания клиента (API панели, панель сама генерит креды) ─────────
wiz_reset() { NEW_STEP=""; NEW_IN=""; NEW_GB=-1; NEW_DAYS=0; NEW_EMAIL=""; NEW_SUBID=""; WIZ_MID=""; wiz_save; }
wiz_save() { # сохранить сессию мастера — переживает рестарт бота
  [[ -d /run ]] || return 0
  printf 'WIZ_MID=%s\nNEW_STEP=%s\nNEW_IN=%s\nNEW_GB=%s\nNEW_DAYS=%s\nNEW_EMAIL=%s\nNEW_SUBID=%s\n' \
    "$WIZ_MID" "$NEW_STEP" "$NEW_IN" "$NEW_GB" "$NEW_DAYS" "$NEW_EMAIL" "$NEW_SUBID" \
    > "$WIZ_STATE" 2>/dev/null || true
}
wiz_load() { # восстановить сессию мастера после рестарта
  [[ -s "$WIZ_STATE" ]] || return 0
  local k v
  while IFS='=' read -r k v; do
    case "$k" in
      WIZ_MID) WIZ_MID="$v" ;; NEW_STEP) NEW_STEP="$v" ;; NEW_IN) NEW_IN="$v" ;;
      NEW_GB) NEW_GB="$v" ;; NEW_DAYS) NEW_DAYS="$v" ;;
      NEW_EMAIL) NEW_EMAIL="$v" ;; NEW_SUBID) NEW_SUBID="$v" ;;
    esac
  done < "$WIZ_STATE"
}
wiz_render() {
  local ib iname
  case "$NEW_STEP" in
    wait_in)
      printf '➕ <b>Новый клиент</b> — шаг 1/4\nВыбери инбаунды (можно несколько — повторное нажатие снимает):' ;;
    gb)
      ib=$(sqlite3 "$XUI_DB" "SELECT group_concat(COALESCE(remark,'?'), ', ') FROM inbounds WHERE id IN ($NEW_IN);" 2>/dev/null)
      printf '➕ <b>Новый клиент</b> — шаг 2/4\nИнбаунд: <b>%s</b>\nЛимит трафика:' "$(hesc "$ib")" ;;
    days)
      printf '➕ <b>Новый клиент</b> — шаг 3/4\nТрафик: %s\nСрок действия:' "$([[ $NEW_GB -ge 0 ]] && printf '%s ГБ' "$NEW_GB" || printf '∞ безлимит')" ;;
    email)
      printf '➕ <b>Новый клиент</b> — шаг 4/4\nТрафик: %s · Срок: %s\nИмя клиента (email):' \
        "$([[ $NEW_GB -ge 0 ]] && printf '%s ГБ' "$NEW_GB" || printf '∞')" \
        "$([[ $NEW_DAYS -gt 0 ]] && printf '%s дн' "$NEW_DAYS" || printf '∞')" ;;
    confirm)
      ib=$(sqlite3 "$XUI_DB" "SELECT group_concat(COALESCE(remark,'?'), ', ') FROM inbounds WHERE id IN ($NEW_IN);" 2>/dev/null)
      printf '✅ <b>Подтверди создание</b>\nИмя: <code>%s</code>\nИнбаунд: <b>%s</b>\nТрафик: %s\nСрок: %s' \
        "$(hesc "$NEW_EMAIL")" "$(hesc "$ib")" \
        "$([[ $NEW_GB -ge 0 ]] && printf '%s ГБ' "$NEW_GB" || printf '∞ безлимит')" \
        "$([[ $NEW_DAYS -gt 0 ]] && printf '%s дней' "$NEW_DAYS" || printf '∞ бессрочно')" ;;
    *) printf 'Мастер создания клиента.' ;;
  esac
}
wiz_kb() {
  local btn rows id rem port mark
  case "$NEW_STEP" in
    wait_in)
      rows=""
      while IFS='|' read -r id rem port; do
        [[ ",$NEW_IN," == *",$id,"* ]] && mark="✅ " || mark=""
        rows+="[$(jq -n --arg t "$mark$rem" --arg id "$id" '{text:$t,callback_data:("new:in:"+$id)}')],"
      done < <(sqlite3 -separator '|' "$XUI_DB" \
        "SELECT id,COALESCE(remark,'?'),port FROM inbounds WHERE enable=1 ORDER BY id;" 2>/dev/null)
      if [[ -z "$rows" ]]; then
        printf '[[{"text":"Нет активных инбаундов","callback_data":"noop"}],[{"text":"❌ Отменить","callback_data":"new:abort"}]]'
      elif [[ -n "$NEW_IN" ]]; then
        printf '[%s[{"text":"Далее ➡️","callback_data":"new:indone"},{"text":"❌ Отменить","callback_data":"new:abort"}]]' "$rows"
      else
        printf '[%s[{"text":"❌ Отменить","callback_data":"new:abort"}]]' "$rows"
      fi ;;
    gb)      printf '[[{"text":"∞ безлимит","callback_data":"new:gb:0"},{"text":"10 ГБ","callback_data":"new:gb:10"},{"text":"50 ГБ","callback_data":"new:gb:50"}],[{"text":"100 ГБ","callback_data":"new:gb:100"},{"text":"500 ГБ","callback_data":"new:gb:500"},{"text":"✏️ Свой ГБ","callback_data":"new:gbtxt"}],[{"text":"⬅️ Отменить","callback_data":"new:abort"}]]' ;;
    gb_txt)  printf '[[{"text":"⬅️ Отменить","callback_data":"new:abort"}]]' ;;
    days)    printf '[[{"text":"∞ бессрочно","callback_data":"new:days:0"},{"text":"7 дней","callback_data":"new:days:7"},{"text":"30 дней","callback_data":"new:days:30"}],[{"text":"90 дней","callback_data":"new:days:90"},{"text":"✏️ Свой срок","callback_data":"new:daystxt"}],[{"text":"⬅️ Назад","callback_data":"new:backgb"}]]' ;;
    days_txt) printf '[[{"text":"⬅️ Отменить","callback_data":"new:abort"}]]' ;;
    email)   printf '[[{"text":"🎲 Автоимя","callback_data":"new:emauto"},{"text":"✏️ Ввести имя","callback_data":"new:emtxt"}],[{"text":"⬅️ Назад","callback_data":"new:backdays"}]]' ;;
    email_txt) printf '[[{"text":"⬅️ Отменить","callback_data":"new:abort"}]]' ;;
    confirm) printf '[[{"text":"✅ Создать","callback_data":"new:go"}],[{"text":"❌ Отменить","callback_data":"new:abort"}]]' ;;
    done)    printf '[[{"text":"➕ Ещё клиент","callback_data":"new:start"}],[{"text":"Закрыть","callback_data":"new:close"}]]' ;;
    *)       printf '[[{"text":"⬅️ Меню","callback_data":"nav:main"}]]' ;;
  esac
}
show_wizard() { # $1=chat — создать/обновить карточку мастера
  local chat=$1 text kb json resp
  wiz_save
  text=$(wiz_render); kb=$(wiz_kb)
  json=$(jq -n --arg c "$chat" --arg t "$text" --argjson kb "$kb" \
    '{chat_id:$c,text:$t,parse_mode:"HTML",reply_markup:{inline_keyboard:$kb}}')
  if [[ -n "$WIZ_MID" ]]; then
    json=$(jq -n --arg c "$chat" --arg m "$WIZ_MID" --arg t "$text" --argjson kb "$kb" \
      '{chat_id:$c,message_id:($m|tonumber),text:$t,parse_mode:"HTML",reply_markup:{inline_keyboard:$kb}}')
    resp=$(tgc -s --max-time 40 -X POST "$API/editMessageText" -H 'Content-Type: application/json' -d "$json")
    if jq -re '.ok == true' <<<"$resp" >/dev/null 2>&1 || grep -q "not modified" <<<"$resp"; then return 0; fi
    bot_log "WIZ: edit msg $WIZ_MID не удался: $(head -c 200 <<<"$resp")"
  fi
  resp=$(tgc -s --max-time 40 -X POST "$API/sendMessage" -H 'Content-Type: application/json' -d "$json")
  WIZ_MID=$(jq -r '.result.message_id // empty' <<<"$resp" 2>/dev/null)
  [[ -z "$WIZ_MID" ]] && bot_log "WIZ: sendMessage не удался: $(head -c 200 <<<"$resp")"
  wiz_save
}
wiz_done() { # $1=chat $2=text — завершить мастер
  NEW_STEP="done"
  local text kb json
  wiz_save
  text="$2"; kb=$(wiz_kb)
  json=$(jq -n --arg c "$1" --arg t "$text" --argjson kb "$kb" \
    '{chat_id:$c,text:$t,parse_mode:"HTML",reply_markup:{inline_keyboard:$kb}}')
  if [[ -n "$WIZ_MID" ]]; then
    local j2; j2=$(jq -n --arg c "$1" --arg m "$WIZ_MID" --arg t "$text" --argjson kb "$kb" \
      '{chat_id:$c,message_id:($m|tonumber),text:$t,parse_mode:"HTML",reply_markup:{inline_keyboard:$kb}}')
    tgc -s --max-time 40 -X POST "$API/editMessageText" -H 'Content-Type: application/json' -d "$j2" >/dev/null
  else
    tgc -s --max-time 40 -X POST "$API/sendMessage" -H 'Content-Type: application/json' -d "$json" >/dev/null
  fi
}
api_create_client() { # → "OK" или текст ошибки
  [[ -z "$NEW_IN" || -z "$NEW_EMAIL" ]] && { printf 'сессия мастера потеряна'; return 0; }
  local ms=0 gb=0
  (( NEW_DAYS > 0 )) && ms=$(( ($(date +%s) + NEW_DAYS * 86400) * 1000 ))
  (( NEW_GB > 0 )) && gb=$(( NEW_GB * 1024 * 1024 * 1024 ))
  local payload resp msg
  payload=$(jq -nc --arg e "$NEW_EMAIL" --arg s "$NEW_SUBID" --argjson gb "$gb" --argjson ms "$ms" --argjson in "[$NEW_IN]" \
    '{client:{email:$e,enable:true,limitIp:0,totalGB:$gb,expiryTime:$ms,subId:$s},inboundIds:$in}')
  resp=$(api_call POST /panel/api/clients/add "$payload")
  if jq -re '.success == true' <<<"${resp:-}" >/dev/null 2>&1; then
    printf 'OK'
  else
    msg=$(jq -r '.msg // "ошибка API"' <<<"${resp:-}" 2>/dev/null)
    printf '%s' "$msg"
  fi
}
new_client_send_links() { # $1=chat $2=email $3=subId — ссылка+QR свежесозданного клиента (обе с кнопкой 🗑)
  local dom url png="/tmp/tg-stack-qr.png"
  dom=$(panel_domain)
  url="https://${dom}/podpiska/${3}"
  qrencode -o "$png" -s 10 -m 2 "$url" 2>/dev/null
  tgc -s --max-time 40 -F "chat_id=$1" -F "photo=@${png}" -F "reply_markup={\"inline_keyboard\":$KB_HIDE}" "$API/sendPhoto" >/dev/null
  rm -f "$png"
  tg_send_kb "$1" "🔗 ${2}"$'\n'"$url" "$KB_HIDE" >/dev/null
}

# ── карточка клиента: подписка / QR / инбаунды / лимиты / удаление ──────────
em_ok() { [[ "$1" =~ ^[A-Za-z0-9_.-]{1,40}$ ]]; }
client_exists() { sqlite3 "$XUI_DB" "SELECT 1 FROM clients WHERE email='$1';" 2>/dev/null | grep -q 1; }
client_in_csv() { # $1=email → csv inbound_id клиента
  sqlite3 "$XUI_DB" "SELECT COALESCE(group_concat(ci.inbound_id),'') FROM client_inbounds ci JOIN clients c ON c.id=ci.client_id WHERE c.email='$1';" 2>/dev/null
}
csv_diff() { # $1=A $2=B → элементы A, которых нет в B (csv)
  local out="" x
  [[ -z "$1" ]] && return 0
  while IFS= read -r x; do
    [[ -z "$x" ]] && continue
    [[ ",$2," == *",$x,"* ]] || out="${out}${out:+,}$x"
  done < <(tr ',' '\n' <<<"$1")
  printf '%s' "$out"
}
api_client_get() { # $1=email → JSON клиента (id строкой, allowedIPs массивом) или ""
  local r
  r=$(api_call GET "/panel/api/clients/get/$1")
  jq -re '.success == true' <<<"${r:-}" >/dev/null 2>&1 || { printf ''; return 0; }
  jq -c '.obj.client | .id=(.id|tostring) | .allowedIPs=(if (.allowedIPs|type)=="string" and .allowedIPs!="" then [.allowedIPs] elif (.allowedIPs|type)=="array" then . else [] end)' <<<"$r" 2>/dev/null
}
api_client_update() { # $1=email $2=JSON-изменения (camelCase) → "OK" | текст ошибки
  local c payload resp ch="$2"
  c=$(api_client_get "$1")
  [[ -z "$c" ]] && { printf 'клиент не найден через API'; return 0; }
  payload=$(jq -c '. + $ch' --argjson ch "$ch" <<<"$c" 2>/dev/null)
  [[ -z "$payload" ]] && { printf 'ошибка сборки payload'; return 0; }
  resp=$(api_call POST "/panel/api/clients/update/$1" "$payload")
  if jq -re '.success == true' <<<"${resp:-}" >/dev/null 2>&1; then printf 'OK'
  else jq -r '.msg // "ошибка API"' <<<"${resp:-}" 2>/dev/null | head -c 200; fi
}
api_client_ids() { # $1=email $2=attach|detach $3=csv ids → "OK" | текст ошибки
  local arr payload resp
  arr=$(jq -nc --arg c "$3" '[$c | split(",") | map(select(length>0) | tonumber)]' 2>/dev/null)
  [[ -z "$arr" ]] && { printf 'ошибка списка инбаудов'; return 0; }
  payload=$(jq -nc --argjson i "$arr" '{inboundIds:$i}')
  resp=$(api_call POST "/panel/api/clients/$1/$2" "$payload")
  if jq -re '.success == true' <<<"${resp:-}" >/dev/null 2>&1; then printf 'OK'
  else jq -r '.msg // "ошибка API"' <<<"${resp:-}" 2>/dev/null | head -c 200; fi
}
api_client_del() { # $1=email → "OK" | текст ошибки
  local resp
  resp=$(api_call POST "/panel/api/clients/del/$1")
  if jq -re '.success == true' <<<"${resp:-}" >/dev/null 2>&1; then printf 'OK'
  else jq -r '.msg // "ошибка API"' <<<"${resp:-}" 2>/dev/null | head -c 200; fi
}
send_qr_msg() { # $1=chat $2=url — QR-фото с кнопкой 🗑
  local png="/tmp/tg-stack-qr.png"
  qrencode -o "$png" -s 10 -m 2 "$2" 2>/dev/null
  tgc -s --max-time 40 -F "chat_id=$1" -F "photo=@${png}" -F "reply_markup={\"inline_keyboard\":$KB_HIDE}" "$API/sendPhoto" >/dev/null
  rm -f "$png"
}
client_card_render() { # по E_EMAIL
  local row email sid en lip tgb exp inb used st lim till
  row=$(sqlite3 -separator '|' "$XUI_DB" \
    "SELECT COALESCE(email,''),COALESCE(sub_id,''),enable,COALESCE(limit_ip,0),COALESCE(total_gb,0),COALESCE(expiry_time,0)
     FROM clients WHERE email='$E_EMAIL';" 2>/dev/null)
  [[ -z "$row" ]] && { printf '👤 Клиент не найден (удалён?).'; return 0; }
  IFS='|' read -r email sid en lip tgb exp <<<"$row"
  inb=$(sqlite3 "$XUI_DB" "SELECT COALESCE(group_concat(COALESCE(i.remark,'?'),', '),'') FROM client_inbounds ci JOIN inbounds i ON i.id=ci.inbound_id JOIN clients c ON c.id=ci.client_id WHERE c.email='$E_EMAIL';" 2>/dev/null)
  used=$(sqlite3 "$XUI_DB" "SELECT COALESCE(SUM(up+down),0) FROM client_traffics WHERE email='$E_EMAIL';" 2>/dev/null); used=${used:-0}
  st="🔴 OFF"; [[ "$en" == "1" ]] && st="🟢 on"
  lim="∞ безлимит"; (( tgb > 0 )) && lim="$(bot_fmt_bytes "$tgb")"
  till="∞ бессрочно"
  if (( exp > 0 )); then
    till="до $(date -d "@$(( exp / 1000 ))" '+%d.%m.%Y' 2>/dev/null)"
    (( exp < $(date +%s) * 1000 )) && till+=" (истёк)"
  fi
  printf '👤 <b>%s</b> %s\n📡 Инбаунды: %s\n📊 Трафик: %s из %s\n⏳ Срок: %s\n🔒 IP-лимит: %s' \
    "$(hesc "$email")" "$st" "${inb:-нет}" "$(bot_fmt_bytes "$used")" "$lim" "$till" \
    "$( [[ $lip -gt 0 ]] && printf '%s IP' "$lip" || printf 'нет' )"
}
kb_client_card() {
  local e="$E_EMAIL" en tog
  en=$(sqlite3 "$XUI_DB" "SELECT COALESCE(enable,0) FROM clients WHERE email='$e';" 2>/dev/null); en=${en:-0}
  if [[ "$en" == "1" ]]; then tog='⛔ Выключить'; else tog='✅ Включить'; fi
  printf '[[{"text":"🔗 Подписка","callback_data":"csub:%s"},{"text":"📱 QR","callback_data":"cqr:%s"}],[{"text":"📡 Инбаунды","callback_data":"cin:%s"},{"text":"📊 Лимит ГБ","callback_data":"cgb:%s"}],[{"text":"⏳ Срок","callback_data":"cdays:%s"},{"text":"🗑 Удалить","callback_data":"askdel:%s"}],[{"text":"%s","callback_data":"ctgl:%s"}],[{"text":"⬅️ Клиенты","callback_data":"nav:clients"}]]' \
    "$e" "$e" "$e" "$e" "$e" "$e" "$tog" "$e"
}
ecard_render() {
  case "$E_STEP" in
    in)       printf '📡 <b>Инбаунды клиента %s</b>\nОтметь нужные (✅ = будет привязан), затем «Сохранить».' "$(hesc "$E_EMAIL")" ;;
    gb)       printf '📊 <b>Лимит трафика %s</b>\nВыбери новый лимит:' "$(hesc "$E_EMAIL")" ;;
    days)     printf '⏳ <b>Срок действия %s</b>\nВыбери новый срок (отсчёт с сегодня):' "$(hesc "$E_EMAIL")" ;;
    gb_txt)   printf '📊 Лимит %s: пришли число ГБ (например 200).' "$(hesc "$E_EMAIL")" ;;
    days_txt) printf '⏳ Срок %s: пришли число дней (например 30).' "$(hesc "$E_EMAIL")" ;;
    *)        client_card_render ;;
  esac
}
ecard_kb() {
  local rows id rem port mark
  case "$E_STEP" in
    in)
      rows=""
      while IFS='|' read -r id rem port; do
        [[ ",$E_IN," == *",$id,"* ]] && mark="✅ " || mark="➕ "
        rows+="[$(jq -n --arg t "$mark$rem" --arg e "$E_EMAIL" --arg id "$id" '{text:$t,callback_data:("cinb:"+$e+":"+$id)}')],"
      done < <(sqlite3 -separator '|' "$XUI_DB" \
        "SELECT id,COALESCE(remark,'?'),port FROM inbounds WHERE enable=1 ORDER BY id;" 2>/dev/null)
      if [[ -z "$rows" ]]; then
        printf '[[{"text":"Нет активных инбаудов","callback_data":"noop"}],[{"text":"⬅️ Отмена","callback_data":"cback"}]]'
      else
        printf '[%s[{"text":"💾 Сохранить","callback_data":"cinok:%s"},{"text":"⬅️ Отмена","callback_data":"cback"}]]' "$rows" "$E_EMAIL"
      fi ;;
    gb)    printf '[[{"text":"∞ безлимит","callback_data":"cgbset:%s:0"},{"text":"10 ГБ","callback_data":"cgbset:%s:10"},{"text":"50 ГБ","callback_data":"cgbset:%s:50"}],[{"text":"100 ГБ","callback_data":"cgbset:%s:100"},{"text":"500 ГБ","callback_data":"cgbset:%s:500"},{"text":"✏️ Свой ГБ","callback_data":"cgbtxt:%s"}],[{"text":"⬅️ Отмена","callback_data":"cback"}]]' "$E_EMAIL" "$E_EMAIL" "$E_EMAIL" "$E_EMAIL" "$E_EMAIL" "$E_EMAIL" ;;
    days)  printf '[[{"text":"∞ бессрочно","callback_data":"cdset:%s:0"},{"text":"7 дней","callback_data":"cdset:%s:7"},{"text":"30 дней","callback_data":"cdset:%s:30"}],[{"text":"90 дней","callback_data":"cdset:%s:90"},{"text":"✏️ Свой срок","callback_data":"cdtxt:%s"}],[{"text":"⬅️ Отмена","callback_data":"cback"}]]' "$E_EMAIL" "$E_EMAIL" "$E_EMAIL" "$E_EMAIL" "$E_EMAIL" ;;
    gb_txt|days_txt) printf '[[{"text":"⬅️ Отмена","callback_data":"cback"}]]' ;;
    *)     kb_client_card ;;
  esac
}
show_ecard() { # $1=chat — экран правки клиента (отдельное сообщение E_MID)
  local chat=$1 text kb json resp
  text=$(ecard_render); kb=$(ecard_kb)
  if [[ -n "$E_MID" ]]; then
    json=$(jq -n --arg c "$chat" --arg m "$E_MID" --arg t "$text" --argjson kb "$kb" \
      '{chat_id:$c,message_id:($m|tonumber),text:$t,parse_mode:"HTML",reply_markup:{inline_keyboard:$kb}}')
    resp=$(tgc -s --max-time 40 -X POST "$API/editMessageText" -H 'Content-Type: application/json' -d "$json")
    if jq -re '.ok == true' <<<"$resp" >/dev/null 2>&1 || grep -q "not modified" <<<"$resp"; then return 0; fi
    E_MID=""
  fi
  json=$(jq -n --arg c "$chat" --arg t "$text" --argjson kb "$kb" \
    '{chat_id:$c,text:$t,parse_mode:"HTML",reply_markup:{inline_keyboard:$kb}}')
  resp=$(tgc -s --max-time 40 -X POST "$API/sendMessage" -H 'Content-Type: application/json' -d "$json")
  E_MID=$(jq -r '.result.message_id // empty' <<<"$resp" 2>/dev/null)
}
ecard_close() { # $1=chat — убрать экран правки
  [[ -n "$E_MID" ]] && tg_del "$1" "$E_MID"
  E_MID=""; E_STEP=""
}
ecard_client_view() { # $1=chat — вернуться к карточке клиента в главном окне
  ecard_close "$1"; show_screen "$1" "client"
}

do_confirmed() { # $1=chat $2=action (fix|awg|restart-xui|restart-nginx|restart-adg|restart-xray)
  case "$2" in
    fix)           tg_send "$1" "⚡ Автопочинка запущена (до 5 мин)…"; tg_send_kb "$1" "$(run_stack stack_check_fix | tail -60)" "$KB_HIDE" >/dev/null ;;
    awg)           tg_send "$1" "🔁 Перезапуск AWG…"; tg_send_kb "$1" "$(cmd_awg_restart)" "$KB_HIDE" >/dev/null ;;
    restart-xui)   systemctl restart x-ui && sleep 2 && tg_send "$1" "x-ui: $(systemctl is-active x-ui)" ;;
    restart-nginx) systemctl restart nginx && sleep 2 && tg_send "$1" "nginx: $(systemctl is-active nginx)" ;;
    restart-adg)   systemctl restart AdGuardHome && sleep 2 && tg_send "$1" "AdGuardHome: $(systemctl is-active AdGuardHome 2>/dev/null)" ;;
    restart-xray)
      local res; res=$(api_call POST /panel/api/server/restartXrayService)
      if jq -re '.success == true' <<<"$res" >/dev/null 2>&1; then tg_send "$1" "xray: перезапущен ✓"
      else tg_send "$1" "xray: ошибка — $(jq -r '.msg // "нет ответа панели"' <<<"$res")"; fi ;;
  esac
}

# ── журнал ошибок сервисов (/err и кнопки 📜 в обслуживании) ────────────────
err_unit() { # $1=алиас (xui|nginx|adg|f2b|bot) или имя юнита → имя юнита
  local pair
  for pair in xui:x-ui nginx:nginx adg:AdGuardHome f2b:fail2ban bot:tg-stack-bot; do
    [[ "${pair%%:*}" == "$1" ]] && { printf '%s' "${pair#*:}"; return 0; }
  done
  [[ "$1" =~ ^[A-Za-z0-9_.@-]+$ ]] && { printf '%s' "$1"; return 0; }
  return 1
}
err_tail() { # $1=юнит → последние ошибки журнала (HTML); нет ошибок — просто хвост
  local u=$1 out
  out=$(journalctl -u "$u" -n 200 --no-pager 2>/dev/null | grep -iaE "error|fail|fatal|crit|panic" | tail -10)
  [[ -z "$out" ]] && out=$(journalctl -u "$u" -n 10 --no-pager 2>/dev/null)
  [[ -z "$out" ]] && { printf '📜 <b>%s</b>: журнал пуст или юнит не найден.' "$(hesc "$u")"; return 0; }
  printf '📜 <b>%s</b> — последние ошибки:\n<pre>%s</pre>' "$(hesc "$u")" "$(hesc "$(printf '%s' "$out" | head -c 2800)")"
}

bk_set_schedule() { # $1=пресет → текст результата
  local cal name
  case "$1" in
    hourly) cal='*-*-* *:00:00';        name='каждый час' ;;
    6h)     cal='*-*-* 00,06,12,18:00:00'; name='каждые 6 часов' ;;
    12h)    cal='*-*-* 00,12:00:00';    name='каждые 12 часов' ;;
    daily)  cal='*-*-* 04:00:00';       name='раз в день в 04:00' ;;
    off)
      systemctl disable --now xui-db-backup.timer >/dev/null 2>&1
      printf '⏹ Расписание бэкапа выключено (ручной — кнопкой 💾 Бэкап БД).'; return 0 ;;
    *) printf 'Неизвестный пресет.'; return 0 ;;
  esac
  cat > /etc/systemd/system/xui-db-backup.timer <<EOF
[Unit]
Description=x-ui DB backup schedule
[Timer]
OnCalendar=$cal
Persistent=true
[Install]
WantedBy=timers.target
EOF
  # без сервиса и скрипта таймер падает «unit ... not loaded» — создаём их
  xui_db_backup_install 2>/dev/null || true
  systemctl daemon-reload
  systemctl reset-failed xui-db-backup.service xui-db-backup.timer 2>/dev/null || true
  systemctl enable --now xui-db-backup.timer >/dev/null 2>&1
  printf '✅ Бэкап: %s (OnCalendar=%s). Документ будет приходить в этот чат.' "$name" "$cal"
}

# ── мониторинг (Расписание → алерты по событиям панели) ────────────────────
MON_FILE="/root/.tg-stack-bot-mon.env"
MON_ON=1; MON_IV=300
EV_OUT=1; OUT_FAILS=3; EV_OUTUP=0      # Исходящие ⛔ / ↩️ (как в панели)
EV_XRAY=1                              # Сбой Xray
EV_NODE=1; NODE_FAILS=1; EV_NODEUP=0   # Узел ⛔ / ↩️
EV_CPU=0; CPU_TH=90; EV_RAM=0; RAM_TH=90  # Система (в панели по умолчанию выкл)
EV_LOGIN=1                             # Попытка входа
EV_NGINX=1; EV_ADG=1; EV_DISK=0; DISK_TH=85; EV_CERT=1; EV_BKFAIL=1; EV_DNS=1  # nginx/adguard/диск/серты/бэкап/ошибки Xray DNS
OUT_CNT=0; OUT_BAD=0; XRAY_BAD=0; XRAY_LAST=0
NODE_CNT=0; NODE_BAD=0; NODE_LAST=0
CPU_LAST=0; RAM_LAST=0
NGX_BAD=0; NGX_LAST=0; ADG_BAD=0; ADG_LAST=0; DISK_LAST=0; CERT_LAST=0; CERT_CHK=-3600; BKF_LAST=0; XDNS_LAST=0
LOG_POS=0; LAST_MON=-1

mon_load() {
  [[ -r "$MON_FILE" ]] || return 0
  local k v
  while IFS='=' read -r k v; do
    [[ "$k" =~ ^[A-Z_]+$ ]] || continue
    case "$k" in
      MON_ON) MON_ON=$v ;; MON_IV) MON_IV=$v ;;
      EV_OUT) EV_OUT=$v ;; OUT_FAILS) OUT_FAILS=$v ;; EV_OUTUP) EV_OUTUP=$v ;;
      EV_XRAY) EV_XRAY=$v ;;
      EV_NODE) EV_NODE=$v ;; NODE_FAILS) NODE_FAILS=$v ;; EV_NODEUP) EV_NODEUP=$v ;;
      EV_CPU) EV_CPU=$v ;; CPU_TH) CPU_TH=$v ;; EV_RAM) EV_RAM=$v ;; RAM_TH) RAM_TH=$v ;;
      EV_LOGIN) EV_LOGIN=$v ;;
      EV_NGINX) EV_NGINX=$v ;; EV_ADG) EV_ADG=$v ;; EV_DISK) EV_DISK=$v ;; DISK_TH) DISK_TH=$v ;;
      EV_CERT) EV_CERT=$v ;; EV_BKFAIL) EV_BKFAIL=$v ;; EV_DNS) EV_DNS=$v ;; XDNS_LAST) XDNS_LAST=$v ;;
      OUT_CNT) OUT_CNT=$v ;; OUT_BAD) OUT_BAD=$v ;; XRAY_BAD) XRAY_BAD=$v ;; XRAY_LAST) XRAY_LAST=$v ;;
      NODE_CNT) NODE_CNT=$v ;; NODE_BAD) NODE_BAD=$v ;; NODE_LAST) NODE_LAST=$v ;;
      CPU_LAST) CPU_LAST=$v ;; RAM_LAST) RAM_LAST=$v ;;
      LOG_POS) LOG_POS=$v ;;
    esac
  done < "$MON_FILE"
}

mon_save() {
  local tmp="$MON_FILE.tmp" um
  um=$(umask); umask 077
  cat > "$tmp" <<EOF
MON_ON=$MON_ON
MON_IV=$MON_IV
EV_OUT=$EV_OUT
OUT_FAILS=$OUT_FAILS
EV_OUTUP=$EV_OUTUP
EV_XRAY=$EV_XRAY
EV_NODE=$EV_NODE
NODE_FAILS=$NODE_FAILS
EV_NODEUP=$EV_NODEUP
EV_CPU=$EV_CPU
CPU_TH=$CPU_TH
EV_RAM=$EV_RAM
RAM_TH=$RAM_TH
EV_LOGIN=$EV_LOGIN
EV_NGINX=$EV_NGINX
EV_ADG=$EV_ADG
EV_DISK=$EV_DISK
DISK_TH=$DISK_TH
EV_CERT=$EV_CERT
EV_BKFAIL=$EV_BKFAIL
EV_DNS=$EV_DNS
XDNS_LAST=$XDNS_LAST
NGX_BAD=$NGX_BAD
NGX_LAST=$NGX_LAST
ADG_BAD=$ADG_BAD
ADG_LAST=$ADG_LAST
DISK_LAST=$DISK_LAST
CERT_LAST=$CERT_LAST
CERT_CHK=$CERT_CHK
BKF_LAST=$BKF_LAST
OUT_CNT=$OUT_CNT
OUT_BAD=$OUT_BAD
XRAY_BAD=$XRAY_BAD
XRAY_LAST=$XRAY_LAST
NODE_CNT=$NODE_CNT
NODE_BAD=$NODE_BAD
NODE_LAST=$NODE_LAST
CPU_LAST=$CPU_LAST
RAM_LAST=$RAM_LAST
LOG_POS=$LOG_POS
EOF
  mv "$tmp" "$MON_FILE"
  umask "$um"
}

mon_alert() { # $1=text (HTML) — алерт в чат админа (с кнопкой «🗑 Скрыть») + лог результата в журнал
  [[ -n "${ADMIN_CHAT_ID:-}" ]] || return 0
  local json resp
  json=$(jq -n --arg c "$ADMIN_CHAT_ID" --arg t "$1" --argjson kb "$KB_HIDE" \
    '{chat_id:$c,text:$t,parse_mode:"HTML",reply_markup:{inline_keyboard:$kb}}')
  resp=$(tgc -s --max-time 30 -X POST "$API/sendMessage" -H 'Content-Type: application/json' -d "$json")
  bot_log "мониторинг: ok=$(jq -r '.ok // false' <<<"${resp:-}") $(jq -r '.description // ""' <<<"${resp:-}") :: ${1:0:60}"
}

mon_tick() { # периодическая проверка (вызывается из главного цикла)
  (( MON_ON == 1 )) || return 0
  local now=$SECONDS
  (( LAST_MON >= 0 && now - LAST_MON < MON_IV )) && return 0
  LAST_MON=$now
  mon_load   # общий файл состояния: другой экземпляр мог переключить события/порог — подтягиваем до проверок
  local st cpu_pct mem_pct xr code pct bp logf sz endd left bad cf
  bp=$(panel_base)

  # статус панели: CPU / RAM / Xray
  st=$(api_call GET /panel/api/server/status 2>/dev/null)
  if jq -re '.success == true and (.obj != null)' <<<"${st:-}" >/dev/null 2>&1; then
    cpu_pct=$(jq -r '.obj.cpu // 0' <<<"$st")
    mem_pct=$(jq -r '((.obj.mem.current // 0) * 100 / (.obj.mem.total // 1))' <<<"$st" | cut -d. -f1)
    xr=$(jq -r '.obj.xray.state // "?"' <<<"$st")

    if (( EV_XRAY == 1 )) && [[ "$xr" != "running" ]]; then
      if (( now - XRAY_LAST >= 1800 )); then
        mon_alert "☢️ <b>Сбой Xray</b>: состояние <code>$xr</code>"; XRAY_LAST=$now
      fi
      XRAY_BAD=1
    elif [[ "$xr" == "running" ]]; then
      XRAY_BAD=0
    fi

    pct=${cpu_pct%%.*}; [[ -z "$pct" ]] && pct=0
    if (( EV_CPU == 1 && pct >= CPU_TH && now - CPU_LAST >= 900 )); then
      mon_alert "🔥 <b>CPU</b>: ${pct}% (порог ${CPU_TH}%)"; CPU_LAST=$now
    fi
    if (( EV_RAM == 1 && mem_pct >= RAM_TH && now - RAM_LAST >= 900 )); then
      mon_alert "🧠 <b>RAM</b>: ${mem_pct}% (порог ${RAM_TH}%)"; RAM_LAST=$now
    fi
  fi

  # узел: nginx отвечает на 443
  code=$(curl -sk -m 6 -o /dev/null -w '%{http_code}' -H "Host: $(panel_domain)" "https://127.0.0.1${bp}" 2>/dev/null)
  if [[ "$code" =~ ^[1-5][0-9][0-9]$ ]]; then
    NODE_CNT=0
    if (( NODE_BAD == 1 )); then
      NODE_BAD=0
      (( EV_NODEUP == 1 )) && mon_alert "🟢 <b>Узел в сети</b> (443 отвечает)"
    fi
  else
    NODE_CNT=$((NODE_CNT+1))
    if (( EV_NODE == 1 && NODE_CNT >= NODE_FAILS && now - NODE_LAST >= 1800 )); then
      mon_alert "🖥 <b>Узел недоступен</b>: нет ответа на 443 (${NODE_CNT} провер. подряд)"; NODE_LAST=$now
    fi
  fi

  # исходящие: интернет с сервера (через TG-выход, если он задан — это и есть «зарубежный выход»)
  code=$(curl -sk -m 6 ${TG_PROXY_CUR:+--proxy $TG_PROXY_CUR} -o /dev/null -w '%{http_code}' "https://www.google.com/generate_204" 2>/dev/null)
  if [[ "$code" == "204" ]]; then
    OUT_CNT=0
    if (( OUT_BAD == 1 )); then
      OUT_BAD=0
      (( EV_OUTUP == 1 )) && mon_alert "✅ <b>Исходящие снова работают</b>"
    fi
  else
    OUT_CNT=$((OUT_CNT+1))
    if (( EV_OUT == 1 && OUT_CNT >= OUT_FAILS && OUT_BAD == 0 )); then
      mon_alert "⛔ <b>Исходящие недоступны</b>: ${OUT_CNT} неудачных проверок подряд"; OUT_BAD=1
    fi
  fi

  # сервисы: nginx / AdGuardHome
  if (( EV_NGINX == 1 )); then
    st=$(systemctl is-active nginx 2>/dev/null)
    if [[ "$st" == "active" ]]; then
      if (( NGX_BAD == 1 )); then NGX_BAD=0; mon_alert "🟢 <b>nginx снова работает</b>"; fi
    else
      NGX_BAD=1
      if (( now - NGX_LAST >= 1800 )); then
        mon_alert "🌐 <b>nginx не работает</b>: состояние <code>${st:-unknown}</code>"; NGX_LAST=$now
      fi
    fi
  fi
  if (( EV_ADG == 1 )) && systemctl cat AdGuardHome.service >/dev/null 2>&1; then
    st=$(systemctl is-active AdGuardHome 2>/dev/null)
    if [[ "$st" == "active" ]]; then
      if (( ADG_BAD == 1 )); then ADG_BAD=0; mon_alert "🟢 <b>AdGuardHome снова работает</b>"; fi
    else
      ADG_BAD=1
      if (( now - ADG_LAST >= 1800 )); then
        mon_alert "🛡 <b>AdGuardHome не работает</b>: состояние <code>${st:-unknown}</code>"; ADG_LAST=$now
      fi
    fi
  fi

  # диск: занято ≥ DISK_TH% (алерт не чаще раза в 6ч)
  if (( EV_DISK == 1 )); then
    pct=$(df -P / | awk 'NR==2{gsub("%","",$5);print $5+0}')
    if (( pct >= DISK_TH && now - DISK_LAST >= 21600 )); then
      mon_alert "💽 <b>Диск</b>: занято ${pct}% (порог ${DISK_TH}%)"; DISK_LAST=$now
    fi
  fi

  # серты: certificateFile из TLS-инбаундов (проверка раз в час, алерт раз в 12ч)
  if (( EV_CERT == 1 && now - CERT_CHK >= 3600 )); then
    CERT_CHK=$now
    bad=""
    while IFS= read -r cf; do
      [[ -r "$cf" ]] || continue
      endd=$(openssl x509 -in "$cf" -noout -enddate 2>/dev/null | cut -d= -f2)
      [[ -z "$endd" ]] && continue
      left=$(( ( $(date -d "$endd" +%s 2>/dev/null || printf '0') - $(date +%s) ) / 86400 ))
      if (( left <= 7 )); then bad+="• $(basename "$(dirname "$cf")"): осталось ${left} дн"$'\n'; fi
    done < <(sqlite3 "$XUI_DB" "SELECT stream_settings FROM inbounds;" 2>/dev/null \
      | jq -r '.tlsSettings.certificates[]?.certificateFile // empty' 2>/dev/null | sort -u)
    if [[ -n "$bad" ]] && (( now - CERT_LAST >= 43200 )); then
      mon_alert "🔐 <b>Серты истекают (≤7 дн)</b>:
${bad}Перевыпусти через stack-manager › серты."
      CERT_LAST=$now
    fi
  fi

  # бэкап БД упал (алерт не чаще раза в 6ч, пока не починят)
  if (( EV_BKFAIL == 1 )); then
    st=$(systemctl is-failed xui-db-backup.service 2>/dev/null)
    if [[ "$st" == "failed" ]] && (( now - BKF_LAST >= 21600 )); then
      mon_alert "💾 <b>Бэкап БД упал</b> — детали: journalctl -u xui-db-backup"; BKF_LAST=$now
    fi
  fi
  # Xray DNS: ошибки DoH за последние 10 минут (≥3) → алерт, не чаще раза в 30 мин
  if (( EV_DNS == 1 && now - XDNS_LAST >= 1800 )); then
    local xdn=""
    xdn=$(journalctl -u x-ui --since '10 minutes ago' --no-pager 2>/dev/null | grep -c 'app/dns: failed to retrieve response' || true)
    if [[ "$xdn" =~ ^[0-9]+$ ]] && (( xdn >= 3 )); then
      mon_alert "🌐 <b>Xray DNS: ошибки</b> — ${xdn} за 10 мин. Проверь DoH (DNS Xray / журнал x-ui)."
      XDNS_LAST=$now
    fi
  fi
  mon_save
}

mon_login_check() { # входы в панель: источник истины — журнал x-ui (200 панель шлёт и на неверный пароль!),
  # фолбэк для старых панелей без этих строк — access.bot_log (как раньше)
  (( MON_ON == 1 )) || return 0
  local cf="/root/.tg-stack-bot-login.cursor" out line res un ip rsn extra jrc
  if [[ ! -s "$cf" ]]; then
    # инициализация: запоминаем «текущую позицию», старую историю не алертим
    journalctl -q -u x-ui -n 1 --cursor-file="$cf" >/dev/null 2>&1
    return 0
  fi
  out=$(journalctl -q -u x-ui -o cat --cursor-file="$cf" 2>/dev/null); jrc=$?
  if (( jrc == 0 )); then
    out=$(grep -aE 'logged in successfully: username=|failed login: username=' <<<"$out" || true)
    [[ -n "$out" ]] || return 0
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      if [[ "$line" == *"logged in successfully"* ]]; then res="✅ успех"; else res="❌ неудача"; fi
      un=$(sed -nE 's/.*username="([^"]*)".*/\1/p' <<<"$line")
      ip=$(sed -nE 's/.*IP="([^"]*)".*/\1/p' <<<"$line")
      extra=""
      [[ -n "$un" ]] && extra+=" · ${un}"
      [[ -n "$ip" && "$ip" != "127.0.0.1" ]] && extra+=" · IP ${ip}"
      if [[ "$res" == "❌ неудача" ]]; then
        rsn=$(sed -nE 's/.*reason="([^"]*)".*/\1/p' <<<"$line")
        [[ -z "$rsn" ]] && rsn="неверный логин или пароль"
        extra+=" · ${rsn}"
      fi
      mon_alert "🔑 <b>Вход в панель</b>: ${res}${extra}"
    done <<<"$out"
    return 0
  fi
  local bp logf="/var/bot_log/nginx/access.bot_log" sz
  bp=$(panel_base)
  sz=$(stat -c %s "$logf" 2>/dev/null || printf 0)
  if (( LOG_POS == 0 )); then
    LOG_POS=$sz
  elif (( sz < LOG_POS )); then
    LOG_POS=0
  elif (( sz > LOG_POS )); then
    local newl="" n=0 lastline="" codeL ip res extra
    newl=$(tail -c +"$((LOG_POS+1))" "$logf" 2>/dev/null | grep -F "POST ${bp}login " || true)
    LOG_POS=$sz
    if [[ -n "$newl" && "$EV_LOGIN" == "1" ]]; then
      while IFS= read -r lastline; do
        [[ -n "$lastline" ]] && n=$((n+1))
      done <<<"$newl"
      lastline=$(tail -1 <<<"$newl")
      codeL=$(awk '{print $9}' <<<"$lastline")
      ip=$(awk '{print $1}' <<<"$lastline")
      res="неудача (${codeL:-?})"; [[ "$codeL" == "200" ]] && res="успех"
      extra=""
      [[ "$ip" != "127.0.0.1" && -n "$ip" ]] && extra=" · IP ${ip}"
      (( n > 1 )) && extra+=" · всего попыток: ${n}"
      mon_alert "🔑 <b>Вход в панель</b>: ${res}${extra}"
    fi
  fi
  mon_save
}

# ── TG-выход бота: только ЧТЕНИЕ state (ведёт stack-manager.sh, п.7 → TG-бот) ─
out_load() {
  [[ -f "$OUT_FILE" ]] || return 0
  TG_OUT_MODE=$(grep -a '^TG_OUT_MODE=' "$OUT_FILE" | tail -1 | cut -d= -f2-)
  TG_OUT_TAG=$(grep -a '^TG_OUT_TAG=' "$OUT_FILE" | tail -1 | cut -d= -f2-)
  TG_OUT_PORT=$(grep -a '^TG_OUT_PORT=' "$OUT_FILE" | tail -1 | cut -d= -f2-)
  TG_SOCKS_B64=$(grep -a '^TG_SOCKS_B64=' "$OUT_FILE" | tail -1 | cut -d= -f2-)
  TG_OURS=$(grep -a '^TG_OURS=' "$OUT_FILE" | tail -1 | cut -d= -f2-)
  [[ "$TG_OUT_MODE" =~ ^(direct|socks|outbound)$ ]] || TG_OUT_MODE="direct"
  [[ "$TG_OURS" =~ ^[01]$ ]] || TG_OURS=0
}
tgout_cur_recalc() {
  case "$TG_OUT_MODE" in
    outbound) [[ -n "$TG_OUT_PORT" ]] && TG_PROXY_CUR="socks5h://127.0.0.1:${TG_OUT_PORT}" || TG_PROXY_CUR="" ;;
    socks)    TG_PROXY_CUR=$(printf '%s' "$TG_SOCKS_B64" | base64 -d 2>/dev/null) ;;
    *)        TG_PROXY_CUR="$TG_PROXY" ;;
  esac
}
out_check_reload() { # правки из SSH-скрипта подхватываются на лету (по mtime state-файла)
  local m; m=$(stat -c %Y "$OUT_FILE" 2>/dev/null || printf '0')
  [[ "$m" == "$OUT_MTIME" ]] && return 0
  OUT_MTIME="$m"
  local prev="$TG_OUT_MODE/$TG_OUT_TAG/$TG_OUT_PORT"
  out_load; tgout_cur_recalc
  [[ "$prev" != "$TG_OUT_MODE/$TG_OUT_TAG/$TG_OUT_PORT" ]] && bot_log "tg-выход изменён stack-manager.sh → $TG_OUT_MODE ${TG_OUT_TAG:+($TG_OUT_TAG)}${TG_OUT_PORT:+ :$TG_OUT_PORT}"
}

# ── диспетчер ───────────────────────────────────────────────────────────────
dispatch() { # $1=chat $2=text $3=callback_data $4=cb_id $5=cb_message_id
  local chat="$1" text="$2" cbdata="$3" cbid="$4" cbmid="$5"
  if [[ -n "$cbdata" ]]; then
    tg_answer_cb "$cbid"
    [[ "$chat" != "$ADMIN_CHAT_ID" ]] && return 0
    bot_log "DEBUG: cb=$cbdata (step=$NEW_STEP in=$NEW_IN gb=$NEW_GB days=$NEW_DAYS email=$NEW_EMAIL)"
    case "$cbdata" in
      nav:*) show_screen "$chat" "${cbdata#nav:}" ;;
      clpage:*)
        local p="${cbdata#clpage:}"
        if [[ "$p" =~ ^[0-9]+$ ]]; then CL_PAGE=$((10#$p)); show_screen "$chat" "clients"; fi ;;
      err:*)
        local eu; eu=$(err_unit "${cbdata#err:}") || eu=""
        if [[ -z "$eu" ]]; then tg_send "$chat" "Не знаю такой сервис. Доступны: xui, nginx, adg, f2b, bot."
        else tg_send_kb "$chat" "$(err_tail "$eu")" "$KB_HIDE" >/dev/null; fi ;;
      hide)
        tg_del "$chat" "$cbmid"
        [[ "$cbmid" == "$WINDOW_MID" ]] && WINDOW_MID=""
        if [[ "$cbmid" == "$WIZ_MID" ]]; then WIZ_MID=""; wiz_save; fi
        if [[ "$cbmid" == "$E_MID" ]]; then E_MID=""; E_STEP=""; fi
        rm -f "$CARD_FLAG" ;;
      refresh) show_screen "$chat" "$CUR_MENU" ;;
      auto)
        if [[ -f "$CARD_FLAG" ]]; then rm -f "$CARD_FLAG"; tg_send "$chat" "⏹ Автообновление остановлено."
        else printf '%s server' "$WINDOW_MID" > "$CARD_FLAG"; start_autoloop; tg_send "$chat" "▶️ Автообновление 10с включено."; fi ;;
      client:*) send_client_pack "$chat" "${cbdata#client:}" ;;
      copen:*)
        local n="${cbdata#copen:}" em
        [[ "$n" =~ ^[0-9]+$ ]] || return 0
        em=$(sqlite3 "$XUI_DB" "SELECT COALESCE(email,'') FROM clients ORDER BY id LIMIT 1 OFFSET $(( n - 1 ));" 2>/dev/null)
        # без em_ok: имена клиентов бывают кириллицей/с "+", важен факт существования в БД
        if [[ -n "$em" ]] && client_exists "$em"; then
          E_EMAIL="$em"; ecard_close "$chat"; show_screen "$chat" "client"
        else
          tg_send "$chat" "Клиент не найден (в БД нет строки с этим номером)."
        fi ;;
      csub:*)
        local e="${cbdata#csub:}" url
        if ! client_exists "$e"; then tg_send "$chat" "Клиент не найден."; return 0; fi
        if url=$(sub_url_for "$e"); then
          tg_send_kb "$chat" "🔗 ${e}"$'\n'"$url" "$KB_HIDE" >/dev/null
        else
          tg_send "$chat" "У клиента ${e} нет sub_id."
        fi ;;
      cqr:*)
        local e="${cbdata#cqr:}" url
        if ! client_exists "$e"; then tg_send "$chat" "Клиент не найден."; return 0; fi
        if url=$(sub_url_for "$e"); then
          send_qr_msg "$chat" "$url"
        else
          tg_send "$chat" "У клиента ${e} нет sub_id."
        fi ;;
      cin:*)
        local e="${cbdata#cin:}"
        if ! client_exists "$e"; then tg_send "$chat" "Клиент не найден."; return 0; fi
        E_EMAIL="$e"; NEW_STEP=""; E_STEP="in"; E_IN=$(client_in_csv "$e"); show_ecard "$chat" ;;
      cinb:*)
        local rest="${cbdata#cinb:}" e id
        e="${rest%:*}"; id="${rest##*:}"
        [[ "$id" =~ ^[0-9]+$ && "$e" == "$E_EMAIL" ]] || return 0
        if [[ ",$E_IN," == *",$id,"* ]]; then
          E_IN=$(printf '%s' "$E_IN" | tr ',' '\n' | grep -vx "$id" | paste -sd, -)
        else
          E_IN=$(printf '%s\n%s' "$E_IN" "$id" | sed '/^$/d' | paste -sd, -)
        fi
        E_STEP="in"; show_ecard "$chat" ;;
      cinok:*)
        local e="${cbdata#cinok:}" cur add rem r err=""
        client_exists "$e" || return 0
        if [[ "$e" != "$E_EMAIL" ]]; then tg_send "$chat" "⚠️ Сессия устарела — открой клиента заново."; return 0; fi
        cur=$(client_in_csv "$e")
        add=$(csv_diff "$E_IN" "$cur"); rem=$(csv_diff "$cur" "$E_IN")
        [[ -n "$rem" ]] && { r=$(api_client_ids "$e" detach "$rem"); [[ "$r" == "OK" ]] || err="detach: $r"; }
        [[ -z "$err" && -n "$add" ]] && { r=$(api_client_ids "$e" attach "$add"); [[ "$r" == "OK" ]] || err="attach: $r"; }
        if [[ -z "$err" ]]; then
          ecard_client_view "$chat"
        else
          ecard_close "$chat"; tg_send "$chat" "❌ $err"; show_screen "$chat" "client"
        fi ;;
      cgb:*)
        local e="${cbdata#cgb:}"
        if ! client_exists "$e"; then tg_send "$chat" "Клиент не найден."; return 0; fi
        E_EMAIL="$e"; NEW_STEP=""; E_STEP="gb"; show_ecard "$chat" ;;
      cgbset:*)
        local rest="${cbdata#cgbset:}" e gb ch r
        e="${rest%:*}"; gb="${rest##*:}"
        [[ "$gb" =~ ^[0-9]{1,6}$ && "$e" == "$E_EMAIL" ]] || { tg_send "$chat" "⚠️ Сессия устарела — открой клиента заново."; return 0; }
        ch=$(jq -nc --argjson gb "$(( gb * 1024 * 1024 * 1024 ))" '{totalGB:$gb}')
        r=$(api_client_update "$e" "$ch")
        ecard_client_view "$chat"
        [[ "$r" == "OK" ]] || tg_send "$chat" "❌ $r" ;;
      cgbtxt:*)
        local e="${cbdata#cgbtxt:}"
        if ! client_exists "$e"; then tg_send "$chat" "Клиент не найден."; return 0; fi
        E_EMAIL="$e"; NEW_STEP=""; E_STEP="gb_txt"; show_ecard "$chat" ;;
      cdays:*)
        local e="${cbdata#cdays:}"
        if ! client_exists "$e"; then tg_send "$chat" "Клиент не найден."; return 0; fi
        E_EMAIL="$e"; NEW_STEP=""; E_STEP="days"; show_ecard "$chat" ;;
      cdset:*)
        local rest="${cbdata#cdset:}" e d ms ch r
        e="${rest%:*}"; d="${rest##*:}"
        [[ "$d" =~ ^[0-9]{1,5}$ && "$e" == "$E_EMAIL" ]] || { tg_send "$chat" "⚠️ Сессия устарела — открой клиента заново."; return 0; }
        ms=0; (( d > 0 )) && ms=$(( ($(date +%s) + d * 86400) * 1000 ))
        ch=$(jq -nc --argjson ms "$ms" '{expiryTime:$ms}')
        r=$(api_client_update "$e" "$ch")
        ecard_client_view "$chat"
        [[ "$r" == "OK" ]] || tg_send "$chat" "❌ $r" ;;
      cdtxt:*)
        local e="${cbdata#cdtxt:}"
        if ! client_exists "$e"; then tg_send "$chat" "Клиент не найден."; return 0; fi
        E_EMAIL="$e"; NEW_STEP=""; E_STEP="days_txt"; show_ecard "$chat" ;;
      askdel:*)
        local e="${cbdata#askdel:}"
        if ! client_exists "$e"; then tg_send "$chat" "Клиент не найден."; return 0; fi
        PENDING="cdel:$e"; PENDING_TS=$SECONDS
        tg_confirm "cdel:$e" "$chat" "Удалить клиента ${e}? Подписка и QR перестанут работать." ;;
      ctgl:*)
        local e="${cbdata#ctgl:}" en r
        if ! client_exists "$e"; then tg_send "$chat" "Клиент не найден."; return 0; fi
        en=$(sqlite3 "$XUI_DB" "SELECT COALESCE(enable,0) FROM clients WHERE email='$e';" 2>/dev/null); en=${en:-0}
        if [[ "$en" == "1" ]]; then
          r=$(api_client_update "$e" '{"enable":false}')
        else
          r=$(api_client_update "$e" '{"enable":true}')
        fi
        show_screen "$chat" "client"
        [[ "$r" == "OK" ]] || tg_send "$chat" "❌ $r" ;;
      cback) ecard_client_view "$chat" ;;
      subsall)  tg_send_kb "$chat" "$(cmd_subs)" "$KB_HIDE" >/dev/null ;;
      doaudit)  tg_send_kb "$chat" "$(run_check)" "$KB_HIDE" >/dev/null ;;
      doinb)    tg_send_kb "$chat" "$(cmd_inbounds)" "$KB_HIDE" >/dev/null ;;
      askfix)   PENDING="fix"; PENDING_TS=$SECONDS; tg_confirm "fix" "$chat" "Запустить автопочинку (⚡ проверка и починка)?" ;;
      askawg)   PENDING="awg"; PENDING_TS=$SECONDS; tg_confirm "awg" "$chat" "Перезапустить AWG-интерфейсы (клиенты переподключатся)?" ;;
      askbackup) PENDING="backup"; PENDING_TS=$SECONDS; tg_confirm "backup" "$chat" "Сделать бэкап x-ui.db и прислать сюда документом?" ;;
      bkset:*)   tg_send "$chat" "$(bk_set_schedule "${cbdata#bkset:}")"; show_screen "$chat" "bksched" ;;
      mon:sw)    MON_ON=$(( 1 - MON_ON )); mon_save; show_screen "$chat" "bksched" ;;
      moniv:*)   MON_IV="${cbdata#moniv:}"; mon_save; show_screen "$chat" "bksched" ;;
      mon:*)
        local mk="${cbdata#mon:}"
        case "$mk" in
          out)    EV_OUT=$(( 1 - EV_OUT )); OUT_CNT=0; OUT_BAD=0 ;;
          outup)  EV_OUTUP=$(( 1 - EV_OUTUP )) ;;
          xray)   EV_XRAY=$(( 1 - EV_XRAY )) ;;
          node)   EV_NODE=$(( 1 - EV_NODE )); NODE_CNT=0; NODE_BAD=0 ;;
          nodeup) EV_NODEUP=$(( 1 - EV_NODEUP )) ;;
          login)  EV_LOGIN=$(( 1 - EV_LOGIN )) ;;
          cpu)    if (( EV_CPU == 0 )); then EV_CPU=1; CPU_TH=90
                  elif (( CPU_TH == 90 )); then CPU_TH=95
                  elif (( CPU_TH == 95 )); then CPU_TH=85
                  else EV_CPU=0; CPU_TH=90; fi ;;
          ram)    if (( EV_RAM == 0 )); then EV_RAM=1; RAM_TH=90
                  elif (( RAM_TH == 90 )); then RAM_TH=95
                  elif (( RAM_TH == 95 )); then RAM_TH=85
                  else EV_RAM=0; RAM_TH=90; fi ;;
          nginx)  EV_NGINX=$(( 1 - EV_NGINX )) ;;
          adg)    EV_ADG=$(( 1 - EV_ADG )) ;;
          disk)   if (( EV_DISK == 0 )); then EV_DISK=1; DISK_TH=85
                  elif (( DISK_TH == 85 )); then DISK_TH=90
                  elif (( DISK_TH == 90 )); then DISK_TH=95
                  else EV_DISK=0; DISK_TH=85; fi ;;
          cert)   EV_CERT=$(( 1 - EV_CERT )) ;;
          bkfail) EV_BKFAIL=$(( 1 - EV_BKFAIL )) ;;
        esac
        mon_save; show_screen "$chat" "bksched" ;;
      new:start)
        ecard_close "$chat"; E_EMAIL=""
        wiz_reset; NEW_STEP="wait_in"
        NEW_SUBID=$(tr -dc a-f0-9 </dev/urandom 2>/dev/null | head -c 16)
        show_wizard "$chat" ;;
      new:in:*)
        local iid="${cbdata#new:in:}"
        [[ "$iid" =~ ^[0-9]+$ ]] || return 0
        if sqlite3 "$XUI_DB" "SELECT 1 FROM inbounds WHERE id=$iid AND enable=1;" 2>/dev/null | grep -q 1; then
          if [[ ",$NEW_IN," == *",$iid,"* ]]; then
            NEW_IN=$(printf '%s' "$NEW_IN" | tr ',' '\n' | grep -vx "$iid" | paste -sd, -)
          else
            NEW_IN=$(printf '%s\n%s' "$NEW_IN" "$iid" | sed '/^$/d' | paste -sd, -)
          fi
          NEW_STEP="wait_in"; show_wizard "$chat"
        else
          tg_send "$chat" "⚠️ Инбаунд #$iid недоступен (выключен или удалён) — выбери заново."
          NEW_STEP="wait_in"; show_wizard "$chat"
        fi ;;
      new:indone) NEW_STEP="gb"; show_wizard "$chat" ;;
      new:gb:*)  NEW_GB="${cbdata#new:gb:}"; NEW_STEP="days"; show_wizard "$chat" ;;
      new:gbtxt) NEW_STEP="gb_txt"; show_wizard "$chat" ;;
      new:days:*) NEW_DAYS="${cbdata#new:days:}"; NEW_STEP="email"; show_wizard "$chat" ;;
      new:daystxt) NEW_STEP="days_txt"; show_wizard "$chat" ;;
      new:backgb)  NEW_STEP="wait_in"; show_wizard "$chat" ;;
      new:backdays) NEW_STEP="gb"; show_wizard "$chat" ;;
      new:emauto) NEW_EMAIL="tg-$(tr -dc a-z0-9 </dev/urandom 2>/dev/null | head -c 5)"; NEW_STEP="confirm"; show_wizard "$chat" ;;
      new:emtxt)  NEW_STEP="email_txt"; show_wizard "$chat" ;;
      new:go)
        local res em sub
        if [[ -z "$NEW_IN" || -z "$NEW_EMAIL" || -z "$NEW_SUBID" ]]; then
          # сессия мастера потеряна (рестарт бота / старая карточка) — начать заново
          wiz_reset; WIZ_MID=""; NEW_STEP="wait_in"
          NEW_SUBID=$(tr -dc a-f0-9 </dev/urandom 2>/dev/null | head -c 16)
          show_wizard "$chat"
          tg_send "$chat" "⚠️ Сессия мастера устарела (бот перезапускался). Пройди шаги заново — карточка выше."
        else
          res=$(api_create_client)
          em="$NEW_EMAIL"; sub="$NEW_SUBID"
          NEW_STEP="done"
          if [[ "$res" == "OK" ]]; then
            wiz_done "$chat" "✅ Клиент <b>$(hesc "$em")</b> создан. Подписка и QR ниже."
            new_client_send_links "$chat" "$em" "$sub"
          else
            wiz_done "$chat" "❌ Ошибка создания: $(hesc "$res")"
          fi
          wiz_reset
        fi ;;
      new:close) local wzm=$WIZ_MID; wiz_reset; NEW_STEP=""; [[ -n "$wzm" ]] && tg_del "$chat" "$wzm"; tg_send "$chat" "Мастер закрыт." ;;
      new:abort) local wzm=$WIZ_MID; wiz_reset; [[ -n "$wzm" ]] && tg_del "$chat" "$wzm" ;;
      askrestart:*)
        local svc="${cbdata#askrestart:}"
        case "$svc" in
          x-ui)  PENDING="restart-xui" ;;
          nginx) PENDING="restart-nginx" ;;
          xray)  PENDING="restart-xray" ;;
          AdGuardHome) PENDING="restart-adg" ;;
        esac
        PENDING_TS=$SECONDS; tg_confirm "$PENDING" "$chat" "Рестарт $svc?" ;;
      cancel) PENDING=""; tg_send "$chat" "Отменено." ;;
      confirm:*)
        if [[ "$PENDING" == "cdel:"* && "$cbdata" == "confirm:$PENDING" && $(( SECONDS - PENDING_TS )) -le 300 ]]; then
          local de="${PENDING#cdel:}"; PENDING=""
          local dr; dr=$(api_client_del "$de")
          ecard_close "$chat"
          [[ "$E_EMAIL" == "$de" ]] && E_EMAIL=""
          if [[ "$dr" == "OK" ]]; then
            tg_send "$chat" "🗑 Клиент ${de} удалён."
            show_screen "$chat" "clients"
          else
            tg_send "$chat" "❌ $dr"
            show_screen "$chat" "client"
          fi
        elif [[ "$PENDING" =~ ^(fix|awg|restart-xui|restart-nginx|restart-adg|restart-xray|backup)$ && "$cbdata" == "confirm:$PENDING" && $(( SECONDS - PENDING_TS )) -le 300 ]]; then
          local act="$PENDING"; PENDING=""
          if [[ "$act" == "backup" ]]; then
            tg_send "$chat" "💾 Готовлю бэкап…"
            tg_send "$chat" "$(timeout 180 /usr/local/sbin/xui-db-backup.sh 2>&1 | tail -5)"
          else
            do_confirmed "$chat" "$act"
          fi
        fi ;;
    esac
    return 0
  fi
  [[ "$chat" != "$ADMIN_CHAT_ID" ]] && return 0   # чужие — молча

  # текстовые шаги правки клиента (лимит ГБ / срок)
  if [[ "$E_STEP" == "gb_txt" ]]; then
    if [[ -z "$E_EMAIL" ]] || ! client_exists "$E_EMAIL"; then
      E_STEP=""; tg_send "$chat" "⚠️ Сессия устарела — открой клиента заново."
    elif [[ "$text" =~ ^[0-9]{1,6}$ ]]; then
      local egb r
      egb=$(jq -nc --argjson gb "$(( 10#$text * 1024 * 1024 * 1024 ))" '{totalGB:$gb}')
      r=$(api_client_update "$E_EMAIL" "$egb")
      if [[ "$r" == "OK" ]]; then ecard_client_view "$chat"; else E_STEP=""; tg_send "$chat" "❌ $r"; fi
    else
      tg_send "$chat" "Пришли целое число ГБ (например 200)."
    fi
    return 0
  fi
  if [[ "$E_STEP" == "days_txt" ]]; then
    if [[ -z "$E_EMAIL" ]] || ! client_exists "$E_EMAIL"; then
      E_STEP=""; tg_send "$chat" "⚠️ Сессия устарела — открой клиента заново."
    elif [[ "$text" =~ ^[0-9]{1,5}$ ]]; then
      local ems ed r
      ems=$(( ($(date +%s) + 10#$text * 86400) * 1000 ))
      ed=$(jq -nc --argjson ms "$ems" '{expiryTime:$ms}')
      r=$(api_client_update "$E_EMAIL" "$ed")
      if [[ "$r" == "OK" ]]; then ecard_client_view "$chat"; else E_STEP=""; tg_send "$chat" "❌ $r"; fi
    else
      tg_send "$chat" "Пришли целое число дней (например 30)."
    fi
    return 0
  fi

  # текстовые шаги мастера
  if [[ "$NEW_STEP" == "gb_txt" ]]; then
    if [[ "$text" =~ ^[0-9]{1,5}$ ]]; then NEW_GB=$((10#$text)); NEW_STEP="days"; show_wizard "$chat"
    else tg_send "$chat" "Пришли целое число ГБ (например 200)."; fi
    return 0
  fi
  if [[ "$NEW_STEP" == "days_txt" ]]; then
    if [[ "$text" =~ ^[0-9]{1,4}$ ]]; then NEW_DAYS=$((10#$text)); NEW_STEP="email"; show_wizard "$chat"
    else tg_send "$chat" "Пришли целое число дней (например 30)."; fi
    return 0
  fi
  if [[ "$NEW_STEP" == "email_txt" ]]; then
    local em
    em=$(printf '%s' "$text" | tr -cd 'A-Za-z0-9_.-' | cut -c1-30)
    if [[ ${#em} -ge 3 ]]; then NEW_EMAIL="$em"; NEW_STEP="confirm"; show_wizard "$chat"
    else tg_send "$chat" "Имя: 3-30 символов, латиница/цифры/._-"; fi
    return 0
  fi

  case "$text" in
    /start|/help|/menu)
      # заметка перед окном — обычное сообщение, с кнопкой «🗑 Скрыть»
      tg_send "$chat" "Панель стека. Управление — кнопками в окне ниже."
      WINDOW_MID=""; show_screen "$chat" "main" ;;
    /status)  show_screen "$chat" "server" ;;
    /audit)   tg_send_kb "$chat" "$(run_check)" "$KB_HIDE" >/dev/null ;;
    /subs)    tg_send_kb "$chat" "$(cmd_subs)" "$KB_HIDE" >/dev/null ;;
    /fix)     PENDING="fix"; PENDING_TS=$SECONDS; tg_confirm "fix" "$chat" "Запустить автопочинку (⚡ проверка и починка)?" ;;
    /cancel)  PENDING=""; wiz_reset; tg_send "$chat" "Ок." ;;
    /err*)
      local ea eu
      ea=$(printf '%s' "$text" | awk '{print $2}')
      [[ -z "$ea" ]] && ea="xui"
      eu=$(err_unit "$ea") || eu=""
      if [[ -z "$eu" ]]; then tg_send "$chat" "Не знаю сервис «$(hesc "$ea")». Доступны: xui, nginx, adg, f2b, bot (или /err без аргумента = x-ui)."
      else tg_send_kb "$chat" "$(err_tail "$eu")" "$KB_HIDE" >/dev/null; fi ;;
    *)        tg_send "$chat" "Используй окно панели или /start." ;;
  esac
}

# ── главный цикл (long polling) ─────────────────────────────────────────────
wiz_load
mon_load
out_load; tgout_cur_recalc
OUT_MTIME=$(stat -c %Y "$OUT_FILE" 2>/dev/null || printf '0')
main_loop() {
while :; do
  out_check_reload
  mon_tick
  mon_login_check
  resp=$(tgc -s --retry 2 --retry-delay 2 --max-time 25 "$API/getUpdates?timeout=15&offset=${OFFSET}")
  [[ -z "$resp" ]] && { sleep 3; continue; }   # сеть моргнула — короткая пауза, не горячий цикл
  ok=$(jq -r '.ok // false' <<<"$resp" 2>/dev/null) || ok=false
  if [[ "$ok" != "true" ]]; then
    ec=$(jq -r '.error_code // 0' <<<"$resp" 2>/dev/null)
    if [[ "$ec" == "409" ]]; then
      # 409 = слот getUpdates занят другим поллером: спим 1с и тут же перехватываем окно
      # (долгий сон здесь = бот не получает нажатия, пока соперник держит long-poll)
      (( C409LOG += 1 ))
      (( C409LOG % 10 == 1 )) && bot_log "409 Conflict — слот занят другим поллером, перехватываю (подавл. лог $(( C409LOG - 1 )) шт)"
      sleep 1; continue
    fi
    bot_log "API: $(head -c 200 <<<"$resp")"; sleep 5; continue
  fi
  if (( OFFSET < 0 )); then   # первый успешный опрос после старта: пропускаем накопленное, не спамим старыми карточками
    OFFSET=$(jq -r '[.result[]?.update_id] | if length>0 then (max+1) else 0 end' <<<"$resp" 2>/dev/null)
    [[ "$OFFSET" =~ ^[0-9]+$ ]] || OFFSET=0
    offset_save; continue
  fi
  while IFS= read -r upd; do
    [[ -z "$upd" ]] && continue
    uid=$(jq -r '.update_id' <<<"$upd")
    (( uid >= OFFSET )) && OFFSET=$((uid+1))
    chat=$(jq -r '.message.chat.id // .callback_query.message.chat.id // empty' <<<"$upd")
    text=$(jq -r '.message.text // empty' <<<"$upd")
    cbdata=$(jq -r '.callback_query.data // empty' <<<"$upd")
    cbid=$(jq -r '.callback_query.id // empty' <<<"$upd")
    cbmid=$(jq -r '.callback_query.message.message_id // empty' <<<"$upd")
    [[ -z "$chat" ]] && continue
    if [[ "$chat" != "$ADMIN_CHAT_ID" ]]; then
      if [[ -z "$ADMIN_CHAT_ID" && -n "$text" ]]; then
        bot_log "режим обучения: chat_id=$chat прислал: $text (не отвечаю; впиши id в /root/.tg-stack-bot.env)"
      fi
      continue
    fi
    dispatch "$chat" "$text" "$cbdata" "$cbid" "$cbmid"
  done < <(jq -c '.result[]?' <<<"$resp" 2>/dev/null)
  offset_save
done
}

run_bot() { # точка входа режима --bot: init → курсор апдейтов → супервизор
bot_init   # конфиг, проверки jq/flock, синглтон flock (при отсутствии токена — exit)
OFFSET=$(cat "$OFFSET_FILE" 2>/dev/null || true)
[[ "$OFFSET" =~ ^[0-9]+$ ]] || OFFSET=-1   # -1 = первый опрос: курсор ставим «за последний» апдейт, накопленное не переигрываем
C409LOG=0                                  # счётчик подавленных 409 (лог раз в 10)
bot_log "бот запущен (admin=${ADMIN_CHAT_ID:-НЕ задан — режим обучения}; tg-выход=$( [[ -n "$TG_PROXY_CUR" ]] && printf '%s: %s' "$TG_OUT_MODE" "$TG_PROXY_CUR" || printf 'прямой' ))"
# ── супервизор: внутренний цикл не должен возвращаться; если вернулся — поднимаем ──
while :; do
  main_loop
  bot_log "главный цикл завершился (неожиданно) — перезапуск через 3 с"
  sleep 3
done
}
# =====================================================================
# БЭКАП БАЗЫ x-ui → Telegram админу (если бот есть) или локально
# =====================================================================
# Бот (кнопка «💾 Бэкап БД») и таймер xui-db-backup.timer вызывают
# /usr/local/sbin/xui-db-backup.sh, а мониторинг смотрит на
# xui-db-backup.service. До этого ни скрипта, ни сервиса не существовало:
# таймер падал с «unit xui-db-backup.service to trigger not loaded», бэкапы
# не делались. Создаём оба идемпотентно; если бот не установлен (нет
# /root/.tg-stack-bot.env) — бэкап сохраняется локально в
# /root/stack-backups/xui-db-*.db, последние 7; никуда не шлётся.
xui_db_backup_install() {
  [[ -n "${XUI_DB:-}" && -f "$XUI_DB" ]] || return 0
  local script=/usr/local/sbin/xui-db-backup.sh
  local unit=/etc/systemd/system/xui-db-backup.service
  local timer=/etc/systemd/system/xui-db-backup.timer
  mkdir -p /usr/local/sbin /etc/systemd/system 2>/dev/null || true
  cat > "$script" <<'XUIDBBACKUP' 2>/dev/null || return 1
#!/usr/bin/env bash
# stack-manager: консистентный бэкап базы x-ui.
# Есть TG-бот (BOT_TOKEN/ADMIN_CHAT_ID в /root/.tg-stack-bot.env) → документ
# уходит в Telegram админу, локальная копия удаляется. Бота нет → снимок
# остаётся локально в /root/stack-backups/xui-db-*.db (храним последние 7).
set -uo pipefail
DB="${XUI_DB:-/etc/x-ui/x-ui.db}"
ENV_FILE="/root/.tg-stack-bot.env"
OUT_FILE="/root/.tg-stack-bot-out.env"
fail() { echo "❌ Бэкап x-ui.db: $*"; exit 1; }
[[ -f "$DB" ]] || fail "база не найдена ($DB)"
BOT_TOKEN=""; ADMIN_CHAT_ID=""
if [[ -r "$ENV_FILE" ]]; then
  BOT_TOKEN=$(grep -a '^BOT_TOKEN=' "$ENV_FILE" | tail -1 | cut -d= -f2- | tr -d '\r' | sed -e 's/^"//' -e 's/"$//')
  ADMIN_CHAT_ID=$(grep -a '^ADMIN_CHAT_ID=' "$ENV_FILE" | tail -1 | cut -d= -f2- | tr -d '\r' | sed -e 's/^"//' -e 's/"$//')
fi
umask 077
td=$(mktemp -d /tmp/xui-db-backup.XXXXXX 2>/dev/null) || fail "mktemp"
trap 'rm -rf "$td"' EXIT
ts=$(date +%Y%m%d-%H%M%S)
file="$td/x-ui-backup-$ts.db"
# Согласованный снимок SQLite (учитывает WAL и не блокирует панель надолго)
python3 - "$DB" "$file" <<'PYBK' || fail "не удалось снять копию БД"
import sqlite3, sys
src_path, dst_path = sys.argv[1], sys.argv[2]
src = sqlite3.connect("file:%s?mode=ro" % src_path, uri=True, timeout=30)
dst = sqlite3.connect(dst_path)
try:
    src.backup(dst)
finally:
    dst.close(); src.close()
PYBK
[[ -s "$file" ]] || fail "снимок пустой"
ic=$(sqlite3 "$file" "PRAGMA integrity_check;" 2>/dev/null | head -1)
[[ "$ic" == "ok" ]] || fail "integrity_check: ${ic:-ошибка}"
tc=$(sqlite3 "$file" "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';" 2>/dev/null | tr -d '[:space:]')
[[ "$tc" =~ ^[0-9]+$ ]] && (( tc > 0 )) || fail "в снимке нет таблиц"
sz=$(du -h "$file" | awk '{print $1}')
# Бота нет / не настроен — локальный режим: без Telegram, с ротацией (7 шт.)
if [[ -z "$BOT_TOKEN" || -z "$ADMIN_CHAT_ID" ]]; then
  ldir=/root/stack-backups
  mkdir -p "$ldir" 2>/dev/null || fail "не удалось создать $ldir"
  dest="$ldir/x-ui-db-$ts.db"
  cp -f "$file" "$dest" 2>/dev/null || fail "не удалось сохранить $dest"
  chmod 600 "$dest" 2>/dev/null || true
  ls -1t "$ldir"/x-ui-db-*.db 2>/dev/null | tail -n +8 | xargs -r rm -f 2>/dev/null || true
  echo "✅ Бэкап x-ui.db сохранён локально: $dest (${sz}, таблиц: ${tc}; храним последние 7)"
  exit 0
fi
# прокси Telegram-выхода — как у бота (state-файл может отсутствовать → напрямую)
proxy=""
if [[ -r "$OUT_FILE" ]]; then
  om=$(grep -a '^TG_OUT_MODE=' "$OUT_FILE" | tail -1 | cut -d= -f2-)
  op=$(grep -a '^TG_OUT_PORT=' "$OUT_FILE" | tail -1 | cut -d= -f2-)
  sb=$(grep -a '^TG_SOCKS_B64=' "$OUT_FILE" | tail -1 | cut -d= -f2-)
  case "$om" in
    outbound) [[ "$op" =~ ^[0-9]+$ ]] && proxy="socks5h://127.0.0.1:$op" ;;
    socks)    proxy=$(printf '%s' "$sb" | base64 -d 2>/dev/null || true) ;;
  esac
fi
cap="💾 x-ui.db — $(date '+%d.%m.%Y %H:%M') · $sz · таблиц: $tc"
args=(-sS --max-time 120 -o "$td/resp" -w '%{http_code}')
[[ -n "$proxy" ]] && args+=(--proxy "$proxy")
args+=(-F "chat_id=$ADMIN_CHAT_ID" -F "caption=$cap" -F "document=@$file")
http=$(curl "${args[@]}" "https://api.telegram.org/bot${BOT_TOKEN}/sendDocument" 2>/dev/null || true)
ok=$(jq -r '.ok // false' "$td/resp" 2>/dev/null || true)
if [[ "$ok" == "true" ]]; then
  echo "✅ Бэкап x-ui.db отправлен в Telegram (${sz}, таблиц: ${tc})"
  exit 0
fi
desc=$(jq -r '.description // ""' "$td/resp" 2>/dev/null | head -c 200)
fail "Telegram не принял документ (HTTP ${http:-?}${desc:+: $desc})"
XUIDBBACKUP
  chmod 755 "$script" 2>/dev/null || true
  # ── восстановление x-ui.db из снимка (.db, который пришёл в Telegram) ──
  local restore=/usr/local/sbin/xui-db-restore.sh
  cat > "$restore" <<'XUIDBRESTORE' 2>/dev/null || true
#!/usr/bin/env bash
# stack-manager: восстановление x-ui.db из файла бэкапа (SQLite-снимок .db).
# Использование: xui-db-restore.sh /path/to/x-ui-backup-YYYYmmdd-HHMMSS.db
# Делает страховочную копию текущей БД (WAL-безопасно); при сбое старта x-ui
# откатывает прежнюю БД.
set -uo pipefail
SRC="${1:-}"
DB="${XUI_DB:-/etc/x-ui/x-ui.db}"
fail() { echo "❌ Восстановление x-ui.db: $*"; exit 1; }
[[ -n "$SRC" ]] || fail "укажи файл бэкапа: $0 /path/to/x-ui-backup.db"
[[ -f "$SRC" && -s "$SRC" ]] || fail "файл бэкапа не найден/пуст: $SRC"
command -v sqlite3 >/dev/null || fail "нет sqlite3"
ic=$(sqlite3 "$SRC" "PRAGMA integrity_check;" 2>/dev/null | head -1)
[[ "$ic" == "ok" ]] || fail "бэкап повреждён (integrity_check: ${ic:-ошибка})"
tables=$(sqlite3 "$SRC" "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('settings','inbounds');" 2>/dev/null | sort | tr '\n' ' ')
[[ "$tables" == *inbounds* && "$tables" == *settings* ]] || fail "это не похоже на x-ui.db (нет settings/inbounds)"
ts=$(date +%Y%m%d-%H%M%S)
bakdir=/root/stack-backups
mkdir -p "$bakdir" 2>/dev/null || true
safety="$bakdir/x-ui-pre-restore-$ts.db"
# текущую БД тоже сохраняем согласованно (WAL учитывается)
python3 - "$DB" "$safety" <<'PYSAFE' 2>/dev/null || true
import sqlite3, sys
try:
    src = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True, timeout=30)
    dst = sqlite3.connect(sys.argv[2])
    try: src.backup(dst)
    finally: dst.close(); src.close()
except Exception:
    pass
PYSAFE
systemctl stop x-ui 2>/dev/null || true
sleep 1
mode=$(stat -c '%a' "$DB" 2>/dev/null || echo 600)
cp -f "$SRC" "$DB" || { systemctl start x-ui 2>/dev/null || true; fail "не удалось записать $DB"; }
chmod "$mode" "$DB" 2>/dev/null || chmod 600 "$DB"
rm -f "${DB}-wal" "${DB}-shm" 2>/dev/null || true
systemctl start x-ui 2>/dev/null || true
sleep 2
if systemctl is-active --quiet x-ui; then
  echo "✅ x-ui.db восстановлена из $(basename "$SRC"); x-ui active. Страховочная копия: $safety"
  exit 0
fi
echo "⚠️ x-ui не поднялся — откатываю прежнюю БД"
systemctl stop x-ui 2>/dev/null || true
cp -f "$safety" "$DB" 2>/dev/null || true
rm -f "${DB}-wal" "${DB}-shm" 2>/dev/null || true
systemctl start x-ui 2>/dev/null || true
fail "восстановление отменено — сервис не запустился на новом снимке"
XUIDBRESTORE
  chmod 755 "$restore" 2>/dev/null || true
  cat > "$unit" <<'XUIDBUNIT' 2>/dev/null || return 1
[Unit]
Description=x-ui DB backup (stack-manager): Telegram if bot installed, else local
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/xui-db-backup.sh
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=180
XUIDBUNIT
  chmod 644 "$unit" 2>/dev/null || true
  # Таймер по умолчанию — ежедневно 04:00. Если расписание уже задано ботом
  # (bk_set_schedule), существующий файл не трогаем. Без бота — локальный бэкап.
  if [[ ! -f "$timer" ]]; then
    cat > "$timer" <<'XUIDBTIMER' 2>/dev/null || true
[Unit]
Description=x-ui DB backup schedule
[Timer]
OnCalendar=*-*-* 04:00:00
Persistent=true
[Install]
WantedBy=timers.target
XUIDBTIMER
    chmod 644 "$timer" 2>/dev/null || true
  fi
  systemctl daemon-reload 2>/dev/null || true
  systemctl enable --now xui-db-backup.timer >/dev/null 2>&1 || true
  systemctl reset-failed xui-db-backup.service 2>/dev/null || true
  return 0
}

# Плановые снимки состояния стека (auto-* в /root/stack-backups, хранятся 5):
# stack-backup.timer → stack-manager.sh --auto-backup → auto_backup_stack.
stack_backup_timer_install() {
  local svc=/etc/systemd/system/stack-backup.service
  local tmr=/etc/systemd/system/stack-backup.timer
  cat > "$svc" <<'STACKBKSVC' 2>/dev/null || return 1
[Unit]
Description=stack-manager scheduled snapshot (auto-* in /root/stack-backups)
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/bin/bash /root/stack-manager.sh --auto-backup
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=300
STACKBKSVC
  cat > "$tmr" <<'STACKBKTMR' 2>/dev/null || return 1
[Unit]
Description=stack-manager scheduled snapshot timer (daily)

[Timer]
OnCalendar=*-*-* 03:30:00
Persistent=true
RandomizedDelaySec=300

[Install]
WantedBy=timers.target
STACKBKTMR
  chmod 644 "$svc" "$tmr" 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  systemctl enable --now stack-backup.timer >/dev/null 2>&1 || true
  return 0
}

# =====================================================================
# PRE-INSTALL SNAPSHOT — снимок всего, во что скрипт может вмешаться.
# Делается при первом запуске (по согласию пользователя) или через раздел 5 → Pre-install snapshot.
# Хранится в /root/stack-backups/pre-install-<timestamp>/
# =====================================================================
take_pre_install_snapshot() {
  local ts; ts=$(date +%Y%m%d-%H%M%S)
  local dir="$BACKUP_DIR/pre-install-$ts"
  mkdir -p "$dir" 2>/dev/null || { err "Не могу создать $dir"; return 1; }

  log "Снимок состояния: $dir"
  log "  (x-ui.db, nginx, UFW, iptables, fail2ban, systemd-units, letsencrypt-renewal, AdGuard)"

  # 1. x-ui.db + /etc/x-ui
  if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    # Консистентный SQLite-снимок: cp активной БД без WAL мог сохранить
    # незакоммиченные настройки Reality/hosts не полностью.
    local _snap_ok=false
    if command -v sqlite3 >/dev/null 2>&1; then
      sqlite3 "$XUI_DB" ".backup '$dir/x-ui.db'" >/dev/null 2>&1 && _snap_ok=true
    fi
    if [[ "$_snap_ok" != true ]]; then
      cp -a "$XUI_DB" "$dir/x-ui.db" 2>/dev/null || true
      [[ -f "${XUI_DB}-wal" ]] && cp -a "${XUI_DB}-wal" "$dir/x-ui.db-wal" 2>/dev/null || true
      [[ -f "${XUI_DB}-shm" ]] && cp -a "${XUI_DB}-shm" "$dir/x-ui.db-shm" 2>/dev/null || true
    fi
    [[ -d /etc/x-ui ]] && cp -a /etc/x-ui "$dir/etc-x-ui" 2>/dev/null || true
  fi

  # 2. nginx — весь конфиг целиком
  mkdir -p "$dir/nginx"
  cp -a /etc/nginx/nginx.conf "$dir/nginx/" 2>/dev/null || true
  for d in sites-available sites-enabled streams-available streams-enabled snippets conf.d; do
    [[ -d "/etc/nginx/$d" ]] && cp -a "/etc/nginx/$d" "$dir/nginx/" 2>/dev/null || true
  done

  # 3. UFW + iptables + маршруты
  mkdir -p "$dir/ufw"
  [[ -d /etc/ufw ]] && cp -a /etc/ufw "$dir/ufw/etc-ufw" 2>/dev/null || true
  [[ -f /etc/default/ufw ]] && cp -a /etc/default/ufw "$dir/ufw/" 2>/dev/null || true
  iptables-save   > "$dir/ufw/iptables.v4"  2>/dev/null || true
  ip6tables-save  > "$dir/ufw/iptables.v6"  2>/dev/null || true
  ip -4 route show > "$dir/ufw/routes.v4" 2>/dev/null || true
  ip -6 route show > "$dir/ufw/routes.v6" 2>/dev/null || true

  # 4. fail2ban
  if [[ -d /etc/fail2ban ]]; then
    mkdir -p "$dir/fail2ban"
    cp -a /etc/fail2ban "$dir/fail2ban/etc-fail2ban" 2>/dev/null || true
  fi

  # 5. systemd units стека
  mkdir -p "$dir/systemd"
  cp -a /etc/systemd/system/stack-heal.service /etc/systemd/system/stack-heal.timer "$dir/systemd/" 2>/dev/null || true
  cp -a /etc/systemd/system/x-ui.service "$dir/systemd/" 2>/dev/null || true

  # 6. letsencrypt renewal (без ключей)
  if [[ -d /etc/letsencrypt ]]; then
    mkdir -p "$dir/letsencrypt"
    cp -a /etc/letsencrypt/renewal "$dir/letsencrypt/" 2>/dev/null || true
    cp -a /etc/letsencrypt/renewal-hooks "$dir/letsencrypt/" 2>/dev/null || true
    cp -a /etc/letsencrypt/cli.ini "$dir/letsencrypt/" 2>/dev/null || true
  fi

  # 7. logrotate стека
  [[ -f /etc/logrotate.d/stack-decoy ]] && cp -a /etc/logrotate.d/stack-decoy "$dir/" 2>/dev/null || true

  # 8. AdGuard Home config
  if [[ -n "$ADG_CONFIG" && -f "$ADG_CONFIG" ]]; then
    cp -a "$ADG_CONFIG" "$dir/AdGuardHome.yaml" 2>/dev/null || true
  fi

  # 9. Контекст: пакеты + мета
  dpkg --get-selections > "$dir/dpkg-selections.txt" 2>/dev/null || true
  apt-mark showmanual > "$dir/apt-manual.txt" 2>/dev/null || true
  {
    echo "Дата: $(date '+%F %T')"
    echo "Хост: $(hostname)"
    echo "Панель: ${PANEL_FLAVOR:-unknown}"
    echo "x-ui.db: $XUI_DB"
    echo "AdGuard: ${ADG_SERVICE:-—}"
    echo "nginx: $(nginx -v 2>&1 || echo —)"
    echo "fail2ban: $(fail2ban-client --version 2>/dev/null | head -1 || echo —)"
  } > "$dir/INFO.txt"

  # Архив
  (cd "$BACKUP_DIR" && tar czf "pre-install-$ts.tar.gz" "pre-install-$ts" 2>/dev/null) || true

  log "Снимок готов: $dir"
  log "  архив: $BACKUP_DIR/pre-install-$ts.tar.gz"
  return 0
}

# Файл отсутствует в списке содержимого архива? (0 = отсутствует)
absent_in_list() {  # $1 = список путей, $2 = путь
  local e
  while IFS= read -r e; do
    [[ "$e" == "$2" || "$e" == "./$2" || "$e" == "${2#/}" ]] && return 1
  done <<<"$1"
  return 0
}

# Атомарная замена каталога из снимка: копируем во временное место, затем mv на
# место старого. Прежний каталог удаляется ТОЛЬКО после успешной установки нового;
# если cp/mv не удался — текущий конфиг остаётся нетронутым (раньше было
# «rm -rf + cp», и провал cp оставлял систему вообще без конфига).
safe_swap_dir() {   # $1 = источник (из снимка), $2 = целевой каталог
  local src="$1" dst="$2" t old
  [[ -d "$src" ]] || return 0
  t=$(mktemp -d "${dst}.restore.XXXXXX" 2>/dev/null) || { warn "mktemp для $dst не удался — пропускаю"; return 1; }
  if ! cp -a "$src" "$t/restore" 2>/dev/null; then
    rm -rf "$t" 2>/dev/null || true
    warn "копирование $src не удалось — $dst не тронут"
    return 1
  fi
  if [[ -e "$dst" ]]; then
    old="${dst}.old.$$"
    if ! mv "$dst" "$old" 2>/dev/null; then
      rm -rf "$t" 2>/dev/null || true
      warn "не удалось убрать старый $dst — оставляю как есть"
      return 1
    fi
    if mv "$t/restore" "$dst" 2>/dev/null; then
      rm -rf "$old" 2>/dev/null || true
    else
      mv "$old" "$dst" 2>/dev/null || true
      rm -rf "$t" 2>/dev/null || true
      warn "не удалось поставить новый $dst — откат к прежнему"
      return 1
    fi
  else
    mv "$t/restore" "$dst" 2>/dev/null || { rm -rf "$t" 2>/dev/null || true; return 1; }
  fi
  rm -rf "$t" 2>/dev/null || true
  return 0
}

restore_pre_install_snapshot() {
  line; echo -e "${B}   ВОССТАНОВЛЕНИЕ ИЗ PRE-INSTALL СНИМКА${N}"; line
  local snaps
  snaps=$(ls -1dt "$BACKUP_DIR"/pre-install-* 2>/dev/null | grep -v "\.tar\.gz$" | head -20)
  if [[ -z "$snaps" ]]; then
    warn "Снимков не найдено в $BACKUP_DIR/pre-install-*"; pause; return 0
  fi
  local i=1 d
  while IFS= read -r d; do
    [[ -z "$d" ]] && continue
    local info
    info=$(head -1 "$d/INFO.txt" 2>/dev/null || echo "—")
    printf "  %2d) %-40s %s
" "$i" "$(basename "$d")" "$info"
    i=$((i+1))
  done <<<"$snaps"
  echo
  local pick=""
  ask pick "Номер снимка (0 — отмена)" "0" '^[0-9]+$'
  [[ "$pick" == "0" ]] && return 0
  local chosen=""
  chosen=$(printf '%s
' "$snaps" | sed -n "${pick}p")
  [[ -z "$chosen" || ! -d "$chosen" ]] && { err "Не найден снимок #$pick"; pause; return 1; }

  echo
  echo -e "${R}ВНИМАНИЕ:${N} восстановление перезапишет текущее состояние:"
  echo "  • $XUI_DB (инбаунды и настройки панели)"
  echo "  • /etc/nginx (все сайты и стримы)"
  echo "  • правила UFW/iptables"
  echo "  • /etc/fail2ban (если был в снимке)"
  echo "  • systemd units стека (stack-heal, x-ui.service)"
  echo "  • /etc/letsencrypt/renewal + renewal-hooks"
  echo
  local sure=""
  ask sure "Для подтверждения введи YES" "" '^YES$'
  [[ "$sure" == "YES" ]] || { log "Отменено"; pause; return 0; }
  audit "rollback: восстановление из pre-install snapshot $chosen"

  log "Бэкап текущего состояния перед восстановлением…"
  take_pre_install_snapshot >/dev/null 2>&1 || true

  log "Остановка сервисов…"
  systemctl stop x-ui 2>/dev/null || true
  systemctl stop nginx 2>/dev/null || true
  [[ -n "$ADG_SERVICE" ]] && systemctl stop "$ADG_SERVICE" 2>/dev/null || true

  if [[ -f "$chosen/x-ui.db" && -n "$XUI_DB" ]]; then
    # WAL/SHM от текущей БД нельзя оставлять: SQLite применит их поверх
    # восстановленного снимка и вернёт старые SNI/hosts.
    sqlite3 "$XUI_DB" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
    rm -f "${XUI_DB}-wal" "${XUI_DB}-shm" 2>/dev/null || true
    cp -a "$chosen/x-ui.db" "$XUI_DB" 2>/dev/null && log "  x-ui.db восстановлен"
  fi
  if [[ -d "$chosen/etc-x-ui" ]]; then
    cp -a "$chosen/etc-x-ui/." /etc/x-ui/ 2>/dev/null || true
  fi

  if [[ -d "$chosen/nginx" ]]; then
    [[ -f "$chosen/nginx/nginx.conf" ]] && cp -a "$chosen/nginx/nginx.conf" /etc/nginx/nginx.conf 2>/dev/null
    for d in sites-available sites-enabled streams-available streams-enabled snippets conf.d; do
      if [[ -d "$chosen/nginx/$d" ]]; then
        safe_swap_dir "$chosen/nginx/$d" "/etc/nginx/$d" \
          && log "  /etc/nginx/$d восстановлен" \
          || warn "  /etc/nginx/$d НЕ восстановлен (см. выше)"
      fi
    done
    log "  /etc/nginx восстановлен"
  fi

  if [[ -d "$chosen/ufw" ]]; then
    [[ -f "$chosen/ufw/iptables.v4" ]] && iptables-restore  < "$chosen/ufw/iptables.v4" 2>/dev/null && log "  iptables v4 восстановлены"
    [[ -f "$chosen/ufw/iptables.v6" ]] && ip6tables-restore < "$chosen/ufw/iptables.v6" 2>/dev/null || true
    if [[ -d "$chosen/ufw/etc-ufw" ]]; then
      safe_swap_dir "$chosen/ufw/etc-ufw" /etc/ufw || warn "  /etc/ufw НЕ восстановлен"
      [[ -f "$chosen/ufw/ufw" ]] && cp -a "$chosen/ufw/ufw" /etc/default/ufw 2>/dev/null || true
      log "  /etc/ufw восстановлен"
    fi
  fi

  if [[ -d "$chosen/fail2ban/etc-fail2ban" ]]; then
    safe_swap_dir "$chosen/fail2ban/etc-fail2ban" /etc/fail2ban || warn "  /etc/fail2ban НЕ восстановлен"
    log "  /etc/fail2ban восстановлен"
  fi

  if [[ -d "$chosen/systemd" ]]; then
    for u in stack-heal.service stack-heal.timer x-ui.service; do
      [[ -f "$chosen/systemd/$u" ]] && cp -a "$chosen/systemd/$u" /etc/systemd/system/ 2>/dev/null
    done
    systemctl daemon-reload 2>/dev/null || true
    log "  systemd units восстановлены"
  fi

  if [[ -d "$chosen/letsencrypt" ]]; then
    safe_swap_dir "$chosen/letsencrypt/renewal" /etc/letsencrypt/renewal || warn "  letsencrypt/renewal НЕ восстановлен"
    safe_swap_dir "$chosen/letsencrypt/renewal-hooks" /etc/letsencrypt/renewal-hooks || warn "  letsencrypt/renewal-hooks НЕ восстановлен"
    [[ -f "$chosen/letsencrypt/cli.ini" ]] && cp -a "$chosen/letsencrypt/cli.ini" /etc/letsencrypt/ 2>/dev/null
    log "  letsencrypt renewal восстановлен"
  fi

  [[ -f "$chosen/stack-decoy" ]] && cp -a "$chosen/stack-decoy" /etc/logrotate.d/ 2>/dev/null || true

  if [[ -f "$chosen/AdGuardHome.yaml" && -n "$ADG_CONFIG" ]]; then
    cp -a "$chosen/AdGuardHome.yaml" "$ADG_CONFIG" 2>/dev/null && log "  AdGuardHome.yaml восстановлен"
  fi

  log "Запуск сервисов…"
  systemctl start nginx 2>/dev/null || true
  systemctl start x-ui 2>/dev/null || true
  [[ -n "$ADG_SERVICE" ]] && systemctl start "$ADG_SERVICE" 2>/dev/null || true
  systemctl restart fail2ban 2>/dev/null || true
  nginx -t >/dev/null 2>&1 && log "  nginx -t OK" || warn "  nginx -t провалился — проверь конфиг"

  line
  log "Восстановление из pre-install завершено: $chosen"
  line
  pause
}

# =====================================================================
# БЭКАП
# =====================================================================
# Домен панели из последнего бэкапа стека — для переезда на новый сервер.
# Ищем stack-backup-*.tar.gz в $BACKUP_DIR и /root, достаём из архива x-ui.db
# и читаем webDomain/subDomain. Печатает домен или пусто (ошибки — молча).
backup_peek_panel_domain() {
  local f="" cand
  for cand in "$BACKUP_DIR"/stack-backup-*.tar.gz /root/stack-backup-*.tar.gz; do
    [[ -f "$cand" ]] || continue
    [[ -z "$f" || "$cand" -nt "$f" ]] && f="$cand"
  done
  [[ -z "$f" ]] && return 0
  # ВАЖНО (pipefail): список файлов берём ЦЕЛИКОМ, затем grep по переменной —
  # `tar | grep -m1` роняет tar по SIGPIPE и затирает результат.
  local tlist member=""
  tlist=$(tar tzf "$f" 2>/dev/null) || tlist=""
  member=$(printf '%s\n' "$tlist" | grep -m1 -E '(^|/)x-ui\.db$') || member=""
  [[ -z "$member" ]] && return 0
  local tmp
  tmp=$(mktemp -d 2>/dev/null) || return 0
  tar xzf "$f" -C "$tmp" "$member" 2>/dev/null || { rm -rf "$tmp"; return 0; }
  local dbf="$tmp/$member" d=""
  if command -v sqlite3 >/dev/null 2>&1; then
    d=$(sqlite3 "$dbf" "SELECT value FROM settings WHERE key='webDomain';" 2>/dev/null | tr -d '[:space:]')
    [[ -z "$d" || "$d" == "null" ]] && \
      d=$(sqlite3 "$dbf" "SELECT value FROM settings WHERE key='subDomain';" 2>/dev/null | tr -d '[:space:]')
  elif command -v python3 >/dev/null 2>&1; then
    d=$(python3 - "$dbf" <<'PYBK' 2>/dev/null
import sqlite3, sys
try:
    con = sqlite3.connect(sys.argv[1])
    for k in ("webDomain", "subDomain"):
        r = con.execute("SELECT value FROM settings WHERE key=?", (k,)).fetchone()
        if r and r[0] and str(r[0]).strip() not in ("", "null"):
            print(str(r[0]).strip()); break
except Exception:
    pass
PYBK
)
    d=$(printf '%s' "$d" | tr -d '[:space:]')
  fi
  rm -rf "$tmp"
  [[ "$d" =~ ^[a-zA-Z0-9.-]+$ ]] && printf '%s' "$d"
  return 0
}

backup_config() {
  line; echo -e "${B}   БЭКАП${N}"; line
  mkdir -p "$BACKUP_DIR" 2>/dev/null || true
  local ts file
  ts=$(date +%F_%H%M%S)
  file="$BACKUP_DIR/stack-backup-$ts.tar.gz"
  local -a files=(
    /etc/nginx/nginx.conf /etc/nginx/streams-enabled/ /etc/nginx/sites-enabled/
    "$XUI_DB" /etc/letsencrypt/renewal/
    /etc/fail2ban/jail.d/decoy-login.local
    /etc/fail2ban/filter.d/decoy-login.conf
  )
  [[ -n "$ADG_CONFIG" && -f "$ADG_CONFIG" ]] && files+=("$ADG_CONFIG")
  if ! tar czf "$file" "${files[@]}" 2>/dev/null; then
    rm -f "$file"
    err "Бэкап не создан: tar завершился с ошибкой"
    pause
    return 1
  fi
  sha256sum "$file" > "$file.sha256" 2>/dev/null || true
  log "Бэкап: $file"
  ls -lh "$file" 2>/dev/null || true
  pause
}

restore_config() {
  line; echo -e "${B}   ВОССТАНОВЛЕНИЕ${N}"; line
  mkdir -p "$BACKUP_DIR" 2>/dev/null || true
  ls -1t "$BACKUP_DIR"/stack-backup-*.tar.gz 2>/dev/null | nl -w2 -s') ' || { warn "Нет бэкапов"; pause; return 0; }
  local choice=""
  ask choice "Номер (0 — отмена)" "0" '^[0-9]+$'
  [[ "$choice" == 0 ]] && return 0
  local file=""
  file=$(ls -1t "$BACKUP_DIR"/stack-backup-*.tar.gz 2>/dev/null | sed -n "${choice}p" || true)
  [[ -z "$file" || ! -f "$file" ]] && { err "Не найден"; return 1; }
  askyn confirm "Восстановить из $file?" "n"
  [[ "$confirm" == true ]] || return 0
  audit "restore: восстановление конфигурации из $(basename "$file")"
  backup_config >/dev/null 2>&1 || true
  systemctl stop nginx 2>/dev/null || true
  systemctl stop x-ui  2>/dev/null || true
  [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]] && systemctl stop "$ADG_SERVICE" 2>/dev/null || true
  tar xzf "$file" -C / 2>/dev/null && log "Файлы восстановлены"
  # Полный откат: убираем артефакты стека, которых в бэкапе нет — иначе
  # остаётся полу-настроенный стек и п.1 решает, что «уже всё настроено».
  local tlist _a
  tlist=$(tar tzf "$file" 2>/dev/null) || tlist=""
  for _a in "$STACK_CONF" \
            /etc/nginx/streams-available/sni-router.conf \
            /etc/nginx/streams-enabled/sni-router.conf \
            /etc/systemd/system/stack-heal.timer \
            /etc/systemd/system/stack-heal.service \
            /etc/letsencrypt/stack-domains.txt \
            /root/stack-frozen.txt \
            /etc/x-ui/x-ui.db /usr/local/x-ui/x-ui.db /opt/x-ui/x-ui.db; do
    if [[ -e "$_a" ]] && absent_in_list "$tlist" "$_a"; then
      rm -f "$_a" 2>/dev/null && log "  убрано (в бэкапе отсутствует): $_a"
    fi
  done
  [[ -e /etc/systemd/system/stack-heal.timer ]] || { systemctl disable --now stack-heal.timer 2>/dev/null || true; systemctl daemon-reload 2>/dev/null || true; }
  nginx -t 2>/dev/null && systemctl start nginx && log "Nginx запущен"
  systemctl start x-ui 2>/dev/null || true
  [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]] && systemctl start "$ADG_SERVICE" 2>/dev/null || true
  systemctl restart fail2ban 2>/dev/null || true
  # Переезд на новый сервер: в бэкапе возятся только renewal-конфиги, самих
  # сертов (live/) нет — панель осталась бы без TLS. Предлагаем сразу
  # пересобрать мультисерт из восстановленного домена/SNI-карты.
  if ! ls /etc/letsencrypt/live/*/fullchain.pem >/dev/null 2>&1; then
    warn "Сертификаты на этом сервере не выпущены (в бэкапе только renewal-конфиги)"
    local rcert=""
    askyn rcert "Пересобрать мультисерт из доменов бэкапа сейчас? (DNS уже должен указывать на этот сервер)" "y"
    [[ "$rcert" == true ]] && { CERT_DEFER=0; cert_batch_flush; }
  fi
  pause
}

# =====================================================================
# ПЕРЕЕЗД ДОМЕНА ПАНЕЛИ: серт + БД (webDomain/hosts) + nginx (блоки/map)
# + decoy-маркер + credentials. Старый серт опционально отзывается.
# =====================================================================
panel_domain_migrate() {
  line; echo -e "${B}   ПЕРЕЕЗД ДОМЕНА ПАНЕЛИ${N}"; line
  [[ -f "$XUI_DB" ]] || { err "x-ui.db не найден"; pause; return 1; }
  local old=""; old=$(xui_get webDomain 2>/dev/null | tr -d '[:space:]')
  if [[ -z "$old" || "$old" == "null" ]]; then
    ask old "Текущий домен панели (не найден в БД)" "" '^[a-zA-Z0-9.-]+$'
  fi
  [[ -z "$old" ]] && { warn "Отмена"; pause; return 0; }
  local new=""
  ask new "НОВЫЙ домен панели" "" '^[a-zA-Z0-9.-]+$'
  [[ -z "$new" || "$new" == "$old" ]] && { warn "Отмена"; pause; return 0; }

  echo
  echo "  Будет сделано:"
  echo "   • серт для $new (certbot, с текущим email LE)"
  echo "   • панель: webDomain → $new (stop → edit → start)"
  echo "   • hosts-записи: address $old → $new (ссылки подписок обновятся сами)"
  echo "   • nginx: stack.conf + SNI-map, маркер decoy панели, credentials-файл"
  if check_domain_points_to_server "$new" >/dev/null 2>&1; then
    ok "DNS: $new указывает на этот сервер"
  else
    local go=""
    askyn go "DNS: $new НЕ указывает на сервер (или не резолвится). Продолжить?" "n"
    [[ "$go" == true ]] || { pause; return 0; }
  fi
  local go=""
  askyn go "Начать переезд $old → $new?" "n"
  [[ "$go" == true ]] || { pause; return 0; }
  auto_backup_stack >/dev/null 2>&1 || true

  # 1) серт нового домена (уважает заморозку п.25 — снял freeze, если надо)
  cert_issue "$new" || warn "Серт $new не выпущен — панель временно на старом серте; повтори п.10 позже"

  # 2) БД панели: webDomain + hosts
  systemctl stop x-ui 2>/dev/null || true
  sqlite3 "$XUI_DB" "UPDATE settings SET value='$new' WHERE key='webDomain';" 2>/dev/null || true
  # только локальные hosts без привязки к узлам: hosts узлов (другая панель) не наши
  local _lh_mig _lng_mig
  _lh_mig=$(xui_local_host_row_sql)
  _lng_mig=$(_xui_host_ng_guard)
  sqlite3 "$XUI_DB" "UPDATE hosts SET address='$new' WHERE address='$old' AND $_lh_mig AND $_lng_mig;" 2>/dev/null || true

  # 3) nginx: панельные вхождения old → new (домен панели нигде больше не используется)
  local oesc="${old//./\\.}"
  local confs=("$STACK_CONF" "$SNI_CONF")
  local cf
  for cf in "${confs[@]}"; do
    [[ -f "$cf" ]] && cp -a "$cf" "$cf.bak-migrate-$(date +%Y%m%d-%H%M%S)"
  done
  sed -i "s/$oesc/$new/g" "$STACK_CONF" 2>/dev/null || true
  [[ -f "$SNI_CONF" ]] && sed -i "s/$oesc/$new/g" "$SNI_CONF" 2>/dev/null || true
  [[ -f /root/panel-credentials.txt ]] && sed -i "s/$oesc/$new/g" /root/panel-credentials.txt 2>/dev/null || true

  if nginx -t >/dev/null 2>&1; then
    nginx_reload || true
  else
    err "nginx -t не прошёл после замены — откатываю конфиги:"
    nginx -t 2>&1 | tail -4 | sed 's/^/    /'
    for cf in "${confs[@]}"; do
      local bak; bak=$(ls -t "$cf".bak-migrate-* 2>/dev/null | head -1)
      [[ -n "$bak" ]] && cp -a "$bak" "$cf"
    done
    systemctl start x-ui 2>/dev/null || true
    pause; return 1
  fi
  systemctl start x-ui 2>/dev/null || true

  # 4) старый серт — предложить убрать
  if cert_paths "$old" >/dev/null 2>&1; then
    local del=""
    askyn del "Отозвать и удалить старый серт $old? (клиенты должны перейти на $new)" "n"
    if [[ "$del" == true ]]; then
      certbot delete --cert-name "$old" -n >/dev/null 2>&1 \
        && log "Старый серт $old удалён" \
        || warn "Не удалось удалить серт $old — удали вручную: certbot delete --cert-name $old"
    fi
  fi

  echo
  ok "Переезд завершён: панель и подписки теперь на $new"
  warn "  • проверь панель и подписку в браузере (Ctrl+F5)"
  warn "  • у клиентов обнови ссылки (или просто перечитай подписку — URL меняется на $new)"
  warn "  • если decoy панели показывал старый домен в тексте — смени шаблон п.4"
  audit "panel: домен панели $old → $new"
  pause
}

certs_menu() {
  while :; do
  clear
  line; echo -e "${B}   СЕРТИФИКАТЫ${N}"; line
  # активный серт панели из настроек x-ui (в т.ч. выпущенный через меню x-ui)
  local db_line dc dk dd
  db_line=$(panel_cert_from_db) || true
  if [[ -n "$db_line" ]]; then
    dc="${db_line%% *}"; dk=$(echo "$db_line" | awk '{print $2}'); dd=$(echo "$db_line" | awk '{print $3}')
    echo -e "  ${G}▸ Активный серт панели (вписан в x-ui):${N} ${dd:-домен не определён}"
    echo "      cert: $dc"
    echo "      key:  $dk"
    echo "      действует до: $(openssl x509 -noout -enddate -in "$dc" 2>/dev/null | cut -d= -f2)"
  else
    echo "  ▸ Активный серт панели: в настройках x-ui не найден"
  fi
  echo
  certbot certificates 2>/dev/null | grep -E 'Certificate Name|Domains|Expiry' | sed 's/^/  /' || true
  echo
  echo "  Wildcard Cloudflare: ${WILDCARD_DOMAIN:-выключен}  |  токен: ${CF_CREDS}"
  echo
  echo "  1) Обновить все сертификаты (renew)"
  echo "  2) Dry-run продления"
  echo "  3) Выпустить wildcard (Cloudflare DNS-01)"
  echo "  4) Wildcard вкл/выкл"
  echo "  5) Выпуск серта через меню x-ui (освободить :80)"
  echo "  6) Показать домены и серты (обзор)"
  echo "  7) Сбросить email Let's Encrypt (спросить заново)"
  echo "  8) Переезд домена панели (серт/БД/hosts/nginx)"
  echo "  9) Пересобрать мультисерт из доменов панели/инбаундов"
  echo "  10) Добавить домен в мультисписок"
  echo "  11) Удалить домен из мультисписка"
  echo "  12) Аудит сертов — где что используется"
  echo "  13) Удалить серт по имени (с предупреждениями)"
  echo "  14) Логика выпуска сертификатов (A/B)"
  echo "  15) Очистка сирот (линии, которые нигде не используются)"
  echo "  16) Очистка дублей -0001"
  echo "  17) Аудит линий (SAN файла vs серт)"
  echo "  18) Убрать дубли покрытия (домен в линии + персональный серт)"
  echo "  0) Назад"
  line
  local action=""
  read -rp "$(echo -e "${B}Выбор:${N} ")" action || action="0"
  [[ "$action" == "0" ]] && return 0
  case "$action" in
    1) certs_renew_run ;;
    2) certs_renew_run dry ;;
    3) cert_wildcard_issue ;;
    4) wildcard_toggle ;;
    5) xui_cert_menu_helper ;;
    6) certs_view ;;
    7) le_email_forget; log "Email сброшен — при следующем выпуске спросит заново"; pause ;;
    8) panel_domain_migrate ;;
    9) cert_domains_load; log "Доменов в списке: ${#CERT_DOMAINS[@]}"; CERT_DEFER=0; cert_batch_flush; pause ;;
    10) certs_domain_add_manual ;;
    11) certs_domain_remove_manual ;;
    12) cert_audit ;;
    13) cert_delete_menu ;;
    14) cert_mode_menu ;;
    15) cert_lines_cleanup ;;
    16) cert_dedup_0001 ;;
    17) cert_lines_audit ;;
    18) cert_cover_dedup ;;
    0) return 0 ;;
    *) sleep 1 ;;
  esac
  done
}
decoy_stats() {
  [[ -s "$DECOY_LOG_ACCESS" ]] || { warn "Лог деко-доступов пуст"; pause; return 0; }
  python3 - "$DECOY_LOG_ACCESS" <<'PY'
import sys, time, re, collections
cut = time.time() - 86400
hits = 0
ips = collections.Counter()
hosts = collections.Counter()
paths = collections.Counter()
for line in open(sys.argv[1], errors="replace"):
    m = re.match(r'(\S+) \[([^]]+)\] "([^"]*)" (\d+) "([^"]*)" host=(\S+)', line)
    if not m:
        continue
    try:
        t = time.mktime(time.strptime(m.group(2).split(" +")[0], "%d/%b/%Y:%H:%M:%S"))
    except Exception:
        continue
    if t < cut:
        continue
    hits += 1
    ips[m.group(1)] += 1
    hosts[m.group(6)] += 1
    p = m.group(3).split(" ")[1] if len(m.group(3).split(" ")) > 1 else "/"
    paths[p[:60]] += 1
print(f"  Запросов за 24ч: {hits}")
print(f"  Уникальных IP:   {len(ips)}")
if hosts:
    print("  По доменам:")
    for h, c in hosts.most_common(10):
        print(f"    {h:40s} {c}")
if paths:
    print("  Топ путей:")
    for p, c in paths.most_common(8):
        print(f"    {p:42s} {c}")
if ips:
    print("  Топ IP:")
    for ip, c in ips.most_common(8):
        print(f"    {ip:42s} {c}")
PY
  pause
}

# забанить всех, кто открывал decoy за N часов
decoy_ban_watchers() {
  local hrs="" ips="" own_ip
  ask hrs "За сколько часов (1-168)" "24" '^[0-9]{1,3}$'
  ips=$(python3 - "$DECOY_LOG_ACCESS" "$hrs" <<'PY'
import sys, time, re
cut = time.time() - int(sys.argv[2]) * 3600
seen = []
for line in open(sys.argv[1], errors="replace"):
    m = re.match(r'(\S+) \[([^]]+)\] ', line)
    if not m:
        continue
    try:
        t = time.mktime(time.strptime(m.group(2).split(" +")[0], "%d/%b/%Y:%H:%M:%S"))
    except Exception:
        continue
    if t >= cut and m.group(1) not in seen:
        seen.append(m.group(1))
print(" ".join(seen))
PY
)
  [[ -z "$ips" ]] && { warn "Никого не нашлось"; pause; return 0; }
  own_ip=$(curl -s --max-time 3 https://api.ipify.org 2>/dev/null || true)
  echo "  Найдены IP:"
  local ip banned=0 skipped=0
  for ip in $ips; do
    if [[ "$ip" == "$own_ip" ]]; then
      echo "    $ip  (твой сервер/выход — пропущен)"; skipped=$((skipped+1))
    else
      echo "    $ip"
    fi
  done
  local conf="false"
  askyn conf "Забанить все НЕ-серверные IP в jail decoy-login?" "n"
  if [[ "$conf" == true ]]; then
    for ip in $ips; do
      [[ "$ip" == "$own_ip" ]] && continue
      fail2ban-client set decoy-login banip "$ip" >/dev/null 2>&1 && banned=$((banned+1))
    done
    log "Забанено: $banned"
  fi
  pause
}

security_menu() {
  line; echo -e "${B}   БЕЗОПАСНОСТЬ — БАНЫ, DECOY-ЛОГИНЫ, FAIL2BAN${N}"; line

  # --- деко-логины (jail decoy-login) ---
  echo -e "${B}▸ Декои (jail decoy-login)${N}"
  fail2ban-client status decoy-login 2>/dev/null | sed 's/^/  /' || echo "  jail не активен"
  local ips=""
  ips=$(fail2ban-client get decoy-login banip 2>/dev/null || true)
  echo "  Забаненные IP:"
  [[ -n "$ips" ]] && echo "$ips" | tr ' ' '\n' | sed 's/^/    /' || echo "    —"

  # --- остальные jail (sshd и пр.) ---
  local jails j
  jails=$(fail2ban-client status 2>/dev/null | sed -n 's/^.*Jail list:\s*//p' | tr ',' ' ')
  for j in $jails; do
    [[ "$j" == "decoy-login" ]] && continue
    echo
    echo -e "${B}▸ jail: $j${N}"
    fail2ban-client status "$j" 2>/dev/null | sed 's/^/  /'
  done

  echo
  echo "  1) Разбанить IP"
  echo "  2) Разбанить все (во всех jail)"
  echo "  3) Очистить лог деко-попыток"
  echo "  4) Добавить IP в whitelist (ignoreip)"
  echo "  5) Статистика decoy-посещений (24ч)"
  echo "  6) Забанить всех, кто открывал decoy"
  echo "  7) Включить jail recidive (рецидивисты — бан на неделю)"
  echo "  8) Живой лог fail2ban (tail -f)"
  echo "  0) Назад"
  line
  local c=""
  read -rp "$(echo -e "${B}Выбор:${N} ")" c || c="0"
  case "$c" in
    5) decoy_stats ;;
    6) decoy_ban_watchers ;;
    7) f2b_recidive_setup; pause ;;
    8) f2b_tail ;;
    1)
      local jj="" ip=""
      ask jj "Jail (Enter — decoy-login)" "decoy-login" '^[A-Za-z0-9_-]*$'
      [[ -z "$jj" ]] && jj="decoy-login"
      ask ip "IP для разбана" "" '^[0-9a-fA-F.:]+$'
      fail2ban-client set "$jj" unbanip "$ip" >/dev/null 2>&1 && { log "Разбанен: $ip (jail $jj)"; audit "f2b: unban $ip (jail $jj)"; } || err "Не получилось — проверь jail и IP"
      pause
      ;;
    2)
      local ca=""
      askyn ca "Снять ВСЕ баны во всех jail?" "n"
      [[ "$ca" == true ]] && { fail2ban-client unban --all >/dev/null 2>&1 && { log "Все баны сняты"; audit "f2b: unban all"; } || err "Не вышло (похоже, старый fail2ban)"; }
      pause
      ;;
    3)
      : > "$DECOY_LOG_ACCESS" 2>/dev/null || true
      systemctl restart fail2ban 2>/dev/null || true
      log "Лог деко-попыток очищен, fail2ban перезапущен"
      pause
      ;;
    4)
      local wip="" f="/etc/fail2ban/jail.local"
      ask wip "IP или подсеть для whitelist (напр. 203.0.113.5)" "" '^[0-9a-fA-F.:/]{3,45}$'
      if [[ -f "$f" ]]; then
        if grep -qE "^ignoreip" "$f" 2>/dev/null; then
          if grep -E "^ignoreip" "$f" | grep -qw "$wip"; then
            warn "Этот IP уже в whitelist"
          else
            sed -i "s|^\(ignoreip.*\)$|\1 $wip|" "$f"
            systemctl restart fail2ban 2>/dev/null || true
            log "Whitelist обновлён (+$wip), fail2ban перезапущен — этот IP больше не забанят"
          fi
        else
          printf '\nignoreip = 127.0.0.1/8 %s\n' "$wip" >> "$f"
          systemctl restart fail2ban 2>/dev/null || true
          log "Whitelist создан (+$wip), fail2ban перезапущен"
        fi
      else
        err "$f не найден — fail2ban настраивается в п.1"
      fi
      pause
      ;;
  esac
}

# ─────────────────────────────────────────────────────────────────────────────
# DNS Xray/LucX — глобальный шаблон панели
# Совместимо с xrayTemplateConfig LucX/3x-ui. Если установленная панель
# не хранит шаблон в БД, используем её фактический config.json как fallback.
# ─────────────────────────────────────────────────────────────────────────────
# Валидация пользовательских значений и реальная проверка DoH.
# Regex в ask() проверяет только форму ввода; здесь проверяем смысл:
# диапазоны IPv4, hostname, URL и ответ DNS-сервера. Иначе пользователь
# мог ввести формально подходящее, но заведомо нерабочее значение.
dns_validate_ipv4() {
  local ip="$1" oct
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  IFS=. read -r -a octs <<< "$ip"
  for oct in "${octs[@]}"; do
    (( oct <= 255 )) || return 1
  done
  return 0
}
dns_validate_hostname() {
  local h="$1"
  [[ -n "$h" && "$h" != .* && "$h" != *.*. && "$h" != *..* ]] || return 1
  [[ "$h" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || return 1
  [[ ${#h} -le 253 ]] || return 1
  return 0
}
dns_validate_doh() {
  local url="$1" host="$2" ip="$3" parsed_host code body q endpoint_host
  dns_validate_ipv4 "$ip" || { err "IPv4 DoH некорректен или содержит октет >255: $ip"; return 1; }
  [[ -n "$host" ]] || { err "DoH host не задан"; return 1; }
  for endpoint_host in $host; do
    dns_validate_hostname "$endpoint_host" || { err "DoH host некорректен: $endpoint_host"; return 1; }
  done
  [[ "$url" =~ ^https://[^/[:space:]]+/[^[:space:]]+$ ]] || {
    err "URL DoH должен быть HTTPS-адресом с путём, например https://dns.example/dns-query"; return 1;
  }
  parsed_host="${url#https://}"; parsed_host="${parsed_host%%/*}"
  [[ " $host " == *" $parsed_host "* ]] || {
    err "Host ($host) не содержит host из URL DoH ($parsed_host)"; return 1;
  }
  endpoint_host="$parsed_host"
  # Запрос A для example.com: проверяем именно DNS-ответ, а не просто TCP/HTTP.
  q='q80BAAABAAAAAAAAA3d3dwZnb29nbGUDY29tAAABAAE'
  body=$(mktemp /tmp/stack-doh-test.XXXXXX) || return 1
  code=$(curl -4 -ksS --max-time 8 --retry 1 --resolve "${endpoint_host}:443:${ip}" \
    -H 'accept: application/dns-message' \
    -H 'content-type: application/dns-message' \
    -o "$body" -w '%{http_code}' "${url}?dns=${q}" 2>/dev/null || true)
  if [[ "$code" != "200" ]] || ! python3 - "$body" <<'PYDNSCHECK'
import sys
p=sys.argv[1]
data=open(p,'rb').read()
# DNS header: 12 bytes; QR=1, RCODE=0, минимум один ответ.
ok=(len(data)>=12 and (data[2] & 0x80) and (data[3] & 0x0f)==0 and int.from_bytes(data[6:8],'big')>0)
raise SystemExit(0 if ok else 1)
PYDNSCHECK
  then
    rm -f "$body"
    err "DoH не прошёл реальную DNS-проверку: $url через $ip (HTTP $code, ответ не содержит успешный A-ответ)"
    return 1
  fi
  rm -f "$body"
  ok "DoH отвечает и реально резолвит DNS: $url → $ip"
  return 0
}

xray_dns_apply() {
  local mode="$1" doh_url="${2:-}" doh_host="${3:-}" doh_ip="${4:-}"
  case "$mode" in
    1) doh_url=""; doh_host=""; doh_ip="" ;;
    2) doh_url="https://cloudflare-dns.com/dns-query"; doh_host="cloudflare-dns.com one.one.one.one"; doh_ip="1.1.1.1" ;;
    3) doh_url="https://dns.google/dns-query"; doh_host="dns.google"; doh_ip="8.8.8.8" ;;
    4) doh_url="https://dns.quad9.net/dns-query"; doh_host="dns.quad9.net"; doh_ip="9.9.9.9" ;;
    5|6) [[ -n "$doh_url" && -n "$doh_host" && -n "$doh_ip" ]] || { err "Для пользовательского DoH нужны URL, host и IP"; return 1; } ;;
    *) err "Неизвестный профиль DNS"; return 1 ;;
  esac
  if [[ "$mode" != "1" ]]; then
    # Проверяем до остановки x-ui и до записи БД: ошибочный URL, host или IP
    # не должен оставлять панель без рабочего DNS.
    dns_validate_doh "$doh_url" "$doh_host" "$doh_ip" || return 1
  fi
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || { err "x-ui.db не найден — DNS не изменён"; return 1; }
  # Если панель ещё не создала шаблон, инициализируем его из фактического
  # рабочего config.json. Это безопаснее, чем писать усечённый шаблон: api,
  # blackhole, direct и существующие routing.rules переносятся целиком.
  local has_template=0
  if sqlite3 "$XUI_DB" \
      "SELECT 1 FROM settings WHERE key='xrayTemplateConfig' AND value IS NOT NULL AND value<>'' LIMIT 1;" \
      2>/dev/null | grep -q '^1$'; then
    has_template=1
  fi
  if [[ "$has_template" -eq 0 && -f /usr/local/x-ui/bin/config.json ]]; then
    local seed_backup="$BACKUP_DIR/xray-template-seed-$(date +%Y%m%d-%H%M%S)-$$.db"
    mkdir -p "$BACKUP_DIR" 2>/dev/null || true
    cp -a "$XUI_DB" "$seed_backup" 2>/dev/null || {
      err "Не удалось создать backup x-ui.db — DNS не изменён"
      return 1
    }
    systemctl stop x-ui >/dev/null 2>&1 || true
    XRAY_CONFIG_SOURCE=/usr/local/x-ui/bin/config.json python3 - "$XUI_DB" <<'PYXSEED'
import json, os, sqlite3, sys
path, source = sys.argv[1], os.environ["XRAY_CONFIG_SOURCE"]
with open(source, encoding="utf-8") as fh:
    cfg = json.load(fh)
if not isinstance(cfg, dict):
    raise SystemExit("config.json: корень не является объектом")
outbounds = cfg.get("outbounds") if isinstance(cfg.get("outbounds"), list) else []
tags = {x.get("tag") for x in outbounds if isinstance(x, dict)}
if not {"direct", "blocked"}.issubset(tags):
    raise SystemExit("config.json: отсутствуют обязательные outbound direct/blocked")
routing = cfg.get("routing")
if not isinstance(routing, dict) or not isinstance(routing.get("rules"), list):
    raise SystemExit("config.json: отсутствует routing.rules")
value = json.dumps(cfg, ensure_ascii=False, indent=2)
con = sqlite3.connect(path, timeout=30)
try:
    cur = con.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (value,))
    if cur.rowcount == 0:
        con.execute("INSERT INTO settings(key,value) VALUES('xrayTemplateConfig',?)", (value,))
    con.commit()
finally:
    con.close()
PYXSEED
    local seed_rc=$?
    systemctl start x-ui >/dev/null 2>&1 || true
    if [[ "$seed_rc" -ne 0 ]]; then
      err "Не удалось создать xrayTemplateConfig из config.json — восстанавливаю backup"
      systemctl stop x-ui >/dev/null 2>&1 || true
      cp -a "$seed_backup" "$XUI_DB" 2>/dev/null || err "Не удалось восстановить $seed_backup"
      systemctl start x-ui >/dev/null 2>&1 || true
      return 1
    fi
    log "xrayTemplateConfig инициализирован из /usr/local/x-ui/bin/config.json"
  fi
  # Сначала проверяем наличие шаблона read-only: при его отсутствии не создаём
  # лишний backup и не запускаем восстановление заведомо неизменённой БД.
  python3 - "$XUI_DB" <<'PYXPRE'
import sqlite3, sys
con=sqlite3.connect(sys.argv[1], timeout=10)
try:
    row=con.execute("SELECT 1 FROM settings WHERE key='xrayTemplateConfig' AND value IS NOT NULL AND value<>'' LIMIT 1").fetchone()
finally:
    con.close()
if not row:
    print("xrayTemplateConfig отсутствует — безопасно отменено", file=sys.stderr)
    raise SystemExit(10)
PYXPRE
  local preflight_rc=$?
  if [[ $preflight_rc -eq 10 ]]; then
    log "Изменение DNS отменено: xrayTemplateConfig отсутствует; БД не изменялась"
    return 1
  elif [[ $preflight_rc -ne 0 ]]; then
    err "Не удалось проверить xrayTemplateConfig — DNS-шаблон не изменён"
    return 1
  fi
  # Перед изменением шаблона сохраняем саму БД: это отдельная rollback-точка,
  # потому что auto_backup_stack может быть вызван не из этого меню.
  local dns_backup=""
  mkdir -p "$BACKUP_DIR" 2>/dev/null || true
  dns_backup="$BACKUP_DIR/x-ui-dns-$(date +%Y%m%d-%H%M%S)-$$.db"
  if ! cp -a "$XUI_DB" "$dns_backup" 2>/dev/null; then
    err "Не удалось создать backup x-ui.db — DNS-шаблон не изменён"
    return 1
  fi
  systemctl stop x-ui >/dev/null 2>&1 || true
  DNS_MODE="$mode" DNS_URL="$doh_url" DNS_HOSTS="$doh_host" DNS_IP="$doh_ip" \
  python3 - "$XUI_DB" <<'PYXDNS'
import json, os, sqlite3, sys
path = sys.argv[1]
mode = os.environ.get("DNS_MODE", "1")
url = os.environ.get("DNS_URL", "")
hosts = os.environ.get("DNS_HOSTS", "").split()
ip = os.environ.get("DNS_IP", "").strip()
def unwrap(cfg):
    # LucX/3x-ui может хранить конфиг как JSON-обёртку с xraySetting.
    # Возвращаем рабочий объект и способ упаковки обратно, не теряя api/rules/outbounds.
    wrappers = []
    for _ in range(8):
        if isinstance(cfg, dict) and "xraySetting" in cfg and not any(k in cfg for k in ("dns", "routing", "outbounds", "inbounds")):
            wrappers.append(cfg)
            inner = cfg["xraySetting"]
            cfg = json.loads(inner) if isinstance(inner, str) else inner
        else:
            return cfg, wrappers
    raise ValueError("слишком много вложенных xraySetting")
con = sqlite3.connect(path, timeout=30)
row = con.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig' ORDER BY id DESC LIMIT 1").fetchone()
if not row or not row[0]:
    print("xrayTemplateConfig отсутствует — безопасно отменено", file=sys.stderr)
    con.close()
    raise SystemExit(10)
try:
    container = json.loads(row[0])
    cfg, wrappers = unwrap(container)
except Exception as exc:
    print("xrayTemplateConfig повреждён или имеет неизвестный формат: %s" % exc, file=sys.stderr)
    con.close()
    raise SystemExit(10)
if not isinstance(cfg, dict):
    print("xrayTemplateConfig не является объектом — безопасно отменено", file=sys.stderr)
    con.close()
    raise SystemExit(10)
if mode == "1":
    # Только отключаем ранее заданный управляемый DNS; остальные поля сохраняем.
    cfg.pop("dns", None)
    routing = cfg.get("routing") if isinstance(cfg.get("routing"), dict) else {}
    routing["domainStrategy"] = "AsIs"
    cfg["routing"] = routing
    cfg["fakedns"] = None
else:
    routing = cfg.get("routing") if isinstance(cfg.get("routing"), dict) else {}
    routing["domainStrategy"] = "IPIfNonMatch"
    cfg["routing"] = routing
    host_map = {}
    for h in hosts:
        host_map[h] = ip
    # Self-hosted DoH (5/6) может периодически тормозить/падать (как показала
    # практика: context deadline exceeded у Xray → «VPN зависает»). Поэтому для
    # него основной — быстрый публичный Cloudflare DoH (timeout 2s), а
    # self-hosted AdGuard — резервный (подключается только при сбое основного).
    use_fallback = mode in ("5", "6")
    if use_fallback:
        for h in ("cloudflare-dns.com", "one.one.one.one"):
            host_map.setdefault(h, "1.1.1.1")
        servers = [
            {"address": "https://cloudflare-dns.com/dns-query", "skipFallback": False,
             "queryStrategy": "UseIPv4", "timeoutMs": 2000},
            {"address": url, "skipFallback": False,
             "queryStrategy": "UseIPv4", "timeoutMs": 4000},
        ]
    else:
        servers = [{"address": url, "skipFallback": True,
                    "queryStrategy": "UseIPv4", "timeoutMs": 4000}]
    cfg["dns"] = {
        "tag": "dns_inbound",
        "queryStrategy": "UseIPv4",
        "disableCache": False,
        "disableFallback": not use_fallback,
        "disableFallbackIfMatch": not use_fallback,
        "useSystemHosts": False,
        "enableParallelQuery": False,
        "serveStale": False,
        "serveExpiredTTL": 0,
        "hosts": host_map,
        "servers": servers
    }
    cfg["fakedns"] = None
    for ob in cfg.get("outbounds", []):
        if not isinstance(ob, dict) or ob.get("protocol") != "freedom" or ob.get("tag") != "direct":
            continue
        stream = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}
        sock = stream.get("sockopt") if isinstance(stream.get("sockopt"), dict) else {}
        sock["domainStrategy"] = "ForceIPv4"
        stream["sockopt"] = sock
        ob["streamSettings"] = stream
        break
# Восстанавливаем исходную обёртку LucX/3x-ui, если она была.
# Это важно: при записи внутреннего объекта нельзя терять структуру шаблона.
value_obj = cfg
for wrapper in reversed(wrappers):
    wrapper["xraySetting"] = json.dumps(value_obj, ensure_ascii=False, indent=2) if isinstance(wrapper.get("xraySetting"), str) else value_obj
    value_obj = wrapper
value = json.dumps(value_obj, ensure_ascii=False, indent=2)
con.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (value,))
if con.total_changes == 0:
    raise SystemExit("xrayTemplateConfig не обновлён")
con.commit()
try:
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)"); con.commit()
except Exception: pass
con.close()
PYXDNS
  local rc=$?
  systemctl start x-ui >/dev/null 2>&1 || true
  # Код 10 означает штатный безопасный отказ: шаблон отсутствует или
  # имеет неподдерживаемый формат. БД при этом не трогалась, restore не нужен.
  if [[ $rc -eq 10 ]]; then
    log "Изменение DNS отменено: xrayTemplateConfig отсутствует или не поддерживается; backup не восстанавливался"
    return 1
  fi
  if [[ $rc -ne 0 ]]; then
    warn "Не удалось записать xrayTemplateConfig — восстанавливаю backup $dns_backup"
    systemctl stop x-ui >/dev/null 2>&1 || true
    cp -a "$dns_backup" "$XUI_DB" 2>/dev/null || err "Не удалось восстановить $dns_backup"
    systemctl start x-ui >/dev/null 2>&1 || true
    return 1
  fi
  # x-ui генерирует итоговый config.json только после перезапуска; если сервис
  # не поднялся, возвращаем БД, чтобы не оставлять панель в полуобновлённом виде.
  if ! systemctl is-active --quiet x-ui; then
    err "x-ui не запустился после изменения DNS — восстанавливаю backup $dns_backup"
    systemctl stop x-ui >/dev/null 2>&1 || true
    cp -a "$dns_backup" "$XUI_DB" 2>/dev/null || err "Не удалось восстановить $dns_backup"
    systemctl start x-ui >/dev/null 2>&1 || true
    return 1
  fi
  if [[ "$mode" == 1 ]]; then
    log "DNS Xray: системный режим (управляемый DNS удалён), routing=AsIs"
  else
    log "DNS Xray применён: $doh_url · routing=IPIfNonMatch · queryStrategy=UseIPv4"
    [[ "$mode" == "5" || "$mode" == "6" ]] && log "  основной: Cloudflare DoH (1.1.1.1), fallback: $doh_url"
  fi
}

# Определить внешний домен AdGuard Home по фактической конфигурации.
# При отдельном SNI DoH живёт на adguard.<зона>, а не на домене панели.
xray_adguard_doh_endpoint() {
  local panel="${PANEL_DOMAIN:-}" dom="" block=""
  [[ -n "$panel" ]] || panel=$(xui_get webDomain 2>/dev/null || true)
  [[ "$panel" == "null" ]] && panel=""
  # Приоритет — реальный SNI-map: он показывает, куда nginx отправляет DoH.
  if [[ -f "$SNI_CONF" ]]; then
    dom=$(awk '$2 == "agh_backend;" {print $1; exit}' "$SNI_CONF" 2>/dev/null || true)
  fi
  if [[ -n "$dom" ]]; then
    printf '%s' "$dom"
    return 0
  fi
  # Если отдельного SNI нет, проверяем proxy AdGuard в корневом блоке панели.
  if [[ -f "$STACK_CONF" ]] && grep -q "listen 127.0.0.1:4443" "$STACK_CONF" 2>/dev/null; then
    block=$(sed -n '/listen 127\.0\.0\.1:4443/,/^}/p' "$STACK_CONF" 2>/dev/null || true)
    if grep -q "proxy_pass https://127\.0\.0\.1:" <<< "$block"; then
      printf '%s' "$panel"
      return 0
    fi
  fi
  return 1
}

xray_dns_menu() {
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || { err "x-ui.db не найден — сначала установите панель"; return 1; }
  line; echo -e "${B}   DNS В ПАНЕЛИ LUCX/3X-UI${N}"; line
  echo "  1) Системный DNS (убрать управляемый шаблон)"
  echo "  2) DoH Cloudflare (1.1.1.1)"
  echo "  3) DoH Google (8.8.8.8)"
  echo "  4) DoH Quad9 (9.9.9.9)"
  echo "  5) Self-hosted DoH AdGuard (домен из SNI, IP автоматически)"
  echo "  6) Свой DoH (ввести URL, host и IP вручную)"
  local mode="" url="" host="" ip=""
  ask mode "Профиль DNS" "2" '^[1-6]$'
  case "$mode" in
    5)
      ip=$(server_ip4)
      host=$(xray_adguard_doh_endpoint 2>/dev/null || true)
      [[ -n "$host" && -n "$ip" ]] || {
        err "Не найден внешний домен AdGuard Home в SNI/nginx-конфигурации — DNS не изменён"; return 1;
      }
      url="https://${host}/dns-query"
      echo "  Self-hosted AdGuard: $url"; echo "  hosts: $host → $ip" ;;
    6)
      ask url "URL DoH (например https://dns.example/dns-query)" "https://" '^https://[^[:space:]]+$'
      ask host "DoH host для hosts" "" '^[a-zA-Z0-9.-]+$'
      ask ip "IPv4 DoH host" "" '^([0-9]{1,3}\.){3}[0-9]{1,3}$' ;;
  esac
  xray_dns_apply "$mode" "$url" "$host" "$ip"
  pause
}

# =====================================================================
# FIREWALL
# =====================================================================

fw_allow() {
  local port="$1" proto="$2" comment="${3:-}"
  [[ -z "$port" || "$port" == "0" ]] && return 0
  local args=(allow)
  [[ -n "$comment" ]] && args+=(comment "$comment")
  ufw "${args[@]}" "$port/$proto" >/dev/null 2>&1 || true
}

# SSH «через туннель»: sshd слушает только loopback → порт наружу не открываем.
# Порт берём из SSH_PORT (sshd мог переехать с 22 — раньше проверки были на
# хардкод 22 и на кастомном порту ошибочно открывали SSH наружу).
ssh_loopback_only() {
  local sp="${SSH_PORT:-22}"
  ss -tln 2>/dev/null | grep -qE "127\.0\.0\.1:${sp}([[:space:]]|$)" && return 0
  ss -tln 2>/dev/null | grep -qE "\[::1\]:${sp}([[:space:]]|$)" && return 0
  return 1
}

# Переключение web/sub-портов x-ui между loopback и внешним слушателем.
# Используется TUI файрвола: изменение привязки и правила UFW выполняются
# одной операцией, чтобы интерфейс не показывал рассинхронизированное состояние.
xui_set_listen() {
  # Совместимость с TUI: xui_set_listen <port> <mode> и старым
  # внутренним вызовом xui_set_listen <mode>. Настройки web/sub общие.
  local mode="$1" db=""
  [[ "$mode" =~ ^[0-9]+$ ]] && mode="${2:-}"
  [[ "$mode" == "0.0.0.0" || "$mode" == "127.0.0.1" ]] || return 1
  for db in /etc/x-ui/x-ui.db /usr/local/x-ui/x-ui.db /opt/x-ui/x-ui.db; do
    [[ -f "$db" ]] && break
  done
  [[ -f "$db" ]] || { err "x-ui.db не найден"; return 1; }
  systemctl stop x-ui >/dev/null 2>&1 || true
  local ok=1
  # ВАЖНО: если ключей webListen/subListen в settings ещё нет, UPDATE меняет
  # 0 строк и «успешно» ничего не делает — при скрытии панель осталась бы на
  # 0.0.0.0 при рапорте «спрятан». После UPDATE проверяем наличие обоих ключей
  # и вставляем недостающие (upsert).
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$db" "UPDATE settings SET value='$mode' WHERE key IN ('webListen','subListen');" >/dev/null 2>&1 || ok=0
    if [[ "$ok" == 1 ]]; then
      local nkeys
      nkeys=$(sqlite3 "$db" "SELECT count(*) FROM settings WHERE key IN ('webListen','subListen');" 2>/dev/null || echo 0)
      if [[ "$nkeys" != "2" ]]; then
        sqlite3 "$db" "INSERT OR REPLACE INTO settings(key,value) VALUES('webListen','$mode'),('subListen','$mode');" >/dev/null 2>&1 || ok=0
      fi
    fi
  else
    ok=0
  fi
  if [[ "$ok" == 0 ]] && command -v python3 >/dev/null 2>&1; then
    python3 - "$db" "$mode" <<'PYX'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
cur = con.cursor()
cur.execute("UPDATE settings SET value=? WHERE key IN ('webListen','subListen')", (sys.argv[2],))
n = con.execute("SELECT count(*) FROM settings WHERE key IN ('webListen','subListen')").fetchone()[0]
if n < 2:
    cur.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('webListen',?),('subListen',?)",
                (sys.argv[2], sys.argv[2]))
con.commit(); con.close()
PYX
    ok=$?
  fi
  systemctl start x-ui >/dev/null 2>&1 || true
  [[ "$ok" == 0 ]] && return 1
  sleep 2
  return 0
}

# Порты, которые НИКОГДА не открываются наружу (служебные/системные/амлификации)
fw_port_locked() {
  local port="$1"
  case "$port" in
    53)          return 0;;  # DNS — только localhost (amplification)
    323)         return 0;;  # chrony cmdmon
    6010|6011|6012|6013|6014|6015|6016|6017|6018|6019)
                             return 0;;  # X11 forwarding sshd
    46002)       return 0;;  # служебный web csqtt (46000+2) — только localhost
    11443)       return 0;;  # tproxy (TG web-proxy): наружу ТОЛЬКО через 443;
                             # UDP-сокет здесь — HTTP/3 caddy, светить нельзя
  esac
  return 1
}

# Явное закрытие портов панели/подписок наружу (страховка при default allow)
fw_deny_panel_ports() {
  command -v ufw >/dev/null 2>&1 || return 0
  # PANEL_PORT/SUB_PORT известны после initial_setup; иначе берём из БД панели
  local pp="${PANEL_PORT:-}" sp="${SUB_PORT:-}"
  [[ -z "$pp" || "$pp" == "0" ]] && pp=$(xui_get webPort 2>/dev/null || true)
  [[ -z "$sp" || "$sp" == "0" ]] && sp=$(xui_get subPort 2>/dev/null || true)
  local p
  for p in "$pp" "$sp"; do
    [[ -z "$p" || "$p" == "0" ]] && continue
    ufw deny "$p/tcp" >/dev/null 2>&1 || true
  done
}

# Основной интерфейс firewall — сразу компактный TUI обзора сокетов и правил.
# Полное старое меню доступно клавишей m из основного TUI.
firewall_menu_legacy() {
  while :; do
    clear
    line; echo -e "${B}   ФАЙРВОЛ (UFW)${N}"; line
    echo "  Статус: $(ufw status 2>/dev/null | head -1 | awk '{print $2}' || echo unknown)"
    local pol="allowlist"
    [[ -f "$BACKUP_DIR/fw-policy" ]] && pol=$(head -n1 "$BACKUP_DIR/fw-policy" 2>/dev/null | tr -d '[:space:]')
    [[ "$pol" != "hideonly" ]] && pol="allowlist"
    local pol_desc="allowlist — «всё закрыть, кроме списка» (reset + только нужное)"
    [[ "$pol" == "hideonly" ]] && pol_desc="hide-only — «закрыть только спрятанное» (без reset, deny для панельных/11443)"
    echo "  Политика: $pol_desc"
    echo
    declare -A REQ=()
    # SSH только через туннель? (sshd слушает loopback) — 22 наружу не открываем
    if ss -tln 2>/dev/null | grep -qE '127\.0\.0\.1:22([[:space:]]|$)'; then
      echo "  SSH: только через туннель (loopback) — 22 наружу не открываем"
    else
      REQ["tcp:$SSH_PORT"]="SSH"
    fi
    # tcp/80 НЕ открываем: сертификаты — wildcard через DNS-хук (DNS-01),
    # HTTP-01 не нужен; при необходимости открыть разово: ufw allow 80/tcp
    systemctl is-active --quiet nginx 2>/dev/null && REQ["tcp:443"]="HTTPS/SNI"
    # UDP — только инбаунды из БД панели (сокеты чрезмерно шумят: ephemeral)
    local up
    for up in $(udp_inbound_ports); do
      fw_port_locked "$up" && continue
      REQ["udp:$up"]="udp-инбаунд (панель)"
    done
    # СВОИ порты (п.9): то, что запрещено закрывать любой политикой (файл прото/порт)
    declare -A EXTRA=()
    if [[ -s "$BACKUP_DIR/fw-extra" ]]; then
      local ex_proto ex_port
      while IFS=/ read -r ex_proto ex_port; do
        [[ "$ex_proto" =~ ^(tcp|udp)$ && "$ex_port" =~ ^[0-9]+$ ]] || continue
        EXTRA["${ex_proto}:${ex_port}"]="свой порт — не закрывать"
      done < "$BACKUP_DIR/fw-extra"
    fi

    echo "▸ Открытыми БУДУТ:"
    local k
    for k in $(printf '%s\n' "${!REQ[@]}" | sort -t: -k1,1 -k2,2n); do
      printf "  %-6s %-6s %s\n" "${k%%:*}" "${k##*:}" "${REQ[$k]}"
    done
    if [[ ${#EXTRA[@]} -gt 0 ]]; then
      echo "▸ Плюс СВОИ порты (п.9 — политиками не закрываются):"
      for k in $(printf '%s\n' "${!EXTRA[@]}" | sort -t: -k1,1 -k2,2n); do
        printf "  %-6s %-6s %s\n" "${k%%:*}" "${k##*:}" "${EXTRA[$k]}"
      done
    fi
    echo
    line
    echo "  1) ПРИМЕНИТЬ"
    echo "  2) Включить UFW"
    echo "  3) Выключить UFW"
    echo "  4) Показать правила"
    echo "  5) Удалить правило по номеру"
    echo "  6) Сменить политику файрвола"
    echo "  7) Снимок состояния"
    echo "  8) Восстановить из снимка"
    echo "  9) Свои порты — добавить/убрать (не закрываются политиками)"
    echo "  10) Обзор портов: сокет × правило UFW (быстрый список)"
    echo "  0) Назад"
    line
    local c=""
    read -rp "$(echo -e "${B}Выбор:${N} ")" c || c="0"
    case "$c" in
      1)
        if [[ "$pol" == "hideonly" ]]; then
          askyn confirm "Применить hide-only? (правила НЕ сбрасываются: панельные/11443 закрываются явно)" "n"
          [[ "$confirm" == true ]] || continue
          save_firewall_state
          if ! ssh_loopback_only; then
            fw_allow "$SSH_PORT" tcp "SSH"
          fi
          systemctl is-active --quiet nginx 2>/dev/null && fw_allow 443 tcp "HTTPS/SNI"
          # свои порты открываем явно (idempotent) — политикой не закрываются
          local kk
          for kk in "${!EXTRA[@]}"; do
            fw_allow "${kk##*:}" "${kk%%:*}" "свой порт"
          done
          local hp
          for hp in "$(xui_get webPort 2>/dev/null)" "$(xui_get subPort 2>/dev/null)" 11443; do
            [[ -z "$hp" || "$hp" == "0" ]] && continue
            ufw delete allow "$hp/tcp" >/dev/null 2>&1 || true
            ufw delete allow "$hp/udp" >/dev/null 2>&1 || true
            ufw deny "$hp/tcp" >/dev/null 2>&1 || true
          done
          fw_deny_panel_ports
          ufw --force enable >/dev/null 2>&1 || true
          log "hide-only применено: панельные/служебные закрыты явно, остальное не тронуто"
        else
          askyn confirm "Применить? (allowlist: reset + открыть только список ниже)" "n"
          [[ "$confirm" == true ]] || continue
          save_firewall_state
          ufw --force reset >/dev/null 2>&1 || true
          ufw default deny incoming >/dev/null 2>&1 || true
          ufw default allow outgoing >/dev/null 2>&1 || true
          # SSH-туннель: если sshd слушает только loopback — наружу не открываем
          if ! ssh_loopback_only; then
            fw_allow "$SSH_PORT" tcp "SSH"
          else
            ufw delete allow "${SSH_PORT}/tcp" >/dev/null 2>&1 || true
          fi
          for k in "${!REQ[@]}"; do
            local pr="${k%%:*}" pt="${k##*:}"
            [[ "$pr:$pt" == "tcp:$SSH_PORT" ]] && continue
            fw_allow "$pt" "$pr" "${REQ[$k]}"
          done
          # свои порты — всегда открыты (после reset их нужно вернуть)
          local kk
          for kk in "${!EXTRA[@]}"; do
            fw_allow "${kk##*:}" "${kk%%:*}" "свой порт"
          done
          # порты панели/подписок наружу закрыты явно (они живут на 127.0.0.1)
          fw_deny_panel_ports
          ufw --force enable >/dev/null 2>&1 || true
          log "Применено (allowlist)"
        fi
        pause
        ;;
      6)
        echo "  Политики:"
        echo "   1) allowlist — «всё закрыть, кроме списка»: reset, наружу только SSH/443/UDP-инбаунды + свои порты (п.9)"
        echo "   2) hide-only — «закрыть только спрятанное»: без reset; deny для панельных портов и 11443;"
        echo "      свои порты (п.9) открываются явно, остальное остаётся как есть"
        local pc=""; ask pc "Политика" "$pol" '^[12]$'
        case "$pc" in
          1) printf 'allowlist\n' > "$BACKUP_DIR/fw-policy"; log "Политика: allowlist" ;;
          2) mkdir -p "$BACKUP_DIR" 2>/dev/null; printf 'hideonly\n' > "$BACKUP_DIR/fw-policy"; log "Политика: hide-only" ;;
        esac
        pause ;;
      2) ufw --force enable 2>&1 | sed 's/^/  /'; pause ;;
      3) ufw disable 2>&1 | sed 's/^/  /'; pause ;;
      4) ufw status numbered 2>&1 | sed 's/^/  /'; pause ;;
      5) ufw status numbered 2>&1 | sed 's/^/  /'
         local n=""; ask n "Номер" "0" '^[0-9]+$'
         [[ "$n" == 0 ]] && continue
         ufw --force delete "$n" 2>&1 | sed 's/^/  /'; pause ;;
      7) save_firewall_state; pause ;;
      8) restore_firewall_state ;;
      9)
        echo "  Свои порты (всегда открыты; allowlist их сохраняет, hide-only — открывает явно):"
        if [[ -s "$BACKUP_DIR/fw-extra" ]]; then
          nl -ba "$BACKUP_DIR/fw-extra" | sed 's/^/    /'
        else
          echo "    (пусто)"
        fi
        echo "   1) Добавить порт"
        echo "   2) Убрать порт"
        echo "   0) Назад"
        local sc9=""; ask sc9 "Выбор" "0" '^[0-9]$'
        case "$sc9" in
          1)
            local ep=""; ask ep "Порт" "" '^[0-9]+$'
            [[ -z "$ep" ]] && continue
            if fw_port_locked "$ep"; then
              warn "  Порт $ep — служебный (скрытые панели/DNS/amplification), наружу открывать нельзя"
              pause; continue
            fi
            local epr=""; ask epr "Протокол tcp/udp" "tcp" '^(tcp|udp)$'
            mkdir -p "$BACKUP_DIR" 2>/dev/null
            if grep -qxE "${epr}/${ep}" "$BACKUP_DIR/fw-extra" 2>/dev/null; then
              echo "  Уже в списке"; pause; continue
            fi
            printf '%s/%s\n' "$epr" "$ep" >> "$BACKUP_DIR/fw-extra"
            fw_allow "$ep" "$epr" "свой порт"
            log "Свой порт $epr/$ep: добавлен в исключения файрвола и открыт сразу"
            ;;
          2)
            [[ -s "$BACKUP_DIR/fw-extra" ]] || { echo "  Список пуст"; pause; continue; }
            local en=""; ask en "Номер строки" "0" '^[0-9]+$'
            [[ -z "$en" || "$en" == 0 ]] && continue
            local dline
            dline=$(sed -n "${en}p" "$BACKUP_DIR/fw-extra")
            [[ -z "$dline" ]] && continue
            ufw delete allow "${dline##*/}/${dline%%/*}" >/dev/null 2>&1 || true
            sed -i "${en}d" "$BACKUP_DIR/fw-extra"
            log "Свой порт убран из исключений: $dline (правило UFW снято)"
            ;;
        esac
        pause ;;
      10) firewall_apply_menu; pause ;;
      0) return 0 ;;
      *) sleep 1 ;;
    esac
  done
}

firewall_menu() {
  # Основной экран — классическое меню управления UFW.
  # TUI сокетов остаётся отдельным пунктом 10 внутри него.
  firewall_menu_legacy
}

# =====================================================================
# БЫСТРЫЙ ОБЗОР ПОРТОВ (замена медленного TUI):
#   — один вызов ufw status, по одному ss на протокол, один запрос udp-портов
#   — нумерованный список «сокет × правило»; переключение по номеру
#     применяется СРАЗУ (allow/deny, без ufw reset)
# =====================================================================
firewall_apply_menu() {
  if [[ ! -t 0 ]]; then
    log "UFW (неинтерактивно): SSH+443+UDP-инбаунды панели"
    save_firewall_state >/dev/null 2>&1 || true
    ufw --force reset >/dev/null 2>&1 || true
    ufw default deny incoming >/dev/null 2>&1 || true
    ufw default allow outgoing >/dev/null 2>&1 || true
    if ! ssh_loopback_only; then
      fw_allow "${SSH_PORT:-22}" tcp "SSH"
    else
      ufw delete allow "${SSH_PORT:-22}/tcp" >/dev/null 2>&1 || true
    fi
    fw_allow 443 tcp "HTTPS/SNI"
    local up
    for up in $(udp_inbound_ports); do
      fw_port_locked "$up" && continue
      fw_allow "$up" udp "udp-инбаунд"
    done
    fw_deny_panel_ports
    ufw --force enable >/dev/null 2>&1 || true
    return 0
  fi

  local G Y R N
  if command -v tput >/dev/null 2>&1; then
    G=$(tput setaf 2); Y=$(tput setaf 3); R=$(tput setaf 1); N=$(tput sgr0)
  else
    G=''; Y=''; R=''; N=''
  fi

  # UDP-порты инбаундов — ОДИН запрос к БД на весь экран
  local -a UDP_PORTS=()
  local _u
  for _u in $(udp_inbound_ports); do UDP_PORTS+=("$_u"); done

  local -A UFW_ALLOW=() UFW_DENY=() SOCK_OUT=() SOCK_LOOP=() SOCK_PID=() LOOPGRP=()
  local UFW_ACTIVE=0

  # ── Сбор состояния: 1×ufw status + 1×ss tcp + 1×ss udp (парсинг в bash) ──
  fw_load_state() {
    UFW_ALLOW=(); UFW_DENY=(); SOCK_OUT=(); SOCK_LOOP=(); SOCK_PID=(); LOOPGRP=()
    UFW_ACTIVE=0
    ufw_is_active && UFW_ACTIVE=1
    local _ln _pt _act
    if [[ "$UFW_ACTIVE" == 1 ]]; then
      while IFS= read -r _ln; do
        read -r _pt _act _ <<<"$_ln"
        [[ "$_pt" =~ ^[0-9]+/(tcp|udp)$ ]] || continue
        case "$_act" in
          ALLOW) UFW_ALLOW["$_pt"]=1 ;;
          DENY)  UFW_DENY["$_pt"]=1 ;;
        esac
      done < <(ufw status 2>/dev/null | awk '$1 ~ /^[0-9]+\/(tcp|udp)$/ && ($2 == "ALLOW" || $2 == "DENY") { print $1, $2 }')
    fi
    local _line _st _rq _sq _addr _peer _info _port _proc _pid
    while IFS= read -r _line; do
      read -r _st _rq _sq _addr _peer _info <<<"$_line"
      [[ -n "$_addr" ]] || continue
      _port="${_addr##*:}"
      [[ "$_port" =~ ^[0-9]+$ ]] || continue
      _proc="—"; _pid="—"
      if [[ "$_info" =~ \"([^\"]+)\".*pid=([0-9]+) ]]; then
        _proc="${BASH_REMATCH[1]}"; _pid="${BASH_REMATCH[2]}"
      fi
      [[ "$_proc" == xray-linux* ]] && _proc="xray"
      if [[ "$_addr" == 127.* || "$_addr" == \[::1\]:* || "$_addr" == ::1:* ]]; then
        SOCK_LOOP["${_port}/tcp"]="$_proc"; SOCK_PID["${_port}/tcp"]="$_pid"
      else
        SOCK_OUT["${_port}/tcp"]="$_proc"; SOCK_PID["${_port}/tcp"]="$_pid"
      fi
    done < <(ss -tlnpH 2>/dev/null)
    while IFS= read -r _line; do
      read -r _st _rq _sq _addr _peer _info <<<"$_line"
      [[ "$_peer" == "*:*" || "$_peer" == "0.0.0.0:*" || "$_peer" == "[::]:*" ]] || continue
      _port="${_addr##*:}"
      [[ "$_port" =~ ^[0-9]+$ ]] || continue
      _proc="—"; _pid="—"
      if [[ "$_info" =~ \"([^\"]+)\".*pid=([0-9]+) ]]; then
        _proc="${BASH_REMATCH[1]}"; _pid="${BASH_REMATCH[2]}"
      fi
      [[ "$_proc" == xray-linux* ]] && _proc="xray"
      if [[ "$_addr" == 127.* || "$_addr" == \[::1\]:* || "$_addr" == ::1:* ]]; then
        SOCK_LOOP["${_port}/udp"]="$_proc"; SOCK_PID["${_port}/udp"]="$_pid"
      else
        SOCK_OUT["${_port}/udp"]="$_proc"; SOCK_PID["${_port}/udp"]="$_pid"
      fi
    done < <(ss -ulnpH 2>/dev/null)
  }

  # ── Построение строк списка (быстро: без fork на строку) ──
  fw_build_items() {
    # NB: items — переменная вызывающей функции (local items в firewall_apply_menu),
    # локальной декларацией её НЕ затенять, иначе список умрёт на выходе.
    items=()
    LOOPGRP=()
    local seen="" key proto port proc pid state note ex _u2
    for key in "${!SOCK_LOOP[@]}"; do
      LOOPGRP[${SOCK_LOOP[$key]}]+=" ${key%/*}/${key#*/}"
    done
    # 1) сокеты снаружи
    for key in "${!SOCK_OUT[@]}"; do
      proto="${key#*/}"; port="${key%/*}"
      proc="${SOCK_OUT[$key]}"; pid="${SOCK_PID[$key]:-—}"
      note=""
      if [[ "$UFW_ACTIVE" == 1 ]]; then
        if [[ -n "${UFW_ALLOW[$key]:-}" ]]; then
          state=1
        elif [[ -n "${UFW_DENY[$key]:-}" ]]; then
          state=0; note="DENY (правило UFW)"
        else
          state=0; note="UFW блокирует (default deny)"
        fi
      else
        state=1; note="UFW не активен"
      fi
      ex=""
      case "$port" in 22) ex="SSH" ;; 80) ex="ACME" ;; 443) ex="стек (SNI)" ;; esac
      if [[ "$proto" == "udp" ]]; then
        for _u2 in "${UDP_PORTS[@]}"; do
          [[ "$_u2" == "$port" ]] && { ex="${ex:+$ex · }UDP-инбаунд"; break; }
        done
      fi
      [[ -n "$ex" ]] && note="${note:+$note · }$ex"
      items+=("${proto}|${port}|${pid}|${proc}|${state}|${note}")
      seen+=" $key"
    done
    # 2) правила UFW без слушателя
    if [[ "$UFW_ACTIVE" == 1 ]]; then
      for key in "${!UFW_ALLOW[@]}"; do
        [[ -n "${SOCK_OUT[$key]:-}" || " $seen " == *" $key "* ]] && continue
        items+=("${key#*/}|${key%/*}|—|—|1|правило UFW, слушателя нет")
        seen+=" $key"
      done
      for key in "${!UFW_DENY[@]}"; do
        [[ -n "${SOCK_OUT[$key]:-}" || " $seen " == *" $key "* ]] && continue
        items+=("${key#*/}|${key%/*}|—|—|0|DENY (правило UFW), слушателя нет")
        seen+=" $key"
      done
    fi
    # 3) SSH-порт проекта, если не попал в сокеты
    local ssh_port="${SSH_PORT:-22}" has=0 it
    for it in "${items[@]}"; do
      [[ "${it#*|}" == "${ssh_port}|"* ]] && has=1
    done
    [[ "$has" == 0 ]] && items=("tcp|${ssh_port}|—|sshd (не слушает снаружи)|1|SSH" "${items[@]}")
    # 4) 443 — обязательный вход стека
    has=0
    for it in "${items[@]}"; do
      [[ "${it#*|}" == "443|"* ]] && has=1
    done
    [[ "$has" == 0 ]] && items+=("tcp|443|—|nginx/SNI (обязательный)|1|HTTPS/SNI")
    # 5) панельные порты, слушающие loopback
    local _pp _sp _px
    _pp=$(xui_get webPort 2>/dev/null || true)
    _sp=$(xui_get subPort 2>/dev/null || true)
    for _px in "$_pp" "$_sp"; do
      [[ -z "$_px" || "$_px" == "0" || ! "$_px" =~ ^[0-9]+$ ]] && continue
      [[ " $seen " == *" ${_px}/tcp "* ]] && continue
      seen+=" ${_px}/tcp"
      items+=("tcp|${_px}|—|x-ui (панель, loopback)|0|панель x-ui (127.0.0.1)")
    done
    # 11443 наружу не публикуем
    local _row _rp _rport _rest
    local -a _flt=()
    for _row in "${items[@]}"; do
      IFS='|' read -r _rp _rport _rest <<<"$_row"
      [[ "$_rport" == "11443" ]] && continue
      _flt+=("$_row")
    done
    items=("${_flt[@]}")
    # сортировка по порту
    local -a _srt=()
    while IFS= read -r _row; do _srt+=("$_row"); done < <(
      printf '%s\n' "${items[@]}" | awk -F'|' '{printf "%06d %s\n", $2, $0}' | sort -n | cut -d' ' -f2-)
    items=("${_srt[@]}")
  }

  # ── Отрисовка простым списком (без cursor-TUI) ──
  fw_render() {
    clear
    line
    echo -e "${B}   FIREWALL (UFW) — ПОРТЫ: СОКЕТ × ПРАВИЛО${N}"
    line
    local st="inactive"
    [[ "$UFW_ACTIVE" == 1 ]] && st="active"
    echo "  Статус UFW: $st · переключение по номеру применяется сразу (без ufw reset)"
    echo
    printf "   %-3s %-5s %-6s %-22s %s\n" "#" "Прото" "Порт" "Процесс" "Статус · примечание"
    printf "   %s\n" "──────────────────────────────────────────────────────────────"
    local i=0 it proto port pid proc state note mark
    for it in "${items[@]}"; do
      IFS='|' read -r proto port pid proc state note <<<"$it"
      if [[ "$state" == 1 ]]; then mark="${G}● открыт${N}"; else mark="${Y}○ закрыт${N}"; fi
      printf "   %-3s %-5s %-6s %-22s %b%s\n" "$((i+1))" "$proto" "$port" "$proc" "$mark" "${note:+ ← $note}"
      i=$((i+1))
    done
    echo
    echo -e "${B}▸ Спрятано настройками (UFW не при чём — порты на 127.0.0.1):${N}"
    if [[ ${#LOOPGRP[@]} -eq 0 ]]; then
      echo "  —"
    else
      local _pr _ports
      for _pr in x-ui nginx xray csqtt; do
        [[ -n "${LOOPGRP[$_pr]:-}" ]] || continue
        _ports=$(printf '%s\n' ${LOOPGRP[$_pr]} | sort -t/ -k1,1n | tr '\n' ',' | sed 's/,$//; s/,/, /g')
        printf "    %-18s %s\n" "${_pr}:" "$_ports"
      done
      for _pr in "${!LOOPGRP[@]}"; do
        case "$_pr" in x-ui|nginx|xray|csqtt) continue ;; esac
        _ports=$(printf '%s\n' ${LOOPGRP[$_pr]} | sort -t/ -k1,1n | tr '\n' ',' | sed 's/,$//; s/,/, /g')
        printf "    %-18s %s\n" "${_pr}:" "$_ports"
      done
    fi
    echo
    line
    echo "  N) вкл/выкл: номер СТРОКИ списка или номер ПОРТА · a) свой порт · r) обновить · 0) назад"
    line
  }

  # ── Переключение одного порта ──
  fw_toggle() {
    local idx="$1" it proto port pid proc state note _a
    it="${items[$((idx-1))]}"
    IFS='|' read -r proto port pid proc state note <<<"$it"
    if [[ "$state" == 1 ]] && fw_port_locked "$port"; then
      warn "Порт $port закреплён (п.9) — закрывать нельзя"; sleep 1; return
    fi
    # панельный loopback-порт: переключаем привязку + правило одной операцией
    if [[ "${SOCK_LOOP[${port}/${proto}]:-}" == "x-ui" ]]; then
      echo "  ⚠ x-ui перезапустится — туннели (xray/caddy/…) кратко оборвутся"
      if [[ "$state" == 1 ]]; then
        read -rp "  Вернуть панель на 127.0.0.1 и закрыть порт $port? [y/N]: " _a || _a=""
        [[ "${_a,,}" == "y" ]] || return
        xui_set_listen "$port" "127.0.0.1" || { err "не удалось сменить привязку"; sleep 1; return; }
        ufw delete allow "$port/$proto" >/dev/null 2>&1 || true
        ufw deny "$port/$proto" >/dev/null 2>&1 || true
      else
        read -rp "  Открыть панель наружу (0.0.0.0:$port)? [y/N]: " _a || _a=""
        [[ "${_a,,}" == "y" ]] || return
        xui_set_listen "$port" "0.0.0.0" || { err "не удалось сменить привязку"; sleep 1; return; }
        ufw delete deny "$port/$proto" >/dev/null 2>&1 || true
        fw_allow "$port" "$proto" "x-ui"
      fi
    elif [[ "$port" == "${SSH_PORT:-22}" && "$state" == 1 ]]; then
      echo -e "${R}⚠ Закрытие SSH (${SSH_PORT:-22}) отрежет доступ снаружи.${N}"
      read -rp "  Для подтверждения введи YES: " _a || _a=""
      [[ "$_a" == "YES" ]] || { log "Отменено"; sleep 1; return; }
      ufw delete allow "$port/$proto" >/dev/null 2>&1 || true
      ufw deny "$port/$proto" >/dev/null 2>&1 || true
    elif [[ "$port" == "443" || "$port" == "80" ]] && [[ "$state" == 1 ]]; then
      read -rp "  ⚠ Порт $port — служебный для стека. Закрыть? [y/N]: " _a || _a=""
      [[ "${_a,,}" == "y" ]] || return
      ufw delete allow "$port/$proto" >/dev/null 2>&1 || true
      ufw deny "$port/$proto" >/dev/null 2>&1 || true
    elif [[ "$state" == 1 ]]; then
      ufw delete allow "$port/$proto" >/dev/null 2>&1 || true
      ufw deny "$port/$proto" >/dev/null 2>&1 || true
      log "Порт $port/$proto закрыт (deny)"
    else
      ufw delete deny "$port/$proto" >/dev/null 2>&1 || true
      fw_allow "$port" "$proto" "ручное открытие"
      log "Порт $port/$proto открыт (allow)"
    fi
  }

  # ── Добавление «своего» порта (п.9) ──
  fw_add_extra() {
    local nport="" nproto="tcp" nnum=""
    read -rp "Новый порт (8090 или 22000/udp): " nport || nport=""
    nport="${nport// /}"
    case "$nport" in
      */tcp) nnum="${nport%/*}" ;;
      */udp) nnum="${nport%/*}"; nproto="udp" ;;
      *)     nnum="$nport" ;;
    esac
    if [[ "$nnum" =~ ^[0-9]+$ ]] && (( nnum >= 1 && nnum <= 65535 )); then
      mkdir -p "$BACKUP_DIR" 2>/dev/null || true
      grep -qxF "${nproto}/${nnum}" "$BACKUP_DIR/fw-extra" 2>/dev/null || \
        printf '%s/%s\n' "$nproto" "$nnum" >> "$BACKUP_DIR/fw-extra"
      fw_allow "$nnum" "$nproto" "свой порт"
      log "Свой порт $nnum/$nproto добавлен и открыт"
      sleep 1
    else
      warn "Некорректный порт: $nport"; sleep 1
    fi
  }

  local items=()
  fw_load_state
  fw_build_items
  local c=""
  while :; do
    fw_render
    read -rp "  Выбор: " c || c="0"
    case "$c" in
      0|q|Q) return 0 ;;
      r|R)   fw_load_state; fw_build_items ;;
      a|A)   fw_add_extra ;;
      '') ;;
      *[!0-9]*) warn "Нет такого пункта"; sleep 1 ;;
      *)
        # Ввод: номер строки списка (1..N) ИЛИ номер порта (напр. 56000).
        local _idx=0 _row _hproto _hp _rest2 _match=-1 _count=0
        for _row in "${items[@]}"; do
          _idx=$((_idx+1))
          IFS='|' read -r _hproto _hp _rest2 <<<"$_row"
          if [[ "$_hp" == "$c" ]]; then _match=$_idx; _count=$((_count+1)); fi
        done
        if (( _count == 1 )); then
          fw_toggle "$_match"            # по порту (однозначно)
        elif (( _count > 1 )); then
          warn "Порт $c есть и в tcp, и в udp — введите номер строки (1..${#items[@]})"; sleep 1
        elif (( c >= 1 && c <= ${#items[@]} )); then
          fw_toggle "$c"                  # по номеру строки
        else
          warn "Нет такого пункта (номер строки 1..${#items[@]} или порт)"; sleep 1
        fi
        fw_load_state; fw_build_items
        ;;
    esac
  done
}

# =====================================================================
# ЗДОРОВЬЕ: UFW-fallback, recidive, живой лог, шаблоны decoy
# ссылок, смена домена инбаунда
# =====================================================================

# Статус UFW с запасным путём: бинарь может не находиться в PATH — тогда
# смотрим сервис (oneshot ufw.service остаётся active после применения правил).
# пересборка ВСЕХ decoy-блоков: подтянуть robots/honeypot/UA-404/логи с доменом.
# Шаблон берём из маркера (tpl=), если нет — угадываем по md5 index.html.
decoy_rebuild_all() {
  [[ -f "$STACK_CONF" ]] || { err "stack.conf не найден"; pause; return 1; }
  local mline mport mroot mcert mkey mdom mtpl muaf mus4 idx hash tf troot found
  local -A TPL_OF=()
  local -a ROWS=()
  while IFS= read -r mline; do
    [[ "$mline" != "# >>> decoy "* ]] && continue
    mport=$(grep -oE 'port=[0-9]+'   <<<"$mline" | head -1 | cut -d= -f2)
    mroot=$(grep -oE 'root=[^ ]+'    <<<"$mline" | head -1 | cut -d= -f2-)
    mcert=$(grep -oE 'cert=[^ ]+'    <<<"$mline" | head -1 | cut -d= -f2-)
    mkey=$(grep  -oE ' key=[^ ]+'    <<<"$mline" | head -1 | sed 's/^ key=//')
    mdom=$(grep  -oE 'domain=[^ ]+$' <<<"$mline" | head -1 | cut -d= -f2-)
    mtpl=$(grep -oE 'tpl=[^ ]+'      <<<"$mline" | head -1 | cut -d= -f2-)
    muaf=$(grep -oE 'ua404=[0-9]'    <<<"$mline" | head -1 | cut -d= -f2-)
    mus4=$(grep -oE 'status404=[0-9]' <<<"$mline" | head -1 | cut -d= -f2-)
    [[ -z "$mus4" ]] && mus4=0
    [[ -z "$mdom" || -z "$mport" || -z "$mroot" ]] && continue
    if [[ -z "$mtpl" && -f "$mroot/index.html" ]]; then
      hash=$(md5sum "$mroot/index.html" 2>/dev/null | awk '{print $1}')
      found=""
      for tf in "$DECOY_TPL_DIR"/*.html "$DECOY_LOGIN_DIR"/*.html; do
        [[ -f "$tf" ]] || continue
        [[ "$(md5sum "$tf" 2>/dev/null | awk '{print $1}')" == "$hash" ]] && { found=$(basename "$tf" .html); break; }
      done
      mtpl="${found:-corporate}"
    fi
    [[ -z "$mtpl" ]] && mtpl="corporate"
    [[ -z "$muaf" ]] && muaf=1
    ROWS+=("$mport|$mdom|$mcert|$mkey|$mroot|$mtpl|$muaf")
  done < "$STACK_CONF"
  [[ ${#ROWS[@]} -eq 0 ]] && { warn "Decoy-блоки не найдены"; pause; return 0; }
  local r
  for r in "${ROWS[@]}"; do
    IFS='|' read -r mport mdom mcert mkey mroot mtpl muaf <<<"$r"
    mk_decoy "$mport" "$mdom" "$mcert" "$mkey" "$mroot" "$mtpl" "ua404=$muaf status404=$mus4"
    log "  $mdom → «$mtpl» (ua404=$muaf, robots+honeypot+логи)"
  done
  audit "decoy: пересборка всех блоков"
  if nginx -t >/dev/null 2>&1; then
    nginx_reload || true
    log "Все decoy-блоки пересобраны ✓"
  else
    err "nginx -t не прошёл:"; nginx -t 2>&1 | tail -5 | sed 's/^/    /'
  fi
  pause
}

# «проверить как посторонний»: что реально увидит человек и сканер
decoy_outsider_check() {
  local mline mport mdom
  local -a DOM_LIST=()
  local -A PORT_OF=()
  while IFS= read -r mline; do
    [[ "$mline" != "# >>> decoy "* ]] && continue
    mport=$(grep -oE 'port=[0-9]+'   <<<"$mline" | head -1 | cut -d= -f2)
    mdom=$(grep  -oE 'domain=[^ ]+$' <<<"$mline" | head -1 | cut -d= -f2-)
    [[ -n "$mdom" ]] && { DOM_LIST+=("$mdom"); PORT_OF[$mdom]="$mport"; }
  done < "$STACK_CONF"
  [[ ${#DOM_LIST[@]} -eq 0 ]] && { warn "Decoy-доменов нет"; pause; return 0; }
  local i=1 d pick
  for d in "${DOM_LIST[@]}"; do printf "  %d) %s\n" "$i" "$d"; i=$((i+1)); done
  ask pick "Проверить какой домен" "1" '^[0-9]+$'
  (( pick > ${#DOM_LIST[@]} )) && { err "Нет такого"; pause; return 1; }
  mdom="${DOM_LIST[$((pick-1))]}"
  mport="${PORT_OF[$mdom]}"
  local HUA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
  local cb ch title
  cb=$(curl -sk -A "curl/8.5.0" -o /dev/null -w "%{http_code}" "https://127.0.0.1:$mport/" 2>/dev/null)
  curl -sk -A "$HUA" "https://127.0.0.1:$mport/" -o /tmp/smg_out.html 2>/dev/null
  ch=$(curl -sk -A "$HUA" -o /dev/null -w "%{http_code}" "https://127.0.0.1:$mport/" 2>/dev/null)
  title=$(grep -oE '<title>[^<]*' /tmp/smg_out.html 2>/dev/null | head -1 | sed 's/<title>//')
  echo
  echo "  Домен: $mdom (локальный порт $mport)"
  echo "  ---------------------------------------------"
  echo "  Человек (браузер): HTTP $ch   title: ${title:-—}"
  echo "  Сканер (curl):     HTTP $cb   $( [[ "$cb" == 404 ]] && echo '← бот видит пустоту ✓' )"
  echo
  echo "  Заголовки (как для браузера):"
  curl -skI -A "$HUA" "https://127.0.0.1:$mport/" 2>/dev/null | head -6 | sed 's/^/    /'
  rm -f /tmp/smg_out.html
  pause
}

view_decoy_templates() {
  line; echo -e "${B}   DECOY-ШАБЛОНЫ${N}"; line
  echo "▸ Статические HTML:"
  local tpl name desc size
  for tpl in "${DECOY_TEMPLATES[@]}"; do
    name="${tpl%%|*}"; desc="${tpl##*|}"
    is_login_template "$name" && continue
    size=0
    [[ -f "$DECOY_TPL_DIR/$name.html" ]] && size=$(stat -c%s "$DECOY_TPL_DIR/$name.html" 2>/dev/null || echo 0)
    printf "  %-15s %6s B  %s\n" "$name" "$size" "$desc"
  done
  echo
  echo "▸ Login-шаблоны:"
  for tpl in "${DECOY_TEMPLATES[@]}"; do
    name="${tpl%%|*}"; desc="${tpl##*|}"
    is_login_template "$name" || continue
    size=0
    [[ -f "$DECOY_LOGIN_DIR/$name.html" ]] && size=$(stat -c%s "$DECOY_LOGIN_DIR/$name.html" 2>/dev/null || echo 0)
    printf "  %-15s %6s B  %s\n" "$name" "$size" "$desc"
  done
  echo
  echo -e "${B}▸ Свой сайт (custom):${N} доступен в любом меню выбора шаблона —"
  echo "    выбрать пункт «custom» и указать путь к папке с index.html (статика)."
  echo
  echo "  1) Пересобрать все decoy-блоки (включить robots/honeypot/UA-404/логи)"
  echo "  2) Проверить домен как посторонний (человек vs сканер)"
  echo "  0) Назад"
  local c=""
  read -rp "$(echo -e "${B}Выбор:${N} ")" c || c="0"
  case "$c" in
    1) decoy_rebuild_all ;;
    2) decoy_outsider_check ;;
  esac
  pause
}

# =====================================================================
# ГЛАВНОЕ МЕНЮ
# =====================================================================
# =====================================================================
# УДАЛЕНИЕ КОМПОНЕНТОВ
# =====================================================================
# AdGuard Home: остановка, удаление файлов/сервиса, заглушка вместо
# прокси на AdGuard в stack.conf
uninstall_adguard() {
  detect_env
  if [[ "$ADG_PRESENT" != true ]]; then
    warn "AdGuard Home не установлен."
    return 1
  fi
  line; echo -e "${B}   УДАЛЕНИЕ ADGUARD HOME${N}"; line
  echo "  Будут удалены: сервис, /opt/AdGuardHome, конфигурация и статистика."
  echo "  Бэкап конфига: /root/adguard-backup-<дата>.tar.gz"
  local sure=false
  askyn sure "Удалить AdGuard Home?" "n"
  [[ "$sure" == true ]] || { log "Отменено."; return 0; }

  tar -czf "/root/adguard-backup-$(date +%Y%m%d-%H%M%S).tar.gz" \
    -C / opt/AdGuardHome/AdGuardHome.yaml 2>/dev/null || true

  systemctl stop "$ADG_SERVICE" 2>/dev/null || true
  systemctl disable "$ADG_SERVICE" 2>/dev/null || true
  rm -f "/etc/systemd/system/$ADG_SERVICE.service" 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  rm -rf /opt/AdGuardHome 2>/dev/null || true

  # stack.conf: только полный location / (прокси на удалённый AdGuard)
  # заменяем безопасно: старый awk обрывал вложенный блок и мог оставить
  # stack.conf с незакрытой фигурной скобкой.
  if [[ -f "$STACK_CONF" ]] && grep -q "proxy_pass https\?://127.0.0.1:[0-9]*;" "$STACK_CONF"; then
    local tmp=""
    tmp=$(mktemp) || true
    STACK_CONF_IN="$STACK_CONF" STACK_CONF_OUT="$tmp" python3 - <<'PYADG'
import os, sys
src = open(os.environ['STACK_CONF_IN'], encoding='utf-8').read().splitlines()
out=[]; i=0; replaced=False
while i < len(src):
    if src[i].strip() == 'location / {':
        j=i+1; depth=1
        while j < len(src):
            s=src[j].strip()
            if s.endswith('{'): depth += 1
            if s == '}':
                depth -= 1
                if depth == 0: break
            j += 1
        block='\n'.join(src[i:j+1]) if j < len(src) else ''
        if j < len(src) and 'proxy_pass https://127.0.0.1:' in block:
            out += ['    location / {', '        return 302 /404.html;', '    }']
            i=j+1; replaced=True; continue
    out.append(src[i]); i += 1
if replaced:
    open(os.environ['STACK_CONF_OUT'], 'w', encoding='utf-8').write('\n'.join(out)+'\n')
else:
    sys.exit(2)
PYADG
    if [[ -s "$tmp" ]] && mv "$tmp" "$STACK_CONF"; then
      nginx -t >/dev/null 2>&1 && nginx_reload || warn "nginx конфигурация требует проверки после удаления AdGuard"
    else
      rm -f "$tmp" 2>/dev/null || true
    fi
  fi
  ADG_PRESENT=false
  log "AdGuard Home удалён. Бэкап конфига: /root/adguard-backup-*.tar.gz"
}

# Панель LucX UI (x-ui): остановка, бэкап БД, удаление файлов/сервиса.
# Опционально — конфиги nginx стека (SNI-роутер + stack.conf).
uninstall_panel_lucx() {
  detect_env
  line; echo -e "${B}   УДАЛЕНИЕ ПАНЕЛИ LUCX UI (X-UI)${N}"; line
  if [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]]; then
    warn "Панель не установлена (x-ui.db не найден)."
  else
    echo "  Будут удалены: сервис x-ui, /usr/local/x-ui, /etc/x-ui (БД + инбаунды!), /usr/bin/x-ui."
    echo "  Бэкап: /root/x-ui-backup-<дата>.tar.gz (восстановление распаковкой в /)."
  fi
  local sure=false
  askyn sure "Удалить панель LucX UI?" "n"
  [[ "$sure" == true ]] || { log "Отменено."; return 0; }

  # таймер автопочинки ссылается на скрипт — снимаем вместе с панелью
  uninstall_heal_timer

  if [[ -f "$XUI_DB" ]]; then
    tar -czf "/root/x-ui-backup-$(date +%Y%m%d-%H%M%S).tar.gz" -C / etc/x-ui 2>/dev/null || true
    log "Бэкап БД: /root/x-ui-backup-*.tar.gz"
  fi

  systemctl stop x-ui 2>/dev/null || true
  systemctl disable x-ui 2>/dev/null || true
  rm -f /etc/systemd/system/x-ui.service /etc/systemd/system/multi-user.target.wants/x-ui.service 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  rm -rf /usr/local/x-ui /etc/x-ui 2>/dev/null || true
  rm -f /usr/bin/x-ui 2>/dev/null || true
  XUI_DB=""

  # конфиги nginx стека: без панели SNI-роутер и stack.conf не имеют смысла
  local drop_nginx=false
  askyn drop_nginx "Удалить и конфиги nginx стека (SNI-роутер, stack.conf)?" "y"
  if [[ "$drop_nginx" == true ]]; then
    rm -f /etc/nginx/streams-enabled/sni-router.conf /etc/nginx/streams-available/sni-router.conf 2>/dev/null || true
    rm -f "$STACK_LINK" "$STACK_CONF" 2>/dev/null || true
    if command -v nginx >/dev/null 2>&1; then
      nginx_reload || warn "Конфиги удалены, но nginx не удалось проверить/перезагрузить"
    else
      log "Конфиги nginx стека удалены; nginx уже не установлен."
    fi
    log "Конфиги nginx стека удалены."
  fi
  log "Панель LucX UI удалена. Бэкап: /root/x-ui-backup-*.tar.gz"

  # Без панели стек мёртв — предлагаем сразу установить панель с инбаундами.
  local redeploy=false
  askyn redeploy "Приступить к установке панели с настройкой инбаундов?" "y"
  if [[ "$redeploy" == true ]]; then
    initial_setup || err "Первоначальная установка завершилась с ошибкой — запусти п.1 вручную"
  else
    log "Выход из скрипта."
    exit 0
  fi
}

# --- Обновление скрипта с GitHub ---------------------------------------------
# Версия хранится в STACK_MANAGER_VERSION и показывается в шапке.
# URL берётся из /root/.stack-src (сохраняется после первого обновления).
version_is_newer() {
  local old="$1" new="$2" oa ob oc na nb nc
  IFS=. read -r oa ob oc <<<"${old#v}"
  IFS=. read -r na nb nc <<<"${new#v}"
  oa=${oa:-0}; ob=${ob:-0}; oc=${oc:-0}; na=${na:-0}; nb=${nb:-0}; nc=${nc:-0}
  (( 10#$na > 10#$oa ||
     (10#$na == 10#$oa && 10#$nb > 10#$ob) ||
     (10#$na == 10#$oa && 10#$nb == 10#$ob && 10#$nc > 10#$oc) ))
}
STACK_SRC_URL="$(cat /root/.stack-src 2>/dev/null || echo 'https://raw.githubusercontent.com/vladufqaa/stack-manager/main/stack-manager.sh')"

update_self() {
  line; echo -e "${B}   ОБНОВЛЕНИЕ СКРИПТА С GITHUB${N}"; line
  # Сравниваем именно запущенный файл, а не безусловно /root/stack-manager.sh:
  # при запуске копии из другого пути старый код ошибочно сообщал «идентичен».
  local cur="${BASH_SOURCE[0]}" src_url="$STACK_SRC_URL" tmp="" lock="" bakdir="" old_sha="" new_sha="" mode="" remote_version=""
  cur=$(readlink -f "$cur" 2>/dev/null || printf '%s' "$cur")
  [[ -f "$cur" && ! -L "$cur" ]] || cur="/root/stack-manager.sh"
  lock="${cur}.update.lock"
  exec 9>"$lock" || { err "Не удалось открыть lock-файл обновления"; return 1; }
  flock -n 9 || { err "Обновление уже выполняется другим процессом"; return 1; }
  tmp=$(mktemp "$(dirname "$cur")/.stack-manager.update.XXXXXX") || { err "Не удалось создать временный файл"; return 1; }
  trap 'rm -f "$tmp" 2>/dev/null || true; flock -u 9 2>/dev/null || true' RETURN
  ask src_url "Raw-URL скрипта (Enter — сохранённый)" "$src_url" '^https?://'
  log "Качаю: $src_url"
  # raw.githubusercontent кэшируется ~5 минут (Fastly): сразу после пуша можно
  # скачать старую версию и получить ложное «обновление не требуется».
  # ?ts=… меняет ключ кэша → всегда свежий файл. В /root/.stack-src пишем
  # чистый URL (без бастера).
  # Обходим кэш raw.githubusercontent независимо от того, есть ли в URL
  # уже query-параметры. Заголовки no-cache дополняют уникальный nonce.
  local sep='?'; [[ "$src_url" == *\?* ]] && sep='&'
  local bust_url="${src_url}${sep}stack_nonce=$(date +%s%N)-$$"
  if ! curl -fsSL -H 'Cache-Control: no-cache, no-store' -H 'Pragma: no-cache' \
      --retry 3 --retry-delay 1 --max-time 45 "$bust_url" -o "$tmp" || [[ ! -s "$tmp" ]]; then
    err "Не удалось скачать (проверь URL/доступность репозитория)"
    rm -f "$tmp"; return 1
  fi
  # GitHub/прокси иногда добавляют CRLF или UTF-8 BOM. Нормализуем
  # загруженный файл ДО bash -n и атомарной установки, иначе Bash увидит
  # shebang с CR и после перезапуска выдаст «/usr/bin/env: No such file».
  sed -i 's/\r$//' "$tmp"
  if [[ "$(LC_ALL=C od -An -t x1 -N3 "$tmp" 2>/dev/null | tr -d ' ')" == "efbbbf" ]]; then
    tail -c +4 "$tmp" > "${tmp}.nobom" && mv -f "${tmp}.nobom" "$tmp"
  fi
  local _shebang=""
  _shebang=$(head -n1 "$tmp")
  # Shebang проверяем мягко: некоторые прокси меняют BOM/пробелы, но
  # главным доказательством остаётся строгий синтаксический bash -n.
  if [[ ! "$_shebang" =~ bash ]]; then
    warn "Первая строка не распознана как shebang Bash — продолжаю, bash -n проверит файл"
  fi
  bash -n "$tmp" || { err "Новый файл не проходит bash -n — обновление отменено"; rm -f "$tmp"; return 1; }
  old_sha=$(sha256sum "$cur" | awk '{print $1}')
  new_sha=$(sha256sum "$tmp" | awk '{print $1}')
  # Если сеть/прокси вернули старую копию GitHub, не объявляем её актуальной:
  # сравниваем содержимое также с коротким commit API (если доступен).
  local remote_sha=""
  remote_version=$(grep -m1 -E '^STACK_MANAGER_VERSION="[^"]+"' "$tmp" | sed -E 's/^STACK_MANAGER_VERSION="([^"]+)"/\1/' || true)
  if [[ -z "$remote_version" ]]; then
    warn "В загруженном файле не найдена STACK_MANAGER_VERSION — обновление отменено"
    rm -f "$tmp"; return 1
  fi
  if [[ "$src_url" == https://raw.githubusercontent.com/*/*/main/* ]]; then
    local api_repo api_file
    api_repo=$(printf '%s' "$src_url" | sed -E 's#https://raw.githubusercontent.com/([^/]+/[^/]+)/main/.*#\1#')
    api_file=$(printf '%s' "$src_url" | sed -E 's#https://raw.githubusercontent.com/[^/]+/[^/]+/main/##')
    remote_sha=$(curl -fsSL -H 'Cache-Control: no-cache' \
      "https://api.github.com/repos/$api_repo/commits?path=$api_file&per_page=1" 2>/dev/null \
      | grep -m1 '"sha"' | sed -E 's/.*"sha"[[:space:]]*:[[:space:]]*"([0-9a-f]+)".*/\1/' || true)
  fi
  if [[ "$remote_version" == "$STACK_MANAGER_VERSION" ]]; then
    log "Обновление не требуется — версия v$STACK_MANAGER_VERSION уже актуальна (sha256: $new_sha)"
    rm -f "$tmp"; return 0
  fi
  if ! version_is_newer "$STACK_MANAGER_VERSION" "$remote_version"; then
    warn "Обновление отменено: удалённая версия v$remote_version не новее локальной v$STACK_MANAGER_VERSION"
    rm -f "$tmp"; return 1
  fi
  echo "  версия: v$STACK_MANAGER_VERSION → v$remote_version"
  echo "  sha256: $old_sha → $new_sha"
  local yn=false
  askyn yn "Сохранить резервную копию и заменить $cur?" "y"
  [[ "$yn" == true ]] || { rm -f "$tmp"; log "Отменено"; return 0; }
  bakdir="$BACKUP_DIR/self-update-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$bakdir" || { err "Не удалось создать каталог отката"; return 1; }
  mode=$(stat -c '%a' "$cur" 2>/dev/null || echo 700)
  cp -p "$cur" "$bakdir/stack-manager.sh" || { err "Не удалось сохранить старую версию"; return 1; }
  printf 'old_sha=%s\nnew_sha=%s\nsource=%s\n' "$old_sha" "$new_sha" "$src_url" > "$bakdir/metadata"
  sha256sum "$bakdir/stack-manager.sh" > "$bakdir/stack-manager.sh.sha256"; sync
  mv -f "$tmp" "$cur" || { err "Не удалось атомарно заменить скрипт"; return 1; }
  chmod "$mode" "$cur" 2>/dev/null || chmod 700 "$cur"; sync
  # После замены проверяем только сам файл. --check запускает полноценный аудит
  # сервера и закономерно возвращает ненулевой код при удалённой панели/nginx,
  # поэтому его результат нельзя использовать как критерий валидности обновления.
  if ! bash -n "$cur" || [[ "$(sha256sum "$cur" | awk '{print $1}')" != "$new_sha" ]]; then
    err "Проверка нового файла не пройдена — выполняю откат"
    cp -p "$bakdir/stack-manager.sh" "$cur"; chmod "$mode" "$cur" 2>/dev/null || true; sync; return 1
  fi
  printf '%s' "$src_url" > /root/.stack-src && chmod 600 /root/.stack-src
  # Обновление запускается поверх уже существующей системы. Не считаем
  # перезапуск после self-update «первым запуском» и не показываем повторно
  # pre-install-вопрос только из-за отсутствующего старого маркера.
  mkdir -p "$BACKUP_DIR" 2>/dev/null || true
  touch "$BACKUP_DIR/.stack-ever-ran" 2>/dev/null || true
  log "Обновлено атомарно ✓ (backup: $bakdir) — перезапускаюсь…"
  trap - RETURN; flock -u 9 2>/dev/null || true
  exec bash "$cur"
}

# =====================================================================
# ЕДИНЫЕ БЛОКИ ВОПРОСОВ УСТАНОВКИ — общий путь для п.1 (первичная
# настройка), п.17 (переустановка после удаления) и авто-подъёма.
# Порядок ВСЕГДА: панель (пароль+порты) → AdGuard (да/нет+пароль+где) →
# заглушка панели → серты (тип 1/2, уже в cert_issue) → инбаунды.
# =====================================================================
ask_panel_creds() {
  # ПАНЕЛЬ УЖЕ УСТАНОВЛЕНА → берём её текущие значения и НИЧЕГО не спрашиваем:
  # порты/пути остаются как есть, пароль в БД не трогаем (его всё равно
  # нельзя «прочитать» — а спрашивать = предлагать сменить, это ломает вход).
  if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    local _wp _ws _bp _sp
    _wp=$(xui_get webPort);     _ws=$(xui_get subPort)
    _bp=$(xui_get webBasePath); _sp=$(xui_get subPath)
    # Существенные — только порт/путь ПАНЕЛИ. Подписки у свежего LucX пустые
    # (установщик их не задаёт) — это не повод уходить в переспрашивание.
    if [[ -n "$_wp" && -n "$_bp" ]]; then
      U_PANEL_PASS="${U_PANEL_PASS:-}"   # пароль не спрашиваем и не меняем
      # Если креды/порты уже собраны в этой сессии (спросили ДО установки —
      # единый путь первого запуска) — сохраняем их; иначе берём фактические
      # значения установленной панели (повторный п.1 на живом стеке).
      if [[ -n "${U_PANEL_PORT}${U_PANEL_PATH}${U_SUB_PORT}${U_SUB_PATH}" ]]; then
        log "Панель установлена — порты/пути из анкеты этой сессии сохраняю:"
        log "  панель   : $U_PANEL_PORT $U_PANEL_PATH"
        log "  подписки : $U_SUB_PORT $U_SUB_PATH"
      else
        U_PANEL_PORT="$_wp"; U_PANEL_PATH="$_bp"
        U_SUB_PORT="$_ws";   U_SUB_PATH="$_sp"
        # Свежий LucX: подписочных настроек нет — генерируем случайные (та же
        # семантика «Enter — случайный»), иначе initial_setup получит пустые
        # SUB_PORT/SUB_PATH и запишет пустоту в настройки панели.
        [[ -z "$U_SUB_PORT" ]] && U_SUB_PORT=$(make_port)
        [[ -z "$U_SUB_PATH" ]] && U_SUB_PATH="/$(gen_random_string 10)/"
        log "Панель уже установлена — беру её настройки без изменений:"
        log "  панель   : $_wp $_bp"
        log "  подписки : $U_SUB_PORT $U_SUB_PATH"
      fi
      return 0
    fi
  fi
  # свежая панель (или п.17 удалил): обычный путь — вопросы.
  # Пароль уже задан (собран раньше в этой сессии) → не перегенерируем.
  if [[ -z "${U_PANEL_PASS:-}" ]]; then
    U_PANEL_USER="${U_PANEL_USER:-admin}"
    U_PANEL_PASS=$(openssl rand -base64 18 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 16)
    if [[ -t 0 ]]; then
      ask U_PANEL_USER "Логин панели (Enter — admin)" "$U_PANEL_USER" '^[a-zA-Z0-9._-]{3,32}$'
      ask U_PANEL_PASS "Пароль панели (Enter — случайный)" "$U_PANEL_PASS" '^.{6,}$'
    fi
  fi
  # Уже собраны в этой сессии (первый ask_panel_creds до установки панели —
  # единый путь первого запуска) → второй раз НЕ спрашиваем и НЕ чистим.
  if [[ -n "${U_PANEL_PORT}${U_PANEL_PATH}${U_SUB_PORT}${U_SUB_PATH}" ]]; then
    log "Порты/пути уже собраны в этой сессии — повторно не спрашиваю:"
    log "  панель   : ${U_PANEL_PORT:-случайный} ${U_PANEL_PATH:-случайный}"
    log "  подписки : ${U_SUB_PORT:-случайный} ${U_SUB_PATH:-случайный}"
  else
    U_PANEL_PORT=""; U_SUB_PORT=""; U_PANEL_PATH=""; U_SUB_PATH=""
    ask U_PANEL_PORT "Порт панели (Enter — случайный)"       "" '^[0-9]*$'
    ask U_PANEL_PATH "Путь панели (Enter — случайный)"       "/$(gen_random_string 12)/" '^[a-zA-Z0-9/_-]*$'
    ask U_SUB_PORT  "Порт подписок (Enter — случайный)"     "" '^[0-9]*$'
    ask U_SUB_PATH  "Путь подписок (Enter — случайный)"     "/$(gen_random_string 10)/" '^[a-zA-Z0-9/_-]*$'
  fi
  [[ "$U_PANEL_PATH" != /* ]] && U_PANEL_PATH="/$U_PANEL_PATH"
  [[ "$U_PANEL_PATH" != */ ]] && U_PANEL_PATH="$U_PANEL_PATH/"
  [[ "$U_SUB_PATH"  != /* ]] && U_SUB_PATH="/$U_SUB_PATH"
  [[ "$U_SUB_PATH"  != */ ]] && U_SUB_PATH="$U_SUB_PATH/"
  [[ -n "$U_PANEL_PORT" && ( "$U_PANEL_PORT" -lt 1    || "$U_PANEL_PORT" -gt 65535 ) ]] && { err "Некорректный порт панели"; return 1; }
  [[ -n "$U_SUB_PORT"   && ( "$U_SUB_PORT"   -lt 1    || "$U_SUB_PORT"   -gt 65535 ) ]] && { err "Некорректный порт подписок"; return 1; }
  if [[ -n "$U_PANEL_PORT" && -n "$U_SUB_PORT" && "$U_PANEL_PORT" == "$U_SUB_PORT" ]]; then
    err "Порт панели и порт подписок совпадают ($U_PANEL_PORT) — укажите разные."; return 1
  fi
  if [[ "$U_PANEL_PATH" == "$U_SUB_PATH" ]]; then
    err "Путь панели и путь подписок совпадают ($U_PANEL_PATH) — укажите разные."; return 1
  fi
  return 0
}

ask_adguard_and_decoy() {
  # AdGuard: да/нет → установка → пароль → размещение
  if [[ "$ADG_PRESENT" != true ]]; then
    local adg_install=false
    [[ -t 0 ]] && askyn adg_install "Установить AdGuard Home?" "n"
    if [[ "$adg_install" == true ]]; then
      install_adguard_home || warn "AdGuard не установился — продолжаем без него."
      detect_env
      [[ "$ADG_PRESENT" == true ]] && ADG_JUST_INSTALLED=true
    fi
  fi
  ADG_PLACEMENT=""
  local adg_installed_now=false
  if [[ "$ADG_PRESENT" == true ]]; then
    if [[ -t 0 ]]; then
      if [[ "${ADG_JUST_INSTALLED:-}" == true ]]; then
        # установили ТОЛЬКО ЧТО в этом запуске — креды спрашиваем
        adg_installed_now=true
        if [[ -z "${U_ADG_PASS:-}" ]]; then
          U_ADG_USER="${U_ADG_USER:-admin}"
          U_ADG_PASS=$(openssl rand -base64 18 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 16)
          [[ -z "$U_ADG_PASS" ]] && U_ADG_PASS="AdG$(date +%s)"
          ask U_ADG_USER "Логин AdGuard (Enter — admin)" "$U_ADG_USER" '^[a-zA-Z0-9._-]{3,32}$'
          ask U_ADG_PASS "Пароль AdGuard (Enter — случайный)" "$U_ADG_PASS" '^.{6,}$'
        elif [[ -z "${U_ADG_USER_SET:-}" ]]; then
          # пароль уже задан (установкой выше), логин уточняем один раз
          U_ADG_USER="${U_ADG_USER:-admin}"
          ask U_ADG_USER "Логин AdGuard (Enter — admin)" "$U_ADG_USER" '^[a-zA-Z0-9._-]{3,32}$'
          U_ADG_USER_SET=1
        fi
      else
        # был установлен РАНЬШЕ — креды не трогаем и не спрашиваем (как с панелью)
        log "AdGuard Home уже установлен — логин/пароль не трогаю (креды: /root/adguard-credentials.txt или твои)"
      fi
      echo "  AdGuard Home — где показывать веб-интерфейс?"
      echo "   1) За доменом панели   (https://<панель>/, DoH там же)"
      echo "   2) Отдельный SNI-домен (adguard.<база>)"
      echo "   3) Не трогать (только локально)"
      local ap=""
      ask ap "Размещение [1/2/3]" "1" '^[123]$'
      case "$ap" in 2) ADG_PLACEMENT="sni" ;; 3) ADG_PLACEMENT="local" ;; *) ADG_PLACEMENT="panel" ;; esac
    else
      ADG_PLACEMENT="${ADG_PLACEMENT:-panel}"   # не-TTY: сохраняем выбор авто-потока
    fi
  fi
  # заглушка панели — ПОСЛЕ AdGuard (если корень не занят самим AdGuard)
  PDECOY="${PDECOY:-stub}"
  if [[ -t 0 && "$ADG_PLACEMENT" != "panel" ]]; then
    local pdc3=""
    decoy_panel_choose pdc3 "1"
    PDECOY="$pdc3"
  fi
  # выбор пользователя (tpl:ИМЯ / tpl:custom:/путь) — общий шаблон для всех
  # доменов стека, а не только для панели
  decoy_selected_set "$PDECOY"
}

# Проверка UDP-инбаундов против UFW и локального слушателя.
# Не открывает порты молча: только показывает закрытые и спрашивает разрешение.
udp_inbound_firewall_check() {
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || return 0
  local id proto port remark rule ask_open listen_state
  local -a closed=()
  while IFS='|' read -r id proto port remark; do
    [[ -n "$id" && -n "$port" && "$port" != 0 ]] || continue
    is_udp_proto "$proto" || continue
    rule=$(ufw status 2>/dev/null | awk -v p="$port" '$0 ~ ("[[:space:]]" p "/udp([[:space:]]|$)") || $0 ~ ("[[:space:]]" p "([[:space:]]|$)") {print; exit}')
    listen_state="нет"
    ss -Hlun "sport = :$port" 2>/dev/null | grep -q . && listen_state="да"
    if [[ -z "$rule" ]]; then
      closed+=("#$id|$proto|$port|$remark|$listen_state")
    else
      : # рутина: правило UFW есть — молча
    fi
  done < <(sqlite3 "$XUI_DB" "SELECT id, protocol, port, COALESCE(remark,'') FROM inbounds WHERE enable=1 AND port>0 ORDER BY id;" 2>/dev/null || true)
  [[ ${#closed[@]} -gt 0 ]] || return 0
  echo
  warn "UDP-инбаунды без разрешения UFW:"
  local row
  for row in "${closed[@]}"; do
    IFS='|' read -r id proto port remark listen_state <<<"$row"
    echo "  #$id ${remark:-$proto} — UDP/$port, слушает: $listen_state"
  done
  if [[ -t 0 ]]; then
    askyn ask_open "Открыть эти UDP-порты в UFW?" "y"
    [[ "$ask_open" == true ]] || return 0
  else
    warn "Неинтерактивный режим: порты не открыты автоматически"
    return 0
  fi
  for row in "${closed[@]}"; do
    IFS='|' read -r id proto port remark listen_state <<<"$row"
    fw_allow "$port" udp "udp-инбаунд #$id"
    log "UDP/$port открыт в UFW для #$id"
  done
  ufw --force enable >/dev/null 2>&1 || true
}

# Единый файрвол: сброс → SSH+443 (TCP) → нужные UDP → DENY панельных портов.
# Вызывается и из авто-подъёма, и из п.1 (при переустановке убивает старые
# правила прошлой установки — «почему открыты TCP-порты» лечится здесь).
firewall_apply() {
  # Снимок «до стека» — один раз, чтобы откат через раздел 5 имел к чему вернуться.
  # save_firewall_state сам защищён от перезаписи: если снимок уже есть — молча выйдет.
  save_firewall_state >/dev/null 2>&1 || true
  log "Файрвол: сброс и только необходимое…"
  ufw --force reset >/dev/null 2>&1 || true
  ufw default deny incoming >/dev/null 2>&1 || true
  ufw default allow outgoing >/dev/null 2>&1 || true
  # SSH: если sshd слушает только loopback («через туннель») — наружу не
  # открываем. Раньше проверка была на хардкод 22 и на кастомном SSH-порте
  # ошибочно открывала его наружу.
  if ! ssh_loopback_only; then
    fw_allow "${SSH_PORT:-22}" tcp "SSH"
  else
    ufw delete allow "${SSH_PORT:-22}/tcp" >/dev/null 2>&1 || true
  fi
  fw_allow 443 tcp "HTTPS/SNI"
  # UDP — только инбаунды из БД панели (скан-сокеты шумят ephemeral-мусором)
  local up
  for up in $(udp_inbound_ports); do
    fw_port_locked "$up" && continue
    fw_allow "$up" udp "udp-инбаунд"
  done
  # доктрина 443: 11443 наружу никогда (TCP туннеля идёт через nginx:443,
  # UDP — это HTTP/3 caddy). Гасим, если правило когда-то засело.
  ufw delete allow 11443/tcp >/dev/null 2>&1 || true
  ufw delete allow 11443/udp >/dev/null 2>&1 || true
  fw_deny_panel_ports
  ufw --force enable >/dev/null 2>&1 || true
  sleep 1
}

# =====================================================================
# ЗДОРОВЬЕ: UFW-fallback, recidive, живой лог, шаблоны decoy
# ссылок, смена домена инбаунда
# =====================================================================

# Статус UFW с запасным путём: бинарь может не находиться в PATH — тогда
# смотрим сервис (oneshot ufw.service остаётся active после применения правил).
ufw_is_active() {
  local ub
  ub=$(command -v ufw 2>/dev/null || true)
  [[ -z "$ub" && -x /usr/sbin/ufw ]] && ub=/usr/sbin/ufw
  if [[ -n "$ub" ]]; then
    # awk читает весь вывод до конца: связка `ufw status | head -1 | grep`
    # под глобальным pipefail может вернуть 141 (SIGPIPE) на большом выводе
    # и «активный» UFW ошибочно посчитать неактивным.
    LC_ALL=C "$ub" status 2>/dev/null | awk 'NR==1 && $0 ~ /^Status:[[:space:]]*active/ {f=1} END {exit f?0:1}'
    return $?
  fi
  systemctl is-active --quiet ufw 2>/dev/null
}

# Jail recidive: рецидивисты (3 бана за сутки) получают бан на неделю,
# который переживает рестарты fail2ban.
f2b_recidive_setup() {
  command -v fail2ban-client >/dev/null 2>&1 || { err "fail2ban не установлен"; return 1; }
  local f=/etc/fail2ban/jail.d/recidive.local
  cat > "$f" <<'EOF'
[recidive]
enabled   = true
filter    = recidive
logpath   = /var/log/fail2ban.log
banaction = iptables-allports
bantime   = 1w
findtime  = 1d
maxretry  = 3
EOF
  systemctl restart fail2ban 2>/dev/null || fail2ban-client reload >/dev/null 2>&1 || true
  sleep 1
  if fail2ban-client status recidive >/dev/null 2>&1; then
    log "recidive включён: 3 бана за сутки → бан на неделю (переживает рестарты)"
    audit "f2b: recidive jail включён"
  else
    err "recidive не поднялся — смотри /var/log/fail2ban.log (возможно, нет banaction iptables-allports)"
    return 1
  fi
}

f2b_tail() {
  local f=/var/log/fail2ban.log
  [[ -f "$f" ]] || { err "$f не найден"; return 1; }
  line; echo -e "${B}   FAIL2BAN — ЖИВОЙ ЛОГ (Ctrl+C — выход)${N}"; line
  tail -n 30 -f "$f"
}

# Смена домена инбаунда без пересоздания: stop панели → правка JSON/hosts/
# SNI-карты → start → nginx reload. Reality: свой decoy перепривязывается
# через reality_set_dest, чужая цель — через замену dest/serverNames.
inbound_change_domain() {
  line; echo -e "${B}   СМЕНА ДОМЕНА ИНБАУНДА (без пересоздания)${N}"; line
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; return 1; }
  db_protect_suspend
  inbounds_live
  local id=""
  ask id "ID инбаунда (0 — отмена)" "0" '^[0-9]+$'
  [[ "$id" == 0 ]] && return 0
  # CDN-инбаунд: домен живёт в CDN-профиле (origin/cdn), в stream его нет —
  # смена домена = перенaстройка профиля (nginx-блок, серт, hosts, путь)
  if [[ -n "$(cdn_profile_get "$id" 2>/dev/null)" ]]; then
    line; echo -e "${B}   СМЕНА ДОМЕНА CDN-ИНБАУНДА #$id${N}"; line
    cdn_change_profile "$id"
    return 0
  fi
  local row
  row=$(python3 - "$XUI_DB" "$id" <<'PYROW' 2>/dev/null
import sqlite3, json, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=5)
r = con.execute("SELECT protocol,port,settings,stream_settings FROM inbounds WHERE id=?", (int(sys.argv[2]),)).fetchone()
if not r: sys.exit(1)
proto, port, s1, s2 = r
se = json.loads(s1 or "{}"); st = json.loads(s2 or "{}")
rs = st.get("realitySettings") or {}
dom = se.get("domain") or se.get("hostname") or se.get("sni") \
   or (st.get("tlsSettings") or {}).get("serverName") \
   or (rs.get("serverNames") or [""])[0] or ""
dest = rs.get("dest") or rs.get("target") or ""
cert = se.get("certFile") or ""
if not cert:
    c = (st.get("tlsSettings") or {}).get("certificates") or []
    if c: cert = c[0].get("certificateFile", "")
print(f"{proto}|{port}|{dom}|{(st.get('security') or '').lower()}|{dest}|{cert}")
PYROW
) || { err "Инбаунд #$id не найден"; return 1; }
  local proto port old sec dest cert
  IFS='|' read -r proto port old sec dest cert <<<"$row"
  [[ -z "$old" ]] && { err "У инбаунда не найден текущий домен — меняй вручную"; return 1; }
  echo "  #$id: $proto $port/tcp · домен: $old · security: ${sec:-none} · dest: ${dest:--}"
  local nd=""
  ask nd "Новый домен (A-запись → этот сервер)" "" '^[a-zA-Z0-9.-]+$'
  [[ -z "$nd" ]] && return 0
  [[ "$nd" == "$old" ]] && { warn "Домен не изменился"; return 0; }
  local srv_ip dip
  srv_ip=$(server_ip4)
  dip=$(dig +short A "$nd" 2>/dev/null | tail -1)
  if [[ "$dip" != "$srv_ip" ]]; then
    warn "DNS: $nd → ${dip:-не резолвится}, а сервер: $srv_ip"
    local go=""
    askyn go "Продолжить всё равно (клиенты не подключатся, пока DNS не поправишь)?" "n"
    [[ "$go" == true ]] || return 0
  fi
  if [[ "$sec" == "tls" ]] && ! cert_paths "$nd" >/dev/null 2>&1; then
    if [[ -n "$WILDCARD_DOMAIN" && "$nd" == *."$WILDCARD_DOMAIN" ]]; then
      log "Сёрт: wildcard *.$WILDCARD_DOMAIN покрывает $nd"
    else
      log "Сёрта для $nd нет — выпускаю на месте (certbot)"
      cert_issue "$nd" || warn "Серт для $nd не выпущен — сделай это через п.10 и повтори"
    fi
  fi
  echo "  План: JSON стрима/настроек ($old→$nd), hosts, SNI-карта, reality-dest при необходимости."
  local go=""
  askyn go "Менять? (панель будет остановлена на время правки)" "n"
  [[ "$go" == true ]] || return 0
  auto_backup_stack >/dev/null 2>&1 || true
  local xui_was=""
  if systemctl is-active --quiet x-ui 2>/dev/null; then
    xui_was=1; systemctl stop x-ui >/dev/null 2>&1 || true; sleep 1
  fi
  local pyok=1
  python3 - "$XUI_DB" "$id" "$old" "$nd" <<'PYSET' && pyok=0 || pyok=1
import sqlite3, json, sys
db, iid, old, new = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
def walk(v):
    if isinstance(v, str):
        return new if v == old else v
    if isinstance(v, list):
        return [walk(x) for x in v]
    if isinstance(v, dict):
        return {k: walk(x) for k, x in v.items()}
    return v
con = sqlite3.connect(db, timeout=10)
con.execute("PRAGMA busy_timeout=8000")
s1, s2 = con.execute("SELECT settings,stream_settings FROM inbounds WHERE id=?", (iid,)).fetchone()
se = json.loads(s1 or "{}"); st = json.loads(s2 or "{}")
se = walk(se); st = walk(st)
# reality: dest с чужим доменом → новый:443; локальный decoy (127.*) не трогаем
rs = st.get("realitySettings") or {}
for k in ("dest", "target"):
    d = rs.get(k)
    if isinstance(d, str) and d.startswith(old + ":"):
        rs[k] = new + ":443"
if rs: st["realitySettings"] = rs
# tls: свой серт на новый домен, если выпущен
if (st.get("security") or "").lower() == "tls":
    fc, fk = f"/etc/letsencrypt/live/{new}/fullchain.pem", f"/etc/letsencrypt/live/{new}/privkey.pem"
    import os
    if os.path.isfile(fc) and os.path.isfile(fk):
        for c in (st.get("tlsSettings") or {}).get("certificates") or []:
            if c.get("certificateFile"): c["certificateFile"] = fc
            if c.get("keyFile"):        c["keyFile"] = fk
con.execute("UPDATE inbounds SET settings=?, stream_settings=? WHERE id=?",
            (json.dumps(se, ensure_ascii=False), json.dumps(st, ensure_ascii=False), iid))
con.commit()
print("[+] JSON обновлён")
PYSET
  if [[ "$pyok" != 0 ]]; then
    err "Правка БД не прошла — панель НЕ трогаю дальше"; [[ "$xui_was" == 1 ]] && systemctl start x-ui; return 1
  fi
  hosts_upsert "$id" "$nd"
  # SNI-карта: переносим бэкенд старого домена на новый
  local backend
  backend=$(grep -E "^\s+$old\s+" "$SNI_CONF" 2>/dev/null | awk '{print $2}' | head -1)
  if [[ -n "$backend" ]]; then
    sni_map_remove "$old"; sni_map_add "$nd" "$backend"
    log "  SNI-карта: $old → $nd (бэкенд $backend сохранён)"
  else
    sni_upstream_add "inb_${id}_backend" "$port"
    sni_map_add "$nd" "inb_${id}_backend"
    log "  SNI-карта: $nd → inb_${id}_backend (старой записи не было)"
  fi
  [[ "$xui_was" == 1 ]] && { systemctl start x-ui >/dev/null 2>&1 || true; sleep 2; }
  nginx_reload || true
  audit "inbound: смена домена #$id: $old → $nd"
  echo
  log "Готово: #$id теперь $nd. Проверь таблицу ниже — порт слушается, домен новый."
  inbounds_live
}

# =====================================================================
# САМОДИАГНОСТИКА (read-only health check): сервисы, порты, SNI, серты,
# UFW, DNS. НИЧЕГО не меняет — только показывает проблемы и подсказки.
# =====================================================================
stack_doctor() {
  line; echo -e "${B}   САМОДИАГНОСТИКА СТЕКА${N}"; line
  local problems=0
  ok()   { echo -e "  ${G}[✓]${N} $*"; }
  bad()  { echo -e "  ${R}[x]${N} $*"; problems=$((problems+1)); }
  warn2(){ echo -e "  ${Y}[!]${N} $*"; }
  hint() { echo -e "      ${Y}→${N} $*"; }

  echo -e "${B}— Сервисы —${N}"
  local s
  for s in nginx x-ui; do
    if systemctl is-active --quiet "$s" 2>/dev/null; then ok "$s: активен"; else bad "$s: НЕ активен"; hint "systemctl restart $s"; fi
  done
  if [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]]; then
    if systemctl is-active --quiet "$ADG_SERVICE" 2>/dev/null; then ok "AdGuard ($ADG_SERVICE): активен"; else bad "AdGuard: НЕ активен"; hint "systemctl restart $ADG_SERVICE"; fi
  else
    warn2 "AdGuard не установлен (необязательно)"
  fi

  echo -e "${B}— Слушающие порты —${N}"
  if ss -tlnH "sport = :443" 2>/dev/null | grep -q .; then ok "443/tcp слушает nginx"; else bad "443/tcp НЕ слушается"; hint "п.1 пересборка стека / systemctl restart nginx"; fi
  if ss -tlnH "sport = :80" 2>/dev/null | grep -q .; then ok "80/tcp слушается (ACME webroot)"; else warn2 "80/tcp не слушается — HTTP-01 выпуска не будет (wildcard DNS-01 не страдает)"; fi
  local wp sp wl sl
  wp=$(xui_get webPort); sp=$(xui_get subPort); wl=$(xui_get webListen); sl=$(xui_get subListen)
  if [[ "$wl" == "127.0.0.1" ]]; then ok "панель слушает 127.0.0.1:$wp (наружу не торчит)"; else bad "панель слушает ${wl:-?}:$wp — доктрина 443 нарушена"; hint "п.1 (запишет 127.0.0.1)"; fi
  if [[ "$sl" == "127.0.0.1" || -z "$sl" ]]; then ok "подписки слушают 127.0.0.1:$sp"; else bad "подписки слушают ${sl:-?}:$sp — наружу торчат"; fi
  # инбаунды: TCP должен слушать 127.0.0.1 (tproxy — 0.0.0.0)
  local iid iproto ilisten iport isec idest
  while IFS='|' read -r iid iproto iport ilisten isec idest; do
    [[ -z "$iid" ]] && continue
    if [[ "$iproto" == "tproxy" ]]; then
      [[ "$ilisten" == "0.0.0.0" || "$ilisten" == "::" ]] && ok "#$iid tproxy на 0.0.0.0:$iport" || warn2 "#$iid tproxy слушает $ilisten — маршруту tg нужен 0.0.0.0"
      continue
    fi
    if is_udp_proto "$iproto"; then continue; fi   # UDP наружу напрямую — не проверяем
    if [[ "$ilisten" != "127.0.0.1" && "$ilisten" != "" ]]; then
      bad "#$iid ($iproto:$iport) слушает $ilisten — должен 127.0.0.1 (за 443)"
      hint "п.4 → Починить инбаунд #$iid"
    fi
  done < <(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
    "SELECT id, protocol, port, COALESCE(listen,''), COALESCE(json_extract(stream_settings,'\$.security'),''), COALESCE(json_extract(stream_settings,'\$.realitySettings.dest'),'') FROM inbounds WHERE enable=1;" 2>/dev/null || true)

  echo -e "${B}— SNI-маршрут —${N}"
  if [[ -f "$SNI_CONF" ]]; then
    ok "$SNI_CONF на месте ($(grep -c 'upstream ' "$SNI_CONF" 2>/dev/null || echo 0) upstream-ов)"
    grep -qE "panel_backend;" "$SNI_CONF" 2>/dev/null && ok "домен панели замаплен (panel_backend)" || bad "panel_backend не найден в $SNI_CONF"
  else
    bad "$SNI_CONF не найден"; hint "п.1 — первичная настройка"
  fi
  if nginx -t >/dev/null 2>&1; then ok "nginx -t: конфиг валиден"; else bad "nginx -t провален:"; nginx -t 2>&1 | tail -3 | sed 's/^/      /'; fi
  local wconn wno
  wconn=$(sed -nE 's/.*worker_connections[[:space:]]+([0-9]+).*/\1/p' /etc/nginx/nginx.conf 2>/dev/null | head -1)
  wno=$(sed -nE 's/^[[:space:]]*worker_rlimit_nofile[[:space:]]+([0-9]+).*/\1/p' /etc/nginx/nginx.conf 2>/dev/null | head -1)
  if [[ "${wconn:-0}" -ge 2048 ]]; then ok "nginx worker_connections=$wconn${wno:+, open files=$wno}"
  else warn2 "nginx worker_connections=${wconn:-нет} — мало (дефолт 768 забивается на 443)"; hint "п.1 или самопочинка — поднимет до 4096"; fi
  if grep -q 'worker_connections are not enough' /var/log/nginx/error.log 2>/dev/null; then
    warn2 "в error.log есть «worker_connections are not enough» — 443 упирается в лимит соединений"
  fi
  # conntrack-guard: забитая таблица соединений = новые коннекты молча теряются
  if [[ -r /proc/sys/net/netfilter/nf_conntrack_max ]]; then
    local ct_max ct_cur ct_buck ct_pct
    ct_max=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 0)
    ct_cur=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
    ct_buck=$(cat /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || echo "")
    if [[ "$ct_max" =~ ^[0-9]+$ && "$ct_cur" =~ ^[0-9]+$ && "$ct_max" -gt 0 ]]; then
      ct_pct=$(( ct_cur * 100 / ct_max ))
      if (( ct_max < 65536 )); then
        warn2 "nf_conntrack_max=$ct_max — мало (дефолт малых ВМ), занято $ct_cur ($ct_pct%)${ct_buck:+, hashsize=$ct_buck}"
        hint "п.1 / самопочинка — conntrack_tune поднимет до 131072"
      elif (( ct_pct >= 80 )); then
        bad "nf_conntrack: $ct_cur/$ct_max ($ct_pct%) — таблица почти забита (новые соединения теряются)"
        hint "проверь нагрузку/флуд; conntrack_tune поднимет максимум"
      else
        ok "nf_conntrack: $ct_cur/$ct_max ($ct_pct%)${ct_buck:+, hashsize=$ct_buck}"
      fi
    fi
  fi
  # IPv6 ingress: есть глобальный IPv6 → nginx должен слушать [::]:443
  if ipv6_global_present; then
    if grep -qE '^[[:space:]]*listen[[:space:]]+\[::\]:443' "$SNI_CONF" 2>/dev/null; then
      ok "IPv6: nginx слушает [::]:443"
    else
      warn2 "у сервера есть IPv6, но nginx не слушает [::]:443 — VPN по IPv6 не работает"
      hint "перезапусти скрипт (ensure_deps → ipv6_ingress_sync) или п.1"
    fi
  fi
  # Xray DNS: ошибки DoH за последний час — типичный признак «VPN зависает»
  local xdns_err=""
  xdns_err=$(journalctl -u x-ui --since '1 hour ago' --no-pager 2>/dev/null | grep -c 'app/dns: failed to retrieve response' || true)
  if [[ "$xdns_err" =~ ^[0-9]+$ ]] && (( xdns_err > 0 )); then
    warn2 "Xray DNS: $xdns_err ошибок за последний час (DoH отвечает медленно/недоступен)"
    hint "п.7 → DNS Xray: публичный DoH (2/3/4) или self-hosted с fallback"
  fi

  echo -e "${B}— Сертификаты (истекают < 14 дн — [!]) —${N}"
  local ldir crt end_left
  ldir="/etc/letsencrypt/live"
  if [[ -d "$ldir" ]] && ls -1 "$ldir" 2>/dev/null | grep -q .; then
    local d
    for d in "$ldir"/*/; do
      d=$(basename "$d"); crt="$ldir/$d/fullchain.pem"
      [[ -f "$crt" ]] || { warn2 "$d: fullchain.pem нет"; continue; }
      end_left=$(( ($(date -d "$(openssl x509 -enddate -noout -in "$crt" 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0) - $(date +%s)) / 86400 ))
      if [[ "$end_left" -ge 14 ]]; then ok "$d: ~${end_left} дн"; elif [[ "$end_left" -ge 0 ]]; then warn2 "$d: истекает через ~${end_left} дн"; hint "п.10 → обновить"; else bad "$d: ПРОСРОЧЕН"; hint "п.10 → обновить"; fi
    done
  else
    warn2 "сертов в /etc/letsencrypt/live нет"
  fi
  # автопродление: таймер (или cron) + deploy-хук. Без хука серт обновится в
  # live/, но x-ui/nginx/AdGuard продолжат держать старый в памяти до рестарта.
  local chook=/etc/letsencrypt/renewal-hooks/deploy/stack-cert-mirror.sh
  local cert_auto=false
  if systemctl is-active --quiet certbot.timer 2>/dev/null || systemctl is-enabled --quiet certbot.timer 2>/dev/null; then
    cert_auto=true
  fi
  crontab -l 2>/dev/null | grep -qE 'certbot[[:space:]]+renew' && cert_auto=true
  if [[ "$cert_auto" == true ]]; then
    if [[ -x "$chook" ]]; then
      ok "автопродление сертов настроено, deploy-хук на месте"
    else
      bad "автопродление есть, а deploy-хука $chook нет — сервисы будут держать старый серт"
      hint "п.1 — восстановит хук (stack-cert-mirror.sh)"
    fi
  else
    bad "автопродление сертов не настроено (certbot.timer не активен и cron-строки нет)"
    hint "systemctl enable --now certbot.timer; хук восстановит п.1"
  fi

  echo -e "${B}— UFW —${N}"
  if ufw_is_active; then
    ok "UFW активен"
    ufw status 2>/dev/null | grep -qE "443/tcp\s+ALLOW" && ok "443/tcp разрешён" || bad "443/tcp НЕ разрешён"; hint "п.11"
    ufw status 2>/dev/null | grep -qE "${SSH_PORT:-22}/tcp\s+ALLOW" && ok "SSH (${SSH_PORT:-22}/tcp) разрешён" || warn2 "SSH-порт не помечен ALLOW — проверь, как подключаешься"
    local extra
    extra=$(ufw status 2>/dev/null | grep -E "ALLOW" | grep -E "/tcp" | grep -vE "443/tcp|${SSH_PORT:-22}/tcp" | head -5)
    [[ -n "$extra" ]] && { warn2 "лишние TCP-разрешения:"; echo "$extra" | sed 's/^/        /'; hint "п.11 → сброс (только SSH+443+UDP)"; }
  else
    bad "UFW не активен (или бинарь не найден — проверь: systemctl is-active ufw)"; hint "п.11"
  fi

  echo -e "${B}— fail2ban —${N}"
  if systemctl is-active --quiet fail2ban 2>/dev/null; then
    ok "fail2ban активен"
    fail2ban-client status decoy-login >/dev/null 2>&1 && ok "jail decoy-login работает" || bad "jail decoy-login НЕ работает"; hint "п.1/п.7"
    fail2ban-client status recidive >/dev/null 2>&1 && ok "jail recidive работает (рецидивисты — бан на неделю)" || warn2 "recidive выключен (п.7 → вкл.)"
  else
    bad "fail2ban НЕ активен"; hint "systemctl restart fail2ban"
  fi

  echo -e "${B}— Decoy-страницы (что реально отвечает nginx) —${N}"
  if [[ -f "$STACK_CONF" ]] && grep -q "^# >>> decoy " "$STACK_CONF" 2>/dev/null; then
    local mline mport mdom mroot code body_md5 idx_md5 n_ok=0 n_bad=0
    while IFS= read -r mline; do
      mport=$(grep -oE 'port=[0-9]+'  <<<"$mline" | head -1 | cut -d= -f2)
      mdom=$(grep  -oE 'domain=[^ ]+$' <<<"$mline" | head -1 | cut -d= -f2-)
      mroot=$(grep -oE 'root=[^ ]+'   <<<"$mline" | head -1 | cut -d= -f2-)
      [[ -z "$mdom" || -z "$mport" ]] && continue
      # UA — браузерный: decoy с ua404=1 отдаёт curl'у 404, доктор должен видеть
      # страницу глазами «человека»
      code=$(curl -sk --max-time 5 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124 Safari/537.36" -o /tmp/.decoy_body -w '%{http_code}' -H "Host: $mdom" "https://127.0.0.1:$mport/" 2>/dev/null || echo 000)
      if [[ "$code" == "200" || "$code" == "302" || "$code" == "401" ]]; then
        if [[ "$code" == "200" && -f "$mroot/index.html" ]]; then
          body_md5=$(md5sum /tmp/.decoy_body 2>/dev/null | awk '{print $1}')
          idx_md5=$(md5sum "$mroot/index.html" 2>/dev/null | awk '{print $1}')
          if [[ "$body_md5" == "$idx_md5" ]]; then ok "$mdom (:$mport): 200, контент = шаблон"; n_ok=$((n_ok+1))
          else bad "$mdom (:$mport): 200, но контент НЕ совпадает с $mroot/index.html"; n_bad=$((n_bad+1)); fi
        else
          ok "$mdom (:$mport): HTTP $code (ожидаемо для redirect/locked)"; n_ok=$((n_ok+1))
        fi
      else
        bad "$mdom (:$mport): ответ $code — decoy НЕ отвечает"; hint "п.4/пересборка decoy, systemctl restart nginx"; n_bad=$((n_bad+1))
      fi
    done < <(grep "^# >>> decoy " "$STACK_CONF")
    rm -f /tmp/.decoy_body 2>/dev/null || true
    [[ "$n_bad" -gt 0 ]] && problems=$((problems+n_bad))
    [[ "$n_ok" -eq 0 && "$n_bad" -eq 0 ]] && warn2 "decoy-блоки не распарсились"
  else
    warn2 "decoy-блоков в stack.conf нет"
  fi

  echo -e "${B}— Порты инбаундов (быстро; подробно — п.19) —${N}"
  if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    local dead
    dead=$(python3 - "$XUI_DB" <<'PYPORTS' 2>/dev/null
import sqlite3, json, sys, subprocess, re
UDP_PROTOS={"hysteria","hysteria2","qwdtt","csqtt","tuic","wireguard","amnezia","amneziawg","awg"}
try:
    con=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True,timeout=5)
    rows=con.execute("SELECT id,protocol,port,COALESCE(listen,''),settings,stream_settings FROM inbounds WHERE enable=1").fetchall()
except Exception: sys.exit(0)
def listening(net,p):
    if net=="tcp":
        out=subprocess.run(["ss","-tln"],capture_output=True,text=True,timeout=5).stdout
        return bool(re.search(rf":{p}(\s|$)",out))
    out=subprocess.run(["ss","-ulan"],capture_output=True,text=True,timeout=5).stdout
    if re.search(rf":{p}(\s|$)",out): return True
    return False
for iid,proto,port,listen,s1,s2 in rows:
    try: se=json.loads(s1 or "{}")
    except Exception: se={}
    try: st=json.loads(s2 or "{}")
    except Exception: st={}
    try: p=int(se.get("port") or port or 0)
    except Exception: p=int(port or 0)
    if p<=0: continue
    net="udp" if proto.lower() in UDP_PROTOS else (st.get("network") or "tcp")
    # xhttp/ws/grpc/httpupgrade — TCP-транспорты: наружу проверяем как tcp,
    # иначе «не слушается» на живом инбаунде (панель при этом права)
    if net!="udp": net="tcp"
    if not listening(net,p): print(f"#{iid} {proto} {p}/{net}")
PYPORTS
)
    if [[ -z "$dead" ]]; then
      ok "все включённые инбаунды слушают свои порты"
    else
      local dl
      while IFS= read -r dl; do [[ -z "$dl" ]] && continue; bad "не слушается: $dl"; done <<<"$dead"
      hint "systemctl restart x-ui; если не помогло — п.19/логи xray"
    fi
  fi

  echo -e "${B}— Ресурсы —${N}"
  local duse
  duse=$(df -Pm / 2>/dev/null | awk 'NR==2{print $5}' | tr -d '%')
  if [[ -n "$duse" ]]; then
    if (( duse >= 90 )); then bad "диск: занято ${duse}% — критично"; hint "почистить /root/stack-backups, /var/log"
    elif (( duse >= 80 )); then warn2 "диск: занято ${duse}%"; else ok "диск: занято ${duse}%"; fi
  fi
  if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    local dbsize nbak nauto nman fresh
    dbsize=$(du -h "$XUI_DB" 2>/dev/null | awk '{print $1}')
    nauto=$(ls -1dt "$BACKUP_DIR"/auto-* 2>/dev/null | wc -l)              # автобэкап (старт скрипта)
    nman=$(ls -1 "$BACKUP_DIR"/stack-backup-*.tar.gz 2>/dev/null | wc -l)
    local nself npre
    nself=$(ls -1d "$BACKUP_DIR"/self-update-* 2>/dev/null | wc -l)
    npre=$(ls -1d "$BACKUP_DIR"/pre-install-* 2>/dev/null | grep -v '\.tar\.gz$' | wc -l)
    nbak=$((nauto + nman + nself + npre))
    fresh=$(ls -1dt "$BACKUP_DIR"/auto-* "$BACKUP_DIR"/stack-backup-*.tar.gz "$BACKUP_DIR"/self-update-* "$BACKUP_DIR"/pre-install-* 2>/dev/null | head -1 | xargs -r basename)
    ok "x-ui.db: ${dbsize:-?} · бэкапов: $nbak (авто:$nauto/ручные:$nman/self-update:$nself/pre-install:$npre; свежий: $fresh)"
    (( nbak == 0 )) && warn2 "резервных копий нет — раздел 5 → Бэкапы и откат"
  fi
  if [[ -f /var/run/reboot-required ]]; then
    bad "система ждёт ПЕРЕЗАГРУЗКУ (обновлено ядро/библиотеки)"
    hint "reboot в удобное окно: стек поднимется сам (nginx/x-ui/AdGuard/fail2ban — systemd)"
  fi

  echo -e "${B}— DNS / домены стека —${N}"
  local srv_ip
  srv_ip=$(server_ip4)
  local doms pd
  pd="${PANEL_DOMAIN:-$(xui_get webDomain 2>/dev/null || true)}"
  doms=$(python3 - "$XUI_DB" "${REALITY_TARGETS[@]}" <<'PYDOMS' 2>/dev/null
import sqlite3, json, sys
skip=set(a.lower() for a in sys.argv[2:])
seen=set(); out=[]
def add(d):
    d=(d or "").strip().lower()
    if d and d not in skip and d not in seen:
        seen.add(d); out.append(d)
try:
    con=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True,timeout=5)
    for setts_s,stream_s in con.execute("SELECT settings,stream_settings FROM inbounds WHERE enable=1 AND port>0"):
        try: se=json.loads(setts_s or "{}")
        except Exception: se={}
        try: st=json.loads(stream_s or "{}")
        except Exception: st={}
        rs=st.get("realitySettings") or {}
        add(se.get("domain")); add(se.get("hostname")); add(se.get("sni"))
        add((st.get("tlsSettings") or {}).get("serverName"))
        add((rs.get("serverNames") or [None])[0])   # чужие цели отсеет skip-список
except Exception:
    pass
print("\n".join(out))
PYDOMS
)
  [[ -n "$pd" ]] && doms="$pd"$'\n'"$doms"
  local d a_ip
  while IFS= read -r d; do
    [[ -z "$d" ]] && continue
    a_ip=$(dig +short A "$d" @1.1.1.1 2>/dev/null | tail -1)
    [[ -z "$a_ip" ]] && a_ip=$(dig +short A "$d" @8.8.8.8 2>/dev/null | tail -1)
    local aaaa_ip
    aaaa_ip=$(dig +short AAAA "$d" @1.1.1.1 2>/dev/null | tail -1)
    if [[ -n "$a_ip" && "$a_ip" == "$srv_ip" ]]; then
      [[ -n "$aaaa_ip" ]] && ok "$d → A $a_ip ✓; AAAA $aaaa_ip (dual-stack)" || ok "$d → A $a_ip ✓"
    elif [[ -z "$a_ip" ]]; then warn2 "$d: A-запись не резолвится"
    else warn2 "$d → $a_ip, а сервер: $srv_ip"; fi
  done <<<"$doms"

  echo
  line
  if [[ "$problems" -eq 0 ]]; then
    echo -e "${G}  Итог: проблем не найдено ✓${N}"
  else
    echo -e "${R}  Итог: проблем — $problems${N} (подсказки [→] выше)"
  fi
  line
  (( problems > 0 )) && return 1
  return 0
}

# Единый read-only аудит для CI/ручной проверки. Не меняет БД, nginx и сервисы.

# Наблюдение за стеком: одиночный прогон или обновление каждые 10 сек
stack_doctor_menu() {
  stack_doctor
  local wm=""
  askyn wm "Наблюдать непрерывно (обновление каждые 10 сек, любая клавиша — выход)?" "n"
  [[ "$wm" == true ]] || return 0
  while :; do
    local k=""
    read -t 10 -n 1 k 2>/dev/null && [[ -n "$k" ]] && break
    clear
    stack_doctor
  done
}

fmt_bytes() {   # <bytes> → человекочитаемо
  local b="${1:-0}"
  [[ -z "$b" || "$b" == "NULL" ]] && b=0
  if   (( b >= 1099511627776 )); then echo "$(( b / 1099511627776 )) ТБ"
  elif (( b >= 1073741824 ));    then echo "$(( b / 1073741824 )) ГБ"
  elif (( b >= 1048576 ));       then echo "$(( b / 1048576 )) МБ"
  elif (( b >= 1024 ));          then echo "$(( b / 1024 )) КБ"
  else echo "${b} Б"; fi
}

# Единый экран диагностики и управления инбаундами.
inbounds_manage_menu() {
  while :; do
    line; echo -e "${B}   ИНБАУНДЫ: ПРОВЕРКА И УПРАВЛЕНИЕ${N}"; line
    echo "  1) Проверить все инбаунды (live-таблица)"
    echo "  2) Добавить / проверить inbound"
    echo "  3) Удалить inbound или только его SNI-привязку"
    echo "  4) Сменить домен inbound"
    echo "  0) Назад"
    local c=""
    ask c "Выбор" "1" '^[0-4]$'
    case "$c" in
      1) inbounds_live; pause ;;
      2) add_inbound; pause ;;
      3) remove_inbound; pause ;;
      4) inbound_change_domain ;;
      0) return 0 ;;
    esac
  done
}

# п.19: live-таблица по всем инбаундам — порт слушает?, серт (дней), клиенты, трафик
inbounds_live() {
  line; echo -e "${B}   ИНБАУНДЫ — LIVE${N}"; line
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден"; return 1; }

  printf "  %-5s %-11s %-7s %-5s %-8s %-5s %-9s %s\n" "ID" "Прото" "Порт" "Слух" "Серт" "Кл." "Трафик" "Домен"
  echo "  ─────────────────────────────────────────────────────────────────────────────"

  local out
  out=$(python3 - "$XUI_DB" <<'PYLIVE' 2>/dev/null
import sqlite3, json, sys
try:
    con=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True,timeout=5)
    # LIVE показывает только включённые инбаунды. Отключённые записи остаются
    # в БД для истории, но не являются работающими сервисами и не должны
    # попадать в таблицу как будто их порт обязан слушаться.
    rows=con.execute("SELECT id,protocol,port,COALESCE(listen,''),settings,stream_settings FROM inbounds WHERE enable=1 ORDER BY id").fetchall()
except Exception:
    sys.exit(0)
for iid,proto,port,listen,setts_s,stream_s in rows:
    try: se=json.loads(setts_s or "{}")
    except Exception: se={}
    try: st=json.loads(stream_s or "{}")
    except Exception: st={}
    rs=st.get("realitySettings") or {}
    dom=(se.get("domain") or se.get("hostname") or se.get("sni")
         or (st.get("tlsSettings") or {}).get("serverName")
         or (rs.get("serverNames") or [None])[0] or "")
    try: p=int(se.get("port") or port or 0)
    except Exception: p=int(port or 0)
    # UDP-протоколы классифицируем ПО ИМЕНИ — поле network в stream_settings
    # бывает испорчено/наследовано (hysteria с network=tcp живёт у LucX)
    UDP_PROTOS={"hysteria","hysteria2","qwdtt","csqtt","tuic","wireguard","amnezia","amneziawg","awg"}
    net="udp" if proto.lower() in UDP_PROTOS else (st.get("network") or "tcp")
    cert=(se.get("certFile") or "")
    if not cert:
        certs=(st.get("tlsSettings") or {}).get("certificates") or []
        if certs: cert=certs[0].get("certificateFile","")
    if (st.get("security") or "").lower()=="reality": cert="REALITY"
    if (st.get("network") or "").lower()=="xhttp" and (st.get("security") or "none").lower() in ("none",""):
        # CDN-режим: TLS терминирует nginx — серт в инбаунде не нужен
        try:
            prof=[l.split("|") for l in open("/root/stack-backups/cdn-profiles.tsv") if l.strip()]
            if any(r[0]==str(iid) for r in prof): cert="CDN"
        except Exception: pass
    try: ncl=len(se.get("clients") or [])
    except Exception: ncl=0
    # трафик: панель может писать его и в client_traffics (по клиентам),
    # и в inbounds.up/down (по инбаунду) — берём максимум из обоих источников
    t1=t2=0
    try:
        r=con.execute("SELECT COALESCE(SUM(up),0)+COALESCE(SUM(down),0) FROM client_traffics WHERE inbound_id=?", (iid,)).fetchone()
        t1=r[0] if r else 0
    except Exception: pass
    try:
        r=con.execute("SELECT COALESCE(up,0)+COALESCE(down,0) FROM inbounds WHERE id=?", (iid,)).fetchone()
        t2=r[0] if r else 0
    except Exception: pass
    tot=max(int(t1 or 0), int(t2 or 0))
    print(f"{iid}\x1f{proto}\x1f{p}\x1f{net}\x1f{cert}\x1f{ncl}\x1f{dom}\x1f{tot}")
PYLIVE
)
  local iid proto p net cert ncl dom tot st_us days traf e
  while IFS=$'\x1f' read -r iid proto p net cert ncl dom tot; do
    [[ -z "$iid" ]] && continue
    if [[ "$net" == "udp" ]]; then
      if ss -ulan 2>/dev/null | grep -qE ":${p}([[:space:]]|\$)"; then
        st_us="✓"
      elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -qw "$p"; then
        st_us="✓*"   # порт открыт NAT-правилом (port hopping) — сокет слушает другой порт
      elif iptables -t nat -S 2>/dev/null | grep -qE "dport[ =]$p([ :]|$)|:$p([ :]|$)"; then
        st_us="✓*"   # то же, но legacy-iptables
      elif grep -qiE ":$(printf '%04X' "$p" 2>/dev/null)([[:space:]]|\$)" /proc/net/udp /proc/net/udp6 2>/dev/null; then
        st_us="✓"    # прямое чтение /proc — работает даже без ss
      else
        st_us="✗"
      fi
    else
      ss -tln 2>/dev/null | grep -qE ":${p}([[:space:]]|\$)" && st_us="✓" || st_us="✗"
    fi
    days="—"
    if [[ "$cert" == "REALITY" ]]; then
      days="RLTY"
    elif [[ "$cert" == "CDN" ]]; then
      days="CDN"
    elif [[ -n "$cert" && -f "$cert" ]]; then
      e=$(openssl x509 -enddate -noout -in "$cert" 2>/dev/null | cut -d= -f2)
      days="$(( ($(date -d "$e" +%s 2>/dev/null || echo 0) - $(date +%s)) / 86400 )) дн"
      [[ "$days" == "-1 дн" || "$days" == "0 дн" ]] && days="ПРОСРОЧЕН"
    fi
    traf=$(fmt_bytes "${tot:-0}")
    printf "  %-5s %-11s %-7s %-5s %-8s %-5s %-9s %s\n" "#$iid" "$proto" "$p" "$st_us" "$days" "$ncl" "$traf" "$dom"
  done <<<"$out"
  echo
  warn "✗ — порт НЕ слушается (инбаунд не работает) · ✓* — UDP открыт через NAT (port hopping) · RLTY — reality: серт у decoy в nginx · CDN — tls у nginx (CDN-режим) · Кл. — число клиентов"
  line
  return 0
}

# Обновление панели до LucX UI с сохранением данных (инбаунды/клиенты/настройки
# живут в x-ui.db — установщик LucX её подхватывает). Бэкап БД делаем до запуска.
panel_upgrade_lucx() {
  [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]] && { err "x-ui.db не найден — обновлять нечего"; return 1; }
  local bak="${XUI_DB}.bak-$(date +%F-%H%M%S)"
  if ! sqlite3 "$XUI_DB" ".backup '$bak'" 2>/dev/null && ! cp -a "$XUI_DB" "$bak"; then
    err "Не удалось забэкапить $XUI_DB — отмена"
    return 1
  fi
  chmod 600 "$bak" 2>/dev/null || true
  log "Бэкап БД: $bak"
  local tmp_sh
  tmp_sh=$(mktemp /tmp/lucx-upgrade.XXXXXX.sh) || { err "mktemp failed"; return 1; }
  log "Скачивание установщика LucX UI..."
  if ! curl -fSL --retry 3 "$LUCX_INSTALL_URL" -o "$tmp_sh" || [[ ! -s "$tmp_sh" ]]; then
    err "Не удалось скачать установщик ($LUCX_INSTALL_URL)"
    rm -f "$tmp_sh"
    return 1
  fi
  warn "Установщик задаст вопросы по панели — существующие значения оставляй как есть (Enter), БД сохранится."
  if ! bash "$tmp_sh"; then
    err "Установщик завершился с ошибкой — проверь состояние панели. Бэкап БД: $bak"
    rm -f "$tmp_sh"
    return 1
  fi
  rm -f "$tmp_sh"
  detect_env
  local nf
  nf=$(detect_panel_flavor)
  if [[ "$nf" == "lucx" ]]; then
    log "Готово: панель обновлена до LucX UI (инбаунды/клиенты на месте)."
    warn "Дальше: прогони п.1 заново — он перестроит SNI/hosts/серты под LucX."
  else
    warn "После установки панель определяется как «$nf» — если это не то, что ожидал, разбирайся вручную (бэкап: $bak)."
  fi
  return 0
}

# Единый пункт п.7: смотрим какая панель стоит и предлагаем действия.
panel_manage() {
  line; echo -e "${B}   ПАНЕЛЬ — УСТАНОВКА / ОБНОВЛЕНИЕ / УДАЛЕНИЕ${N}"; line
  local flavor
  flavor=$(detect_panel_flavor)
  case "$flavor" in
    lucx)
      log "Установлена: LucX UI (найдены schema-маркеры; x-ui.db: ${XUI_DB:-?})"
      ;;
    3x-ui)
      log "Установлена: оригинальный 3x-ui (LucX schema-маркеры не найдены; x-ui.db: ${XUI_DB:-?})"
      warn "Протоколы LucX (qwdtt/csqtt/tproxy/naive/anytls/trusttunnel/hysteria) в ней работать не будут."
      ;;
    *)
      log "Панель не найдена — установка LucX UI."
      install_lucx_panel
      return 0
      ;;
  esac
  echo
  if [[ "$flavor" == "3x-ui" ]]; then
    echo "  1) Мигрировать оригинальный 3x-ui → LucX UI (бэкап БД; инбаунды сохранятся)"
  else
    echo "  1) Переустановить/обновить LucX UI (бэкап БД; инбаунды сохранятся)"
  fi
  echo "  2) Удалить панель со всеми данными"
  echo "  0) Назад"
  local act=""
  ask act "Выбор" "0" '^[0-2]$'
  case "$act" in
    1) panel_upgrade_lucx; pause ;;
    2)
      # Подтверждение выполняется внутри uninstall_panel_lucx после показа
      # точного списка удаляемых файлов и создания бэкапа.
      uninstall_panel_lucx
      pause
      ;;
  esac
  return 0
}

adguard_manage() {
  line; echo -e "${B}   ADGUARD HOME — УСТАНОВКА / УДАЛЕНИЕ${N}"; line
  if [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]]; then
    log "AdGuard Home уже установлен (service: $ADG_SERVICE)"
    local go=""
    askyn go "Удалить AdGuard Home?" "n"
    [[ "$go" == true ]] && uninstall_adguard
    return 0
  fi
  log "AdGuard Home не найден — установка."
  install_adguard_home
}

# =====================================================================
# Гигиена nginx и логов: server_tokens off, security-заголовки на decoy,
# ротация decoy-логов (если не покрыта системным logrotate).
# =====================================================================
nginx_hygiene() {
  line; echo -e "${B}   ГИГИЕНА NGINX И ЛОГОВ${N}"; line
  mkdir -p "$BACKUP_DIR" 2>/dev/null || true
  local changed=0
  # 1) server_tokens off — не показывать версию nginx
  # (сначала снимаем возможный дубль от прежнего запуска; директива
  #  может уже быть задана в любом регистре — тогда нормализуем к off)
  cp -a /etc/nginx/nginx.conf "$BACKUP_DIR/nginx.conf.bak-$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true
  if grep -q 'server_tokens off; # stack-manager' /etc/nginx/nginx.conf 2>/dev/null; then
    sed -i '/server_tokens off; # stack-manager/d' /etc/nginx/nginx.conf
    log "server_tokens: убран дубль от прошлого запуска"; changed=1
  fi
  if grep -qiE '^[[:space:]]*server_tokens[[:space:]]+' /etc/nginx/nginx.conf 2>/dev/null; then
    sed -i -E 's/^([[:space:]]*server_tokens[[:space:]]+).*/\1off; # stack-manager/I' /etc/nginx/nginx.conf
    log "server_tokens: уже был задан в nginx.conf — приведён к off"
  else
    sed -i 's/^http {/http {\n    server_tokens off; # stack-manager/' /etc/nginx/nginx.conf
    if grep -q 'server_tokens off' /etc/nginx/nginx.conf; then
      log "server_tokens off → включён (версия nginx больше не светится)"
    else
      err "не нашёл 'http {' в nginx.conf — вставь 'server_tokens off;' вручную"
    fi
  fi
  grep -qiE '^[[:space:]]*server_tokens[[:space:]]+off' /etc/nginx/nginx.conf 2>/dev/null && { audit "nginx: server_tokens off"; changed=1; }
  # 2) security-заголовки decoy: сниппет + вживление во все блоки stack.conf
  mkdir -p /etc/nginx/snippets
  cat > /etc/nginx/snippets/decoy-headers.conf <<'EOF'
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "no-referrer-when-downgrade" always;
EOF
  if grep -q 'snippets/decoy-headers' "$STACK_CONF" 2>/dev/null; then
    log "заголовки decoy: уже подключены"
  elif [[ -f "$STACK_CONF" ]]; then
    cp -a "$STACK_CONF" "$BACKUP_DIR/stack.conf.bak-hygiene-$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true
    sed -i '/^    ssl_certificate_key /a\    include /etc/nginx/snippets/decoy-headers.conf;' "$STACK_CONF"
    log "заголовки decoy: подключены ко всем блокам stack.conf"; audit "nginx: decoy-заголовки (nosniff/SAMEORIGIN/referrer)"; changed=1
  fi
  # 3) ротация decoy-логов (если не покрыта общим logrotate nginx)
  if grep -rqs 'var/log/nginx' /etc/logrotate.d/ 2>/dev/null; then
    log "ротация логов nginx: уже настроена (/etc/logrotate.d)"
  else
    cat > /etc/logrotate.d/stack-decoy <<'EOF'
/var/log/nginx/decoy-access.log /var/log/nginx/decoy-error.log {
    daily
    rotate 14
    size 50M
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        [ -f /var/run/nginx.pid ] && kill -USR1 $(cat /var/run/nginx.pid) 2>/dev/null || true
    endscript
}
EOF
    log "ротация decoy-логов: создана (день / 14 копий / сжатие)"; audit "logrotate: stack-decoy создан"; changed=1
  fi
  # 4) проверка и перезагрузка
  if (( changed )); then
    if nginx -t >/dev/null 2>&1; then
      nginx_reload
      log "Гигиена применена ✓"
    else
      err "nginx -t не прошёл — откат: $BACKUP_DIR/*.bak-hygiene-*"
      nginx -t 2>&1 | tail -3
      return 1
    fi
  else
    log "Всё уже в порядке — менять нечего ✓"
  fi
  pause
}

# =====================================================================
# СТЕЛС-АУДИТ: что о сервере увидит Shodan/Censys/crt.sh.
# Только чтение — ничего не меняет.
# =====================================================================
stealth_audit() {
  line; echo -e "${B}   СТЕЛС-АУДИТ (глазами сканера)${N}"; line
  local base="${WILDCARD_DOMAIN:-${PANEL_DOMAIN:-}}"
  # последние два лейбла: *.example.com / example.com / panel.example.com → example.com
  local _p
  IFS='.' read -r -a _p <<<"$base"
  local _n=${#_p[@]}
  if (( _n >= 3 )); then base="${_p[_n-2]}.${_p[_n-1]}"; fi

  local ufw_on=0
  ufw_is_active && ufw_on=1
  local allowed=""
  if [[ "$ufw_on" == 1 ]]; then
    allowed=$(LC_ALL=C ufw status 2>/dev/null | awk '/ALLOW/ {print $1}' | sort -u)
  else
    warn "UFW не активен — ВСЕ слушающие порты видны интернету!"
  fi
  stealth_vis() {   # порт/протокол виден миру? (ufw off → виден всё)
    [[ "$ufw_on" == 1 ]] || return 0
    grep -qE "^${1}/${2}([[:space:]]|$)" <<<"$allowed" \
      || grep -qE "^${1}([[:space:]]|$)" <<<"$allowed"
  }

  echo; echo -e "${B}— 1. Слушающие TCP-порты —${N}"
  local p
  for p in $(ss -tln 2>/dev/null | awk 'NR>1 { if ($4 ~ /^127\./ || $4 ~ /^\[::1\]/) next; split($4,a,":"); print a[length(a)] }' | sort -un); do
    if ! stealth_vis "$p" tcp; then
      ok "порт $p — слушается, но закрыт UFW (сканерам невидим)"
    elif [[ "$p" == "443" ]]; then
      ok "порт 443 — SNI-роутер (decoy-доктрина)"
    elif [[ "$p" == "80" ]]; then
      log "порт 80 — HTTP (обычно для ACME); что отдаёт — см. раздел 3"
    elif [[ "$p" == "22" ]]; then
      warn "порт 22 — SSH открыт миру: банер + host key привязывают тебя между IP (см. раздел 5)"
    else
      err "порт $p — нестандартный и ОТКРЫТ: сканеры его индексируют (инбаунд?). Лучше за 443/SNI или reality"
      echo "      (пропустило правило UFW: $(grep -E "^${p}/" <<<"$allowed" | head -1))"
    fi
  done

  echo; echo -e "${B}— 2. Слушающие UDP-порты (QUIC/крауты) —${N}"
  local any_udp=0
  for p in $(ss -uln 2>/dev/null | awk 'NR>1 { if ($4 ~ /^127\./ || $4 ~ /^\[::1\]/) next; if ($5 != "*:*") next; split($4,a,":"); print a[length(a)] }' | sort -un); do
    any_udp=1
    if ! stealth_vis "$p" udp; then
      ok "udp $p — закрыт UFW (невидим)"
    elif [[ "$p" == "53" ]]; then
      warn "udp 53 — DNS; если отвечает наружу — open resolver (см. раздел 5)"
    else
      err "udp $p — открыт (hysteria/tuic?): QUIC-банер фингерпринтится Censys"
      echo "      (пропустило правило UFW: $(grep -E "^${p}/" <<<"$allowed" | head -1))"
    fi
  done
  [[ "$any_udp" == 0 ]] && ok "открытых UDP-слушателей нет"

  echo; echo -e "${B}— 3. Что видит сканер на :443 БЕЗ SNI —${N}"
  local subj
  subj=$(echo | timeout 8 openssl s_client -connect 127.0.0.1:443 -noservername 2>/dev/null | openssl x509 -noout -subject 2>/dev/null)
  if [[ -z "$subj" ]]; then
    warn "сертификат не получен — проверь руками: openssl s_client -connect $(hostname -I 2>/dev/null | awk '{print $1}'):443"
  else
    echo "    $subj"
    if [[ -n "$PANEL_DOMAIN" && "$subj" == *"$PANEL_DOMAIN"* ]]; then
      err "443 отдаёт серт ПАНЕЛИ → Shodan привяжет «$PANEL_DOMAIN» к IP. Смени default-блок (decoy-серт)."
    elif [[ -n "$base" && "$subj" == *"$base"* ]]; then
      ok "свой wildcard/decoy-серт — приемлемо (панель не светится)"
    else
      ok "чужой серт — идеально (выглядишь чужим сайтом)"
    fi
  fi

  echo; echo -e "${B}— 4. HTTP :80 —${N}"
  if ! stealth_vis "80" tcp; then
    ok "80 закрыт UFW — невидим (ACME п.4 временно открывает сам)"
  else
    local code; code=$(curl -s -o /dev/null -w '%{http_code}' -m 6 http://127.0.0.1/ 2>/dev/null)
    case "$code" in
      301|302|308) ok "редирект на HTTPS ($code) — нейтрально" ;;
      000) warn "80 открыт в UFW, но не отвечает — лучше закрыть" ;;
      *) warn "ответ $code — сканер индексирует содержимое; проверь, что там decoy/заглушка, а не служебное" ;;
    esac
  fi

  echo; echo -e "${B}— 5. SSH :22 —${N}"
  if ! stealth_vis "22" tcp; then
    ok "22 закрыт UFW для мира — сканерам невиден"
  else
    warn "22 открыт: host key Shodan связывает все твои IP (переезд не помогает)."
    echo "      Смягчение: UFW только на свой IP, смена порта или knocking (ТОЛЬКО на 22, не на 443!)."
  fi

  echo; echo -e "${B}— 6. DNS :53 наружу —${N}"
  local udp53; udp53=$(ss -uln 2>/dev/null | awk 'NR>1 && $4 ~ /:53$/ && $5 == "*:*" && $4 !~ /^127\./ && $4 !~ /^\[::1\]/ {c++} END {print c+0}')
  if [[ "$udp53" -eq 0 ]]; then
    ok "53 наружу не слушается ✓"
  elif ! stealth_vis "53" udp; then
    ok "53 слушается, но закрыт UFW ✓"
  else
    err "53 открыт миру — open resolver (абьюз + палево)! Закрой в UFW (п.11)."
  fi

  echo; echo -e "${B}— 7. Публичные имена (Certificate Transparency) —${N}"
  if [[ -z "$base" ]]; then
    log "базовый домен не определён — пропуск"
  else
    local ct
    ct=$(curl -s -m 25 --retry 2 --retry-delay 2 "https://crt.sh/?q=%25.${base}&output=json" 2>/dev/null | python3 -c '
import json, sys
try: d = json.load(sys.stdin)
except Exception: sys.exit(0)
names = set()
for r in d if isinstance(d, list) else []:
    for n in str(r.get("name_value", "")).split("\n"):
        n = n.strip().lstrip("*.")
        if n and "=" not in n: names.add(n)
for n in sorted(names)[:20]: print(n)' 2>/dev/null)
    if [[ -z "$ct" ]]; then
      log "crt.sh не ответил — проверь руками: https://crt.sh/?q=%.${base}"
    else
      warn "эти имена уже публичны (каждый выпуск серта = запись в CT-логах):"
      echo "$ct" | sed 's/^/      /'
      echo "      Правило: чувствительным именам не выпускать отдельных сертов — только wildcard."
    fi
  fi

  echo; echo -e "${B}— 8. Опт-аут из поисковиков —${N}"
  echo "      Shodan: аккаунт → shodan.io → «Request IP Removal» для $(server_ip4 2>/dev/null)"
  echo "      Censys: search.censys.io → ваш хост → Opt-Out Host"
  echo "      Сначала закрыть дыры (выше), потом опт-аут — иначе ре-скан всё вернёт."
  echo
  log "Аудит только читал — ничего не менял."
  pause
}

# =====================================================================
# ОТКАТ И ДЕМОНТАЖ СТЕКА
#   Подменю поэтапного возврата к «плоскому» состоянию:
#     1) открыть порты наружу (панель/подписки/инбаунды)
#     2) правила UFW (снимок / по одному / reset+open)
#     3) службы и интеграции стека
#     4) конфиги и каталоги стека
#     5) удаление nginx (пакет + конфиги)
#     6) полный откат (всё выше, тихо, подтверждение YES)
#   AdGuard Home и серты LE НЕ трогаются — у AdGuard свой пункт (п.14),
#   серты не наши, могут использоваться другими сервисами.
# =====================================================================

# Список служб/интеграций, которые создаёт stack-manager
rb_services_list() {
  printf '%s\n' \
    "stack-heal.timer|таймер автопочинки инбаундов (каждые 2 мин)|/etc/systemd/system/stack-heal.timer|systemd" \
    "stack-heal.service|служба автопочинки (oneshot, запускается таймером)|/etc/systemd/system/stack-heal.service|systemd" \
    "fail2ban jail decoy-login|бан за POST /login к decoy-страницам|/etc/fail2ban/jail.d/decoy-login.local|f2b" \
    "fail2ban filter decoy-login|фильтр для jail decoy-login|/etc/fail2ban/filter.d/decoy-login.conf|f2b" \
    "certbot deploy-hook|рестарт x-ui/nginx/AdGuard после renew сертов|/etc/letsencrypt/renewal-hooks/deploy/stack-cert-mirror.sh|file"
}

# Список конфигов и каталогов стека
rb_configs_list() {
  printf '%s\n' \
    "/etc/nginx/sites-available/stack.conf|основной http-конфиг стека (ACME :80 + панель :4443 + decoy)|file" \
    "/etc/nginx/sites-enabled/stack.conf|симлинк основного конфига|link" \
    "/etc/nginx/streams-available/sni-router.conf|SNI-роутер 443 (map + upstream)|file" \
    "/etc/nginx/streams-enabled/sni-router.conf|симлинк SNI-роутера|link" \
    "/etc/nginx/snippets/decoy-headers.conf|security-заголовки decoy|file" \
    "/etc/logrotate.d/stack-decoy|ротация decoy-логов|file" \
    "/var/www/panel-decoy|decoy-заглушка корня домена панели|dir" \
    "/var/www/decoy-templates|шаблоны decoy (corporate, blog, docs…)|dir" \
    "/var/www/decoy-login|login-шаблоны (adguard, portainer, jellyfin…)|dir"
}

# --- 23.1 Открыть порты наружу (панель/подписки/инбаунды) --------------
rb_open_ports() {
  line; echo -e "${B}   ОТКРЫТЬ ПОРТЫ НАРУЖУ${N}"; line
  echo "  Сейчас панель/подписки/инбаунды живут за SNI-роутером (127.0.0.1)."
  echo "  Здесь — открыть их напрямую на 0.0.0.0 (по каждому пункту спрошу)."
  echo
  [[ -f "$XUI_DB" ]] || { err "x-ui.db не найден"; pause; return 1; }
  auto_backup_stack >/dev/null 2>&1 || true

  local wp wl sp sl
  wp=$(xui_get webPort); wl=$(xui_get webListen)
  sp=$(xui_get subPort); sl=$(xui_get subListen)

  local need_restart=0
  systemctl stop x-ui 2>/dev/null || true

  echo "▸ Панель: bind=${wl:-<пусто>} port=${wp:-?}"
  if [[ -n "$wp" && ( "$wl" == "127.0.0.1" || "$wl" == "::1" || -z "$wl" ) ]]; then
    local go=""
    askyn go "  Открыть панель ($wp) наружу (0.0.0.0)?" "n"
    if [[ "$go" == true ]]; then
      xui_set_setting webListen '0.0.0.0'
      log "  webListen → 0.0.0.0 (панель $wp)"; need_restart=1
      audit "rollback: webListen → 0.0.0.0"
    fi
  else
    [[ -n "$wp" ]] && log "  панель уже слушает ${wl:-0.0.0.0}:$wp" || warn "  webPort не найден"
  fi

  echo
  echo "▸ Подписки: bind=${sl:-<пусто>} port=${sp:-?}"
  if [[ -n "$sp" && ( "$sl" == "127.0.0.1" || "$sl" == "::1" || -z "$sl" ) ]]; then
    local go=""
    askyn go "  Открыть подписки ($sp) наружу (0.0.0.0)?" "n"
    if [[ "$go" == true ]]; then
      xui_set_setting subListen '0.0.0.0'
      log "  subListen → 0.0.0.0 (подписки $sp)"; need_restart=1
      audit "rollback: subListen → 0.0.0.0"
    fi
  else
    [[ -n "$sp" ]] && log "  подписки уже слушают ${sl:-0.0.0.0}:$sp" || warn "  subPort не найден"
  fi

  echo
  echo "▸ Инбаунды:"
  # ВАЖНО: сначала собрать строки, потом спрашивать — иначе read внутри
  # while < <(...) съест следующую строку sqlite как ответ на askyn.
  local -a rows=()
  local _l
  while IFS= read -r _l; do rows+=("$_l"); done < <(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
    "SELECT id, protocol, port, COALESCE(listen,''), COALESCE(json_extract(stream_settings,'\$.security'),'') FROM inbounds ORDER BY id;" 2>/dev/null || true)

  if [[ ${#rows[@]} -eq 0 ]]; then
    warn "  инбаундов в панели нет"
  else
    local row iid iproto iport ilisten isec note go
    for row in "${rows[@]}"; do
      IFS='|' read -r iid iproto iport ilisten isec <<<"$row"
      [[ -z "$iid" ]] && continue
      note=""
      case "$isec" in
        tls)     note=" [TLS — без nginx серт-пути в settings могут стать недостижимы]" ;;
        reality) note=" [Reality — dest указывает на локальный decoy nginx]" ;;
      esac
      echo "  #$iid $iproto :$iport (bind=${ilisten:-0.0.0.0})$note"
      if [[ "$ilisten" == "127.0.0.1" || "$ilisten" == "::1" ]]; then
        askyn go "    Открыть #$iid наружу?" "n"
        if [[ "$go" == true ]]; then
          sqlite3 -cmd ".timeout 3000" "$XUI_DB" "UPDATE inbounds SET listen='0.0.0.0' WHERE id=$iid;" 2>/dev/null || true
          log "    #$iid listen → 0.0.0.0"; need_restart=1
          audit "rollback: inbound #$iid listen → 0.0.0.0"
        fi
      else
        echo "    уже слушает наружу"
      fi
    done
  fi

  systemctl start x-ui 2>/dev/null || true
  [[ "$need_restart" == 1 ]] && log "x-ui перезапущен — новые bind'ы применены"
  pause
}

# --- 23.2 Правила UFW -------------------------------------------------
rb_firewall() {
  line; echo -e "${B}   ПРАВИЛА ФАЙРВОЛА (UFW)${N}"; line
  if ! command -v ufw >/dev/null 2>&1; then
    warn "UFW не установлен — чистить нечего"; pause; return 0
  fi
  echo "  Статус: $(ufw status 2>/dev/null | head -1)"
  echo
  ufw status numbered 2>/dev/null | sed 's/^/    /'
  echo

  if [[ -f "$FW_STATE_DIR/saved" ]]; then
    log "Есть снимок состояния UFW: $FW_STATE_DIR/saved"
    local rs=""
    askyn rs "Восстановить из снимка (отменит все правила, добавленные стеком)?" "y"
    if [[ "$rs" == true ]]; then
      restore_firewall_state
      audit "rollback: UFW восстановлен из снимка"
      return 0
    fi
  fi

  echo "  1) Пройти по каждому правилу (оставить/удалить)"
  echo "  2) Reset UFW (default deny) + открыть всё слушающееся"
  echo "  0) Отмена"
  line
  local c=""
  read -rp "$(echo -e "${B}Выбор:${N} ")" c || c="0"
  case "$c" in
    1)
      # Собираем номера правил, потом спрашиваем — иначе read внутри
      # while < <(...) съест следующую строку ufw как ответ.
      local -a nums=()
      local _n
      while IFS= read -r _n; do nums+=("$_n"); done < <(
        ufw status numbered 2>/dev/null | grep -oE '^\[[[:space:]]*[0-9]+\]' | grep -oE '[0-9]+' | sort -rn
      )
      local -a to_del=()
      local n rule del
      for n in "${nums[@]}"; do
        rule=$(ufw status numbered 2>/dev/null | grep -E "^\[[[:space:]]*$n\]" || true)
        [[ -z "$rule" ]] && continue
        echo "  $rule"
        askyn del "    Удалить это правило?" "n"
        [[ "$del" == true ]] && to_del+=("$n")
      done
      local deleted=0
      for n in "${to_del[@]}"; do
        if ufw --force delete "$n" >/dev/null 2>&1; then
          log "  правило $n удалено"; deleted=$((deleted+1))
        else
          warn "  правило $n не удалилось"
        fi
      done
      [[ "$deleted" -eq 0 ]] && log "Ничего не удалено."
      audit "rollback: UFW удалено правил: $deleted"
      ;;
    2)
      local go=""
      askyn go "Сбросить UFW (default deny + открыть всё слушающееся)?" "n"
      [[ "$go" == true ]] || { pause; return 0; }
      save_firewall_state
      ufw --force reset >/dev/null 2>&1 || true
      ufw default deny incoming >/dev/null 2>&1 || true
      ufw default allow outgoing >/dev/null 2>&1 || true
      fw_allow "${SSH_PORT:-22}" tcp "SSH"
      local p
      for p in $(ss -tln 2>/dev/null | awk 'NR>1 { if ($4 ~ /^127\./ || $4 ~ /^\[::1\]/) next; split($4,a,":"); print a[length(a)] }' | sort -un); do
        [[ -n "$p" && "$p" != "${SSH_PORT:-22}" ]] && fw_allow "$p" tcp "rollback-open"
      done
      for p in $(ss -uln 2>/dev/null | awk 'NR>1 { if ($4 ~ /^127\./ || $4 ~ /^\[::1\]/) next; if ($5 != "*:*") next; split($4,a,":"); print a[length(a)] }' | sort -un); do
        [[ -n "$p" ]] && fw_allow "$p" udp "rollback-open"
      done
      ufw --force enable >/dev/null 2>&1 || true
      log "UFW: reset + открыто всё слушающееся"
      audit "rollback: UFW reset + open listening"
      ;;
    *) pause; return 0 ;;
  esac
  pause
}

# --- 23.3 Службы и интеграции -----------------------------------------
rb_services() {
  line; echo -e "${B}   СЛУЖБЫ И ИНТЕГРАЦИИ СТЕКА${N}"; line
  local -a items=()
  local _l
  while IFS= read -r _l; do items+=("$_l"); done < <(rb_services_list)

  local found=0 name desc path typ exists unit c
  local item
  for item in "${items[@]}"; do
    IFS='|' read -r name desc path typ <<<"$item"
    [[ -z "$name" ]] && continue
    exists=false
    [[ -e "$path" ]] && exists=true
    [[ "$exists" != true ]] && continue
    found=$((found+1))
    echo "  ─ $name"
    echo "    $desc"
    echo "    файл: $path"
    echo "      1) Удалить   2) Отключить (файл оставить)   3) Отмена"
    c=""
    ask c "    Выбор" "3" '^[123]$'
    case "$c" in
      1)
        case "$typ" in
          systemd)
            unit=$(basename "$path")
            systemctl disable --now "$unit" >/dev/null 2>&1 || true
            rm -f "$path" 2>/dev/null || true
            systemctl daemon-reload >/dev/null 2>&1 || true
            ;;
          f2b)
            rm -f "$path" 2>/dev/null || true
            systemctl restart fail2ban >/dev/null 2>&1 || true
            ;;
          file)
            rm -f "$path" 2>/dev/null || true
            ;;
        esac
        log "    удалено"; audit "rollback: удалено — $name"
        ;;
      2)
        case "$typ" in
          systemd)
            unit=$(basename "$path")
            systemctl disable --now "$unit" >/dev/null 2>&1 || true
            ;;
          f2b)
            sed -i -E 's/^enabled[[:space:]]*=.*/enabled  = false/' "$path" 2>/dev/null || true
            systemctl restart fail2ban >/dev/null 2>&1 || true
            ;;
          file)
            chmod -x "$path" 2>/dev/null || true
            ;;
        esac
        log "    отключено (файл на месте)"; audit "rollback: отключено — $name"
        ;;
    esac
  done
  [[ "$found" -eq 0 ]] && log "Служб/интеграций стека не найдено — чистить нечего."
  pause
}

# --- 23.4 Конфиги и каталоги ------------------------------------------
rb_configs() {
  line; echo -e "${B}   КОНФИГИ И КАТАЛОГИ СТЕКА${N}"; line
  local -a items=()
  local _l
  while IFS= read -r _l; do items+=("$_l"); done < <(rb_configs_list)

  local found=0 path desc typ exists go
  local item
  for item in "${items[@]}"; do
    IFS='|' read -r path desc typ <<<"$item"
    [[ -z "$path" ]] && continue
    exists=false
    case "$typ" in
      file|link) [[ -e "$path" ]] && exists=true ;;
      dir)       [[ -d "$path" ]] && exists=true ;;
    esac
    [[ "$exists" != true ]] && continue
    found=$((found+1))
    echo "  ─ $path"
    echo "    $desc"
    askyn go "    Удалить?" "n"
    if [[ "$go" == true ]]; then
      case "$typ" in
        dir) rm -rf "$path" ;;
        *)   rm -f "$path" ;;
      esac
      log "    удалено"; audit "rollback: удалено — $path"
    fi
  done

  # per-inbound decoy-каталоги
  local -a decoy_dirs=()
  local d
  for d in /var/www/decoy-*; do
    [[ -d "$d" ]] && decoy_dirs+=("$d")
  done
  for d in "${decoy_dirs[@]}"; do
    found=$((found+1))
    echo "  ─ $d"
    echo "    decoy-заглушка инбаунда"
    askyn go "    Удалить?" "n"
    if [[ "$go" == true ]]; then
      rm -rf "$d"; log "    удалено"; audit "rollback: удалено — $d"
    fi
  done

  [[ "$found" -eq 0 ]] && log "Конфигов/каталогов стека не найдено."
  nginx -t >/dev/null 2>&1 && nginx_reload >/dev/null 2>&1 || true
  pause
}

# --- 23.5 Удаление nginx ----------------------------------------------
rb_remove_nginx() {
  line; echo -e "${B}   УДАЛЕНИЕ NGINX${N}"; line
  command -v nginx >/dev/null 2>&1 || { warn "nginx не установлен — нечего удалять"; pause; return 0; }
  echo "  ${R}ВНИМАНИЕ:${N} без nginx стек работать НЕ БУДЕТ как SNI-роутер."
  echo "  • Панель/подписки/инбаунды сейчас на 127.0.0.1 — станут недоступны снаружи,"
  echo "    пока не откроешь их через раздел 5 → «Откат и демонтаж стека» → 1 (Открыть порты наружу)."
  echo "  • Серты на :443 перестанут отдаваться; decoy-страницы; DoH AdGuard."
  echo "  • Конфиги /etc/nginx будут удалены пакетом (это же делает apt purge)."
  echo
  local go=""
  askyn go "Удалить nginx (пакет + конфиги + сервис)?" "n"
  [[ "$go" == true ]] || { pause; return 0; }
  local sure=""
  ask sure "Для подтверждения введи YES" "" '^YES$'
  [[ "$sure" == "YES" ]] || { log "Отменено"; pause; return 0; }
  audit "rollback: удаление nginx (purge)"
  systemctl stop nginx 2>/dev/null || true
  systemctl disable nginx 2>/dev/null || true
  DEBIAN_FRONTEND=noninteractive apt-get purge -y nginx nginx-common nginx-full libnginx-mod-stream >/dev/null 2>&1 || true
  apt-get autoremove -y >/dev/null 2>&1 || true
  rm -rf /etc/nginx /var/log/nginx 2>/dev/null || true
  log "nginx удалён (пакет + /etc/nginx + /var/log/nginx)"
  pause
}

# --- 23.6 Полный откат (тихо) -----------------------------------------
stack_preinstall_db() {
  local d=""
  while IFS= read -r d; do
    [[ -z "$d" ]] && continue
    [[ -f "$d/x-ui.db" ]] && { printf '%s\n' "$d/x-ui.db"; return 0; }
  done < <(ls -1dt "$BACKUP_DIR"/pre-install-* 2>/dev/null | grep -v '\.tar\.gz$' || true)
  return 1
}

# Возврат НАСТРОЕК ПАНЕЛИ (settings) к значениям из снимка «до скрипта».
# Трогаются только ключи web*/sub* — инбаунды, пользователи и прочее не читаются
# и не пишутся. Хост не восстанавливаем (машина та же, а чужие webListen/webPort
# сломали бы доступ к панели).
stack_restore_panel_from_snapshot() {
  local snap_db="$1" sdb="$2"
  [[ -z "$snap_db" || ! -f "$snap_db" ]] && { warn "Снимок x-ui.db не найден — настройки панели не восстановлены"; return 1; }
  [[ -z "$sdb" || ! -f "$sdb" ]] && { warn "x-ui.db не найден — настройки панели не восстановлены"; return 1; }
  command -v python3 >/dev/null 2>&1 || { warn "python3 недоступен — настройки панели не восстановлены"; return 1; }
  command -v "$DB_BIN" >/dev/null 2>&1 || { warn "sqlite3 недоступен — настройки панели не восстановлены"; return 1; }
  local res="" res_file=""
  res_file=$(mktemp /tmp/stack-rst.XXXXXX 2>/dev/null) || return 1
  python3 - "$snap_db" "$sdb" > /dev/null 2> "$res_file" <<'PYRST2'
import os, sqlite3, sys
snap_path, live_path = sys.argv[1], sys.argv[2]
KEYS = ("webDomain", "webListen", "webPort", "webBasePath", "subDomain", "subListen",
        "subPort", "subPath", "subURI", "webCertFile", "webKeyFile",
        "subCertFile", "subKeyFile")
def read(path):
    con = sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=5)
    rows = dict(con.execute("SELECT key, value FROM settings").fetchall())
    con.close()
    return rows
try:
    snap = read(snap_path)
except Exception:
    sys.exit(0)
try:
    con = sqlite3.connect(live_path, timeout=10)
    cur = con.cursor()
    cur.execute("PRAGMA busy_timeout=5000")
    cur.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
    # Настройки, значение которых — путь к СУЩЕСТВУЮЩЕМУ файлу. Если в снимке
    # путь мёртвый, а в панели сейчас рабочий серт — оставляем рабочий: иначе
    # откат снимает HTTPS с панели («панель работает по обычному HTTP»).
    FILE_KEYS = ("webCertFile", "webKeyFile", "subCertFile", "subKeyFile")

    def alive(v):
        if not v or not str(v).startswith("/"):
            return False
        return os.path.isfile(str(v))

    cur_keys = dict(cur.execute("SELECT key, value FROM settings").fetchall())
    applied, kept = [], []
    for k in KEYS:
        if k not in snap:
            continue
        old = snap[k]
        now = cur_keys.get(k)
        if k in FILE_KEYS and not alive(old) and alive(now):
            kept.append(k)            # не ломаем работающий серт панели
            continue
        if now == old and k in cur_keys:
            continue
        if k in cur_keys:
            cur.execute("UPDATE settings SET value=? WHERE key=?", (old, k))
        else:
            cur.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (k, old))
        applied.append(k)
    con.commit()
    con.close()
except Exception:
    sys.exit(1)
sys.stderr.write("RESTORED:%d:%s\nKEPT:%d:%s\n" % (
    len(applied), ",".join(applied) if applied else "-",
    len(kept), ",".join(kept) if kept else "-"))
PYRST2
  res=$(cat "$res_file" 2>/dev/null || true)
  rm -f "$res_file" 2>/dev/null || true
  [[ -z "$res" ]] && { warn "не удалось прочитать снимок — настройки панели не восстановлены"; return 1; }
  local rline="" kline=""
  rline=$(grep -m1 '^RESTORED:' <<<"$res" || true)
  kline=$(grep -m1 '^KEPT:' <<<"$res" || true)
  if [[ -n "$rline" ]]; then
    log "Настройки панели из снимка: восстановлено полей ${rline#RESTORED:} "
  else
    warn "Настройки панели: снимок прочитан, но применять было нечего"
  fi
  if [[ -n "$kline" ]]; then
    local kn="${kline#KEPT:}"
    if [[ "${kn%%:*}" != "0" ]]; then
      # серт панели не тронули: в снимке путь мёртвый, а в панели рабочий
      log "  сохранён рабочий серт панели (в снимке путь нерабочий): ${kn#*:}"
    fi
  fi
  return 0
}

# Восстановить SNI/target Reality из снимка, не заменяя всю строку inbound:
# клиенты, UUID, порты и остальные настройки остаются в текущей БД.
stack_restore_reality_sni_from_snapshot() {
  local snap_db="$1" live_db="$2"
  [[ -f "$snap_db" && -f "$live_db" ]] || return 1
  python3 - "$snap_db" "$live_db" <<'PYREALITY'
import json, sqlite3, sys
snap_path, live_path = sys.argv[1:]
def rows(path):
    con=sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=10)
    out={r[0]: (r[1], r[2], r[3]) for r in con.execute(
        "SELECT id, protocol, port, stream_settings FROM inbounds")}
    con.close(); return out
try:
    old=rows(snap_path)
    con=sqlite3.connect(live_path, timeout=10); con.execute('PRAGMA busy_timeout=5000')
    changed=0
    for iid, (op, oport, os) in old.items():
        if not os: continue
        try: oj=json.loads(os)
        except Exception: continue
        ors=oj.get('realitySettings')
        if not isinstance(ors, dict): continue
        cur=con.execute('SELECT protocol, stream_settings FROM inbounds WHERE id=?', (iid,)).fetchone()
        if not cur: continue
        try: cj=json.loads(cur[1] or '')
        except Exception: continue
        crs=cj.get('realitySettings')
        if not isinstance(crs, dict): continue
        copied=False
        for key in ('target','dest','serverNames'):
            if key in ors and ors[key] != crs.get(key):
                crs[key]=ors[key]; copied=True
        if copied:
            cj['realitySettings']=crs
        # CDN-профиль XHTTP+TLS меняет origin SNI, host и path. Возвращаем
        # только transport-объекты из snapshot, не заменяя inbound целиком.
        if (oj.get('network') == 'xhttp' and oj.get('security') == 'tls'):
            for key in ('tlsSettings','xhttpSettings'):
                if key in oj:
                    if cj.get(key) != oj[key]: copied=True
                    cj[key]=oj[key]
        if copied:
            con.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',
                        (json.dumps(cj, ensure_ascii=False, separators=(',',':')), iid))
            changed += 1
    con.commit(); con.close()
    print('REALITY_RESTORED:%d' % changed)
except Exception:
    sys.exit(1)
PYREALITY
}

stack_restore_hosts_from_snapshot() {
  local snap_db="$1" live_db="$2"
  [[ -f "$snap_db" && -f "$live_db" ]] || return 1
  python3 - "$snap_db" "$live_db" <<'PYHOSTS'
import sqlite3, sys
snap_path, live_path = sys.argv[1:]
try:
    so=sqlite3.connect('file:%s?mode=ro' % snap_path, uri=True, timeout=10)
    lo=sqlite3.connect(live_path, timeout=10); lo.execute('PRAGMA busy_timeout=5000')
    st=so.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='hosts'").fetchone()
    lt=lo.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='hosts'").fetchone()
    if not st or not lt: raise SystemExit(0)
    sc=[r[1] for r in so.execute('PRAGMA table_info(hosts)')]
    lc=[r[1] for r in lo.execute('PRAGMA table_info(hosts)')]
    cols=[c for c in sc if c in lc and c != 'id']
    if not cols: raise SystemExit(0)
    q=','.join('"%s"'%c.replace('"','""') for c in cols)
    n=0
    # Если скрипт менял SNI, текущая hosts-строка уже существует, поэтому
    # INSERT OR IGNORE недостаточен. Удаляем только строки, отмеченные нашим
    # реестром владения, затем вставляем snapshot-значение (например google.com).
    owned = lo.execute("SELECT inbound_id,port,address,sni FROM sm_hosts_owned").fetchall() if lo.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='sm_hosts_owned'").fetchone() else []
    # В старых версиях реестр мог быть пустым. Восстановление hosts должно
    # всё равно заменить текущую строку для inbound, если в snapshot есть
    # исходная строка; ручные hosts остальных inbound не затрагиваем.
    snap_keys = {(int(r[0]), int(r[2])) for r in so.execute('SELECT inbound_id, address, port FROM hosts')}
    owned_keys = {(int(a), int(b)) for a,b,_,_ in owned}
    for iid, port, addr, sni in owned:
        lo.execute("DELETE FROM hosts WHERE inbound_id=? AND port=? AND COALESCE(address,'')=? AND COALESCE(sni,'')=?", (iid,port,addr,sni))
    for iid, port in (snap_keys - owned_keys):
        lo.execute("DELETE FROM hosts WHERE inbound_id=? AND port=?", (iid,port))
    for row in so.execute('SELECT %s FROM hosts' % q):
        marks=','.join('?' for _ in cols)
        try:
            cur=lo.execute('INSERT OR IGNORE INTO hosts (%s) VALUES (%s)'%(q,marks), row)
            n += cur.rowcount if cur.rowcount > 0 else 0
        except Exception: pass
    # Реестр должен указывать уже на восстановленный SNI, иначе следующий
    # откат/смена decoy не найдёт строку google.com.
    if owned and all(x in cols for x in ('inbound_id','port','address','sni')):
        keys={(int(a),int(b)) for a,b,_,_ in owned}
        lo.execute('DELETE FROM sm_hosts_owned')
        for row in so.execute('SELECT %s FROM hosts' % q):
            d=dict(zip(cols,row)); k=(int(d['inbound_id']),int(d['port']))
            if k in keys:
                lo.execute('INSERT OR IGNORE INTO sm_hosts_owned(inbound_id,port,address,sni) VALUES(?,?,?,?)', (k[0],k[1],d.get('address') or '',d.get('sni') or ''))
    lo.commit(); so.close(); lo.close(); print('HOSTS_RESTORED:%d'%n)
except SystemExit: pass
except Exception: sys.exit(1)
PYHOSTS
}

# Снять «состояние стека»: маркеры, флаги, триггеры защиты БД, журналы.
#   $1 = prompt — спрашивать по группам с необратимыми данными (1) или тихо (0)
# Сертификаты Let's Encrypt и AdGuard Home НЕ трогаются — это и раньше было явно.
rb_wipe_stack_state() {
  local prompt="${1:-0}" go="" n=0
  # 1) журнал изменений: вернуть то, что скрипт правил в панели (п.2/п.3)
  if panel_journal_started; then
    log "Возврат настроек панели по журналу изменений (п.2/п.3)…"
    panel_journal_apply 1 || warn "  журнал применён частично (файлы смотри в $BACKUP_DIR)"
  fi
  panel_journal_clear

  # 2) точка отсчёта «первого запуска»: без неё скрипт считает стек собранным (п.1)
  local -a wipe=(
    "$BACKUP_DIR/.pre-install-done"
    "$BACKUP_DIR/.stack-ever-ran"
    /root/stack-frozen.txt
    "$CERT_MODE_FILE"
    "$CERT_LINES_FILE"
    "$WILDCARD_STATE"
    /root/panel-credentials.txt
    /root/adguard-credentials.txt
    /root/.stack-src
  )
  local f
  for f in "${wipe[@]}"; do
    rm -f "$f" 2>/dev/null && { n=$((n+1)); log "  снято: $f"; }
  done
  rm -f "$CERT_LINE_FILE_PREFIX"*.domains 2>/dev/null || true

  # Файлы линий сертов: удаляем по префиксу, т.к. имена линий заранее неизвестны
  rm -f "$CERT_LINE_FILE_PREFIX"*.domains 2>/dev/null || true
  # Триггеры, которые ставит ensure_shareonly_triggers: пересоздаются при
  # следующей установке, зато новая установка не получит «УЖЕ СУЩЕСТВУЕТ»
  if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    local _tg=""
    while IFS= read -r _tg; do
      [[ -n "$_tg" ]] && sqlite3 "$XUI_DB" "DROP TRIGGER IF EXISTS \"$_tg\";" 2>/dev/null || true
    done < <(sqlite3 "$XUI_DB" "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'lucx_shareonly%';" 2>/dev/null || true)
  fi

  # 4) конфиги и данные прежней установки (только своё)
  local -a data=(
    /etc/fail2ban/jail.d/decoy-login.local
    /etc/fail2ban/filter.d/decoy-login.conf
    /etc/logrotate.d/stack-decoy
  )
  [[ -n "${DECOY_LOG_ACCESS:-}" ]] && data+=("$DECOY_LOG_ACCESS")
  for f in "${data[@]}"; do
    rm -f "$f" 2>/dev/null || true
  done
  [[ -n "${DECOY_LOGIN_DIR:-}" && "$DECOY_LOGIN_DIR" == /var/www/* ]] && rm -rf "$DECOY_LOGIN_DIR" 2>/dev/null || true
  rm -rf /var/www/decoy-[0-9]* 2>/dev/null || true

  # 5) данные, которые мог править пользователь — спрашиваем отдельно
  local cert_domains="/etc/letsencrypt/stack-domains.txt"
  if [[ -f "$cert_domains" ]]; then
    if [[ "$prompt" == "1" && -t 0 ]]; then
      askyn go "Списки доменов сертификатов ($cert_domains и cert-lines*.domains) тоже снять?" "n"
    else
      go=false
    fi
    if [[ "$go" == true ]]; then
      rm -f "$cert_domains" 2>/dev/null || true
      log "  снято: $cert_domains"
    else
      warn "  оставлено: $cert_domains (список доменов сертификатов)"
    fi
  fi
  if [[ -d /root/stack-backups ]]; then
    local old_ans
    old_ans=$(find /root/stack-backups -maxdepth 1 -name 'ans-auto-*.txt' 2>/dev/null | wc -l)
    if [[ "${old_ans:-0}" -gt 0 ]]; then
      if [[ "$prompt" == "1" && -t 0 ]]; then
        askyn go "Удалить сохранённые файлы автоответов установки ($old_ans шт.)?" "y"
      else
        go=true
      fi
      [[ "$go" == true ]] && rm -f /root/stack-backups/ans-auto-*.txt 2>/dev/null || true
    fi
  fi
  rm -f /root/ans-auto-*.txt 2>/dev/null || true
  log "Состояние стека снято (файлов и записей: $n + журнал)"
  return 0
}

# Полный сброс «состояния стека» + возврат настроек панели из снимка.
# $1 = 1 — спрашивать по группам (ручной пункт меню), 0 — тихо (полный откат)
stack_reset_state() {
  local prompt="${1:-1}"
  local snap_db="" sdb=""
  snap_db=$(stack_preinstall_db 2>/dev/null || true)
  sdb="${XUI_DB:-}"
  [[ -f "$sdb" ]] || sdb="/etc/x-ui/x-ui.db"
  if [[ -z "$snap_db" ]]; then
    warn "Снимок «до скрипта» не найден:"
    warn "  • «первичная настройка уже выполнена» больше не появится, маркеры сняты;"
    warn "  • но исходные настройки панели (домен, порты, пути) вернуть не из чего —"
    warn "    задайте их в п.1 или восстановите снимок вручную через раздел 5 → Pre-install snapshot."
  fi
  local xui_was=""
  if systemctl is-active --quiet x-ui 2>/dev/null; then
    xui_was=1; stop_xui_for_edit
  fi
  # 1) маркеры, флаги, журнал изменений и данные прежней установки
  rb_wipe_stack_state "$prompt"
  # 2) исходные настройки панели из снимка «до скрипта»
  if [[ -n "$snap_db" ]]; then
    stack_restore_panel_from_snapshot "$snap_db" "$sdb"
    local _rr=""
    _rr=$(stack_restore_reality_sni_from_snapshot "$snap_db" "$sdb" 2>/dev/null || true)
    [[ -n "$_rr" ]] && log "  $_rr (SNI/target Reality из backup)"
    local _rh=""
    _rh=$(stack_restore_hosts_from_snapshot "$snap_db" "$sdb" 2>/dev/null || true)
    [[ -n "$_rh" ]] && log "  $_rh (hosts из backup)"
  fi
  if [[ -n "$xui_was" ]]; then
    # После восстановления БД panel/xray может держать старую конфигурацию
    # Reality в памяти; именно поэтому ручное вкл/выкл инбаунда «лечит» его.
    systemctl restart x-ui >/dev/null 2>&1 || systemctl start x-ui >/dev/null 2>&1 || true
    sleep 3
  fi
  return 0
}

# --- 23.0 Снять состояние стека (п.1/п.2/п.3 отката, отдельным пунктом) --
rb_reset_state_menu() {
  line; echo -e "${B}   СНЯТЬ СОСТОЯНИЕ СТЕКА${N}"; line
  echo "  Возвращает панель и систему к состоянию «скрипт ещё не запускался»:"
  echo "    • listen инбаундов — как было до правок скрипта (только то, что он менял)"
  echo "    • настройки панели (домен, порты, пути, серты панели) — из снимка «до скрипта»"
  echo "    • маркеры стека: .pre-install-done, заморозка, режим/линии сертов,"
  echo "      wildcard-флаг, креды панели и AdGuard, URL самообновления"
  echo "    • триггеры защиты БД и служебные таблицы (hosts_shadow, sm_pending)"
  echo "    • jail/filter decoy-login, decoy-логи, login-шаблоны"
  echo
  echo -e "  ${G}НЕ трогается:${N} инбаунды и клиенты панели, AdGuard Home,"
  echo "  серты Let's Encrypt, снимки в /root/stack-backups/pre-install-*."
  echo "  Конфиги nginx (stack.conf, sni-router.conf) снимаются пунктами 4–5."
  echo
  local snap_db=""
  snap_db=$(stack_preinstall_db 2>/dev/null || true)
  if [[ -n "$snap_db" ]]; then
    log "Снимок «до скрипта»: $snap_db"
  else
    warn "Снимок «до скрипта» не найден — настройки панели вернуть не из чего."
  fi
  local go=""
  askyn go "Выполнить?" "n"
  [[ "$go" == true ]] || { log "Отменено"; pause; return 0; }
  audit "rollback: снятие состояния стека"
  systemctl stop x-ui 2>/dev/null || true
  stack_reset_state 1
  systemctl start x-ui 2>/dev/null || true
  log "Готово. Панель: настройки и listen возвращены, маркеры стека сняты."
  log "  Проверить: п.1 не должен писать «первичная настройка уже выполнена»."
  pause
}

rb_full_rollback() {
  line; echo -e "${R}   ПОЛНЫЙ ОТКАТ СТЕКА${N}"; line
  echo "  Будет выполнено (без вопросов, по шагам):"
  echo "    1) Бэкап x-ui.db и nginx-конфигов стека"
  echo "    2) Удаление служб и интеграций (stack-heal, decoy-login jail, certbot hook)"
  echo "    3) Удаление конфигов и каталогов стека"
  echo "    4) Полное восстановление x-ui.db из pre-install снимка"
  echo "       Reality, CDN/XHTTP, hosts, SNI-поля, инбаунды и клиенты — как до скрипта"
  echo "    5) Удаление служебных маркеров стека и интеграций"
  echo "    6) UFW: восстановление из снимка (если есть), иначе reset + открытие слушающегося"
  echo "    7) Удаление nginx (пакет + конфиги)"
  echo
  echo -e "  ${G}НЕ трогается:${N} AdGuard Home и серты Let's Encrypt в /etc/letsencrypt/live/."
  echo "  ${Y}ВНИМАНИЕ:${N} текущие инбаунды, клиенты и изменения панели после pre-install снимка будут заменены состоянием из снимка."
  echo
  local sure=""
  ask sure "Для подтверждения введи YES" "" '^YES$'
  [[ "$sure" == "YES" ]] || { log "Отменено"; pause; return 0; }
  audit "rollback: ПОЛНЫЙ ОТКАТ СТЕКА (silent)"

  log "[1/7] Бэкап…"
  auto_backup_stack >/dev/null 2>&1 || true

  log "[2/7] Службы и интеграции…"
  uninstall_heal_timer >/dev/null 2>&1 || true
  rm -f /etc/fail2ban/jail.d/decoy-login.local /etc/fail2ban/filter.d/decoy-login.conf 2>/dev/null || true
  rm -f /etc/letsencrypt/renewal-hooks/deploy/stack-cert-mirror.sh 2>/dev/null || true
  systemctl restart fail2ban >/dev/null 2>&1 || true

  log "[3/7] Конфиги и каталоги стека…"
  rm -f /etc/nginx/sites-enabled/stack.conf /etc/nginx/sites-available/stack.conf 2>/dev/null || true
  rm -f /etc/nginx/streams-enabled/sni-router.conf /etc/nginx/streams-available/sni-router.conf 2>/dev/null || true
  rm -f /etc/nginx/snippets/decoy-headers.conf /etc/logrotate.d/stack-decoy 2>/dev/null || true
  rm -rf /var/www/panel-decoy /var/www/decoy-templates /var/www/decoy-login 2>/dev/null || true
  rm -rf /var/www/decoy-[0-9]* /var/www/decoy-login 2>/dev/null || true

  log "[4/7] Полное восстановление x-ui.db из pre-install snapshot…"
  # В режиме «полный откат» возвращаем БД целиком. Это гарантирует возврат
  # Reality, CDN/XHTTP, hosts, SNI-полей, клиентов и настроек ровно к моменту
  # до вмешательства скрипта. Перед заменой актуальная БД уже сохранена через
  # auto_backup_stack на шаге [1/7].
  systemctl stop x-ui 2>/dev/null || true
  local _full_snap="" _db_restored=false
  _full_snap=$(stack_preinstall_db 2>/dev/null || true)
  if [[ -n "$_full_snap" && -f "$_full_snap" && -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    sqlite3 "$XUI_DB" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
    cp -a "$XUI_DB" "${XUI_DB}.pre-full-rollback-$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true
    rm -f "${XUI_DB}-wal" "${XUI_DB}-shm" 2>/dev/null || true
    if cp -a "$_full_snap" "$XUI_DB" 2>/dev/null; then
      _db_restored=true
      log "  x-ui.db полностью восстановлен: $_full_snap"
    else
      warn "  не удалось заменить x-ui.db — применяю безопасный выборочный откат"
    fi
  else
    warn "  pre-install x-ui.db не найден — применяю безопасный выборочный откат"
  fi
  if [[ "$_db_restored" != true ]]; then
    stack_reset_state 0 || warn "  выборочный откат выполнен частично"
  else
    # Снимаем служебные маркеры/интеграции, но не меняем восстановленную БД.
    rb_wipe_stack_state 0 || warn "  служебное состояние стека снято частично"
  fi
  log "[5/7] Открытие портов наружу (значение из восстановленной панели)…"
  if [[ "$_db_restored" != true ]]; then
    xui_set_setting webListen ''
    xui_set_setting subListen ''
    local _lid
    while IFS= read -r _lid; do
      [[ -n "$_lid" ]] && db_set_listen "$_lid" '' direct
    done < <(sqlite3 -cmd ".timeout 3000" "$XUI_DB" \
             "SELECT id FROM inbounds WHERE COALESCE(listen,'') IN ('127.0.0.1','::1');" 2>/dev/null || true)
  fi
  systemctl start x-ui 2>/dev/null || true

  log "[6/7] UFW…"
  # в полном откате действуем тихо: если снимок есть — восстанавливаем его логику
  # без интерактивного запроса (restore_firewall_state спрашивает — обходим)
  if [[ -f "$FW_STATE_DIR/saved" ]]; then
    . "$FW_STATE_DIR/state" 2>/dev/null || true
    [[ -f "$FW_STATE_DIR/iptables.v4" ]] && iptables-restore  < "$FW_STATE_DIR/iptables.v4"  2>/dev/null || true
    [[ -f "$FW_STATE_DIR/iptables.v6" ]] && ip6tables-restore < "$FW_STATE_DIR/iptables.v6"  2>/dev/null || true
    if [[ "${UFW_WAS_INSTALLED:-0}" == "1" && -f "$FW_STATE_DIR/ufw-config.tar" ]]; then
      tar -xpf "$FW_STATE_DIR/ufw-config.tar" -C / 2>/dev/null || true
      if [[ "${UFW_WAS_ACTIVE:-0}" == "1" ]]; then
        ufw --force enable >/dev/null 2>&1 || warn "�� ������� �������� UFW"
      else
        ufw --force disable >/dev/null 2>&1 || warn "�� ������� ��������� UFW"
      fi
    fi
    rm -f "$FW_STATE_DIR/saved"
    log "  восстановлено из снимка $FW_STATE_DIR (тихо)"
  else
    save_firewall_state >/dev/null 2>&1 || true
    ufw --force reset >/dev/null 2>&1 || true
    ufw default deny incoming >/dev/null 2>&1 || true
    ufw default allow outgoing >/dev/null 2>&1 || true
    fw_allow "${SSH_PORT:-22}" tcp "SSH"
    local p
    for p in $(ss -tln 2>/dev/null | awk 'NR>1 { if ($4 ~ /^127\./ || $4 ~ /^\[::1\]/) next; split($4,a,":"); print a[length(a)] }' | sort -un); do
      [[ -n "$p" && "$p" != "${SSH_PORT:-22}" ]] && fw_allow "$p" tcp "rollback-open"
    done
    for p in $(ss -uln 2>/dev/null | awk 'NR>1 { if ($4 ~ /^127\./ || $4 ~ /^\[::1\]/) next; if ($5 != "*:*") next; split($4,a,":"); print a[length(a)] }' | sort -un); do
      [[ -n "$p" ]] && fw_allow "$p" udp "rollback-open"
    done
    ufw --force enable >/dev/null 2>&1 || true
    log "  reset + открыто всё слушающееся"
  fi
  # Полный откат снимает firewall-режим стека независимо от наличия снимка.
  # Иначе восстановленный UFW может оставить deny incoming после удаления nginx.
  if command -v ufw >/dev/null 2>&1; then
    ufw --force disable >/dev/null 2>&1 || true
    log "  UFW отключён после полного отката"
  fi

  log "[7/7] Удаление nginx…"
  systemctl stop nginx 2>/dev/null || true
  systemctl disable nginx 2>/dev/null || true
  DEBIAN_FRONTEND=noninteractive apt-get purge -y nginx nginx-common nginx-full libnginx-mod-stream >/dev/null 2>&1 || true
  apt-get autoremove -y >/dev/null 2>&1 || true
  rm -rf /etc/nginx /var/log/nginx 2>/dev/null || true
  # Финальная страховка: полный откат не должен оставлять маркеры stack/SNI,
  # иначе следующий запуск ошибочно считает первичную настройку выполненной.
  rm -f "$STACK_CONF" "$STACK_LINK" "$SNI_CONF" \
    /etc/nginx/streams-enabled/sni-router.conf \
    /etc/nginx/streams-available/sni-router.conf \
    /etc/nginx/snippets/decoy-headers.conf 2>/dev/null || true
  rm -f "$BACKUP_DIR/.pre-install-done" /root/stack-frozen.txt "$CERT_MODE_FILE" \
    "$CERT_LINES_FILE" "$WILDCARD_STATE" /root/.stack-src 2>/dev/null || true

  line
  log "ПОЛНЫЙ ОТКАТ ЗАВЕРШЁН"
  line
  local wp
  wp=$(xui_get webPort 2>/dev/null || echo '?')
  local _pd _pp _host _scheme _cert
  _pd="${PANEL_DOMAIN:-$(xui_get webDomain 2>/dev/null || true)}"
  _pp="$(xui_get webBasePath 2>/dev/null || true)"
  _pp="/${_pp#/}"
  [[ "$_pp" != */ ]] && _pp="$_pp/"
  _host="${_pd:-$(server_ip4)}"; [[ -z "$_host" ]] && _host="127.0.0.1"
  _scheme="https"; _cert=""
  [[ -n "$_pd" ]] && _cert="/etc/letsencrypt/live/$_pd/fullchain.pem"
  [[ -n "$_cert" && ! -f "$_cert" ]] && _cert=""
  [[ -z "$_cert" ]] && _scheme="http"
  if [[ -n "$_pd" && "$_pd" != "panel.example.com" ]]; then
    echo "  Панель:  ${_scheme}://${_pd}:${wp:-?}${_pp}"
    [[ "$_scheme" == "https" ]] && echo "           (доступ по домену; IP даст ошибку сертификата Common Name)"
  else
    echo "  Панель:  ${_scheme}://${_host}:${wp:-?}${_pp}"
    echo "           домен панели не определён — проверь webDomain в LucX UI"
  fi
  echo "  Серты:   сохранены (/etc/letsencrypt/live/)"
  echo "  AdGuard: не трогался"
  echo "  Инбаунды и клиенты панели: сохранены"
  echo "  Бэкап:   $BACKUP_DIR/auto-*"
  line
  pause
}

# --- Подменю отката ---------------------------------------------------
rollback_menu() {
  while :; do
    clear
    line; echo -e "${B}   ОТКАТ И ДЕМОНТАЖ СТЕКА${N}"; line
    local heal="нет" jail="нет" hook="нет" ngx="нет" sni="нет" snap="нет"
    # Проверяем фактические файлы/состояние, а не только список unit-файлов:
    # после частичного отката unit может остаться disabled, а SNI — в enabled.
    stack_heal_present && heal="да"
    [[ -f /etc/fail2ban/jail.d/decoy-login.local ]] && jail="да"
    [[ -x /etc/letsencrypt/renewal-hooks/deploy/stack-cert-mirror.sh ]] && hook="да"
    nginx_ready && ngx="да"
    sni_router_present && sni="да"
    [[ -f "$FW_STATE_DIR/saved" ]] && snap="да"
    echo "  Текущее состояние стека:"
    printf "    nginx:                 %s\n" "$ngx"
    printf "    SNI-роутер (443):      %s\n" "$sni"
    printf "    stack-heal:            %s\n" "$heal"
    printf "    fail2ban decoy-jail:   %s\n" "$jail"
    printf "    certbot deploy-hook:   %s\n" "$hook"
    printf "    снимок UFW:            %s\n" "$snap"
    echo
    line
    echo "  1) 🌐 Открыть порты наружу (панель / подписки / инбаунды)"
    echo "  2) 🚧 Правила файервола (UFW)"
    echo "  3) 🛠️  Службы и интеграции стека"
    echo "  4) 📁 Конфиги и каталоги стека"
    echo "  5) 🗑️  Удалить nginx (пакет + конфиги)"
    echo "  6) 🧨 Снять состояние стека (настройки панели, listen, маркеры)"
    echo "  7) 💣 ПОЛНЫЙ ОТКАТ (всё выше, тихо, подтверждение YES)"
    echo "  0) Назад"
    line
    local c=""
    read -rp "$(echo -e "${B}Выбор:${N} ")" c || c="0"
    case "$c" in
      1) rb_open_ports ;;
      2) rb_firewall ;;
      3) rb_services ;;
      4) rb_configs ;;
      5) rb_remove_nginx ;;
      6) rb_reset_state_menu ;;
      7) rb_full_rollback ;;
      0) return 0 ;;
      *) sleep 1 ;;
    esac
  done
}


# --- Подменю: pre-install snapshot (раздел 5 → пункт 4) ----------------
preinstall_menu() {
  while :; do
    clear
    line; echo -e "${B}   PRE-INSTALL СНИМОК СОСТОЯНИЯ${N}"; line
    local cnt
    cnt=$(ls -1d "$BACKUP_DIR"/pre-install-* 2>/dev/null | grep -v "\.tar\.gz$" | wc -l)
    echo "  Снимков в $BACKUP_DIR/pre-install-*: $cnt"
    echo
    echo "  Что сохраняется:"
    echo "    x-ui.db, /etc/x-ui, /etc/nginx/*, правила UFW/iptables, /etc/fail2ban,"
    echo "    systemd units стека, /etc/letsencrypt/renewal+hooks, logrotate, AdGuardHome.yaml"
    echo
    line
    echo "  1) 📸 Сделать новый снимок сейчас"
    echo "  2) ♻️  Восстановить из снимка (перезапишет текущее состояние)"
    echo "  3) 🗑️  Удалить старый снимок"
    echo "  0) Назад"
    line
    local c=""
    read -rp "$(echo -e "${B}Выбор:${N} ")" c || c="0"
    case "$c" in
      1) take_pre_install_snapshot; pause ;;
      2) restore_pre_install_snapshot ;;
      3)
        local snaps
        snaps=$(ls -1dt "$BACKUP_DIR"/pre-install-* 2>/dev/null | grep -v "\.tar\.gz$" | head -20)
        [[ -z "$snaps" ]] && { warn "Снимков нет"; pause; continue; }
        local i=1 d
        while IFS= read -r d; do
          [[ -z "$d" ]] && continue
          printf "  %2d) %s\n" "$i" "$(basename "$d")"
          i=$((i+1))
        done <<<"$snaps"
        local pick=""; ask pick "Номер (0 — отмена)" "0" '^[0-9]+$'
        [[ "$pick" == "0" ]] && continue
        local ch
        ch=$(printf '%s\n' "$snaps" | sed -n "${pick}p")
        [[ -z "$ch" ]] && { err "Нет такого"; pause; continue; }
        local sure=""; askyn sure "Удалить $(basename "$ch") и его .tar.gz?" "n"
        [[ "$sure" == true ]] && { rm -rf "$ch" "$ch.tar.gz" 2>/dev/null; log "Удалено"; }
        pause
        ;;
      0) return 0 ;;
      *) sleep 1 ;;
    esac
  done
}

routing_diagnostics_menu() {
  while :; do
    line; echo -e "${B}   МАРШРУТИЗАЦИЯ И ДИАГНОСТИКА${N}"; line
    echo "  1) Диагностика стека"
    echo "  2) Очистить устаревшие SNI-записи"
    echo "  3) Пересобрать SNI из текущей БД"
    echo "  4) Гигиена nginx"
    echo "  5) Проверка/починка CDN-маршрутизации"
    echo "  0) Назад"
    local c=""
    ask c "Выбор" "1" '^[0-5]$'
    case "$c" in
      1)
        echo
        echo "  1) Полный read-only аудит"
        echo "  2) Наблюдение за стеком"
        echo "  3) Стелс-аудит"
        echo "  0) Назад"
        local d=""
        ask d "Диагностика" "1" '^[0-3]$'
        case "$d" in
          1) stack_full_audit; pause ;;
          2) stack_doctor_menu ;;
          3) stealth_audit ;;
        esac
        ;;
      2) sni_cleanup_stale; pause ;;
      3) rebuild_sni_from_db ;;
      4) nginx_hygiene ;;
      5) cdn_repair; pause ;;
      0) return 0 ;;
    esac
  done
}

setup_routing_menu() {
  while :; do
    line; echo -e "${B}   УСТАНОВКА И МАРШРУТИЗАЦИЯ${N}"; line
    echo "  1) Первичная настройка SNI-роутера"
    echo "  2) Инбаунды: проверка, добавление, удаление, домены"
    echo "  0) Назад"
    local c=""; ask c "Выбор" "1" '^[0-2]$'
    case "$c" in
      1)
        : > /tmp/stack-initial-setup.log 2>/dev/null || true
        initial_setup > >(tee -a /tmp/stack-initial-setup.log) 2>&1
        local _setup_rc=$?
        if [[ $_setup_rc -eq 0 ]]; then
          stack_mark_configured || warn "Не удалось сохранить маркер настройки; автоматические исправления останутся отключены."
          echo
          echo -e "${G}Первичная настройка завершена.${N}"
          pause
        else
          echo
          err "Первичная настройка завершилась с ошибкой (код $_setup_rc)."
          echo "Подробный лог: /tmp/stack-initial-setup.log"
          echo "Последние строки лога:"
          tail -30 /tmp/stack-initial-setup.log 2>/dev/null || true
          pause
        fi
        return "$_setup_rc"
        ;;
      2) inbounds_manage_menu ;;
      0) return 0 ;;
    esac
  done
}
decoy_domains_menu() {
  while :; do
    line; echo -e "${B}   DECOY И ДОМЕНЫ${N}"; line
    echo "  1) Сменить decoy"
    echo "  2) Каталог decoy-шаблонов"
    echo "  3) Сменить домен inbound"
    echo "  0) Назад"
    local c=""; ask c "Выбор" "1" '^[0-3]$'
    case "$c" in 1) change_decoy ;; 2) view_decoy_templates ;; 3) inbound_change_domain ;; 0) return 0 ;; esac
  done
}
certificates_menu() { certs_menu; }
security_firewall_menu() {
  while :; do
    line; echo -e "${B}   БЕЗОПАСНОСТЬ И FIREWALL${N}"; line
    echo "  1) Баны, decoy-login, fail2ban"
    echo "  2) Правила firewall"
    echo "  3) Восстановить состояние firewall"
    echo "  0) Назад"
    local c=""; ask c "Выбор" "1" '^[0-3]$'
    case "$c" in 1) security_menu ;; 2) firewall_menu ;; 3) restore_firewall_state ;; 0) return 0 ;; esac
  done
}
backups_rollback_menu() {
  while :; do
    line; echo -e "${B}   БЭКАПЫ И ОТКАТ${N}"; line
    echo "  1) Сделать бэкап"
    echo "  2) Восстановить из бэкапа"
    echo "  3) Откат и демонтаж стека"
    echo "  4) Pre-install snapshot (снимок до изменений)"
    echo "  0) Назад"
    local c=""; ask c "Выбор" "1" '^[0-4]$'
    case "$c" in 1) backup_config ;; 2) restore_config ;; 3) rollback_menu ;; 4) preinstall_menu ;; 0) return 0 ;; esac
  done
}
diagnostics_maintenance_menu() {
  while :; do
    line; echo -e "${B}   ДИАГНОСТИКА И ОБСЛУЖИВАНИЕ${N}"; line
    echo "  1) ⚡ Проверить всё и починить (аудит → автопочинка → контроль)"
    echo "  2) Статус стека"
    echo "  3) Маршрутизация и диагностика"
    echo "  4) Полный read-only аудит стека (вкл. CDN и drift)"
    echo "  5) Сменить пароли LucX UI / AdGuard Home"
    echo "  6) Обновить скрипт"
    echo "  0) Назад"
    local c=""; ask c "Выбор" "1" '^[0-6]$'
    case "$c" in
      1) stack_check_fix; pause ;;
      2) show_status ;;
      3) routing_diagnostics_menu ;;
      4) stack_full_audit; pause ;;
      5) change_admin_passwords ;;
      6) update_self ;;
      0) return 0 ;;
    esac
  done
}
panel_adguard_menu() {
  while :; do
    line; echo -e "${B}   ПАНЕЛЬ И ADGUARD${N}"; line
    echo "  1) Управление LucX/3x-ui"
    echo "  2) Управление AdGuard Home"
    echo "  3) DNS Xray в панели LucX/3x-ui"
    echo "  4) 🤖 TG-бот: выход в Telegram (аутбаунд/SOCKS/напрямую)"
    echo "  0) Назад"
    local c=""; ask c "Выбор" "1" '^[0-4]$'
    case "$c" in 1) panel_manage; pause ;; 2) adguard_manage; pause ;; 3) xray_dns_menu ;; 4) bot_out_menu ;; 0) return 0 ;; esac
  done
}

# Действие пункта меню — вызывается в ПОД-ОБОЛОЧКЕ: exit 42 внутри (токен «q»
# в любом вопросе) гасит только её, и мы оказываемся назад в меню.
run_menu_action() {
  # Пункты меню доступны всегда. Безопасность обеспечивается внутри
  # конкретных автоматических процедур, а не блокировкой всего меню.
  stack_is_configured && audit "menu:${1:-}"
  case "$1" in
    1) setup_routing_menu ;;
    2) decoy_domains_menu ;;
    3) certificates_menu ;;
    4) security_firewall_menu ;;
    5) backups_rollback_menu ;;
    6) diagnostics_maintenance_menu ;;
    7) panel_adguard_menu ;;
    8) migrate_menu ;;
    *) warn "Нет такого пункта"; sleep 1 ;;
  esac
}

print_menu_actions() {
  echo
  echo -e "  ${B} 1)${N} 🧭 Установка и маршрутизация"
  echo -e "  ${B} 2)${N} 🎭 Decoy и домены"
  echo -e "  ${B} 3)${N} 🔒 Сертификаты"
  echo -e "  ${B} 4)${N} 🛡️  Безопасность и firewall"
  echo -e "  ${B} 5)${N} 💾 Бэкапы и откат"
  echo -e "  ${B} 6)${N} 🩺 Диагностика и обслуживание"
  echo -e "  ${B} 7)${N} ⚙️  Панель и AdGuard"
  echo -e "  ${B} 8)${N} 🚚 Переезд на другой сервер"
}

fast_menu_header() {
  local nb=0 ufw_state="down" ngx xui adg f2b panel="—" panel_url="" adg_url=""
  local _pd="" _pp="" _pb="" _adg_dom="" _panel_port="" _public_port=""
  _pd="${PANEL_DOMAIN:-$(xui_get webDomain 2>/dev/null || true)}"
  _pp="$(xui_get webBasePath 2>/dev/null || true)"
  _panel_port="$(xui_get webPort 2>/dev/null || true)"
  # После отката nginx/SNI-фронтенд отсутствует, поэтому панель доступна
  # напрямую на webPort. В шапке показываем тот же фактический URL, что и
  # в итоговом сообщении отката; при работающем фронтенде используем 443.
  if [[ -f "$STACK_CONF" ]] && nginx_ready; then
    _public_port=""
  else
    [[ "$_panel_port" =~ ^[0-9]+$ ]] && _public_port="$_panel_port"
  fi
  if [[ -n "$_pd" && "$_pd" != "panel.example.com" ]]; then
    _pp="${_pp#/}"; _pp="${_pp%/}"   # ведущий и хвостовой слеши — добавим ровно один
    if [[ -n "$_public_port" ]]; then
      panel_url="https://$_pd:${_public_port}/"
    else
      panel_url="https://$_pd/"
    fi
    [[ -n "$_pp" ]] && panel_url="${panel_url}${_pp}/"
  fi
  if [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]] && systemctl is-active --quiet "$ADG_SERVICE" 2>/dev/null; then
    _adg_dom="$(xui_get webDomain 2>/dev/null || true)"
    if [[ "${ADG_PLACEMENT:-}" == separate && -n "${ADG_MODE_SNI_DOM:-}" ]]; then _adg_dom="$ADG_MODE_SNI_DOM"; fi
    [[ -n "$_adg_dom" ]] && adg_url="https://$_adg_dom/"
  fi
  [[ -f "$XUI_DB" ]] && nb=$(sqlite3 -cmd ".timeout 1000" "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE enable=1;" 2>/dev/null || echo 0)
  ufw_is_active && ufw_state="active"
  ngx=$(systemctl is-active nginx 2>/dev/null || echo unknown)
  xui=$(systemctl is-active x-ui 2>/dev/null || echo unknown)
  adg="—"; [[ "$ADG_PRESENT" == true && -n "$ADG_SERVICE" ]] && adg=$(systemctl is-active "$ADG_SERVICE" 2>/dev/null || echo unknown)
  f2b=$(systemctl is-active fail2ban 2>/dev/null || echo unknown)
  case "${PANEL_FLAVOR:-$(detect_panel_flavor)}" in
    lucx) panel="LucX UI" ;; 3x-ui) panel="3x-ui" ;; *) panel="не установлена" ;;
  esac
  line
  local panel_line="" adg_line=""
  [[ -n "$panel_url" ]] && panel_line="🔗 Панель: $panel_url"
  [[ -n "$adg_url" ]] && adg_line="🛡 AdGuard: $adg_url"
  printf "  ${B}%-56s${N}\n" "╔═ STACK MANAGER · ПРОКСИ-ОРКЕСТРАТОР ═╗"
  printf "  ${D}%-56s${N}\n" "Версия: v${STACK_MANAGER_VERSION} | Панель: $panel | nginx: 443 | SNI | CDN | decoy"
  # URL нельзя обрезать: длинная ссылка выводится целиком, при необходимости — в несколько строк.
  if [[ -n "$panel_line" ]]; then
    printf '%s\n' "$panel_line" | fold -w 54 | while IFS= read -r _url_line; do
      [[ -n "$_url_line" ]] && printf "  ${G}%s${N}\n" "$_url_line"
    done
  fi
  if [[ -n "$adg_line" ]]; then
    printf '%s\n' "$adg_line" | fold -w 54 | while IFS= read -r _url_line; do
      [[ -n "$_url_line" ]] && printf "  ${G}%s${N}\n" "$_url_line"
    done
  fi
  line
  printf "  %-18s %-12s | %-18s %-12s\n" "nginx" "$ngx" "x-ui" "$xui"
  printf "  %-18s %-12s | %-18s %-12s\n" "AdGuard" "$adg" "fail2ban" "$f2b"
  local inbound_label="—"
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] && inbound_label="${nb:-0} active"
  printf "  %-18s %-12s | %-18s %-12s\n" "UFW" "$ufw_state" "inbounds" "$inbound_label"
  line
  printf "  ${D}%-56s${N}\n" "Быстрый переход: 1–7 разделы | 0 выход | аудит: разделы 6–7"
  line
}

main_menu() {
  # До явной настройки пользователя — только меню и чтение состояния.
  # Инициализация decoy сама меняет nginx/файлы, поэтому здесь запрещена.
  detect_env >/dev/null 2>&1 || true
  if stack_is_configured; then
    decoy_full_init || true
  else
    warn "Безопасный режим: стек ещё не настроен скриптом; автоматические изменения отключены."
  fi
  while :; do
    clear
    fast_menu_header
    print_menu_actions
    echo
    echo -e "  ${B} 0)${N} 🚪 Выход   ${Y}(q в любом вопросе — выход в меню)${N}"
    line
    local c="" rc
    read -rp "$(echo -e "${Y}👉${N} Ваш выбор: ")" c || c="0"
    case "$c" in
      0) exit 0 ;;
      q|quit|exit|выход) exit 0 ;;
      *) ( run_menu_action "$c" )
         rc=$?
         if [[ $rc -eq 42 ]]; then warn "Возврат в меню"; sleep 1
         elif [[ $rc -ne 0 ]]; then warn "Пункт завершился с ошибкой (код $rc)"; sleep 1; fi ;;
    esac
  done
}

# =====================================================================
# =====================================================================
# ПЕРЕЕЗД НА ДРУГОЙ СЕРВЕР (полный перенос стека)
#
# Порядок жёсткий и обратный обычному: сначала на НОВОМ сервере скрипт
# ставит платформу (пакеты, nginx, панель) — потом распаковывается архив
# со старого. Так распакованные бинарники/юниты всегда ложатся на готовую
# базу и не конфликтуют с установщиком панели.
#
# Схема:
#   1) старый сервер: migrate_export    → архив + sha256
#   2) новый сервер:  перенос файла (scp/rsync вручную или 8 → 1 на приёмнике)
#   3) новый сервер:  migrate_bootstrap → пакеты, nginx, панель
#   4) новый сервер:  migrate_unpack    → распаковка поверх платформы
#   5) новый сервер:  migrate_dns_check → имена должны указывать на новый IP
#   6) новый сервер:  migrate_certs_reissue → перевыпуск сертов
#   7) новый сервер:  migrate_postcheck → смоук
# =====================================================================
MIGRATE_DIR="/root/stack-backups"
MIGRATE_PREFIX="migrate"
MIGRATE_EXTRA_PATHS=(
  /root/.config/torrserver
  /opt/torrserver
)

# ─── Сбор доменов стека: БД, SNI-map, renewal, CDN-профили, маркеры ──────────
# Печатает по одному домену в строку, без чужих reality-целей и CDN-хостов.
migrate_collect_domains() {
  local d _rt_x skip_reality=false
  {
    [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || true
    if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
      sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT value FROM settings WHERE key='webDomain';" 2>/dev/null || true
      sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT address FROM hosts WHERE address IS NOT NULL AND address<>'';" 2>/dev/null || true
      sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT stream_settings FROM inbounds WHERE stream_settings IS NOT NULL;" 2>/dev/null \
        | grep -oE '"(serverName|sni|hostname|domain)"[[:space:]]*:[[:space:]]*"[A-Za-z0-9.-]+"' \
        | sed -E 's/.*"([A-Za-z0-9.-]+)"$/\1/' || true
      sqlite3 -cmd ".timeout 3000" "$XUI_DB" "SELECT stream_settings FROM inbounds WHERE stream_settings IS NOT NULL;" 2>/dev/null \
        | grep -oE '"(serverNames)"[[:space:]]*:[[:space:]]*\[[^]]*\]' \
        | grep -oE '"[A-Za-z0-9.-]+"' | tr -d '"' || true
    fi
    # SNI-карта: только строки map (левая колонка), upstream-имена не домены
    sed -n 's/^[[:space:]]*\([A-Za-z0-9.-][A-Za-z0-9.-]*\)[[:space:]]\+[A-Za-z0-9_]*;.*/\1/p' "$SNI_CONF" 2>/dev/null || true
    # renewal-конфиги: имена линий и SAN
    if [[ -d /etc/letsencrypt/renewal ]]; then
      local f
      for f in /etc/letsencrypt/renewal/*.conf; do
        [[ -f "$f" ]] || continue
        basename "$f" .conf
        sed -n 's/^domains[[:space:]]*=[[:space:]]*//p' "$f" 2>/dev/null | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
      done
    fi
    # каждый производитель обязан заканчиваться \n: файлы без перевода строки
    # на конце склеиваются со следующим выводом (пустые строки отфильтрует grep)
    [[ -f "$WILDCARD_STATE" ]] && { head -n 1 "$WILDCARD_STATE" 2>/dev/null; printf '\n'; }
    [[ -f "$CDN_PROFILES" ]] && { cut -d'|' -f3,4 "$CDN_PROFILES" 2>/dev/null | tr '|' '\n'; printf '\n'; }
    [[ -f /etc/letsencrypt/stack-domains.txt ]] && { cat /etc/letsencrypt/stack-domains.txt 2>/dev/null; printf '\n'; }
  } | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | sed 's/^\*\.//' \
    | grep -E '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$' | sort -u \
    | while IFS= read -r d; do
      for _rt_x in "${REALITY_TARGETS[@]}"; do
        [[ "$d" == "$_rt_x" ]] && { skip_reality=true; break; }
        skip_reality=false
      done
      [[ "$skip_reality" == true ]] || printf '%s\n' "$d"
    done
}

# ─── Источники архива (только существующие пути) ────────────────────────────
migrate_sources() {
  local -a cand=(
    etc/x-ui
    etc/nginx
    etc/letsencrypt
    etc/fail2ban
    etc/systemd/system/x-ui.service
    etc/systemd/system/tg-stack-bot.service
    etc/systemd/system/stack-heal.service
    etc/systemd/system/stack-heal.timer
    etc/logrotate.d/stack-decoy
    etc/ufw
    etc/default/ufw
    var/www
    root/stack-manager.sh
    root/panel-credentials.txt
    root/adguard-credentials.txt
    root/.secrets
    root/stack-backups/wildcard-domain
    root/stack-backups/cert-mode
    root/stack-backups/cert-lines.txt
    root/stack-backups/le-email
    root/stack-backups/cdn-profiles.tsv
    root/stack-backups/.stack-configured
    root/stack-backups/cert-line-
  )
  local p
  for p in "${cand[@]}"; do
    if [[ "$p" == "root/stack-backups/cert-line-" ]]; then
      local f
      for f in /root/stack-backups/cert-line-*; do
        [[ -f "$f" ]] && printf '%s\n' "${f#/}"
      done
      continue
    fi
    [[ -e "/$p" ]] && printf '%s\n' "$p"
  done
  if [[ "${MIGRATE_WITH_EXTRA:-false}" == true ]]; then
    for p in "${MIGRATE_EXTRA_PATHS[@]}"; do
      [[ -e "$p" ]] && printf '%s\n' "${p#/}"
    done
  fi
}

# ─── 1. ЭКСПОРТ НА СТАРОМ СЕРВЕРЕ ───────────────────────────────────────────
migrate_export() {
  line; echo -e "${B}   1) ЭКСПОРТ: АРХИВ ДЛЯ ПЕРЕЕЗДА${N}"; line
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || { err "x-ui.db не найден — это не источник стека"; pause; return 1; }
  mkdir -p "$MIGRATE_DIR" 2>/dev/null || { err "Не могу создать $MIGRATE_DIR"; pause; return 1; }

  local -a src=()
  mapfile -t src < <(migrate_sources)
  [[ ${#src[@]} -gt 0 ]] || { err "Не нашёл, что архивировать"; pause; return 1; }

  local extra=""
  if [[ "${MIGRATE_WITH_EXTRA:-false}" != true ]]; then
    askyn extra "Включить TorrServer и прочие доп. каталоги, если есть?" "n"
    MIGRATE_WITH_EXTRA="$extra"
    [[ "$extra" == true ]] && mapfile -t src < <(migrate_sources)
  fi

  echo
  echo "  В архив войдёт:"
  printf '    %s\n' "${src[@]}" | head -30
  [[ ${#src[@]} -gt 30 ]] && echo "    … всего ${#src[@]} путей"
  echo
  echo -e "  ${Y}В архиве приватные ключи TLS и БД панели — копировать только по SSH/scp.${N}"

  # Место: сжатие даёт ~1/3, требуем трёхкратный запас
  local need avail
  local -a full=()
  local p
  for p in "${src[@]}"; do full+=("/$p"); done
  need=$(du -sb --total "${full[@]}" 2>/dev/null | awk '/total/{print $1}')
  avail=$(df -B1 --output=avail / 2>/dev/null | tail -1 | tr -d ' ')
  if [[ -n "$need" && -n "$avail" ]] && (( need / 3 > avail )); then
    err "Мало места: нужно ~$((need/3/1048576))МБ, свободно $((avail/1048576))МБ"
    local go=""
    askyn go "Продолжить всё равно?" "n"
    [[ "$go" == true ]] || { pause; return 1; }
  fi

  local go=""
  askyn go "Собрать архив сейчас? Панель и nginx будут кратко остановлены" "y"
  [[ "$go" == true ]] || { pause; return 0; }
  audit "migrate: экспорт стека"

  local ts file
  ts=$(date +%Y%m%d-%H%M%S)
  file="$MIGRATE_DIR/$MIGRATE_PREFIX-$ts.tar.gz"

  log "Остановка x-ui (консистентная БД)…"
  sqlite3 "$XUI_DB" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
  systemctl stop x-ui 2>/dev/null || true

  log "Архивирование…"
  local rc=0
  tar czf "$file" -C / --warning=no-file-changed "${src[@]}" 2>/dev/null || rc=$?
  systemctl start x-ui 2>/dev/null || true
  # код 1 = «файл изменился во время чтения», архив при этом валиден
  if [[ $rc -ne 0 && $rc -ne 1 ]]; then
    err "tar завершился с кодом $rc — архив не готов"
    rm -f "$file"
    pause; return 1
  fi
  [[ -s "$file" ]] || { err "Архив пуст"; rm -f "$file"; pause; return 1; }
  chmod 600 "$file" 2>/dev/null || true
  sha256sum "$file" > "$file.sha256" 2>/dev/null || true

  local doms
  doms=$(migrate_collect_domains | tr '\n' ' ')
  {
    echo "Дата:      $(date '+%F %T')"
    echo "Источник:  $(hostname) / $(server_ip4 2>/dev/null || echo '?')"
    echo "Панель:    ${PANEL_FLAVOR:-unknown}"
    echo "Домены:    $doms"
    echo "Путей:     ${#src[@]}"
  } > "$file.INFO.txt" 2>/dev/null || true

  line
  ok "Архив готов: $file"
  ls -lh "$file" 2>/dev/null | sed 's/^/  /'
  echo "  sha256: $(cut -d' ' -f1 "$file.sha256" 2>/dev/null)"
  echo
  echo "  Дальше:"
  echo "   1) скопируй архив и .sha256 на новый сервер:"
  echo "      scp $file* root@НОВЫЙ_IP:/root/stack-backups/"
  echo "   2) на новом сервере: этот раздел → п.2 (установить платформу)"
  echo "   3) в конце — шеф: ни один домен не должен остаться на старом IP"
  line
  pause
}

# ─── 2. ПЛАТФОРМА НА НОВОМ СЕРВЕРЕ ──────────────────────────────────────────
# Сознательно ДО распаковки: распаковка кладёт файлы поверх готовой базы.
migrate_bootstrap() {
  line; echo -e "${B}   2) УСТАНОВКА ПЛАТФОРМЫ НА НОВОМ СЕРВЕРЕ${N}"; line
  echo "  Ставится: пакеты (nginx+certbot+ufw+fail2ban…), каталоги nginx,"
  echo "  сама панель LucX UI, базовая защита UFW (22/443/80)."
  echo "  Данные панели будут заменены при распаковке — это нормально."
  echo
  if [[ -n "$XUI_DB" && -f "$XUI_DB" ]]; then
    local nb
    nb=$(sqlite3 -cmd ".timeout 1000" "$XUI_DB" "SELECT COUNT(*) FROM inbounds;" 2>/dev/null || echo 0)
    warn "Панель уже есть ($nb инбаундов) — установка пропустится, но пакеты обновятся"
  fi
  local go=""
  askyn go "Начать установку платформы?" "y"
  [[ "$go" == true ]] || { pause; return 0; }
  audit "migrate: bootstrap платформы"

  if ! ensure_deps; then err "Зависимости не установились — платформа не готова"; pause; return 1; fi

  mkdir -p /etc/nginx/{sites-available,sites-enabled,streams-available,streams-enabled,snippets,conf.d} \
           /var/www/html /etc/letsencrypt/renewal-hooks/deploy 2>/dev/null || true

  detect_env
  if [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]]; then
    install_lucx_panel || { err "Панель не установилась — распаковывать рано"; pause; return 1; }
    detect_env
  fi
  systemctl enable x-ui >/dev/null 2>&1 || true
  systemctl start x-ui 2>/dev/null || true

  # базовый firewall: SSH + 80 (ACME) + 443 (SNI). Полный набор — после распаковки.
  if command -v ufw >/dev/null 2>&1; then
    ufw allow "$SSH_PORT"/tcp >/dev/null 2>&1 || true
    ufw allow 443/tcp >/dev/null 2>&1 || true
    ufw allow 80/tcp >/dev/null 2>&1 || true
    log "UFW: разрешены $SSH_PORT, 80, 443"
  fi

  line
  ok "Платформа установлена. Дальше — п.3 (распаковка архива)."
  echo "  Панель сейчас на пустой БД: после распаковки её заменит БД со старого сервера."
  line
  pause
}

# ─── 3. РАСПАКОВКА ──────────────────────────────────────────────────────────
migrate_unpack() {
  line; echo -e "${B}   3) РАСПАКОВКА АРХИВА ПЕРЕЕЗДА${N}"; line
  local file=""
  local -a found=()
  local f
  for f in "$MIGRATE_DIR/$MIGRATE_PREFIX"-*.tar.gz; do [[ -f "$f" ]] && found+=("$f"); done
  if [[ ${#found[@]} -gt 0 ]]; then
    echo "  Найденные архивы:"
    local i=1
    for f in "${found[@]}"; do
      printf "  %2d) %-46s %s\n" "$i" "$(basename "$f")" "$(du -h "$f" 2>/dev/null | cut -f1)"
      i=$((i+1))
    done
    echo
    local pick=""
    ask pick "Номер архива (0 — отмена)" "1" '^[0-9]+$'
    [[ "$pick" == "0" ]] && { pause; return 0; }
    file=$(printf '%s\n' "${found[@]}" | sed -n "${pick}p")
  else
    ask file "Путь к архиву" "$MIGRATE_DIR/$MIGRATE_PREFIX.tar.gz" '^/.+'
  fi
  [[ -f "$file" ]] || { err "Архив не найден: $file"; pause; return 1; }

  # целостность: если рядом есть .sha256 — сверяем обязательно
  local sha_file="$file.sha256"
  if [[ -f "$sha_file" ]]; then
    local want got
    want=$(cut -d' ' -f1 "$sha_file" 2>/dev/null)
    got=$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1)
    if [[ "$want" != "$got" ]]; then
      err "sha256 не совпал — архив повреждён или подменён"
      echo "    ожидалось: $want"
      echo "    получено:  $got"
      pause; return 1
    fi
    log "sha256 совпал"
  else
    warn "Файл .sha256 рядом отсутствует — целостность не проверена"
  fi

  # Список берём ЦЕЛИКОМ без пайпа: под глобальным pipefail
  # `tar tzf | head -5` даёт tar SIGPIPE (141) → подстановка «падает»,
  # хотя архив целый (538 записей в тесте). head для показа — уже по herestring.
  local tlist=""
  if ! tlist=$(tar tzf "$file" 2>/dev/null); then
    err "Архив не читается"; pause; return 1
  fi
  log "Содержимое (первые строки):"; head -5 <<<"$tlist" | sed 's/^/    /'

  local go=""
  askyn go "Распаковать в / (текущие панель, nginx и серты будут заменены)?" "y"
  [[ "$go" == true ]] || { pause; return 0; }
  audit "migrate: распаковка $(basename "$file")"

  auto_backup_stack >/dev/null 2>&1 || true
  log "Остановка служб…"
  systemctl stop x-ui 2>/dev/null || true
  systemctl stop nginx 2>/dev/null || true
  systemctl stop tg-stack-bot 2>/dev/null || true
  [[ -n "$ADG_SERVICE" ]] && systemctl stop "$ADG_SERVICE" 2>/dev/null || true

  local _pre_db=""
  if [[ -f "$XUI_DB" ]]; then
    sqlite3 "$XUI_DB" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
    rm -f "${XUI_DB}-wal" "${XUI_DB}-shm" 2>/dev/null || true
    _pre_db="$MIGRATE_DIR/pre-unpack-x-ui.db.$(date +%Y%m%d-%H%M%S)"
    cp -a "$XUI_DB" "$_pre_db" 2>/dev/null || _pre_db=""
  fi

  if ! tar xzf "$file" -C / -p 2>/dev/null; then
    err "Распаковка не удалась — службы остаются остановленными, состояние смотри выше"
    pause; return 1
  fi
  log "Файлы распакованы"

  # симлинки nginx: в архиве могли быть, но пересоберём на всякий случай
  mkdir -p "$NGINX_SITES_DIR" "$NGINX_STREAM_DIR" 2>/dev/null || true
  if [[ -f "$STACK_CONF" ]]; then
    ln -sf "$STACK_CONF" "$STACK_LINK" 2>/dev/null || cp -f "$STACK_CONF" "$STACK_LINK" 2>/dev/null || true
  fi
  # дистрибутивный default-сайт конфликтует со stack.conf (оба объявляют
  # default_server на :80): при переустановке пакета nginx symlink «default»
  # возвращается, и nginx -t после распаковки падает. Убираем.
  if [[ -f "$STACK_CONF" && ( -e /etc/nginx/sites-enabled/default || -L /etc/nginx/sites-enabled/default ) ]]; then
    rm -f /etc/nginx/sites-enabled/default
    log "Убран дистрибутивный sites-enabled/default — конфликтовал со stack.conf (default_server :80)"
  fi
  # sni-router: если available-файл есть, а enabled-ссылки нет — восстанавливаем
  if [[ -f /etc/nginx/streams-available/sni-router.conf && ! -e /etc/nginx/streams-enabled/sni-router.conf ]]; then
    ln -sf /etc/nginx/streams-available/sni-router.conf /etc/nginx/streams-enabled/sni-router.conf 2>/dev/null || true
  fi

  # права: приватный ключ и БД только root
  [[ -f "$XUI_DB" ]] && chown root:root "$XUI_DB" 2>/dev/null || true
  chmod 600 "$XUI_DB" 2>/dev/null || true
  chmod -R 600 /etc/letsencrypt/archive /etc/letsencrypt/keys 2>/dev/null || true

  migrate_db_verify "$_pre_db"

  systemctl daemon-reload 2>/dev/null || true
  systemctl enable x-ui >/dev/null 2>&1 || true

  if nginx -t >/dev/null 2>&1; then
    systemctl start nginx && log "nginx запущен"
  else
    err "nginx -t после распаковки не прошёл:"
    nginx -t 2>&1 | tail -6 | sed 's/^/    /'
    warn "  чаще всего это отсутствующий модуль stream: apt-get install -y libnginx-mod-stream"
  fi
  systemctl start x-ui 2>/dev/null || true
  systemctl start fail2ban 2>/dev/null || true
  if [[ -f /etc/systemd/system/tg-stack-bot.service ]]; then
    systemctl enable tg-stack-bot >/dev/null 2>&1 || true
    systemctl start tg-stack-bot 2>/dev/null || true
  fi

  # UFW: архив вернул конфиги (user.rules/ufw.conf), но фильтрацию в ядре
  # включает только явное решение. Включаем безопасно: только если в архиве
  # UFW был включён (ENABLED=yes), он ещё не активен и в правилах есть allow
  # для текущего SSH-порта — иначе предупреждение вместо включения.
  if command -v ufw >/dev/null 2>&1 && grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf; then
    if ufw status 2>/dev/null | grep -q 'Status: active'; then
      log "UFW уже активен"
    else
      local -a _ufw_ports=()
      [[ -n "${SSH_CONNECTION:-}" ]] && _ufw_ports+=("$(awk '{print $4}' <<<"$SSH_CONNECTION")")
      if ((${#_ufw_ports[@]} == 0)); then
        # запущено не по SSH (консоль/VNC) — все внешние сокеты sshd
        # (loopback и X11-форвардинг не считаем: ufw loopback не фильтрует)
        local _up
        while IFS= read -r _up; do
          [[ -n "$_up" ]] || continue
          [[ " ${_ufw_ports[*]-} " == *" $_up "* ]] || _ufw_ports+=("$_up")
        done < <(ss -tlnp 2>/dev/null | awk '/sshd/ && $4 !~ /^(127\.|\[::1\]|::1)/ {n=split($4,a,":"); print a[n]}' | sort -un)
      fi
      local _added="" _ufw_bad=0
      _added=$(ufw show added 2>/dev/null) || _added=""
      for _up in "${_ufw_ports[@]}"; do
        if ! grep -qE "^ufw (allow|limit).*[^0-9:]${_up}(/tcp)?([[:space:]']|$)" <<<"$_added"; then
          warn "  в правилах UFW нет allow для SSH-порта ${_up} — не включаю, чтобы не отрезать сессию"
          warn "  вручную: ufw allow ${_up}/tcp && ufw --force enable"
          _ufw_bad=1
        fi
      done
      if ((${#_ufw_ports[@]} == 0)); then
        warn "  SSH-порт не определён — UFW не включаю (вручную: ufw --force enable)"
      elif ((_ufw_bad == 0)); then
        if ufw --force enable >/dev/null 2>&1; then
          log "UFW включён (правила из архива; SSH-порт проверен)"
        else
          warn "  включить UFW не удалось — вручную: ufw --force enable"
        fi
      fi
    fi
  fi

  stack_mark_configured || true

  sleep 2
  line
  if systemctl is-active --quiet x-ui && systemctl is-active --quiet nginx; then
    ok "Распаковка завершена, панель и nginx подняты"
  else
    warn "Распаковка завершена, но не все службы активны — смотри п.6 (проверка)"
  fi
  echo "  Обязательный следующий шаг: 8 → 4 (DNS) и 8 → 5 (перевыпуск сертов)."
  line
  pause
}

# Проверка x-ui.db после распаковки: целостность (PRAGMA integrity_check) и
# сверка числа инбаундов/клиентов со снимком до распаковки. Только отчёт:
# автоматического восстановления нет — решение за человеком (пути печатаем).
migrate_db_verify() { # $1 — путь к снимку x-ui.db до распаковки (может быть пуст)
  local pre_db="${1:-}"
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] || return 0
  sqlite3 "$XUI_DB" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
  local ic db_in db_cl pre_in="" pre_cl=""
  ic=$(sqlite3 -readonly "$XUI_DB" "PRAGMA integrity_check;" 2>/dev/null) || ic=""
  db_in=$(sqlite3 -readonly "$XUI_DB" "SELECT COUNT(*) FROM inbounds;" 2>/dev/null) || db_in=""
  db_cl=$(sqlite3 -readonly "$XUI_DB" "SELECT COUNT(*) FROM client_traffics;" 2>/dev/null) || db_cl=""
  if [[ -n "$pre_db" && -f "$pre_db" ]]; then
    pre_in=$(sqlite3 -readonly "$pre_db" "SELECT COUNT(*) FROM inbounds;" 2>/dev/null) || pre_in=""
    pre_cl=$(sqlite3 -readonly "$pre_db" "SELECT COUNT(*) FROM client_traffics;" 2>/dev/null) || pre_cl=""
  fi
  if [[ "$ic" == "ok" ]]; then
    log "x-ui.db: целостность OK ($(du -h "$XUI_DB" 2>/dev/null | awk '{print $1}'))"
  else
    err "x-ui.db: integrity_check НЕ прошёл${ic:+: $ic}"
    warn "  снимок до распаковки: ${pre_db:-— нет}; смотри п.8→6 и бэкапы (раздел 5)"
  fi
  if [[ -n "$pre_db" && -f "$pre_db" ]]; then
    log "x-ui.db: инбаундов ${db_in:-?} (до распаковки: ${pre_in:-?}), клиентов ${db_cl:-?} (до: ${pre_cl:-?})"
    if [[ -n "$pre_in" && -n "$db_in" && "$db_in" -lt "$pre_in" ]] \
       || [[ -n "$pre_cl" && -n "$db_cl" && "$db_cl" -lt "$pre_cl" ]]; then
      warn "  распакованная БД содержит МЕНЬШЕ данных, чем было до распаковки — возможно, архив старее состояния"
    fi
  else
    log "x-ui.db: инбаундов ${db_in:-?}, клиентов ${db_cl:-?} (снимка до распаковки нет — сверить не с чем)"
  fi
}

# ─── 4. ПРОВЕРКА DNS ────────────────────────────────────────────────────────
migrate_dns_check() {
  line; echo -e "${B}   4) ПРОВЕРКА ПРИВЯЗКИ ДОМЕНОВ К НОВОМУ IP${N}"; line
  local my_ip=""
  my_ip=$(server_ip4 2>/dev/null || curl -4 -s --max-time 6 ifconfig.me 2>/dev/null | tr -d '[:space:]' || true)
  [[ -n "$my_ip" ]] || { err "Не удалось определить внешний IP этого сервера"; pause; return 1; }
  echo "  Внешний IP этого сервера: ${B}$my_ip${N}"
  echo

  local -a doms=()
  mapfile -t doms < <(migrate_collect_domains)
  [[ ${#doms[@]} -gt 0 ]] || { warn "Домены не найдены (БД пуста? распаковка не сделана?)"; pause; return 1; }

  local d resolved ok_cnt=0 bad=0
  local -a bad_list=()
  printf '  %-40s %s\n' "ДОМЕН" "РЕЗОЛВ"
  for d in "${doms[@]}"; do
    resolved=$(dig +short A "$d" @1.1.1.1 2>/dev/null | grep -E '^[0-9.]+$' | tail -1 || true)
    [[ -z "$resolved" ]] && resolved=$(dig +short A "$d" @8.8.8.8 2>/dev/null | grep -E '^[0-9.]+$' | tail -1 || true)
    if [[ "$resolved" == "$my_ip" ]]; then
      printf '  %-40s %s %s\n' "$d" "${G}✓${N}" "$resolved"
      ok_cnt=$((ok_cnt+1))
    else
      printf '  %-40s %s %s\n' "$d" "${R}✗${N}" "${resolved:-нет A-записи}"
      bad=$((bad+1)); bad_list+=("$d")
    fi
  done
  echo
  if (( bad == 0 )); then
    ok "Все домены (${#doms[@]}) указывают на этот сервер — можно перевыпускать серты"
  else
    warn "Не переключено: $bad из ${#doms[@]}"
    echo "  Пока A-записи не переключены на $my_ip, HTTP-01 не пройдёт и серт не выпустится."
    echo "  Переключи записи в панели DNS домена (TTL минимальный), дождись TTL и повтори."
    echo
    echo "  Не переключены:"; printf '    %s\n' "${bad_list[@]}"
    echo
    echo "  Проверить повторно: 8 → 4. Принудительно (старые серты уже лежат и рабочие)"
    echo "  панель поднимется и так — но обновление сертов будет падать."
  fi
  echo
  echo "  ${Y}Не забыть:${N} старый сервер НЕ выключать до полного переноса клиентов."
  line
  pause
}

# ─── 5. ПЕРЕВЫПУСК СЕРТИФИКАТОВ ─────────────────────────────────────────────
migrate_certs_reissue() {
  line; echo -e "${B}   5) ПЕРЕВЫПУСК СЕРТИФИКАТОВ${N}"; line
  local -a doms=()
  mapfile -t doms < <(migrate_collect_domains)
  [[ ${#doms[@]} -gt 0 ]] || { warn "Домены не найдены"; pause; return 1; }

  local my_ip=""
  my_ip=$(server_ip4 2>/dev/null || true)
  echo "  Домены для сертов: ${#doms[@]}"
  echo "  Лимит Let's Encrypt: 5 сертов на 168 ч — принудительное обновление всех может"
  echo "  упереться в лимит. Ниже выбор."
  echo
  echo "  1) Только отсутствующие/истекающие (certbot решает сам) — безопасно"
  echo "  2) Принудительно ВСЕ (--force-renewal) — нужно при смене IP, но ест лимит"
  echo "  3) Только выбранные домены"
  local mode=""; ask mode "Режим" "1" '^[1-3]$'
  [[ -n "$my_ip" ]] || warn "Внешний IP не определён — DNS-проверка внутри certbot может ложно ругаться"

  local -a targets=()
  case "$mode" in
    1) targets=("${doms[@]}") ;;
    2) targets=("${doms[@]}") ;;
    3)
      local pick=""
      local i=1 d
      for d in "${doms[@]}"; do printf '  %2d) %s\n' "$i" "$d"; i=$((i+1)); done
      ask pick "Номера через пробел" "" '^[0-9 ]+$'
      local n
      for n in $pick; do
        (( n >= 1 && n <= ${#doms[@]} )) && targets+=("${doms[$((n-1))]}")
      done
      ;;
  esac
  [[ ${#targets[@]} -gt 0 ]] || { warn "Ничего не выбрано"; pause; return 0; }

  le_email_load || true
  if [[ -z "$EMAIL" ]] && [[ -t 0 ]]; then
    ask EMAIL "Email для Let's Encrypt" "" '^[^@]+@[^@]+\.[^@]+$'
    le_email_save "$EMAIL" || true
  fi
  [[ -n "$EMAIL" ]] || { err "Email Let's Encrypt не задан"; pause; return 1; }

  local go=""
  askyn go "Запустить перевыпуск для ${#targets[@]} домен(ов)?" "y"
  [[ "$go" == true ]] || { pause; return 0; }
  audit "migrate: перевыпуск сертов (${#targets[@]})"

  local d rc okc=0 failc=0
  local nginx_was=false
  systemctl is-active --quiet nginx 2>/dev/null && nginx_was=true
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow 80/tcp >/dev/null 2>&1 || true
  fi
  mkdir -p /var/www/html 2>/dev/null || true

  for d in "${targets[@]}"; do
    local resolved=""
    resolved=$(dig +short A "$d" @1.1.1.1 2>/dev/null | grep -E '^[0-9.]+$' | tail -1 || true)
    if [[ -n "$my_ip" && "$resolved" != "$my_ip" ]]; then
      err "  $d → ${resolved:-нет A-записи}, а сервер $my_ip — выпуск почти наверняка упадёт"
    fi
    local out=""
    if [[ "$mode" == "2" && -d "/etc/letsencrypt/live/$d" ]]; then
      log "  force-renew: $d"
      out=$(certbot renew --force-renewal --cert-name "$d" --non-interactive 2>&1 || true)
      grep -qE "Congratulations|Successfully renewed|not yet due" <<<"$out" && { okc=$((okc+1)); } || { failc=$((failc+1)); echo "$out" | tail -4 | sed 's/^/    /'; }
      continue
    fi
    if cert_issue "$d"; then
      okc=$((okc+1))
    else
      failc=$((failc+1))
    fi
  done

  [[ "$nginx_was" == true ]] || systemctl start nginx 2>/dev/null || true
  systemctl reload nginx 2>/dev/null || true
  line
  ok "Успешно: $okc   Провалов: $failc"
  [[ $failc -gt 0 ]] && warn "  по провалам смотри причину выше: чаще DNS ещё не переключён или лимит LE"
  [[ -d /etc/letsencrypt/renewal ]] && certbot renew --dry-run 2>&1 | tail -3 | sed 's/^/  dry-run: /'
  line
  pause
}

# ─── 6. ПРОВЕРКА ПОСЛЕ ПЕРЕЕЗДА ─────────────────────────────────────────────
migrate_postcheck() {
  line; echo -e "${B}   6) ПРОВЕРКА ПОСЛЕ ПЕРЕЕЗДА${N}"; line
  local fails=0
  check() {  # $1 = описание, $2 = команда-строка
    if eval "$2" >/dev/null 2>&1; then printf '  %s %s\n' "${G}✓${N}" "$1"
    else printf '  %s %s\n' "${R}✗${N}" "$1"; fails=$((fails+1)); fi
  }
  detect_env
  check "x-ui активен" "systemctl is-active --quiet x-ui"
  check "nginx активен" "systemctl is-active --quiet nginx"
  check "nginx -t проходи��" "nginx -t"
  check "x-ui.db читается" "sqlite3 '$XUI_DB' 'SELECT COUNT(*) FROM inbounds;'"
  check "443 слушает nginx" "ss -tlnH 'sport = :443' | grep -q ."
  check "UFW активен" "ufw status | grep -q 'Status: active'"
  check "fail2ban активен" "systemctl is-active --quiet fail2ban"
  if [[ -f /etc/systemd/system/tg-stack-bot.service ]]; then
    if systemctl is-enabled --quiet tg-stack-bot 2>/dev/null; then
      check "бот активен" "systemctl is-active --quiet tg-stack-bot"
    else
      printf '  %s бот выключен (disabled) — намеренно, не провал\n' "${Y}–${N}"
    fi
  fi

  local d doms ip4
  mapfile -t doms < <(migrate_collect_domains)
  for d in "${doms[@]}"; do
    [[ -f "/etc/letsencrypt/live/$d/fullchain.pem" ]] || continue
    ip4=$(openssl x509 -noout -enddate -in "/etc/letsencrypt/live/$d/fullchain.pem" 2>/dev/null | cut -d= -f2)
    if openssl x509 -noout -checkend 604800 -in "/etc/letsencrypt/live/$d/fullchain.pem" >/dev/null 2>&1; then
      printf '  %s серт %s (до %s)\n' "${G}✓${N}" "$d" "$ip4"
    else
      printf '  %s серт %s ИСТЕКАЕТ/истёк (%s)\n' "${R}✗${N}" "$d" "$ip4"; fails=$((fails+1))
    fi
  done

  # decoy-проверка по каждому домену с сертом: 200 для браузерного UA
  local ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124 Safari/537.36"
  for d in "${doms[@]}"; do
    local code
    code=$(curl -sk --max-time 8 --resolve "$d:443:127.0.0.1" -A "$ua" "https://$d/" -o /dev/null -w '%{http_code}' 2>/dev/null || true)
    if [[ "$code" =~ ^(2|3) ]]; then printf '  %s decoy %s (%s)\n' "${G}✓${N}" "$d" "$code"
    else printf '  %s decoy %s (%s)\n' "${Y}!${N}" "$d" "${code:-нет ответа}"; fi
  done

  line
  if (( fails == 0 )); then ok "Критичных провалов нет"
  else err "Провалов: $fails — смотри строки с ✗ выше"; fi
  echo "  ${Y}Проверки decoy с «!» — не критичны, но посмотри глазами в браузере.${N}"
  line
  pause
}

# ─── 7. ЧЕК-ЛИСТ ────────────────────────────────────────────────────────────
migrate_checklist() {
  line; echo -e "${B}   ЧЕК-ЛИСТ ПЕРЕЕЗДА${N}"; line
  echo "  Порядок обязателен, шаги не переставлять:"
  echo
  echo "   СТАРЫЙ сервер:"
  echo "    1. 8 → 1 — архив. Скопировать архив и .sha256 на новый сервер."
  echo
  echo "   НОВЫЙ сервер (по SSH):"
  echo "    2. 8 → 2 — платформа: пакеты, nginx, панель. До распаковки."
  echo "    3. 8 → 3 — распаковка (sha256 сверяется автоматически)."
  echo "    4. 8 → 4 — DNS: ВСЕ домены обязаны указывать на новый IP."
  echo "    5. 8 → 5 — перевыпуск сертов (после переключения DNS)."
  echo "    6. 8 → 6 — проверка: службы, серты, decoy."
  echo
  echo "  ${Y}Важно:${N}"
  echo "   • домены переключать в панели DNS домена, TTL заранее уменьшить"
  echo "   • старый сервер не выключать, пока клиенты не переедут"
  echo "   • приватные ключи и БД в архиве — копировать только по SSH"
  echo "   • лимит Let's Encrypt 5 сертов/168ч — принудительный перевыпуск всех тратит его"
  echo
  local n=0
  [[ -n "$XUI_DB" && -f "$XUI_DB" ]] && n=$(sqlite3 -cmd ".timeout 1000" "$XUI_DB" "SELECT COUNT(*) FROM inbounds;" 2>/dev/null || echo 0)
  echo "  Состояние: инбаундов в БД: $n | доменов: $(migrate_collect_domains | wc -l) | архивов в $MIGRATE_DIR: $(ls -1 "$MIGRATE_DIR"/$MIGRATE_PREFIX-*.tar.gz 2>/dev/null | wc -l)"
  line
  pause
}

migrate_menu() {
  while :; do
    clear
    line; echo -e "${B}   ПЕРЕЕЗД НА ДРУГОЙ СЕРВЕР${N}"; line
    echo "  1) 📦 Экспорт: собрать архив (на СТАРОМ сервере)"
    echo "  2) 🧱 Платформа: пакеты, nginx, панель (на НОВОМ)"
    echo "  3) 📂 Распаковать архив (на НОВОМ)"
    echo "  4) 🌐 Проверить DNS: домены → IP этого сервера"
    echo "  5) 🔐 Перевыпустить сертификаты"
    echo "  6) 🩺 Проверка после переезда"
    echo "  7) 📋 Чек-лист переезда"
    echo "  0) Назад"
    line
    local c=""
    read -rp "$(echo -e "${Y}👉${N} Выбор: ")" c || c="0"
    case "$c" in
      1) migrate_export ;;
      2) migrate_bootstrap ;;
      3) migrate_unpack ;;
      4) migrate_dns_check ;;
      5) migrate_certs_reissue ;;
      6) migrate_postcheck ;;
      7) migrate_checklist ;;
      0) return 0 ;;
      *) sleep 1 ;;
    esac
  done
}

# =====================================================================
# ПОЛНЫЙ АВТОПОДЪЁМ ПОСЛЕ ЧИСТОЙ УСТАНОВКИ ПАНЕЛИ
# (инбаунды → initial_setup → UFW → итоговая сводка)
# =====================================================================
auto_full_setup() {
  local base="${PANEL_DOMAIN:-$(xui_get webDomain 2>/dev/null || true)}"
  [[ -z "$base" || "$base" == "panel.example.com" ]] && { err "Домен панели неизвестен — автоподъём пропущен"; return 1; }
  detect_env
  line; echo -e "${B}   АВТОПОДЪЁМ СТЕКА (чистая установка)${N}"; line

  # --- 1+2+3) ЕДИНЫЙ путь вопросов: панель → AdGuard → заглушка панели
  ask_panel_creds || return 1
  local u_port="$U_PANEL_PORT" u_subport="$U_SUB_PORT" u_path="$U_PANEL_PATH" u_subpath="$U_SUB_PATH"
  ask_adguard_and_decoy
  local pdecoy="$PDECOY"
  le_email_load || true
  [[ "$EMAIL" == "none" || ! "$EMAIL" =~ ^[^@]+@[^@]+\.[^@]+$ ]] && EMAIL=""
  if [[ -z "$EMAIL" ]]; then
    ask EMAIL "Email для Let's Encrypt" "" '^[^@]+@[^@]+\.[^@]+$' || return 1
    le_email_save "$EMAIL" || return 1
  fi

  # Сначала выбираем тип сертификатов для домена панели и выпускаем его
  # в штатном initial_setup; выбор не должен появляться посреди мастера инбаундов.
  cert_type_ask force

  # --- 4) ИНБАУНДЫ: какие ставить? (Enter — весь доступный набор)
  echo -e "${B}Выберите доступные для этой панели инбаунды:${N}"
  local i=1 entry entry_proto
  local -a CAND=()
  local _auto_flavor="${PANEL_FLAVOR:-$(detect_panel_flavor)}"
  for entry in "${RECOMMENDED_INBOUNDS[@]}"; do
    IFS='|' read -r _ entry_proto _ <<<"$entry"
    if [[ "$_auto_flavor" != "lucx" && "$entry_proto" != "vless" && "$entry_proto" != "hysteria" ]]; then
      continue
    fi
    printf "  %2d) %s\n" "$i" "${entry%%|*}"
    CAND+=("$entry"); i=$((i+1))
  done
  echo
  if [[ "$_auto_flavor" == "lucx" ]]; then
    echo "  Enter — установить ВСЕ доступные LucX-инбаунды"
  else
    echo "  Enter — установить VLESS и Hysteria2"
  fi
  local choices=""
  ask choices "Номера (через пробел)" "" '^[0-9 ]*$'
  local -a SEL=()
  local num
  if [[ -z "$choices" ]]; then
    SEL=("${CAND[@]}")
  else
    for num in $choices; do
      (( num >= 1 && num <= ${#CAND[@]} )) && SEL+=("${CAND[$((num-1))]}") || warn "Пропуск: $num"
    done
  fi
  [[ ${#SEL[@]} -eq 0 ]] && { warn "Ничего не выбрано — инбаунды не создаются"; }
  # VK call hashes спрашиваются в цикле создания — отдельно для каждого
  # qwdtt/csqtt, рядом с его портом (см. шаг 5 ниже).

  # Тип сертификатов уже выбран до мастера инбаундов — здесь повторно не спрашиваем.

  # --- 3) SNI-домены для TLS-инбаундов (Enter — префикс по умолчанию)
  local -A PREFIX=( [vless-tcp]="r" [vless-xhttp]="rx" [naive-naive]="n" [anytls-anytls]="at" [trusttunnel-trusttunnel]="tt" [hysteria-hysteria]="h" )
  local -A SELDOM=()
  # --- 4c) Reality-вопросы (режим → цель/домен → порт → заглушка) задаются
  #         в цикле создания — по каждому инбаунду, на его месте в очереди.
  REALITY_EXT=false
  local -A REALITY_MODE=() REALITY_TGT=() REALITY_DECOY_TPL_BYID=()

  # (tg-домен спрашивается в цикле создания — на месте самого tg-инбаунда)

  # (пароль панели и порты/пути спрашиваются в начале — шаг 1)
  # (отдельный цикл доменов убран: домен спрашивается в цикле создания
  #  перед портом — «SNI → порт → следующий инбаунд»)
  # (decoy-шаблон спрашивается ПО КАЖДОМУ инбаунду, если нужен свой SNI:
  #  Reality и VLESS TCP TLS; XHTTP TLS работает без decoy)

  # --- 5) Создание выбранных инбаундов. Порядок вопросов на КАЖДЫЙ инбаунд:
  #        reality: свой/чужой → (цель | SNI-домен) → порт → заглушка (свой SNI)
  #        VLESS TCP TLS: SNI-домен → серт → порт → выбор decoy-заглушки
  #        VLESS XHTTP TLS: SNI-домен → серт → порт, без decoy
  # Выпуск сертов ОТКЛАДЫВАЕМ (CERT_DEFER=1): cert_issue лишь регистрирует
  # домен в его линии, а выпускает линии одной пачкой cert_batch_flush в
  # initial_setup. Иначе каждый TLS-инбаунд переиспускал бы линию панели
  # (SAN растёт) и упирался в лимит Let's Encrypt 5 сертов/неделю на домен.
  CERT_DEFER=1
  log "Создание инбаундов…"
  local -A A_DOM=()
  local -a used_ports=()
  local new_id=""
  for entry in "${SEL[@]}"; do
    IFS='|' read -r name proto transport security flow net <<<"$entry"
    INBOUND_CREATE_MODE="$security"
    local pfx="${PREFIX[$proto-$transport]:-}"
    local port sn="" dom="${SELDOM[$proto-$transport]:-}"
    # ── CDN-профиль только для явно выбранного пункта VLESS XHTTP (через CDN):
    # создаём сразу без security, nginx терминирует TLS. Ответы — в CDN_PRE_*,
    # их подхватит xhttp_cdn_setup при configure_sni_for_inbound (в initial_setup).
    CDN_PRE_ANSWER=""; CDN_PRE_CDN=""; CDN_PRE_ORIGIN=""; CDN_PRE_PATH=""; CDN_PRE_TPL=""; CDN_PRE_PROVIDER=""
    local _is_cdn=false
    if [[ "$transport" == "xhttp" && "$security" != "reality" ]]; then
       if [[ "$name" == "VLESS XHTTP (через CDN)" ]]; then
         # Фиксированный пункт означает CDN без дополнительного y/n.
         _is_cdn=true
       elif [[ "$name" == "VLESS XHTTP TLS" ]]; then
         # Явный TLS-пункт: CDN не спрашиваем.
         security="tls"
         _is_cdn=false
       elif [[ "$name" == "VLESS XHTTP" && "$proto" == "vless" && "$security" == "none" && -t 0 ]]; then
         local _cdn_ans=""
         echo
         askyn _cdn_ans "Это соединение будет работать через CDN (nginx TLS, инбаунд без security)?" "n"
         [[ "$_cdn_ans" == true ]] && _is_cdn=true
       fi
      if [[ "$_is_cdn" == true ]]; then
        cdn_ask_profile "0" "$proto"   # спросит CDN/ORIGIN-домены, путь, decoy
        CDN_PRE_ANSWER="true"
        CDN_PRE_CDN="$CDN_DOM"; CDN_PRE_ORIGIN="$CDN_ORIGIN"; CDN_PRE_PATH="$CDN_PATH"; CDN_PRE_TPL="$CDN_TPL"; CDN_PRE_PROVIDER="$CDN_PROVIDER"
        security="none"     # TLS терминирует nginx — инбаунд создаём голым
        dom=""; sn=""       # SNI-домен/серт инбаунду не нужны
        rdtpl=""
      fi
    fi
    # ── Reality: режим + цель/домен — прямо здесь, перед портом
    if [[ "$security" == "reality" ]]; then
      local e_key="$proto-$transport" rmode=""
      if [[ -t 0 ]]; then
        echo
        echo "  $name:"
        echo "   1) Чужой реалити «найти цели» — за 443 по SNI цели, серт НЕ нужен"
        echo "   2) Свой SNI-домен — нужен серт + decoy"
        ask rmode "Выбор [1/2]" "1" '^[12]$'
      else
        rmode="1"
      fi
      REALITY_MODE["$e_key"]="$rmode"
      if [[ "$rmode" == "1" ]]; then
        REALITY_EXT=true
        local tgt=""
        reality_target_menu tgt "$name"
        REALITY_TGT["$e_key"]="$tgt"
        REALITY_EXT_TARGET="$tgt"
        printf '%s' "$tgt" > /tmp/.reality-found-target 2>/dev/null || true
        log "  $name: цель → $tgt (dest+serverNames, за 443 по SNI цели)"
      else
        local d=""
        if [[ -t 0 ]]; then
          ask d "Домен для $name (нужен серт + decoy)" "${pfx:-r}.$base" '^[a-zA-Z0-9.-]+$'
        else
          d="${pfx:-r}.$base"
        fi
        SELDOM["$e_key"]="$d"
        dom="$d"
      fi
    elif [[ -z "$dom" && -n "$pfx" && "${_is_cdn:-}" != true ]] && { [[ "$net" == "tcp" ]] || [[ "$proto" == "hysteria" ]]; }; then
      # ── TLS: SNI-домен (серт проверим сразу после порта)
      if [[ -t 0 ]]; then
        local d=""
        ask d "Домен для $name (нужен серт)" "$pfx.$base" '^[a-zA-Z0-9.-]+$'
        SELDOM["$proto-$transport"]="$d"
        dom="$d"
      else
        dom="$pfx.$base"
        SELDOM["$proto-$transport"]="$dom"
      fi
    fi
    # tg web proxy: домен — здесь же, перед его портом (не «после всех инбаундов»)
    if [[ "$proto" == "tproxy" && -t 0 ]]; then
      local tpd="${PANEL_DOMAIN:-$base}" base_dom="${PANEL_DOMAIN:-$base}" tdom_ask=""
      base_dom="${base_dom#*.}"
      [[ "$base_dom" != *.* ]] && base_dom="$tpd"
      ask tdom_ask "Домен tg web proxy (Enter — tg.$base_dom)" "tg.$base_dom" '^[a-zA-Z0-9.-]+$'
      T_PROXY_DOMAIN="$tdom_ask"
    fi
    case "$proto" in
      tproxy) port=11443 ;;
      qwdtt)  port=56000 ;;
      csqtt)  port=46000 ;;
      *)      port=$(make_port) ;;
    esac
    # порт: 443/80 нельзя (nginx), занятые другими инбаундами — нельзя
    if [[ -t 0 ]]; then
      local port_ok=false
      while [[ "$port_ok" != true ]]; do
        ask port "Порт для $name (Enter — $port)" "$port" '^[0-9]{2,5}$'
        if [[ "$port" == "443" ]]; then

          err "Порт 443 запрещён для inbound — это только внешний SNI/nginx-порт"

          continue

        fi

        if [[ "$port" == "80" ]]; then

          err "Порт 80 занят ACME/nginx — выбери другой"
          continue
        fi
        if [[ " ${used_ports[*]:-} " == *" $port "* ]]; then
          err "Порт $port уже назначен другому инбаунду в этой установке"
          continue
        fi
        if [[ -n "$XUI_DB" && -f "$XUI_DB" ]] && \
           [[ "$(sqlite3 "$XUI_DB" "SELECT COUNT(*) FROM inbounds WHERE port=$port;" 2>/dev/null || echo 0)" != "0" ]]; then
          err "Порт $port уже используется инбаундом в панели — выбери другой"
          continue
        fi
        port_ok=true
      done
    fi
    used_ports+=("$port")
    # Для собственного Reality и VLESS TCP TLS спрашиваем конкретный
    # decoy-шаблон. XHTTP TLS работает напрямую через SNI passthrough и
    # намеренно не использует decoy.
    local rdtpl=""
    local _tpl_dom="${sni_domain:-${dom:-}}"
    local _needs_decoy_choice=false
    if [[ "$security" == "reality" && -n "$dom" ]]; then
      _needs_decoy_choice=true
    elif [[ "$proto" == "vless" && "$transport" != "xhttp" && "$security" == "tls" && -n "$_tpl_dom" ]]; then
      _needs_decoy_choice=true
    fi
    if [[ "$_needs_decoy_choice" == true ]]; then
      rdtpl="$(decoy_tpl_current "$_tpl_dom")"
      if [[ -t 0 ]]; then
        decoy_template_choose_impl rdtpl "Decoy-заглушка для ${_tpl_dom:-$name} (страница на этом домене)" "$rdtpl"
      fi
    fi
    if [[ -n "$_tpl_dom" && -n "$rdtpl" ]]; then
      decoy_tpl_store_set "$_tpl_dom" "$rdtpl" >/dev/null 2>&1 || true
    fi
    # sn: TCP-класс TLS-инбаунды И hysteria (UDP, но TLS обязателен)
    if [[ -n "$dom" ]] && { [[ "$net" == "tcp" ]] || [[ "$proto" == "hysteria" ]]; }; then
      sn="$dom"
    fi
    local vkn=""
    if [[ "$proto" == "qwdtt" || "$proto" == "csqtt" ]]; then
      # VK call hashes: раньше переменная был пустой, а вопрос отсутствовал —
      # инбаунды создавались с пустыми hash. Спрашиваем явно, как в п.2.
      if [[ -t 0 ]]; then
        ask vkn "VK call hashes для $name (через запятую, БЕЗ пробелов; Enter — пропустить)" "" '^[a-zA-Z0-9,_-]*$'
      fi
    fi
    # CDN-XHTTP не получает отдельный SNI/decoy: его домены и decoy
    # запрашиваются только в CDN-профиле ниже.
    # Сертификат нужен TLS-инбаундам и собственному SNI Reality:
    # для Reality-режима 2 nginx/decoy обслуживает домен, поэтому сертификат
    # должен быть выпущен до генерации маршрута, как и для обычного TLS.
    # Тип (wildcard/персональный) учтён внутри cert_issue: при живом wildcard
    # это no-op (переиспользует его), иначе выпускается персональный сертификат.
    local _own_reality=false
    [[ "$security" == "reality" && "${REALITY_MODE[$proto-$transport]:-}" == "2" ]] && _own_reality=true
    if [[ -n "$dom" ]] && { [[ "$net" == "tcp" && "$security" == "tls" ]] || [[ "$proto" == "hysteria" ]] || [[ "$_own_reality" == true ]]; }; then
      log "  Сертификат для $dom: проверка/выпуск перед настройкой $name"
      cert_issue "$dom" || warn "  ИТОГ: серт $dom НЕ выпущен — $name (${proto}) не поднимется; докати позже: Сертификаты → обновить (причина выше)"
    fi
    local remark
    remark=$(inbound_remark_next "$proto" "$transport" "$security")
    # цель «чужого реалити» уже в REALITY_EXT_TARGET (шаг выше)
    new_id=$(create_inbound_db "$proto" "$transport" "$security" "$flow" "$port" "$remark" "$net" "$sn" "$vkn") || true
    if [[ -n "$new_id" ]]; then
      if [[ "${_is_cdn:-false}" == true ]]; then
        CDN_FORCE_IDS="${CDN_FORCE_IDS:-} $new_id"
        # Профиль CDN нужно применить сразу к созданной строке БД:
        # initial_setup запускается позже и не должен быть единственным местом,
        # где пытаемся заполнить stream_settings/hosts.
        xhttp_cdn_setup "$new_id" "$proto" "$port" || warn "  CDN-профиль для #$new_id не применён — повтори настройку инбаунда"
      fi
      log "  → #$new_id $remark :$port${sn:+ (SNI $sn)}"
      [[ -n "$dom" ]] && A_DOM["$new_id"]="$dom"
      # своя заглушка на этот инбаунд (для initial_setup)
      [[ -n "$rdtpl" ]] && REALITY_DECOY_TPL_BYID["$new_id"]="$rdtpl"
    else
      warn "$name не создан"
    fi
  done
  systemctl restart x-ui 2>/dev/null || true
  sleep 5

  # --- 6) initial_setup с готовыми ответами (порядок вопросов стабилен)
  local ansf="/root/ans-auto-$(date +%H%M%S).txt"
  {
    le_email_load || true
    if [[ -z "$EMAIL" ]]; then
      err "Email Let's Encrypt не задан — автоподъём остановлен. Укажи email в анкете/переменной EMAIL."
      return 1
    fi
    echo "$EMAIL"                              # EMAIL
    # Остальные ответы НЕ позиционные и сюда не пишем: initial_setup в не-TTY
    # берёт их из глобальных мастера (A_DOM/REALITY_DECOY_TPL_BYID) и дефолтов.
    # Раньше здесь писались строки «скрыть/домен/шаблон» по инбаундам — бюджет
    # строк разъезжался с фактическими вопросами и рвал поток на EOF.
    # Завершающий Enter не даёт EOF превратить последний вопрос в цикл.
    echo ""
  } > "$ansf"
  log "Первичная настройка (автоответы: $ansf)…"
  initial_setup < "$ansf" > >(tee /tmp/stack-initial-setup.log /tmp/auto-setup.log) 2>&1 || warn "initial_setup вернул ошибку — смотри /tmp/stack-initial-setup.log"
  grep -E "\[\+\]|\[!\]|\[x\]" /tmp/stack-initial-setup.log 2>/dev/null | tail -12
  CERT_DEFER=0   # страховка: отложенный выпуск не должен «протечь» в меню

  # --- 2с) Логин/пароль AdGuard, заданные при установке: применяем ВСЕГДА
  #         (даже если у AdGuard уже были пользователи — выбор пользователя важнее)
  if [[ "$ADG_PRESENT" == true && -n "${U_ADG_PASS:-}" ]]; then
    U_ADG_USER="${U_ADG_USER:-admin}"
    if adg_set_admin "$U_ADG_USER" "$U_ADG_PASS"; then
      log "Логин/пароль AdGuard установлены ($U_ADG_USER) — заданы при установке"
      printf 'AdGuard Home — %s\n  Логин:  %s\n  Пароль: %s\n' "$(date "+%Y-%m-%d %H:%M:%S")" "$U_ADG_USER" "$U_ADG_PASS" > /root/adguard-credentials.txt
      chmod 600 /root/adguard-credentials.txt
    else
      warn "Не удалось установить креды AdGuard — причина выше"
    fi
  fi

  # --- 3) UFW: SSH + 443 + слушающие порты туннелей; панельные порты в DENY
  firewall_apply

  # --- 3c) Автопочинка правок панели (каждые 2 мин; трогает x-ui только при находке)
  # --- 4) ИТОГ
  local pp="" panel_pass adg_pass adg_user
  pp=$(xui_get webBasePath 2>/dev/null || true)
  pp="/${pp#/}"
  panel_pass=$(grep -i "пароль" /root/panel-credentials.txt 2>/dev/null | awk '{print $NF}' | head -1)
  local panel_user=""
  panel_user=$(grep -i "логин" /root/panel-credentials.txt 2>/dev/null | awk '{print $NF}' | head -1)
  adg_pass=$(grep -i "пароль" /root/adguard-credentials.txt 2>/dev/null | awk '{print $NF}' | head -1)
  adg_user=$(grep -i "логин"  /root/adguard-credentials.txt 2>/dev/null | awk '{print $NF}' | head -1)
  line
  echo -e "${G}   ИТОГ УСТАНОВКИ${N}"
  line
  echo "  ПАНЕЛЬ:  https://$base$pp"
  echo "           логин: ${panel_user:-${U_PANEL_USER:-admin}}   пароль: ${panel_pass:-см. /root/panel-credentials.txt}"
  if [[ "$ADG_PRESENT" == true ]]; then
    echo "  ADGUARD: https://$base/   (DoH: https://$base/dns-query)"
    echo "           логин: ${adg_user:-admin}   пароль: ${adg_pass:-см. /root/adguard-credentials.txt}"
  fi
  echo "  ИНБАУНДЫ:"
  sqlite3 "$XUI_DB" "SELECT id, protocol, port, remark FROM inbounds WHERE enable=1 ORDER BY id;" 2>/dev/null \
    | awk -F"|" '{printf "    #%s  %-12s :%-6s %s\n", $1, $2, $3, $4}'
  echo "  UFW:     активен (SSH+443+туннели; :80 закрыт; панельные порты DENY)"
  line
  echo "  Установка завершена. Нажмите Enter для возврата в главное меню."
  echo "  Логины и пароли продублированы:"
  echo "    панель  → /root/panel-credentials.txt"
  [[ "$ADG_PRESENT" == true ]] && echo "    adguard → /root/adguard-credentials.txt"
  line
  stack_mark_configured || warn "Не удалось сохранить маркер настройки; автоматические исправления останутся отключены."
  pause
  return 0
}

# =====================================================================
# ТОЧКА ВХОДА (только при прямом запуске; при source функции доступны для теста)
# =====================================================================
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  # 🤖 встроенный TG-бот: bash stack-manager.sh --bot (юнит tg-stack-bot.service).
  # Функции бота определены в 196-bot.sh; run_bot сам делает все проверки.
  if [[ "${1:-}" == "--bot" ]]; then
    run_bot
    exit $?
  fi
  # 📦 Плановый снимок стека (stack-backup.timer): bash stack-manager.sh --auto-backup
  # Без меню и вопросов: detect_env → auto_backup_stack (auto-* в /root/stack-backups).
  if [[ "${1:-}" == "--auto-backup" ]]; then
    detect_env
    # снимок только читает БД/конфиги и пишет в /root/stack-backups — безопасен
    # и на legacy-установках без маркера .stack-configured
    [[ -n "${XUI_DB:-}" && -f "$XUI_DB" ]] || exit 0
    auto_backup_stack
    exit 0
  fi
  # 🩺 разовая read-only проверка здоровья без меню: bash stack-manager.sh --status
  # (тот же набор, что в самодиагностике; exit-код 1 — есть проблемы, удобно для cron)
  if [[ "${1:-}" == "--status" ]]; then
    detect_env
    stack_doctor
    exit $?
  fi
  # страховка: если «аренда» снятия защиты БД осталась висеть — снять на выходе
  if [[ "${1:-}" == "--check" || "${1:-}" == "--self-test" ]]; then
    detect_env
    stack_full_audit
    exit $?
  fi
  # СТРОГИЙ БЕЗОПАСНЫЙ СТАРТ:
  # пока пользователь явно не завершил первичную настройку, запуск скрипта
  # ничего не пишет и не перезапускает. Даже бэкап, hook, nginx, x-ui и heal
  # здесь запрещены — существующий стек принадлежит пользователю.
  # check_os/ensure_deps могут менять пакеты и конфигурацию, поэтому до
  # явной настройки выполняем только определение окружения.
  detect_env
  if stack_is_configured; then
    ensure_deps || { err "Невозможно продолжить без обязательных зависимостей"; exit 1; }
    backfill_country_remarks
    if nginx_stream_module_enable && ensure_stream_include; then
      ss -tlnH 'sport = :443' 2>/dev/null | grep -q . || nginx_reload >/dev/null 2>&1 || true
    fi
    [[ -f /var/run/reboot-required ]] && warn "Система ждёт ПЕРЕЗАГРУЗКУ (обновлено ядро) — откройте раздел 6 → диагностика."
    mkdir -p "$BACKUP_DIR" 2>/dev/null || true
    touch "$BACKUP_DIR/.stack-ever-ran" 2>/dev/null || true
    auto_backup_stack
  else
    warn "Безопасный первый запуск: существующий сервер не изменяется."
    warn "Откройте меню и явно запустите первичную настройку, когда будете готовы."
  fi
  [[ -f "$WILDCARD_STATE" ]] && WILDCARD_DOMAIN=$(head -n 1 "$WILDCARD_STATE" 2>/dev/null | tr -d '[:space:]' || true)
  # wildcard виден в меню сертификатов и диагностике — на старте не шумим

  # ПОРЯДОК ВАЖЕН: сначала ПАНЕЛЬ + её сертификат, потом AdGuard
  # (AdGuard берёт сертификат панели/wildcard для своего https).
  auto_full=false   # НЕ local: точка входа — вне функции
  if [[ -z "$XUI_DB" || ! -f "$XUI_DB" ]]; then
    warn "x-ui.db не найден — панель (LucX UI / 3x-ui) не установлена."
    echo "  Установка доступна через п.7 — Панель и AdGuard → Управление LucX/3x-ui."
    echo "  Если уже стоит оригинальный 3x-ui — убедись, что x-ui.db в /etc/x-ui/."
    install_now=""
    askyn install_now "Установить панель LucX UI сейчас?" "n"
    if [[ "$install_now" == true ]]; then
      # ЕДИНЫЙ ПУТЬ: креды/порты панели собираем ДО установки — тем же
      # ask_panel_creds, что и при переустановке (п.17). Иначе панель ставится
      # с паролем-в-один-вопрос, а ask_panel_creds после установки уходит в
      # ветку «уже установлена» и логин/порты не спрашиваются никогда.
      ask_panel_creds || warn "Креды панели не собраны — ставлю со значениями по умолчанию"
      install_lucx_panel || warn "Установка не удалась — можно повторить через п.7."
      [[ -n "$XUI_DB" && -f "$XUI_DB" ]] && auto_full=true
    else
      warn "Панель не установлена — меню откроется, установка доступна через п.7."
    fi
  fi

  # чистая установка → авто: инбаунды + настройка + UFW + итоговая сводка
  if [[ "$auto_full" == true ]]; then
    auto_full_setup || warn "Автоподъём прошёл не полностью — доделай в меню (п.1 и п.10)."
  fi

  main_menu
fi











