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
