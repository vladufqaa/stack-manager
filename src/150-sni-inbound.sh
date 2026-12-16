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
