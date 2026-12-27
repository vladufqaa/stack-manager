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
