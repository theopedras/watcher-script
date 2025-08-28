#!/usr/bin/env bash
set -euo pipefail

# ===== Config =====
RULES_FILE="${RULES_FILE:-/app/vol/snort.rules}"
LOCAL_RULES="${LOCAL_RULES:-/usr/src/snorty/etc/rules/local.rules}"
LOG_FILE="${WATCHER_LOG:-/var/log/watcher.log}"
HASH_FILE="/tmp/last_rules_hash"
SNORT_NAME="${SNORT_NAME:-Snort1}"

# chamado exatamente como a imagem espera (caminho relativo)
START_CNIDS="etc/scripts/start-cnids.sh"

# ===== Prep =====
mkdir -p "$(dirname "$RULES_FILE")" "$(dirname "$LOCAL_RULES")" "$(dirname "$LOG_FILE")"
touch "$RULES_FILE" || true
touch "$LOCAL_RULES" "$LOG_FILE" "$HASH_FILE"

log(){ echo "[$(date '+%F %T')] [watcher] $*" | tee -a "$LOG_FILE" ; }

need_bins=(sha256sum awk pkill bash cmp install flock)
for b in "${need_bins[@]}"; do
  command -v "$b" >/dev/null 2>&1 || { log "ERRO: binário '$b' não encontrado"; exit 1; }
done

# ===== Merge por SID =====
merge_into_local(){
  # PRIORIDADE: o que já está no local.rules (manual) > o que veio do volume
  local tmp_combined tmp_out
  tmp_combined="$(mktemp)"
  tmp_out="$(mktemp)"

  [[ -s "$LOCAL_RULES" ]] && cat "$LOCAL_RULES" >  "$tmp_combined" || :
  [[ -s "$RULES_FILE"  ]] && cat "$RULES_FILE"  >> "$tmp_combined" || :

  awk '
  function tl(s,   i,c,o){o="";for(i=1;i<=length(s);i++){c=substr(s,i,1);o=o ((c>="A"&&c<="Z")?tolower(c):c)};return o}
  {
    line=$0; ll=tl(line)
    sid=""
    if (ll ~ /sid[[:space:]]*:[[:space:]]*[0-9]+/) {
      sidstr=ll
      gsub(/.*sid[[:space:]]*:[[:space:]]*/,"",sidstr)
      gsub(/[^0-9].*$/,"",sidstr)
      sid=sidstr
    }
    if (sid==""){ nosid[++j]=line; next }
    # primeira ocorrência vence => preserva o que já existia no local.rules
    if (!(sid in seen)) { seen[sid]=1; order[++i]=sid; lines[sid]=line }
  }
  END{
    for(k=1;k<=i;k++) print lines[order[k]]
    for(k=1;k<=j;k++) print nosid[k]
  }' "$tmp_combined" > "$tmp_out"

  if [[ -f "$LOCAL_RULES" ]] && cmp -s "$tmp_out" "$LOCAL_RULES"; then
    local lines; lines=$(grep -cve '^\s*$' "$LOCAL_RULES" || true)
    log "local.rules sem mudanças ($lines linhas)."
  else
    install -m 0644 -T "$tmp_out" "$LOCAL_RULES"
    sync
    local lines; lines=$(grep -cve '^\s*$' "$LOCAL_RULES" || true)
    log "local.rules atualizado (linhas: $lines)."
  fi
  rm -f "$tmp_combined" "$tmp_out"
}

# ===== Restart controlado =====
restart_snort(){
  exec 8>"/var/lock/snort-restart.lock"
  if ! flock -n 8; then
    log "reinício já em progresso; ignorando."
    return
  fi

  # limpa processos antigos (defensivo)
  pkill -f 'bin/snort'   || true
  pkill -f 'sender.sh'   || true
  pkill -f 'receiver.sh' || true
  pkill -f 'tail -F -n \+1 .*newRules.rules' || true
  sleep 0.5

  log "reiniciando via $START_CNIDS (SNORT_NAME=$SNORT_NAME, colaboração desativada)…"
  #                v--------------------- flag pedida
  bash "$START_CNIDS" "$SNORT_NAME" disable_collaboration udp icmp tcp >> "$LOG_FILE" 2>&1 &
}

# ===== Loop principal =====
LAST_HASH="$(sha256sum "$RULES_FILE" 2>/dev/null | awk '{print $1}')"
log "iniciado. monitorando=$RULES_FILE hash_inicial=${LAST_HASH:-<vazio>}"

trap 'log "encerrando..."; exit 0' SIGTERM SIGINT

while true; do
  sleep 2
  NEW_HASH="$(sha256sum "$RULES_FILE" 2>/dev/null | awk '{print $1}')"
  if [[ -n "${NEW_HASH:-}" && "$NEW_HASH" != "${LAST_HASH:-}" ]]; then
    # debounce: confirma que o arquivo estabilizou
    sleep 1
    CONFIRM="$(sha256sum "$RULES_FILE" 2>/dev/null | awk '{print $1}')"
    if [[ "$CONFIRM" != "$NEW_HASH" ]]; then
      log "arquivo ainda sendo escrito (hash mudou novamente); aguardando..."
      LAST_HASH="$CONFIRM"
      continue
    fi
    log "mudança detectada: last=$LAST_HASH new=$NEW_HASH"
    merge_into_local
    restart_snort
    LAST_HASH="$NEW_HASH"
  fi
done
