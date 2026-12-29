#!/usr/bin/env bash
# docker-ip-ssl-proxy 受控自动更新器
# UPDATE_SCOPE=full: 更新完整程序并重建 issuer/nginx/human-gate
# UPDATE_SCOPE=cert-only: 仅更新 issuer 与更新器，不安装/启动 human-gate，不修改 nginx 配置
set -Eeuo pipefail

ROOT="${PROJECT_DIR:-/opt/lnmpr}"
BRANCH="${UPDATE_BRANCH:-main}"
SCOPE="${UPDATE_SCOPE:-full}"
LOCK=/run/lock/docker-ip-ssl-proxy-update.lock
BACKUP_ROOT="$ROOT/.updates"
STATE_FILE="$BACKUP_ROOT/applied-$SCOPE"
# 程序快照只保留最近 N 份，避免长期运行把磁盘写满
KEEP="${KEEP_BACKUPS:-5}"
case "$KEEP" in ''|*[!0-9]*|0) KEEP=5;; esac
LOG_PREFIX="[updater:$SCOPE]"

log(){ echo "$(date '+%F %T') $LOG_PREFIX $*"; }
exec 9>"$LOCK"
flock -n 9 || { log "已有更新任务在运行，跳过"; exit 0; }

case "$SCOPE" in full|cert-only) ;; *) log "非法 UPDATE_SCOPE=$SCOPE"; exit 2;; esac

# 部分精简系统没有 rsync；此时退回 tar 实现，避免更新静默失败。
# 用法与本脚本所需的 rsync 子集一致：sync_dir <src>/ <dst>/ [--delete] [--exclude PATH]...
sync_dir(){
  local src=$1 dst=$2; shift 2
  local delete=0; local excludes=(); local tar_excludes=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --delete) delete=1; shift;;
      --exclude) excludes+=("${2%/}"); tar_excludes+=(--exclude="${2%/}"); shift 2;;
      *) shift;;
    esac
  done
  if command -v rsync >/dev/null 2>&1; then
    local args=(-a); [ "$delete" -eq 1 ] && args+=(--delete)
    for e in "${excludes[@]}"; do args+=(--exclude "$e"); done
    rsync "${args[@]}" "$src" "$dst"
    return
  fi
  mkdir -p "$dst"
  if [ "$delete" -eq 1 ]; then
    ( cd "$dst" && for entry in * .[!.]*; do
        [ -e "$entry" ] || continue
        local skip=0
        for e in "${excludes[@]}"; do [ "$entry" = "${e%%/*}" ] && skip=1; done
        [ "$skip" -eq 1 ] || rm -rf -- "$entry"
      done )
  fi
  ( cd "${src%/}" && tar cf - "${tar_excludes[@]}" . ) | ( cd "$dst" && tar xf - )
}
# 回滚源在目标目录内。两个方向共用排除项，避免同步时删除仓库和快照。
sync_full(){
  sync_dir "$1/" "$ROOT/" --delete \
    --exclude '.git' --exclude '.updates/' --exclude '.env' \
    --exclude 'nginx/http.d/' --exclude 'nginx/stream.d/' \
    --exclude 'nginx/cert/' --exclude 'nginx/log/' \
    --exclude 'issuer/state/' --exclude 'human-gate/data/'
}

check_tls(){
  if [[ $SCOPE == full && -n ${TLS_CHECK_PORT:-} ]]; then
    PROJECT_DIR="$ROOT" TLS_CHECK_PORT="$TLS_CHECK_PORT" bash "$ROOT/deploy/check-tls.sh"
  fi
}

# 只保留最近 KEEP 份程序快照；回滚只用本轮新建的快照，删旧快照不影响回滚
prune_backups(){
  local dirs=() d i
  for d in "$BACKUP_ROOT"/[0-9]*-"$SCOPE"; do [ -d "$d" ] && dirs+=("$d"); done
  # 目录名以时间戳开头，glob 结果已按时间升序
  for ((i = 0; i < ${#dirs[@]} - KEEP; i++)); do rm -rf -- "${dirs[i]}"; done
}
cd "$ROOT" || { log "项目目录不存在: $ROOT"; exit 1; }
[ -d .git ] || { log "不是 git 仓库: $ROOT"; exit 1; }
mkdir -p "$BACKUP_ROOT"
# 每轮都清理一次，历史上已堆积的快照即使没有新版本也会被回收
prune_backups

# 兼容没有 timeout 的旧节点。
fetch_cmd=(git fetch -q origin "$BRANCH")
if command -v timeout >/dev/null 2>&1; then
  fetch_cmd=(timeout 60 "${fetch_cmd[@]}")
fi
fetch_ok=0
for attempt in 1 2 3; do
  # 只限制拉取时长，避免在部署或回滚过程中强行中断。
  if "${fetch_cmd[@]}"; then fetch_ok=1; break; fi
  log "git fetch 第${attempt}次失败，稍后重试"
  sleep $((attempt * 5))
done
if [ "$fetch_ok" -ne 1 ]; then
  log "GitHub暂时不可达，跳过本轮并保留当前版本"
  check_tls
  exit 0
fi
TARGET=$(git rev-parse "origin/$BRANCH")
CURRENT=$(cat "$STATE_FILE" 2>/dev/null || git rev-parse HEAD)
# 状态文件可能记录了已完成，但实际文件未落地（历史缺陷或人工干预）。
# 因此除了比对提交号，还要校验受管目录内容确实与目标一致，否则强制重新同步。
# issuer/state、human-gate/data 是运行时数据，同步时原地保留，校验也必须排除，
# 否则其中的 .gitkeep 等文件一旦变化就永远同步不回来，导致每轮都强制重新部署。
content_matches(){
  local keep=(':(exclude)issuer/state' ':(exclude)human-gate/data')
  if [ "$SCOPE" = cert-only ]; then
    git diff --quiet "$TARGET" -- issuer deploy "${keep[@]}" 2>/dev/null
  else
    git diff --quiet "$TARGET" -- issuer deploy human-gate docker-compose.yaml nginx/nginx.conf "${keep[@]}" 2>/dev/null
  fi
}
if [ "$CURRENT" = "$TARGET" ]; then
  if content_matches; then
    log "已是最新版 ${TARGET:0:7}"
    check_tls
    exit 0
  fi
  log "状态记录为 ${TARGET:0:7} 但文件不一致，强制重新同步"
fi

STAMP=$(date +%Y%m%d%H%M%S)
STAGE=$(mktemp -d /tmp/lnmpr-update.XXXXXX)
BACKUP="$BACKUP_ROOT/$STAMP-$SCOPE"
cleanup(){ git worktree remove -f "$STAGE" >/dev/null 2>&1 || rm -rf "$STAGE"; }
trap cleanup EXIT

log "发现新版本 ${CURRENT:0:7} -> ${TARGET:0:7}"
git worktree add -q --detach "$STAGE" "$TARGET" || { log "创建临时worktree失败"; exit 1; }
(umask 077 && mkdir "$BACKUP")
prune_backups

if [ "$SCOPE" = full ]; then
  cp -a .env "$STAGE/.env" 2>/dev/null || true
  (cd "$STAGE" && docker compose config >/dev/null) || { log "新版 compose 校验失败"; exit 1; }
  # 备份程序快照和本机环境；持久化目录始终原地保留。
  git archive HEAD | tar -x -C "$BACKUP"
  cp -a .env "$BACKUP/.env" 2>/dev/null || true
  sync_full "$STAGE"
else
  # API 后端节点：只更新证书签发器和自动更新器，绝不碰 compose/nginx/human-gate。
  mkdir -p "$BACKUP/issuer"
  sync_dir "$ROOT/issuer/" "$BACKUP/issuer/" --exclude state
  [ -d deploy ] && cp -a deploy "$BACKUP/deploy" || true
  mkdir -p "$ROOT/issuer" "$ROOT/deploy"
  sync_dir "$STAGE/issuer/" "$ROOT/issuer/" --delete --exclude 'state'
  sync_dir "$STAGE/deploy/" "$ROOT/deploy/"
fi

rollback(){
  log "健康检查失败，回滚到 ${CURRENT:0:7}"
  if [ "$SCOPE" = full ]; then
    sync_full "$BACKUP"
    [ -f "$BACKUP/.env" ] && cp -a "$BACKUP/.env" "$ROOT/.env"
    docker compose up -d --build >/dev/null 2>&1 || true
    docker compose up -d --force-recreate human-gate >/dev/null 2>&1 || true
  else
    sync_dir "$BACKUP/issuer/" "$ROOT/issuer/" --delete --exclude state
    docker compose up -d --build issuer >/dev/null 2>&1 || true
  fi
}

if [ "$SCOPE" = full ]; then
  docker compose up -d --build || { rollback; exit 1; }
  docker compose up -d --force-recreate issuer human-gate || { rollback; exit 1; }
  sleep 8
  RUNNING=$(docker compose ps --status running --services)
  if ! grep -qx nginx <<<"$RUNNING" || ! grep -qx issuer <<<"$RUNNING" || ! grep -qx human-gate <<<"$RUNNING" || \
     ! docker exec nginx nginx -t >/dev/null 2>&1 || \
     ! docker exec nginx wget -qO- --timeout=5 http://127.0.0.1:9200/__gate/healthz | grep -q '^ok$'; then
    rollback; exit 1
  fi
else
  # 强制重建 issuer：常驻容器不重启时，新增的证书链修复逻辑不会执行。
  docker compose up -d --build --force-recreate issuer || { rollback; exit 1; }
  sleep 5
  docker compose ps --status running --services | grep -qx issuer || { rollback; exit 1; }
  # cert-only 节点明确禁止出现 human-gate 容器。
  if docker ps --format '{{.Names}}' | grep -qx human-gate; then
    log "检测到禁止的 human-gate 容器"; rollback; exit 1
  fi
fi

printf '%s\n' "$TARGET" > "$STATE_FILE"
# 同步工作树引用，使 HEAD 与已部署内容一致，后续内容校验才准确。
git reset -q --mixed "$TARGET" 2>/dev/null || true
# 更新全局执行副本，使下一轮定时任务使用新版更新器。
if [ -f "$ROOT/deploy/auto-update.sh" ]; then
  install -m 0755 "$ROOT/deploy/auto-update.sh" /usr/local/sbin/docker-ip-ssl-proxy-update
fi
log "更新成功 ${TARGET:0:7}；本机配置/证书/密钥均保留"
check_tls
