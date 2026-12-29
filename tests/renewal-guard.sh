#!/usr/bin/env bash
# 离线测试。仅使用临时 Git 仓库，不需要 Docker、生产配置或真实证书。
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
tmp=$PWD
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export PROJECT_DIR="$tmp/site" UPDATE_BRANCH=main UPDATE_SCOPE=full
export TLS_CHECK_PORT=10086
export KEEP_BACKUPS=5
git init -q -b main source
git -C source config user.name Test
git -C source config user.email test@example.invalid
mkdir -p source/{issuer/state,deploy,human-gate/data,nginx/cert}
touch source/human-gate/data/.gitkeep source/issuer/state/.gitkeep
echo old >source/issuer/version
echo 'echo check >> "$PROJECT_DIR/../checked"' >source/deploy/check-tls.sh
git -C source add .
git -C source commit -qm old
git clone -q source site
cd site
mkdir -p .updates nginx/cert nginx/http.d
echo keep > .env
echo keep > nginx/cert/marker
echo keep > nginx/http.d/marker
echo keep > human-gate/data/marker
echo keep > issuer/state/marker
echo keep > .updates/marker
rm human-gate/data/.gitkeep

# 替换锁路径并模拟容器调用。禁止测试写入全局执行目录。
sed -e 's|^LOCK=.*|LOCK="$ROOT/../test.lock"|' \
    -e 's|/usr/local/sbin/docker-ip-ssl-proxy-update|"$ROOT/../installed"|' \
    "$src/deploy/auto-update.sh" > "$tmp/update"
flock(){ :; }
docker(){
  if [[ $* == 'compose up -d --build' ]]; then
    cat issuer/version >> "$PROJECT_DIR/../builds"
    return 1
  fi
  return 0
}
sleep(){ :; }
export -f docker flock sleep
bash "$tmp/update"
[[ $(cat "$tmp/checked") == check && ! -e "$tmp/builds" ]]
UPDATE_SCOPE=cert-only bash "$tmp/update"
TLS_CHECK_PORT= bash "$tmp/update"
[[ $(cat "$tmp/checked") == check ]]
(
  timeout(){ echo attempt >> "$PROJECT_DIR/../retries"; return 124; }
  export -f timeout
  bash "$tmp/update"
)
[[ $(wc -l < "$tmp/retries") -eq 3 && $(wc -l < "$tmp/checked") -eq 2 ]]
echo new > "$tmp/source/issuer/version"
git -C "$tmp/source" commit -qam new
if bash "$tmp/update"; then echo "应触发失败回滚" >&2; exit 1; fi
[[ $(cat "$tmp/builds") == $'new\nold' ]]
[[ $(git rev-parse --is-inside-work-tree) == true ]]
[[ $(cat .updates/*-full/issuer/version) == old ]]
for marker in .env nginx/{cert,http.d}/marker human-gate/data/marker issuer/state/marker .updates/marker; do
  [[ $(cat "$marker") == keep ]]
done
echo "PASS update, runtime exclusions, cert-only isolation and rollback"

# 即使在健康检查期间签发器保存了新订单，回滚也不能还原旧状态。
(
  docker(){
    if [[ $* == 'compose up -d --build --force-recreate issuer' ]]; then
      echo pending > "$PROJECT_DIR/issuer/state/marker"
      return 1
    fi
    return 0
  }
  export -f docker
  if UPDATE_SCOPE=cert-only bash "$tmp/update"; then echo "应触发证书模式回滚" >&2; exit 1; fi
  [[ $(cat issuer/version) == old && $(cat issuer/state/marker) == pending ]]
  [[ ! -e $(echo .updates/*-cert-only/issuer/state/marker) ]]
  echo "PASS cert-only rollback preserves new pending order"
)

# 模拟证书与服务状态，断言只有证书和配置都有效时才能重载。
echo 192.0.2.1 >nginx/cert/.ip
timeout(){
  [[ $scenario != unreachable ]] || return 1
  if [[ $scenario == match || -f loaded ]]; then echo new; else echo old; fi
}
openssl(){
  if [[ $1 == verify ]]; then echo verify >> actions; [[ $scenario != invalid ]]; return; fi
  if [[ $* == *-checkend* ]]; then [[ $scenario != expired ]]; return; fi
  if [[ $* == *"-in "* ]]; then echo new; else cat; fi
}
docker(){
  echo "$*" >> actions
  if [[ $* == *"nginx -t" ]]; then [[ $scenario != badconf ]]; return; fi
  if [[ $scenario != stale ]]; then touch loaded; fi
}
export -f docker timeout openssl
verify(){
  export scenario=$1
  : >actions
  rm -f loaded
  if bash "$src/deploy/check-tls.sh"; then result=ok; else result=fail; fi
  [[ $result == "$2" && $(cat actions) == "$3" ]]
  echo "PASS $scenario"
}
reload=$'verify\nexec nginx nginx -t\nexec nginx nginx -s reload'
verify match ok ''
verify expired fail ''
verify unreachable fail ''
verify invalid fail verify
verify badconf fail $'verify\nexec nginx nginx -t'
verify stale fail "$reload"
verify renewed ok "$reload"
TLS_CHECK_PORT=65536 verify badport fail ''
