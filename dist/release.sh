#!/usr/bin/env bash
# 发版(0.3 线): dist/release.sh <owner/仓库> [--node 管理员节点目录] [--seed 种子文件 | --no-seed] [--only "名字 …"] [--built 已验收产物目录] [--dry]
#   第一次建网: 先 --no-seed 发版(中继要先下载程序生成钥匙), 签好名单出种子后 gh release upload v<版本> custhub3.seed 补上
#   1 编全部发布目标(build.sh release, 版本号取 VERSION)
#   2 用 ssh-agent 里的主钥匙(先 custhub key unlock)签发布清单 custhub3.release、出种子 custhub3.seed(当前名单; 第一次建网用 --seed 给现成的)
#   3 引导脚本 custhub3-join.sh / .ps1 填上仓库名
#   4 gh release create v<版本>(--dry 只做 1~3, 产物在 dist/out)
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=${1:?用法: dist/release.sh <owner/仓库> [--node 节点目录] [--only "名字 …"] [--dry]}; shift
NODE=; ONLY=; DRY=0; SEED=; BUILT=; MA=()
while [ $# -gt 0 ]; do case $1 in
  --node) NODE=$2; shift 2 ;; --only) ONLY=$2; shift 2 ;; --dry) DRY=1; shift ;; --seed) SEED=$2; shift 2 ;; --no-seed) SEED=-; shift ;;
  --built) BUILT=$(cd "$2" && pwd); shift 2 ;;
  *) echo "不认识的参数 $1" >&2; exit 2 ;; esac; done
[[ $REPO =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "仓库名不对: $REPO" >&2; exit 2; }
V=$(tr -d ' \n' <VERSION)
O=dist/out
[ "$BUILT" != "$PWD/$O" ] || { echo "已验收产物请放在 dist/out 以外" >&2; exit 2; }
rm -rf "$O"; mkdir -p "$O"
if [ -n "$BUILT" ]; then
  echo "== 收齐已验收的 $V"
  for platform in win7-x64 win7-x86 win-x64 win-x86 mac-arm64 mac-x64 linux-amd64 linux-arm64 linux-armv5 linux-mips linux-mipsel; do
    asset=custhub3-$V-$platform
    case $platform in win*) asset=$asset.exe ;; esac
    [ -s "$BUILT/$asset" ] || { echo "缺少 $asset" >&2; exit 1; }
    cp "$BUILT/$asset" "$O/"
  done
else
  echo "== 编 $V"
  OUTDIR=$O ./build.sh release
fi
AXIS_ROOT= AXIS_TARGET= ./build.sh >/dev/null             # 签名工具只需要原有 Noise 构建
K=(./mesh key); [ -n "$NODE" ] && K+=(--dir "$NODE")
ssh-add -L 2>/dev/null | grep -q " custhub-master$" || { echo "主钥匙没解锁: 先 ./mesh key unlock(或 custhub key unlock)" >&2; exit 1; }
[ -n "$SEED" ] && [ "$SEED" != - ] && { head -1 "$SEED" | grep -q "^custhub-seed v1$" || { echo "$SEED 不是种子" >&2; exit 1; }; M=$(sed -n "s/^master //p" "$SEED" | cut -d" " -f1,2); MA=(--master "$M"); }
# 没有种子也没有节点(第一次建网): 主公钥就取 agent 里解锁进去的那把
[ ${#MA[@]} -eq 0 ] && [ -z "$NODE" ] && MA=(--master "$(ssh-add -L | grep " custhub-master$" | head -1 | cut -d" " -f1,2)")
# 接入脚本、源码也进清单: 每台机器都缓存最新版的全部发布物, 能用 http://IP:端口 发给还没装的机器
for f in custhub3-join.sh custhub3-join.ps1; do sed "s#__REPO__#$REPO#g" "dist/$f" >"$O/$f"; done
# Windows 脚本只留 ASCII: Win7 的 PowerShell 2.0 下载脚本按 GBK 解(不认响应头的 charset), 中文注释会吞掉换行、丢掉下一行代码
#   去掉整行注释和带中文的行尾注释(提示文字本来就是 base64), 再查一遍
perl -ne 'next if /^\s*#/; s/[ \t]+#[^\x27"\n]*// if /[^\x00-\x7f]/; print' "$O/custhub3-join.ps1" >"$O/j.tmp" && mv "$O/j.tmp" "$O/custhub3-join.ps1"
LC_ALL=C grep -n '[^ -~	]' "$O/custhub3-join.ps1" && { echo "custhub3-join.ps1 里还有非 ASCII 字符(上面几行), 不发" >&2; exit 1; }
for f in custhub3-join.sh custhub3-join.ps1; do cp "$O/$f" "$O/custhub3-$V-${f#custhub3-}"; done
if [ -n "${AXIS_ROOT:-}" ]; then
  git -C "$AXIS_ROOT" diff --quiet HEAD -- core third_party/{fiat,mlkem-native,bearssl} LICENSE docs/spec/axis-v1-vectors.txt || {
    echo "AXIS 工作树有未提交的发布源码" >&2; exit 1;
  }
  stage=$(mktemp -d)
  trap 'rm -rf -- "$stage"' EXIT
  root="$stage/custhub-$V"
  mkdir -p "$root/axis"
  git -C "$(git rev-parse --show-toplevel)" archive HEAD:src/mesh | tar -xf - -C "$root"
  git -C "$AXIS_ROOT" archive HEAD LICENSE core third_party/{fiat,mlkem-native,bearssl} docs/spec/axis-v1-vectors.txt | \
    tar -xf - -C "$root/axis"
  { printf 'CustHub '; git rev-parse HEAD; printf 'AXIS '; git -C "$AXIS_ROOT" rev-parse HEAD; } > "$root/source-revisions.txt"
  tar -czf "$O/custhub3-$V-src.tar.gz" -C "$stage" "custhub-$V"
else
  ( cd .. && git ls-files -z mesh | tar --null -T - -czf "mesh/$O/custhub3-$V-src.tar.gz" -s "#^mesh#custhub-$V#" )
fi
echo "== 签发布清单、出种子"
"${K[@]}" release "$V" "$O"/custhub3-"$V"-* ${ONLY:+--only "$ONLY"} --out "$O/custhub3.release" ${MA[@]+"${MA[@]}"}
if [ "$SEED" = - ]; then echo "(--no-seed: 这次不带种子)"; elif [ -n "$SEED" ]; then cp "$SEED" "$O/custhub3.seed"; else "${K[@]}" seed --github "$REPO" --out "$O/custhub3.seed"; fi
ls -l "$O"
[ $DRY = 1 ] && { echo "(--dry: 没发布)"; exit 0; }
gh release view "v$V" --repo "$REPO" >/dev/null 2>&1 && { echo "Release v$V 已存在: 先改 VERSION" >&2; exit 1; }
gh release create "v$V" --repo "$REPO" --title "custhub v$V" --latest --notes "custhub v$V" "$O"/*
echo "已发布 v$V($REPO)。接入命令(Win7 起的 Windows / Mac / Linux 通用)由界面 n 或 custhub line 生成: 地址是网里一台可达机器的 http://IP:端口"
