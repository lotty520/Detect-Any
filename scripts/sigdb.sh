#!/usr/bin/env bash
# 特征库热更新工具（tools/sigdb 的包装器）——签名信封 / 生成索引 / 发布到 GitHub Release 资产。
# Keep private signing keys outside the repository.
#
# 用法：
#   scripts/sigdb.sh gen-key --out <pem>              生成 ed25519 密钥对；打印 DA_SIGNATURE_PUBKEY_B64 用的公钥
#   scripts/sigdb.sh pubkey --key <pem>               从私钥文件取回公钥
#   scripts/sigdb.sh export [--out <json>]            导出内置库（编全量信封的起点）
#   scripts/sigdb.sh sign --payload <json> --key <pem> [--full] [--db-dir db]
#                                                     签名增量（基线 = db-dir 链末版本，无则内置版本）或全量信封
#   scripts/sigdb.sh verify (--key <pem> | --pubkey <b64>) [--db-dir db]
#                                                     用设备上同一段 apply 回放整链
#   scripts/sigdb.sh index --tag <tag> [--repo owner/repo] [--out <json>]
#                                                     生成该 Release 用的 index.json
#   scripts/sigdb.sh publish [--tag <tag>] [--repo owner/repo] [--db-dir db]
#                                                     上传 db/sigdb-v*.json + 生成的 index.json 到 Release
#
# publish 的目标缺省为 Latest Release——编进 APK 的地址是 releases/latest/download/index.json，
# 所以每次 app 发版后都要对新 tag 再执行一次。只上传信封与 index.json：--clobber 只作用于同名文件，
# APK 等其他资产不受影响。
#
# 依赖：JDK 17+、gh（仅 publish）、curl（仅 publish）。
# 退出码：0=成功  非 0=失败（Gradle 把工具的失败统一报成构建失败）。
set -u
cd "$(dirname "$0")/.."

DB_DIR=db
TAG=""
REPO=""
TMP_DIR=""

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; }

# trap 在函数作用域之外执行，引用的必须是全局变量（local + set -u 会在退出时报 unbound）
trap 'if [ -n "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi' EXIT

# --no-daemon：偶尔用的运维工具，不留常驻 JVM
tool() { ./gradlew -q --no-daemon -Pkotlin.compiler.execution.strategy=in-process :tools:sigdb:run --args="$*" || exit $?; }

publish() {
  [ -n "$TAG" ] || TAG=$(gh release list --exclude-pre-releases --exclude-drafts --limit 1 --json tagName -q '.[0].tagName' 2>/dev/null)
  [ -n "$TAG" ] || { echo "  !! 无法确定 Latest Release——仓库尚未发布过，或请传 --tag" >&2; exit 1; }
  [ -n "$REPO" ] || REPO=$(git remote get-url origin 2>/dev/null | sed -E 's#/+$##; s#\.git$##' | sed -nE 's#.*github\.com[:/]([^/]+)/([^/]+)$#\1/\2#p')
  [ -n "$REPO" ] || { echo "  !! 无法从 origin 推断仓库，请传 --repo owner/repo" >&2; exit 1; }
  local files=("$DB_DIR"/sigdb-v*.json)
  [ -e "${files[0]}" ] || { echo "  !! $DB_DIR 下没有信封" >&2; exit 1; }
  TMP_DIR=$(mktemp -d)
  tool index --tag "$TAG" --repo "$REPO" --db-dir "$DB_DIR" --out "$TMP_DIR/index.json" || exit 1
  echo "  → 上传 ${#files[@]} 份信封 + index.json 到 $REPO@$TAG"
  gh release upload "$TAG" "${files[@]}" "$TMP_DIR/index.json" --clobber -R "$REPO" || { echo "  !! 上传失败" >&2; exit 1; }
  # 边缘缓存：这个地址若不久前被探测过 404（或资产刚被替换），上传后要等几十秒才转 200——重试，不立刻判失败
  local code=000 tries=0
  while [ "$tries" -lt 12 ]; do
    code=$(curl -sS -o /dev/null -w '%{http_code}' -L --max-time 30 "https://github.com/$REPO/releases/download/$TAG/index.json")
    [ "$code" = "200" ] && break
    tries=$((tries + 1))
    sleep 10
  done
  echo "  index.json: HTTP $code  https://github.com/$REPO/releases/download/$TAG/index.json"
  [ "$code" = "200" ] || { echo "  !! 索引取不到（已重试 $tries 次），设备侧更新会失败" >&2; exit 1; }
}

case "${1:-}" in
  ""|-h|--help|help) usage ;;
  publish)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        --tag) TAG="$2"; shift 2 ;;
        --repo) REPO="$2"; shift 2 ;;
        --db-dir) DB_DIR="$2"; shift 2 ;;
        *) echo "  !! publish 不认识的参数: $1" >&2; exit 1 ;;
      esac
    done
    publish
    ;;
  *) tool "$@" ;;
esac
