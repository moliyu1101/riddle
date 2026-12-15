#!/usr/bin/env bash
# ============================================================================
#  知蠹 Riddle 本地/CI 质量门禁脚本
#  用法：bash scripts/ci.sh          （默认：编译检查 + 后端全量测试）
#        RIDDLE_CI_FRONTEND=1 bash scripts/ci.sh  （额外执行前端构建）
# ============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

info() { printf '[*] %s\n' "$1"; }
ok() { printf '[✓] %s\n' "$1"; }

info "python -m compileall app tests"
python -m compileall -q app tests

info "pytest 全量回归"
python -m pytest -q

if [ "${RIDDLE_CI_FRONTEND:-0}" = "1" ]; then
  info "前端构建（npm ci && npm run build）"
  npm --prefix frontend ci
  npm --prefix frontend run build
fi

ok "CI 门禁全部通过"
