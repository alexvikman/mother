#!/usr/bin/env bash
# Runs Mother's headless probe suite:
#   1. Rust Engine probe (BPF validation, protocol conformance, fuzzing, stress, memory soak)
#   2. Swift App/Capture probe (IPC/Unix-socket loopback, MCP, Archive crypto, pipeline stress, Metal render)
#   3. Optional: --docker (ephemeral real-protocol + tc netem chaos lab replayed end-to-end)
set -euo pipefail
cd "$(dirname "$0")/.."

RUN_DOCKER=0
RUN_SOAK=0
OUT_DIR=""
for arg in "$@"; do
  case "${arg}" in
    --docker) RUN_DOCKER=1 ;;
    --soak) RUN_SOAK=1 ;;
    --out=*) OUT_DIR="${arg#--out=}" ;;
    *) echo "Usage: scripts/probe.sh [--docker] [--soak] [--out=DIR]" >&2; exit 2 ;;
  esac
done

ENGINE_JSON_ARGS=()
SWIFT_JSON_ARGS=()
if [[ -n "${OUT_DIR}" ]]; then
  mkdir -p "${OUT_DIR}"
  ENGINE_JSON_ARGS=(--json-out="${OUT_DIR}/engine-probe.json")
  SWIFT_JSON_ARGS=(--json-out="${OUT_DIR}/swift-probe.json")
fi

echo "==> [1/2] Running Mother Engine headless probe (Rust BPF + fuzz + stress + soak)"
cargo run --release --locked --features probe --manifest-path Engine/Cargo.toml -- \
  --probe --mode=all \
  ${ENGINE_JSON_ARGS[@]+"${ENGINE_JSON_ARGS[@]}"}

echo ""
echo "==> [2/2] Running Mother Swift headless probe (IPC loopback + MCP + Archive + pipeline + Metal)"
swift build --product Mother >/dev/null
.build/debug/Mother --probe --mode=all ${SWIFT_JSON_ARGS[@]+"${SWIFT_JSON_ARGS[@]}"}

if [[ "${RUN_SOAK}" -eq 1 ]]; then
  echo ""
  echo "==> Running extended Swift monitor soak"
  .build/debug/Mother --probe --mode=soak --seconds=60
fi

if [[ "${RUN_DOCKER}" -eq 1 ]]; then
  echo ""
  echo "==> [3/3] Running Docker real-protocol interop + tc netem chaos lab"
  if [[ -n "${OUT_DIR}" ]]; then
    MOTHER_PROBE_OUT_DIR="${OUT_DIR}" ci/docker-probe/run.sh
  else
    ci/docker-probe/run.sh
  fi
fi
