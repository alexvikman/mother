#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_DIR="${ROOT_DIR}/ci/docker-probe"
KEEP_CONTAINERS=0
REPORT_DIR="${MOTHER_PROBE_OUT_DIR:-}"

for arg in "$@"; do
  case "${arg}" in
    --keep) KEEP_CONTAINERS=1 ;;
    --out=*) REPORT_DIR="${arg#--out=}" ;;
    *) echo "Unknown argument: ${arg}" >&2; exit 2 ;;
  esac
done

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mother-docker-probe.XXXXXX")"
OUT_DIR="${WORK_DIR}/out"
mkdir -p "${OUT_DIR}"
chmod 700 "${WORK_DIR}"

cleanup() {
  if [[ "${KEEP_CONTAINERS}" -eq 0 ]]; then
    docker compose -f "${COMPOSE_DIR}/docker-compose.yml" --profile run down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# Generate fresh ephemeral password for this run (zero static secrets).
MOTHER_DOCKER_PASS="$(openssl rand -hex 12)"
export MOTHER_DOCKER_PASS
export MOTHER_DOCKER_OUT_DIR="${OUT_DIR}"

echo "==> Building & starting Mother Docker real-protocol interop + chaos lab"
docker compose --progress=quiet -f "${COMPOSE_DIR}/docker-compose.yml" build web
docker compose --progress=quiet -f "${COMPOSE_DIR}/docker-compose.yml" up -d --wait web dns openssh openssh-legacy services

echo "==> Generating real multi-protocol + tc netem wire capture"
docker compose -f "${COMPOSE_DIR}/docker-compose.yml" --profile run run --rm client

PCAP_FILE="${OUT_DIR}/capture.pcap"
NEWS_FILE="${OUT_DIR}/docker-news.tsv"
ENGINE_JSON="${OUT_DIR}/engine-docker-probe.json"
SWIFT_JSON="${OUT_DIR}/swift-docker-probe.json"

if [[ ! -s "${PCAP_FILE}" ]]; then
  echo "ERROR: Docker lab did not produce capture.pcap" >&2
  exit 1
fi

CLIENT_IP="$(cat "${OUT_DIR}/client.ip")"
echo "==> Replaying real wire capture (client=${CLIENT_IP}) through Mother Rust Engine (BPF + Analysis)"
cd "${ROOT_DIR}"
cargo run --release --locked --features probe --manifest-path Engine/Cargo.toml -- \
  --probe --mode=pcap \
  --pcap="${PCAP_FILE}" \
  --own="${CLIENT_IP}" \
  --expect-docker \
  --news-out="${NEWS_FILE}" \
  --json-out="${ENGINE_JSON}"

echo "==> Correlating real Engine output through Mother Swift pipeline"
swift build --product Mother >/dev/null
.build/debug/Mother --probe --mode=docker \
  --news-in="${NEWS_FILE}" \
  --json-out="${SWIFT_JSON}"

if [[ -n "${REPORT_DIR}" ]]; then
  mkdir -p "${REPORT_DIR}"
  cp "${ENGINE_JSON}" "${SWIFT_JSON}" "${REPORT_DIR}/"
  echo "Copied Docker probe JSON reports to ${REPORT_DIR}"
fi
