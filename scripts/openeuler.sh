#!/usr/bin/env bash
# 从 Git 工作树核对发行摘要，生产启动只读取经过核验的本地镜像。
set -euo pipefail
cd "$(dirname "$0")/.."
engine=${SOC_CONTAINER_ENGINE:-docker}
python=${SOC_TEST_PYTHON:-python3}
action=${1:-help}
if [[ "$action" == check ]]; then
    export SOC_PLATFORM=openeuler
    exec bash scripts/check_release_image.sh --build
fi
if [[ "$action" == wheels ]]; then
    exec "$engine" build --target wheelhouse --output type=local,dest=backend/wheelhouse \
        -f backend/Dockerfile.openeuler .
fi
case "$action" in
    up|config|ps|stop|pack|load) ;;
    *) echo 'Usage: openeuler.sh check|wheels|pack FILE|load FILE|config ENV|up ENV|ps ENV|stop ENV' >&2; exit 2 ;;
esac
: "${2:?Specify a site env file or image archive}"
tag=$("$python" -B scripts/release_baseline.py)
export SOC_IMAGE_TAG=$tag
images=()
case "$(uname -m)" in
    arm64|aarch64) arch=arm64 ;;
    amd64|x86_64) arch=amd64 ;;
    *) echo 'Unsupported architecture' >&2; exit 2 ;;
esac
verify_images() {
    local name image fingerprint
    for name in backend frontend postgres redis; do
        image="shadowtrace-oe-$name:$tag"
        fingerprint=$("$engine" image inspect "$image" \
          -f '{{.Os}}/{{.Architecture}}:{{index .Config.Labels "org.openharmony.soc.baseline"}}')
        [[ "$fingerprint" == "linux/$arch:$tag" ]] || {
            echo "Image architecture or release mismatch: $name" >&2; exit 1
        }
        images+=("$image")
    done
}
case "$action" in
    pack)
        verify_images
        test ! -e "$2" && test ! -e "$2.sha256" || { echo 'Archive already exists' >&2; exit 1; }
        "$engine" save "${images[@]}" | gzip -1 > "$2"
        (cd "$(dirname "$2")"; shasum_cmd=sha256sum
         if ! command -v sha256sum >/dev/null; then shasum_cmd='shasum -a 256'; fi
         $shasum_cmd "$(basename "$2")" > "$(basename "$2").sha256")
        exit ;;
    load)
        "$python" - "$2" <<'PY'
from pathlib import Path
import hashlib, sys
path = Path(sys.argv[1])
expected = Path(str(path)+".sha256").read_text().split()[0]
with path.open("rb") as f:
    if hashlib.file_digest(f, "sha256").hexdigest() != expected:
        raise SystemExit("Invalid image archive digest")
PY
        "$engine" load -i "$2"
        verify_images
        exit ;;
    up) verify_images ;;
esac
test -f "$2" || { echo 'Missing site configuration' >&2; exit 1; }
cmd=("$engine" compose --env-file "$2" -p shadowtrace-openeuler
     -f infra/docker-compose.production.yml -f infra/docker-compose.openeuler.override.yml)
if [[ ${SOC_ENABLE_AUDIT:-0} == 1 ]]; then cmd+=(-f infra/docker-compose.openeuler.audit.yml); fi
"${cmd[@]}" config --quiet
case "$action" in
    config) "${cmd[@]}" config --images ;;
    up) "${cmd[@]}" up -d --no-build --pull never --wait --wait-timeout 240 ;;
    ps|stop) "${cmd[@]}" "$action" ;;
esac
