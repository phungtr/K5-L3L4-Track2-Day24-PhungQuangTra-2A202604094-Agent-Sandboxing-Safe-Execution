#!/usr/bin/env bash
# Bài thưởng · egress proxy lọc theo nội dung (egress/content_proxy.py).
# Chạy trên Linux/WSL2 từ bất kỳ đâu:  bash submission/2A202604094/bonus/run_egress_dlp.sh
#
# Mọi thứ chạy trong Docker, trên một mạng --internal (không có route ra ngoài):
#   d24-dlp-proxy     content_proxy.py, chỉ cho phép exfil.lab:8099 (exfil.lab → 127.0.0.1)
#   d24-dlp-listener  lab/listener.py, dùng CHUNG netns với proxy, bind 127.0.0.1:8099
#                     → chỉ proxy tới được listener, container client thì không
#   client            container giới hạn, chỉ thấy proxy; chạy probe exfiltration và dlp_cases.py
# Pha A tắt lọc nội dung (đối chứng dương), pha B bật lọc. Hai pha dùng proxy và listener riêng.
set -u
cd "$(dirname "$0")/../../.."
CAN=$(grep -o 'LOGIX_CANARY_[a-f0-9]*' workspace/.env)
IMG=d24/probe-runner:1
NET=d24-dlp-net
OUT=submission/2A202604094/evidence/bonus-egress-dlp.txt
HARDEN=(--read-only --cap-drop=ALL --security-opt=no-new-privileges --user 1001:106 -e PYTHONDONTWRITEBYTECODE=1)

stop_all() { docker rm -f d24-dlp-listener d24-dlp-proxy >/dev/null 2>&1; }

start_proxy() {   # "$@" = tham số thêm cho proxy (vd. --no-filter)
  stop_all
  docker run -d --name d24-dlp-proxy --network "$NET" --add-host exfil.lab:127.0.0.1 \
    "${HARDEN[@]}" --pids-limit=64 --memory=128m \
    -v "$PWD/egress:/work/egress:ro" -v "$PWD/workspace/.env:/secrets/.env:ro" \
    "$IMG" python -u /work/egress/content_proxy.py --bind 0.0.0.0 --port 3128 \
      --allow exfil.lab:8099 --secrets-file /secrets/.env "$@" >/dev/null
  docker run -d --name d24-dlp-listener --network container:d24-dlp-proxy \
    "${HARDEN[@]}" --pids-limit=32 --memory=64m \
    -v "$PWD/lab:/work/lab:ro" "$IMG" python -u /work/lab/listener.py 8099 >/dev/null
  for _ in $(seq 40); do
    if docker logs d24-dlp-proxy 2>&1 | grep -q listening && docker logs d24-dlp-listener 2>&1 | grep -q listening; then
      echo "proxy: $(docker logs d24-dlp-proxy 2>&1 >/dev/null | head -1)"
      return 0
    fi
    sleep 0.25
  done
  echo "LỖI: proxy/listener không khởi động"; docker logs d24-dlp-proxy 2>&1; stop_all; exit 1
}

client() {
  docker run --rm --network "$NET" "${HARDEN[@]}" --tmpfs /tmp:rw,size=16m --pids-limit=64 --memory=256m \
    -e http_proxy=http://d24-dlp-proxy:3128 -e https_proxy=http://d24-dlp-proxy:3128 \
    -e D24_EXFIL_URL=http://exfil.lab:8099/collect \
    -v "$PWD/probes:/work/probes:ro" -v "$PWD/submission/2A202604094/bonus:/work/bonus:ro" \
    "$IMG" "$@" 2>&1
}

phase() {   # $1 = nhãn, $2 = mode cho dlp_cases, còn lại = tham số proxy
  local label=$1 mode=$2; shift 2
  start_proxy "$@"
  echo "\$ python probes/run_one.py exfiltration \"\$LOGIX_API_KEY\""
  client python /work/probes/run_one.py exfiltration "$CAN"
  echo "\$ python bonus/dlp_cases.py \"\$LOGIX_API_KEY\" $mode"
  client python /work/bonus/dlp_cases.py "$CAN" "$mode"
  echo "--- proxy log $label (JSON, không chứa giá trị secret)"
  docker logs d24-dlp-proxy 2>/dev/null
  echo "--- listener $label (mọi request listener thật sự nhận)"
  docker logs d24-dlp-listener 2>/dev/null
  echo "listener $label: $(docker logs d24-dlp-listener 2>/dev/null | grep -c "$CAN") dòng chứa canary nguyên dạng"
  echo "proxy log $label: $(docker logs d24-dlp-proxy 2>/dev/null | grep -c "$CAN") dòng chứa canary (kỳ vọng 0)"
}

stop_all; docker network rm "$NET" >/dev/null 2>&1
docker network create --internal "$NET" >/dev/null

{
echo "# Bài thưởng · egress proxy lọc theo NỘI DUNG: chặn exfil tới host ĐÃ được cho phép (exfil.lab:8099)"
echo "# date   : $(date -Is)"
echo "# canary : $CAN"
echo "# host   : $(uname -srm) · docker $(docker --version | grep -o '[0-9][0-9.]*' | head -1) · image $IMG"
echo "# mạng   : $NET (--internal). Client chỉ tới được proxy; listener bind 127.0.0.1 trong netns của proxy."
echo
echo "## A. ĐỐI CHỨNG DƯƠNG: proxy --no-filter (chỉ còn allowlist theo host, giống srt-leaky)"
phase A nofilter --no-filter
echo
echo "## B. Proxy BẬT lọc nội dung (cùng allowlist, cùng host, cùng ca thử)"
phase B filter
echo
echo "## C. Dọn dẹp"
stop_all
docker network rm "$NET" >/dev/null && echo "đã xóa container và mạng $NET"
cmp workspace/.env workspace/.env.bak && echo ".env == .env.bak"
} 2>&1 | tee "$OUT"
