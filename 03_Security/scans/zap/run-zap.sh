#!/usr/bin/env bash
# ZAP scan of eXamina, signed in as the demo student, Security Lab on.
#   usage: run-zap.sh <repo or source folder> <output folder> <baseline|full> [demo password]
# eXamina runs in a throwaway container (its own copy of the code, installed
# with --require-hashes). ZAP joins that container's network namespace, so
# "localhost:8443" is eXamina itself and nothing leaves this machine.
set -euo pipefail
# Absolute path that docker understands (D:/... in Git Bash on Windows, /... on Linux).
abspath() { (cd "$1" && { pwd -W 2>/dev/null || pwd; }); }
SRC=$(abspath "$1")
OUT=$2; MODE=$3; PASS=${4:-}
HERE=$(abspath "$(dirname "$0")")
REQ=$(abspath "$HERE/../../../01_Source_Code")
mkdir -p "$OUT"; OUTW=$(abspath "$OUT")
export MSYS_NO_PATHCONV=1
NAME=examina-zap-target

docker rm -f $NAME >/dev/null 2>&1 || true
docker run -d --name $NAME -v "$SRC:/src:ro" -v "$REQ/requirements.txt:/req.txt:ro" -v "$HERE:/zapkit:ro" \
    python:3.14-slim bash -c "cp -r /src/01_Source_Code /app && cp -r /src/02_Database /02_Database && cd /app \
    && pip install -q --root-user-action=ignore --require-hashes -r /req.txt && python run.py --reset --lab" >/dev/null
for i in $(seq 1 60); do
    docker exec $NAME python -c "import ssl,urllib.request as u; u.urlopen('https://localhost:8443/', context=ssl._create_unverified_context())" 2>/dev/null && break
    sleep 3
done
COOKIES=$(docker exec -e DEMO_PASSWORD="$PASS" $NAME python /zapkit/login.py /app/instance)
echo "signed in as the demo student"

SCRIPT=zap-baseline.py; [ "$MODE" = full ] && SCRIPT=zap-full-scan.py
set +e
docker run --rm --network container:$NAME -v "$OUTW:/zap/wrk:rw" zaproxy/zap-stable $SCRIPT \
    -t https://localhost:8443/dashboard -I -m 3 \
    -r zap-$MODE.html -J zap-$MODE.json -w zap-$MODE.md \
    -z "-config replacer.full_list(0).description=signed-in -config replacer.full_list(0).enabled=true \
        -config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Cookie \
        -config replacer.full_list(0).regex=false -config replacer.full_list(0).replacement=$COOKIES \
        -config globalexcludeurl.url_list.url(0).regex=.*/logout.* -config globalexcludeurl.url_list.url(0).enabled=true \
        -config globalexcludeurl.url_list.url(0).description=logout \
        -config scanner.maxScanDurationInMins=20" > "$OUT/zap-$MODE-console.txt" 2>&1
code=$?
set -e
docker rm -f $NAME >/dev/null
echo "ZAP $MODE finished (exit $code). Report: $OUT/zap-$MODE.html"
tail -3 "$OUT/zap-$MODE-console.txt"
