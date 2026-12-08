#!/bin/sh
# 多段并行下载 dlp.sh <tag> <segments>  —— 拼接按数字序
set -u
T="$1"; N="${2:-16}"
export HTTPS_PROXY=http://mihomo.infra.svc.cluster.local:7890
export HTTP_PROXY=http://mihomo.infra.svc.cluster.local:7890
REF="ghcr.io/easydev-org/easyvm-linux:linux-${T}-vm"
OUT="/tmp/disks/linux-${T}-vm.qcow2"
EXP=$(/usr/local/bin/crane manifest $REF | python3 -c "import json,sys;print(json.load(sys.stdin)['layers'][0]['size'])")
DIG=$(/usr/local/bin/crane manifest $REF | python3 -c "import json,sys;print(json.load(sys.stdin)['layers'][0]['digest'])")
echo "[$T] expect $EXP, $N segments"
SEGDIR=/tmp/seg_$T; mkdir -p $SEGDIR
SEG=$(( (EXP + N - 1) / N ))
geturl() {
  TOK=$(curl -s "https://ghcr.io/token?scope=repository:easydev-org/easyvm-linux:pull&service=ghcr.io" | python3 -c "import json,sys;print(json.load(sys.stdin)['token'])")
  curl -s -o /dev/null -w '%{redirect_url}' -H "Authorization: Bearer $TOK" "https://ghcr.io/v2/easydev-org/easyvm-linux/blobs/$DIG"
}
dlseg() {
  idx=$1; s=$(( idx*SEG )); e=$(( s+SEG-1 )); [ $e -ge $EXP ] && e=$((EXP-1))
  want=$((e-s+1)); f=$SEGDIR/$idx
  for try in 1 2 3 4 5 6 7 8 9 10; do
    have=$(stat -c %s $f 2>/dev/null||echo 0)
    [ "$have" = "$want" ] && { echo "$idx ok $have" >> $SEGDIR/done.log; return 0; }
    URL=$(geturl)
    curl -s -L --http1.1 --max-time 900 -r $((s+have))-$e -o $f.tmp "$URL" 2>/dev/null
    cat $f.tmp >> $f 2>/dev/null; rm -f $f.tmp
  done
}
pids=""
for i in $(seq 0 $((N-1))); do dlseg $i & pids="$pids $!"; done
wait $pids
# 按数字顺序拼接
rm -f /tmp/${T}.full
for i in $(seq 0 $((N-1))); do cat $SEGDIR/$i >> /tmp/${T}.full 2>/dev/null; done
SZ=$(stat -c %s /tmp/${T}.full 2>/dev/null||echo 0)
echo "[$T] assembled $SZ / $EXP"
if [ "$SZ" = "$EXP" ]; then mv /tmp/${T}.full "$OUT"; echo "[$T] DONE"; else echo "[$T] SIZE MISMATCH"; fi
