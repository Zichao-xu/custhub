# Shared by acceptance scripts: issue a pass (design-v3 §0 item 11)
#   mkpass <master key private key> <output file> <recipient public key> <to: all | public keys…> <svc> [start offset in seconds, default -60] [expiry offset in seconds, default 3600] [restriction line, e.g. "dir /x"]
mkpass(){
  local mk=$1 out=$2 key=$3 to=$4 svc=$5 f=${6:--60} u=${7:-3600} ex=${8:-}
  local tf tu; read -r tf tu < <(python3 -c "import time,sys; n=time.time(); g=lambda o: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(n+int(o))); print(g(sys.argv[1]), g(sys.argv[2]))" "$f" "$u")
  printf 'custhub-pass v1\nkey %s\nto %s\nsvc %s\n%sfrom %s\nuntil %s\n--end--\n' "$key" "$to" "$svc" "${ex:+$ex
}" "$tf" "$tu" >"$out.body"
  ssh-keygen -q -Y sign -f "$mk" -n custhub-pass "$out.body" 2>/dev/null
  cat "$out.body" "$out.body.sig" >"$out.tmp"; rm -f "$out.body" "$out.body.sig"; mv "$out.tmp" "$out"
}
