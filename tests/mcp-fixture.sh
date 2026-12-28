# Common loopback nodes for the MCP suites. Source from the project root
# with a list of names including caller. The signing agent is test-only.
ROOT=$PWD
umask 077
T=$(mktemp -d)
export CUSTHUB_DHT_OFF=1 CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_LANG=en
base=${PORT_BASE:-$((20000 + RANDOM % 20000))}
unset SSH_AUTH_SOCK SSH_AGENT_PID
cleanup() {
    for pid in $(jobs -p); do kill "$pid" 2>/dev/null || :; done
    wait 2>/dev/null || :
    if [[ -n ${SSH_AGENT_PID:-} ]]; then ssh-agent -k >/dev/null; fi
    if [[ -n ${KEEP:-} ]]; then echo "Test directory: $T"; else rm -r "$T"; fi
}
trap cleanup EXIT
if [[ -n ${CUSTHUB_PREBUILT:-} && -x ./mesh ]]; then
    M=$PWD/mesh
else
    M=$T/mesh
    OUT="$M" ./build.sh >/dev/null
fi
cd "$T"
eval "$(ssh-agent -s)" >/dev/null
ssh-keygen -q -t ed25519 -N '' -C test -f master
ssh-add ./master 2>/dev/null
echo "custhub-mesh-trust 1" >list
i=0
for n in "$@"; do
    "$M" keygen "$T/$n" >"$n.pub"
    printf 'master %s\nctl 127.0.0.1:%d\nlog %s/%s.log\nupnp off\n' \
        "$(cat master.pub)" "$((base+20+i))" "$T" "$n" >"$n/conf"
    if [[ " ${outbound_only:-} " == *" $n "* ]]; then
        echo "relay off" >>"$n/conf"
        echo "node $n $(cat "$n.pub")" >>list
    else
        echo "listen 127.0.0.1:$((base+i))" >>"$n/conf"
        echo "node $n $(cat "$n.pub") 127.0.0.1:$((base+i))" >>list
    fi
    i=$((i+1))
done
echo "--end--" >>list
ssh-keygen -q -Y sign -f master -n custhub-mesh-trust list
for n in "$@"; do cat list list.sig >"$n/trust"; done

issue() {
    local slot=$1 target=$2 client=${holder:-caller}; shift 2
    "$M" key --dir "$T/caller" pass --for "$client" --to "$target" --out "$T/$client/$slot" "$@" >sign.log 2>&1 ||
        { cat sign.log; return 1; }
}

start_member() {
    SSH_AUTH_SOCK= "$M" run "$T/$1" &
    member_pid=$!
}
