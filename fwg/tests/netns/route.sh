#!/usr/bin/env bash
# Real-traffic tests for route (forwarding) rules.
#
# Run as root of a fresh user + network namespace, never on the host:
#   unshare -rn bash fwg/tests/netns/route.sh path/to/fwg
#
# This namespace is the router. Two child namespaces sit on either side of it:
#   client (veth r-a):  10.98.1.2 / fd98:1::2
#   server (veth r-b):  10.98.2.2 / fd98:2::2   TCP 2222 8080, UDP 5353
# The client talks to the server through the router, so every packet is forwarded.
set -euo pipefail

FWG_BIN="$(realpath "$1")"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROBE=(python3 -I "$HERE/../../../tests/netns/netprobe.py")
WORK="$(mktemp -d)"
FAILURES=0
pids=()

cleanup() { kill "${pids[@]}" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

check() { # check DESCRIPTION EXPECTED ACTUAL
  if [[ "$2" == "$3" ]]; then
    printf '  ok    %-58s %s\n' "$1" "$3"
  else
    printf '  FAIL  %-58s expected %s, got %s\n' "$1" "$2" "$3"
    FAILURES=$((FAILURES + 1))
  fi
}

unshare -n sleep 600 & CLIENT=$!; pids+=("$CLIENT")
unshare -n sleep 600 & SERVER=$!; pids+=("$SERVER")
sleep 0.2
on_client() { nsenter --no-fork -t "$CLIENT" -n "$@"; }
on_server() { nsenter --no-fork -t "$SERVER" -n "$@"; }

ip link set lo up
ip link add r-a type veth peer name a-r netns "$CLIENT"
ip link add r-b type veth peer name b-r netns "$SERVER"
ip addr add 10.98.1.1/24 dev r-a
ip addr add fd98:1::1/64 dev r-a nodad
ip addr add 10.98.2.1/24 dev r-b
ip addr add fd98:2::1/64 dev r-b nodad
ip link set r-a up
ip link set r-b up
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

on_client ip link set lo up
on_client ip addr add 10.98.1.2/24 dev a-r
on_client ip addr add fd98:1::2/64 dev a-r nodad
on_client ip link set a-r up
on_client ip route add 10.98.2.0/24 via 10.98.1.1
on_client ip -6 route add fd98:2::/64 via fd98:1::1
on_server ip link set lo up
on_server ip addr add 10.98.2.2/24 dev b-r
on_server ip addr add fd98:2::2/64 dev b-r nodad
on_server ip link set b-r up
on_server ip route add 10.98.1.0/24 via 10.98.2.1
on_server ip -6 route add fd98:1::/64 via fd98:2::1

nsenter --no-fork -t "$SERVER" -n "${PROBE[@]}" serve tcp 2222 8080 > "$WORK/srv-tcp" & pids+=($!)
nsenter --no-fork -t "$SERVER" -n "${PROBE[@]}" serve udp 5353 > "$WORK/srv-udp" & pids+=($!)
for f in srv-tcp srv-udp; do
  until grep -q ready "$WORK/$f" 2>/dev/null; do sleep 0.05; done
done

fwg() { "$FWG_BIN" --config-dir "$WORK/etc" "$@" >/dev/null; }
fwg_fails() { ! "$FWG_BIN" --config-dir "$WORK/etc" "$@" >/dev/null 2>&1; }
via4() { on_client "${PROBE[@]}" probe "$1" 10.98.2.2 "$2"; }
via6() { on_client "${PROBE[@]}" probe "$1" fd98:2::2 "$2"; }

# Neighbour discovery and routes settle on the first packets; wait for them.
on_client ping -c1 -W3 10.98.2.2 >/dev/null
on_client ping -6 -c1 -W3 fd98:2::2 >/dev/null

echo "forwarding works without a firewall"
check "tcp 2222 through the router (v4)" OPEN "$(via4 tcp 2222)"
check "tcp 2222 through the router (v6)" OPEN "$(via6 tcp 2222)"

echo "enabling fwg without route rules leaves forwarding alone"
fwg enable --force
check "tcp 2222 still forwarded" OPEN "$(via4 tcp 2222)"
check "tcp 8080 still forwarded" OPEN "$(via4 tcp 8080)"
check "udp 5353 still forwarded" OPEN "$(via4 udp 5353)"

echo "a route deny blocks only what it names"
fwg route deny in on r-a out on r-b proto tcp to any port 8080
check "tcp 8080 dropped" TIMEOUT "$(via4 tcp 8080)"
check "tcp 8080 dropped (v6)" TIMEOUT "$(via6 tcp 8080)"
check "tcp 2222 still forwarded" OPEN "$(via4 tcp 2222)"
check "udp 5353 still forwarded" OPEN "$(via4 udp 5353)"
fwg delete route deny in on r-a out on r-b proto tcp to any port 8080
check "tcp 8080 forwarded again" OPEN "$(via4 tcp 8080)"

echo "route reject answers the sender"
fwg route reject in on r-a 8080/tcp
check "reject 8080/tcp answers with a reset" REFUSED "$(via4 tcp 8080)"
fwg delete route reject in on r-a 8080/tcp

echo "default deny routed"
fwg default deny routed
check "tcp 2222 dropped" TIMEOUT "$(via4 tcp 2222)"
check "udp 5353 dropped" TIMEOUT "$(via4 udp 5353)"
fwg route allow in on r-a out on r-b proto tcp to any port 2222
check "allowed tcp 2222 (v4)" OPEN "$(via4 tcp 2222)"
check "allowed tcp 2222 (v6)" OPEN "$(via6 tcp 2222)"
check "tcp 8080 still dropped" TIMEOUT "$(via4 tcp 8080)"
check "udp 5353 still dropped" TIMEOUT "$(via4 udp 5353)"

echo "the interfaces must match"
fwg delete route allow in on r-a out on r-b proto tcp to any port 2222
fwg route allow in on r-b out on r-a proto tcp to any port 2222
check "wrong direction does not match" TIMEOUT "$(via4 tcp 2222)"
fwg delete route allow in on r-b out on r-a proto tcp to any port 2222
fwg route allow in on r-a out on r-a proto tcp to any port 2222
check "wrong out interface does not match" TIMEOUT "$(via4 tcp 2222)"
fwg delete route allow in on r-a out on r-a proto tcp to any port 2222

echo "addresses and families"
fwg route allow in on r-a from 10.98.1.0/24 to 10.98.2.2 port 8080 proto tcp
check "allowed by address (v4)" OPEN "$(via4 tcp 8080)"
check "other family not allowed" TIMEOUT "$(via6 tcp 8080)"
fwg route allow from fd98:1::/64 to fd98:2::2 port 8080 proto tcp
check "allowed by address (v6)" OPEN "$(via6 tcp 8080)"

echo "rule order: the first match wins"
fwg route insert 1 deny in on r-a to 10.98.2.2 port 8080 proto tcp
check "earlier deny wins (v4)" TIMEOUT "$(via4 tcp 8080)"
check "v6 allow is untouched" OPEN "$(via6 tcp 8080)"
fwg delete 1
check "allowed again after the deny is gone" OPEN "$(via4 tcp 8080)"

echo "default reject routed"
fwg default reject routed
check "unlisted tcp 2222 refused" REFUSED "$(via4 tcp 2222)"
check "unlisted udp 5353 refused" REFUSED "$(via4 udp 5353)"
check "allowed tcp 8080 still open" OPEN "$(via4 tcp 8080)"

echo "another firewall's forward chain keeps working next to fwg (Docker, libvirt)"
fwg default disabled routed
fwg route deny in on r-a out on r-b proto tcp to any port 8080
nft -f - <<'NFT'
table inet foreign {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname "r-a" oifname "r-b" tcp dport 2222 accept
    iifname "r-a" oifname "r-b" udp dport 5353 accept
  }
}
NFT
check "what the other chain accepts is forwarded (tcp)" OPEN "$(via4 tcp 2222)"
check "what the other chain accepts is forwarded (udp)" OPEN "$(via4 udp 5353)"
check "what the other chain drops stays dropped" TIMEOUT "$(via4 tcp 8080)"
fwg disable
check "disabling fwg leaves the other chain in place" OPEN "$(via4 tcp 2222)"
nft delete table inet foreign
fwg enable --force
fwg delete route deny in on r-a out on r-b proto tcp to any port 8080

echo "limit is not supported on route rules"
if fwg_fails route limit in on r-a 2222/tcp; then
  check "route limit is refused" yes yes
else
  check "route limit is refused" yes no
fi

echo "disable"
fwg disable
check "forwarding unfiltered again" OPEN "$(via4 tcp 2222)"
check "udp forwarded again" OPEN "$(via4 udp 5353)"

echo
if (( FAILURES > 0 )); then
  echo "$FAILURES check(s) failed"
  exit 1
fi
echo "all checks passed"
