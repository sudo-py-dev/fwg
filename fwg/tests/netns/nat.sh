#!/usr/bin/env bash
# Real-traffic tests for NAT rules (masquerade and port forwarding).
#
# Run as root of a fresh user + network namespace, never on the host:
#   unshare -rn bash fwg/tests/netns/nat.sh path/to/fwg
#
# This namespace is the router. Two child namespaces sit on either side of it:
#   client (veth r-a):  10.98.1.2 / fd98:1::2
#   server (veth r-b):  10.98.2.2 / fd98:2::2   TCP 2222 8080, UDP 5353
# The client talks to the server through the router, so every packet is forwarded.
# The server has no route back to the client's network at first, so only a rewritten
# source address (masquerade) lets its replies find the way.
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

nsenter --no-fork -t "$SERVER" -n "${PROBE[@]}" serve tcp 2222 8080 > "$WORK/srv-tcp" & pids+=($!)
nsenter --no-fork -t "$SERVER" -n "${PROBE[@]}" serve udp 5353 > "$WORK/srv-udp" & pids+=($!)
for f in srv-tcp srv-udp; do
  until grep -q ready "$WORK/$f" 2>/dev/null; do sleep 0.05; done
done

fwg() { "$FWG_BIN" --config-dir "$WORK/etc" "$@" >/dev/null; }
fwg_fails() { ! "$FWG_BIN" --config-dir "$WORK/etc" "$@" >/dev/null 2>&1; }

via4() { on_client "${PROBE[@]}" probe "$1" 10.98.2.2 "$2"; }
via6() { on_client "${PROBE[@]}" probe "$1" fd98:2::2 "$2"; }
router4() { on_client "${PROBE[@]}" probe "$1" 10.98.1.1 "$2"; }
router6() { on_client "${PROBE[@]}" probe "$1" fd98:1::1 "$2"; }

on_client ping -c1 -W3 10.98.2.1 >/dev/null

echo "without NAT the server cannot answer a network it has no route to"
check "tcp 2222 gets no answer" TIMEOUT "$(via4 tcp 2222)"
fwg enable --force
check "still no answer with fwg on" TIMEOUT "$(via4 tcp 2222)"
check "the router drops its own port 9000 (incoming is denied)" TIMEOUT "$(router4 tcp 9000)"

echo "masquerade"
fwg nat masquerade out on r-b comment lan
check "tcp 2222 through masquerade" OPEN "$(via4 tcp 2222)"
check "tcp 8080 through masquerade" OPEN "$(via4 tcp 8080)"
check "udp 5353 through masquerade" OPEN "$(via4 udp 5353)"
check "IPv6 is not masqueraded" TIMEOUT "$(via6 tcp 2222)"
nft list ruleset | grep -q 'oifname "r-b" meta nfproto ipv4 masquerade' || FAILURES=$((FAILURES + 1))
fwg nat delete masquerade out on r-b comment lan
check "tcp 2222 after the rule is deleted" TIMEOUT "$(via4 tcp 2222)"
fwg nat masquerade out on r-a
check "masquerade on the wrong interface does nothing" TIMEOUT "$(via4 tcp 2222)"
fwg nat delete 1
fwg nat masquerade out on r-b from 10.77.0.0/24
check "masquerade for another network does nothing" TIMEOUT "$(via4 tcp 2222)"
fwg nat delete 1
fwg nat masquerade out on r-b from 10.98.1.0/24
check "masquerade for the client's network works" OPEN "$(via4 tcp 2222)"
fwg nat delete 1
if fwg_fails nat masquerade out on r-b from fd98:1::/64; then
  check "IPv6 masquerade is refused" yes yes
else
  check "IPv6 masquerade is refused" yes no
fi

echo "port forwarding"
on_server ip route add 10.98.1.0/24 via 10.98.2.1
on_server ip -6 route add fd98:1::/64 via fd98:2::1
check "the server answers directly now" OPEN "$(via4 tcp 2222)"
fwg nat forward 9000/tcp to 10.98.2.2 port 2222 comment ssh-ish
check "router:9000 is forwarded to server:2222" OPEN "$(router4 tcp 9000)"
check "router:9001 is not forwarded" TIMEOUT "$(router4 tcp 9001)"
fwg nat forward 5300/udp to 10.98.2.2 port 5353
check "udp router:5300 is forwarded to server:5353" OPEN "$(router4 udp 5300)"
fwg nat forward 9100/tcp to fd98:2::2 port 8080
check "IPv6 target: router:9100 reaches server:8080 over v6" OPEN "$(router6 tcp 9100)"
check "the IPv6 forward does not apply to IPv4" TIMEOUT "$(router4 tcp 9100)"
fwg nat delete forward 9100/tcp to fd98:2::2 port 8080
fwg nat delete forward 5300/udp to 10.98.2.2 port 5353

echo "a forward only applies to the interface it names"
fwg nat delete forward 9000/tcp to 10.98.2.2 port 2222 comment ssh-ish
fwg nat forward in on r-b 9000/tcp to 10.98.2.2 port 2222
check "forward on the other interface does not match" TIMEOUT "$(router4 tcp 9000)"
fwg nat delete 1
fwg nat forward in on r-a 9000/tcp to 10.98.2.2 port 2222
check "forward on the right interface matches" OPEN "$(router4 tcp 9000)"

echo "default deny routed: the forward is accepted, the rest is not"
fwg default deny routed
check "forwarded port still works" OPEN "$(router4 tcp 9000)"
check "direct forwarding is dropped" TIMEOUT "$(via4 tcp 8080)"
check "other forwarding is dropped too" TIMEOUT "$(via4 tcp 2222)"
fwg route deny in on r-a to 10.98.2.2 port 2222 proto tcp
check "a route deny for the target wins over the forward" TIMEOUT "$(router4 tcp 9000)"
fwg delete route deny in on r-a to 10.98.2.2 port 2222 proto tcp
check "and the forward works again without it" OPEN "$(router4 tcp 9000)"
fwg default reject routed
check "default reject: the forward still works" OPEN "$(router4 tcp 9000)"
check "default reject: other forwarding is refused" REFUSED "$(via4 tcp 8080)"
fwg default disabled routed

echo "reload keeps NAT, disable removes it"
fwg reload
check "forward survives a reload" OPEN "$(router4 tcp 9000)"
fwg disable
check "forward is gone after disable" REFUSED "$(router4 tcp 9000)"
fwg enable --force
check "forward is back after enable" OPEN "$(router4 tcp 9000)"
fwg nat delete 1
check "forward is gone after delete" TIMEOUT "$(router4 tcp 9000)"
fwg disable

echo
if (( FAILURES > 0 )); then
  echo "$FAILURES check(s) failed"
  exit 1
fi
echo "all checks passed"
