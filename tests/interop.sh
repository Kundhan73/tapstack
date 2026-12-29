#!/bin/bash
# End-to-end tests against Linux: ping, curl and the kernel's TCP.
# Run inside the container: docker run --rm --privileged -v "$PWD":/src tapstack-dev tests/interop.sh
cd "$(dirname "$0")/.." || exit 1
. scripts/net.sh
bin=${BIN:-build/tapstack} pass=0 fail=0
tmp=$(mktemp -d)
ok() { # description, command...
  local d=$1; shift
  if "$@" >"$tmp/log" 2>&1; then pass=$((pass+1)); echo "ok    $d"
  else fail=$((fail+1)); echo "FAIL  $d"; tail -5 "$tmp/log" | sed 's/^/        /'; fi
}
start() { "$bin" "$@" serve 2>"$tmp/server" & server=$!; sleep 0.3; }
get() { client curl -sS --max-time "${LIMIT:-30}" "$@"; }
url=http://10.0.0.2

download() { cmp <(get $url/bytes/"$1") <($bin pattern "$1"); }
fnv() { python3 -c '
import sys
h=2166136261
for b in open(sys.argv[1],"rb").read(): h=((h^b)*16777619)&0xffffffff
print("%d bytes, fnv %08x"%(__import__("os").path.getsize(sys.argv[1]),h))' "$1"; }
upload() { [ "$(get -T "$tmp/up$1" $url/)" = "$(cat "$tmp/up$1.fnv")" ]; }
refused() { get "$@"; [ $? = 7 ]; }
parallel_downloads() {
  local p=() rc=0
  for _ in $(seq "$1"); do download "$2" & p+=($!); done
  for x in "${p[@]}"; do wait "$x" || rc=1; done; return $rc
}
no_loss_ping() { ping "$@" | grep ' 0% packet loss'; }
half_closed() { # the client sends FIN before the reply has started
  client python3 -c '
import socket
s=socket.create_connection(("10.0.0.2",80)); s.sendall(b"GET /bytes/500000 HTTP/1.1\r\n\r\n"); s.shutdown(socket.SHUT_WR)
n=0
while d:=s.recv(65536): n+=len(d)
assert n>500000, n'; }
slow_reader() { # a tiny receive buffer and pauses: the window keeps closing
  client python3 -c '
import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); s.connect(("10.0.0.2",80))
s.sendall(b"GET /bytes/200000 HTTP/1.1\r\n\r\n"); time.sleep(1.5); n=0
while d:=s.recv(3000): n+=len(d); time.sleep(0.002)
assert n>200000, n'; }
reset_midway() { # closing with unread data makes Linux send RST; the server must survive
  client python3 -c '
import socket
for i in range(50):
    s=socket.create_connection(("10.0.0.2",80)); s.sendall(b"GET /bytes/9000000 HTTP/1.1\r\n\r\n"); s.recv(1000); s.close()' &&
  get $url/ | grep Hello; }
many() { client bash -c 'seq 300 | xargs -P 8 -I{} curl -sS --max-time 20 http://10.0.0.2/' | grep -c Hello | grep -x 300; }
active_open() { # tapstack as the client, Linux as the server
  "$bin" -a 10.0.0.3/24 -i tap1 get 10.1.0.2 8000 "/up$1" >"$tmp/got" && cmp "$tmp/got" "$tmp/up$1"; }

net_up
for n in 100000 3000000; do
  head -c $n /dev/urandom >"$tmp/up$n"; fnv "$tmp/up$n" >"$tmp/up$n.fnv"
done
start

ok "ping: 20 echoes, no loss"                    no_loss_ping -c 20 -i 0.02 10.0.0.2
ok "ping: 1472-byte payload"                     no_loss_ping -c 5 -i 0.02 -s 1472 -M do 10.0.0.2
ok "ping: through a router"                      client ping -c 3 -i 0.02 10.0.0.2
ok "arp: the kernel learned our address"         grep -q "10.0.0.2 .*02:00:00:00:00:02" /proc/net/arp
ok "udp: port unreachable"                       python3 -c '
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.connect(("10.0.0.2",9)); s.send(b"x")
try: s.recv(1); assert 0
except ConnectionRefusedError: pass'
ok "tcp: closed port refuses the connection"     refused http://10.0.0.2:81/
ok "http: small page"                            bash -c "ip netns exec client curl -sS $url/ | grep Hello"
ok "http: 20 MB download, every byte compared"   download 20000000
ok "http: 3 MB upload, checksum compared"        upload 3000000
ok "http: 8 downloads at once"                   parallel_downloads 8 1000000
ok "http: 300 connections, 8 at a time"          many
ok "tcp: half-closed client still gets its data" half_closed
ok "tcp: slow reader, window closes and reopens" slow_reader
ok "tcp: 50 clients that reset half way"         reset_midway

to_client delay 10ms loss 3%; to_stack delay 10ms loss 3%
ok "3% loss both ways: 3 MB download"            download 3000000
ok "3% loss both ways: 3 MB upload"              upload 3000000
to_client delay 10ms loss 15%; to_stack delay 10ms loss 15%
LIMIT=60 ok "15% loss both ways: 100 KB download"         download 100000
LIMIT=60 ok "15% loss both ways: 100 KB upload"           upload 100000
to_client delay 10ms 5ms reorder 25% 50% duplicate 5%; to_stack delay 10ms 5ms duplicate 5%
ok "reordering and duplicates: 3 MB download"    download 3000000
ok "reordering and duplicates: 3 MB upload"      upload 3000000
to_client delay 5ms corrupt 2%; to_stack delay 5ms corrupt 2%
ok "2% corrupted packets: 3 MB download"         download 3000000
ok "2% corrupted packets: 3 MB upload"           upload 3000000
clean_link

ip tuntap add dev tap1 mode tap; ip link add br0 type bridge
ip addr del 10.0.0.1/24 dev tap0; ip addr add 10.0.0.1/24 dev br0
ip link set tap0 master br0; ip link set tap1 master br0; ip link set tap1 up; ip link set br0 up
(cd "$tmp" && exec ip netns exec client python3 -m http.server 8000 >/dev/null 2>&1) & web=$!
sleep 1
ok "active open: fetch 3 MB from a Linux server" active_open 3000000
to_client loss 3%; to_stack loss 3% delay 10ms
ok "active open: 100 KB with 3% loss"            active_open 100000
clean_link

ok "server is still alive"                       kill -0 $server
kill $server; wait $server
kill $web
cat "$tmp/server"
echo "$pass passed, $fail failed"
[ $fail = 0 ]
