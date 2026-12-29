# Source this inside a privileged container. It builds
#
#   client namespace  10.1.0.2 --veth-- router (this namespace) --tap0-- tapstack 10.0.0.2
#
# so that the client reaches the stack through a link that can be made slow
# and lossy with netem. Segmentation offload is off: netem would otherwise
# drop or delay 64 KB bundles instead of packets.
net_up() {
  echo 1 >/proc/sys/net/ipv4/ip_forward
  ip tuntap add dev tap0 mode tap
  ip addr add 10.0.0.1/24 dev tap0
  ip link set tap0 up
  ip netns add client
  ip link add name veth-r type veth peer name veth-c netns client
  ip addr add 10.1.0.1/24 dev veth-r
  ip link set veth-r up gso_max_segs 1
  ip -n client addr add 10.1.0.2/24 dev veth-c
  ip -n client link set veth-c up gso_max_segs 1
  ip -n client link set lo up
  ip -n client route add default via 10.1.0.1
}
client() { ip netns exec client "$@"; }
# netem arguments, for example: to_client delay 20ms loss 1%
to_client() { tc qdisc replace dev veth-r root netem "$@"; }
to_stack() { client tc qdisc replace dev veth-c root netem "$@"; }
clean_link() { tc qdisc del dev veth-r root 2>/dev/null; client tc qdisc del dev veth-c root 2>/dev/null; true; }
