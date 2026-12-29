# tapstack

A TCP/IP stack written from scratch in C: Ethernet, ARP, IPv4, ICMP and TCP, running in user space on a Linux TAP
device. The kernel sees another machine on the network, so ordinary `ping` and `curl` talk to it. TCP has the full
state machine, retransmission, and Reno congestion control. About 2,000 lines, no dependencies.

![Terminal recording: ping and curl reach tapstack; then, on a link losing 5% of packets each way, a 1 MB download arrives with the right checksum](docs/demo.gif)

*Ping and curl against tapstack, then a download over a link that loses 5% of packets in each direction. The
checksums match. Recorded with [`docs/demo.tape`](docs/demo.tape).*

## Results

![The congestion window rises linearly from about 70 to 137 KB and halves at each loss, every two seconds](docs/cwnd.png)

The window peaks at 137 KB, which is where it should: 94 packets, or the 34 that fit on the path (20 Mbit/s × 20 ms)
plus the 60 in the queue. The next packet is dropped, three duplicate ACKs report it, and the window halves. No
loss in this run needed a timeout. The whole 20-second download averages 17.5 Mbit/s of the link's 20,
including the slow recovery at the start.

![Goodput falls as loss rises, with tapstack close to the Linux kernel's Reno](docs/loss.png)

**Against the Linux kernel**, over the same simulated link (20 ms round trip, random loss towards the client).
Goodput in Mbit/s, mean and range of three 8-second downloads:

| Packets lost | tapstack | Linux Reno, same features | Linux Reno with SACK and timestamps |
|---|---|---|---|
| 0.1% | 19.6 (18.0–21.6) | 20.7 (19.5–21.9) | 29.6 (23.5–37.2) |
| 0.3% | 11.9 (10.8–12.8) | 10.9 (10.9–11.0) | 13.6 (11.9–14.8) |
| 1% | 6.8 (5.7–8.2) | 6.4 (5.7–6.9) | 6.8 (6.3–7.8) |
| 3% | 3.3 (3.0–3.6) | 2.7 (2.5–3.2) | 3.6 (3.3–3.8) |
| 5% | 2.4 (2.3–2.5) | 2.0 (1.8–2.2) | 2.6 (2.5–2.7) |

Up to 1% loss, the difference from kernel Reno without SACK is within the noise of three runs. SACK, which tapstack
does not have, mostly wins, because it can repair several losses in one round trip. Linux normally uses CUBIC, not
Reno; Reno was selected here to compare like with like.

**Without a shaped link**: 735 to 761 Mbit/s for one download, 15 µs average ping, and 2,000 HTTP requests on 2,000
separate connections in 57 ms. Each packet costs a system call, and there is no segmentation offload.

Measured in Docker Desktop's Linux VM (kernel 7.0) on an Apple M3.

## How it is tested

The stack does no I/O and never reads the clock: frames and the current time are arguments. So the tests can run two
stacks against each other in a simulated network, where minutes of protocol time take microseconds and every run
is repeatable from its seed.

| Test | What it checks |
|---|---|
| Simulation | Two stacks transfer random data both ways while packets are lost (up to 20%), duplicated, reordered and corrupted. Sequence numbers often start just below 2³² so that they wrap. Every byte is compared, internal invariants are checked after every step, and both sides must finish and fall silent. |
| Unit | Hand-made packets with exact expected replies: which segment is resent, when, and the window afterwards. |
| Fuzzing | Malformed and hostile packets, most with valid checksums so that they get past the first checks. |
| Interop | 25 end-to-end checks with `ping`, `curl` and the Linux kernel's TCP, including 15% loss both ways, reordering, corruption, slow readers and clients that reset half way. |
| Mutants | 13 deliberate bugs, such as no window probe or no backoff, each inserted into a copy of the source. The tests must fail on every one. |

The longest simulation so far was 200,000 connections: 5.6 GB delivered, 1.0 million retransmissions, no wrong byte. One
connection never opened, because all of its SYNs were lost and it correctly gave up. The first three tests run under
AddressSanitizer and UndefinedBehaviorSanitizer, and so does interop.

Two bugs from development, both now covered by the mutants above:

- **A finished connection reported an error**, found by the simulation. A delayed duplicate made the peer send a reset to a connection already
  in TIME-WAIT, where both directions are complete. Resets are now ignored there (RFC 1337).
- **Two sides opening at once could answer each other forever**, found by reading the code. Each took the other's SYN-ACK for a duplicate SYN
  and repeated its own. It now counts as the acknowledgement that it is.

## Try it

Everything runs in a container; nothing on the host changes.

```bash
docker build -t tapstack-dev .
docker run --rm -v "$PWD":/src tapstack-dev make test
docker run --rm --privileged -v "$PWD":/src tapstack-dev sh -c "make && tests/interop.sh"
docker run -it --rm --privileged -v "$PWD":/src tapstack-dev bash
```

In that last shell:

```bash
make && . scripts/net.sh && net_up
build/tapstack serve &
curl http://10.0.0.2/
to_client delay 10ms loss 5%                      # make the link bad
client curl -o /dev/null http://10.0.0.2/bytes/1000000
```

`tapstack get IP PORT PATH` opens a connection instead of accepting one, and `-t FILE` records the congestion window.
`scripts/bench.sh` and `scripts/plot.py` reproduce the numbers and charts. To replay a simulation packet by packet, run
`DUMP=1 build/test sim 1 SEED`.

## How it works

| File | Role |
|---|---|
| [`src/ether.c`](src/ether.c) | Ethernet framing; ARP cache with retries, expiry, and a short queue for packets awaiting an address |
| [`src/ip.c`](src/ip.c) | IPv4, ICMP echo and unreachable, routing through a gateway |
| [`src/tcp.c`](src/tcp.c) | The TCP state machine, send and receive paths, timers, congestion control |
| [`src/stack.h`](src/stack.h) | Public interface: frames and time in, frames and events out |
| [`src/http.c`](src/http.c) | A small HTTP server and client on top of that interface |
| [`src/main.c`](src/main.c), [`src/tap.c`](src/tap.c) | Event loop and TAP device |

**Loss recovery.** Three duplicate ACKs trigger a fast retransmit and halve the window. If several packets of one
window were lost, each partial ACK exposes the next hole, which is resent at once (NewReno, RFC 6582). When too few ACKs
arrive for that, the retransmission timer fires. It is based on the measured round trip and its variance (RFC 6298),
never uses resent segments as samples (Karn's algorithm), and doubles each time.

**Congestion window.** Starts at 10 segments, doubles every round trip in slow start, then grows by one segment per
round trip. Growth counts acknowledged bytes, not ACKs, so delayed ACKs do not slow it down, and it stops when the
application is not filling the window.

**Receiving out of order.** Early data goes straight to its final place in the receive buffer, and a sorted list
records which ranges have arrived. Filling a hole only moves a pointer.

**Small packets.** Nagle's algorithm, delayed ACKs, and silly-window avoidance on both sides. If the peer's window
closes, a one-byte probe keeps checking, since the update that reopens it could be lost.

**Forged packets.** Initial sequence numbers come from a keyed hash (RFC 6528). A reset must match the expected sequence
number exactly; a near miss gets a challenge ACK (RFC 5961).

## Limitations

- No SACK, so many losses in one window are repaired one per round trip. The first two seconds of the plot show it.
- No TCP timestamps, no IPv6, no UDP sockets, no path MTU discovery. IP fragments are dropped.
- One thread, and timers scan every connection, which suits hundreds of connections rather than many thousands.
- ARP is unauthenticated, as in the standard, so a hostile machine on the same network could redirect traffic.
- Built to learn from and to be tested hard, not for production.
