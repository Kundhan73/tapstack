#!/bin/bash
# Do the tests catch real bugs? Break one rule of the protocol at a time in a
# copy of the source, and expect the tests to fail.
cd "$(dirname "$0")/.." || exit 1
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mutant() { # name, file, perl substitution
  local d="$tmp/$1"; mkdir -p "$d"; cp -R src tests "$d"
  perl -0pi -e "$3" "$d/src/$2"
  if cmp -s "src/$2" "$d/src/$2"; then echo "BROKEN    $1: the pattern no longer matches"; return 1; fi
  ${CC:-gcc} -std=gnu11 -O2 -w "$d"/src/{util,ether,ip,tcp}.c "$d/tests/test.c" -o "$d/t" || return 1
  local by=
  for t in "unit" "sim 4000"; do
    { timeout 30 "$d/t" $t >"$d/out" 2>&1; } 2>/dev/null || by+=" ${t%% *} ($(grep -m1 -oE 'seed.*|CHECK.*' "$d/out" || echo hung));"
  done
  if [ -z "$by" ]; then echo "SURVIVED  $1"; return 1; fi
  echo "caught    $1:$by"
}
pids=()
go() { while [ "$(jobs -rp | wc -l)" -ge 4 ]; do sleep 0.1; done; mutant "$@" & pids+=($!); }
go sequence-wraparound    internal.h 's/\(int32_t\)\(a - b\) < 0/a < b/'
go no-checksum-check      tcp.c 's/s->stats.bad_checksum\+\+;\n        return;/s->stats.bad_checksum++;/'
go no-timeout             tcp.c 's/if \(c->t_rexmt && s->now >= c->t_rexmt\)/if (0)/'
go no-fast-retransmit     tcp.c 's/c->dupacks == 3 && /0 \&\& /'
go no-window-probe        tcp.c 's/if \(c->t_persist && s->now >= c->t_persist\)/if (0)/'
go ignore-peer-window     tcp.c 's/min32\(c->snd_wnd, cwnd\)/cwnd/'
go keep-duplicate-bytes   tcp.c 's/data \+= dup;//'
go forget-out-of-order    tcp.c 's/if \(add_range\(c, seq, seq \+ len\)\)/add_range(c, seq, seq + len);if (0)/'
go no-congestion-response tcp.c 's/\(c->snd_max - c->snd_una\) \/ 2/c->snd_max - c->snd_una/'
go no-backoff             tcp.c 's/rto \* 2 < RTO_MAX \? rto \* 2 : RTO_MAX/rto/'
go blind-reset            tcp.c 's/if \(g->seq == c->rcv_nxt\)\n            conn_kill/if (in_window)\n            conn_kill/'
go time-wait-reset        tcp.c 's/if \(c->state == TIME_WAIT\)\n            return;//'
go simultaneous-open-loop tcp.c 's/if \(c->state == SYN_RCVD && \(g->flags & \(SYN \| ACK\)\)/if (0 \&\& (g->flags \& (SYN | ACK))/'
rc=0; for p in "${pids[@]}"; do wait "$p" || rc=1; done; exit $rc
