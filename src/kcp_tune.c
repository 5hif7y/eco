// eco's starting state for a KCP stream (E12, long links). KCP exposes these fields in ikcp.h but
// has no API for them, and the defaults are tuned for short round trips:
//   - first retransmission timeout 200 ms (IKCP_RTO_DEF): on a longer round trip the first
//     segment "times out" before its acknowledgement arrives, and the loss handling halves the
//     slow-start threshold to 2 at once. TCP starts at 1 s (RFC 6298); the first sample replaces it.
//   - slow-start threshold 2 (IKCP_THRESH_INIT): no real slow start.
//   - congestion window 1. TCP starts with 10 (RFC 6928).
// KCP's own congestion control stays on: a loss still halves the window.
#include "../.eco-deps/kcp/ikcp.h"

void eco_kcp_start(void *kcp, unsigned int cwnd, unsigned int ssthresh, int rto_ms) {
    ikcpcb *k = (ikcpcb *)kcp;
    k->cwnd = cwnd;
    k->incr = cwnd * k->mss;
    k->ssthresh = ssthresh;
    k->rx_rto = rto_ms;
}
