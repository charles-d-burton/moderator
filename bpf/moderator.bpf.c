// SPDX-License-Identifier: GPL-2.0 OR MIT
// Moderator eBPF fast-path:
//   1. XDP ingress: immediately drops packets destined for blacklisted IPs.
//   2. TC ingress:
//      - Drops blacklisted IPs
//      - Passes whitelisted TLS-bypass & local gateway IPs untouched
//      - Handles UDP/443 QUIC according to quic_mode:
//          0 = passthrough, 1 = block (drop -> TCP TLS 1.3 fallback),
//          2 = inspect (mark with fwmark -> Go UDP TPROXY HTTP/3 MITM!)
//      - Marks uncategorized TCP HTTP (80) & HTTPS (443) flows with fwmark
//        so Linux policy routing delivers them to the Go TPROXY socket.
//      - Emits ring-buffer telemetry events to the Go control plane.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define STAT_XDP_TOTAL         0
#define STAT_XDP_DROPPED       1
#define STAT_TC_TOTAL          2
#define STAT_TC_DROPPED        3
#define STAT_TC_BYPASSED       4
#define STAT_TC_REDIRECTED     5
#define STAT_TC_QUIC_DROPPED   6
#define STAT_TC_QUIC_REDIRECT  7
#define STAT_MAX               8

#define EVENT_XDP_DROP         1
#define EVENT_TC_DROP          2
#define EVENT_TC_BYPASS        3
#define EVENT_TC_REDIRECT      4
#define EVENT_TC_QUIC_DROP     5
#define EVENT_TC_QUIC_REDIRECT 6

#define QUIC_MODE_PASSTHROUGH  0
#define QUIC_MODE_BLOCK        1
#define QUIC_MODE_INSPECT      2

struct moderator_config {
	__u32 proxy_mark;
	__u16 http_port;
	__u16 https_port;
	__u32 enable_redirect;
	__u32 emit_events;
	__u32 quic_mode;
	__u32 is_l3;
};

struct flow_event {
	__u32 src_ip;
	__u32 dst_ip;
	__u16 src_port;
	__u16 dst_port;
	__u8  proto;
	__u8  action;
	__u16 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 131072);
	__type(key, __u32);
	__type(value, __u64);
} blocked_ips SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u64);
} bypass_ips SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct moderator_config);
} config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void inc_stat(__u32 idx) {
	__u64 *cnt = bpf_map_lookup_elem(&stats_map, &idx);
	if (cnt) {
		__sync_fetch_and_add(cnt, 1);
	}
}

static __always_inline int is_ip_active(void *map, __u32 ip_be) {
	__u64 *expiry = bpf_map_lookup_elem(map, &ip_be);
	if (!expiry) {
		return 0;
	}
	if (*expiry == 0) {
		return 1;
	}
	__u64 now = bpf_ktime_get_ns();
	return now < *expiry;
}

static __always_inline void emit_flow_event(
	__u32 src_ip,
	__u32 dst_ip,
	__u16 src_port,
	__u16 dst_port,
	__u8 proto,
	__u8 action
) {
	struct flow_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		return;
	}
	ev->src_ip = src_ip;
	ev->dst_ip = dst_ip;
	ev->src_port = src_port;
	ev->dst_port = dst_port;
	ev->proto = proto;
	ev->action = action;
	ev->pad = 0;
	bpf_ringbuf_submit(ev, 0);
}

SEC("xdp")
int xdp_moderator_filter(struct xdp_md *ctx) {
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	__u32 zero = 0;
	struct moderator_config *cfg = bpf_map_lookup_elem(&config_map, &zero);

	struct iphdr *ip = NULL;
	if (cfg && cfg->is_l3) {
		ip = data;
		if ((void *)(ip + 1) > data_end) {
			return XDP_PASS;
		}
		if (ip->version != 4) {
			return XDP_PASS;
		}
	} else {
		struct ethhdr *eth = data;
		if ((void *)(eth + 1) > data_end) {
			return XDP_PASS;
		}
		if (eth->h_proto != bpf_htons(ETH_P_IP)) {
			return XDP_PASS;
		}
		ip = (void *)(eth + 1);
		if ((void *)(ip + 1) > data_end) {
			return XDP_PASS;
		}
	}

	inc_stat(STAT_XDP_TOTAL);

	if (is_ip_active(&blocked_ips, ip->daddr)) {
		inc_stat(STAT_XDP_DROPPED);
		if (cfg && cfg->emit_events) {
			emit_flow_event(ip->saddr, ip->daddr, 0, 0, ip->protocol, EVENT_XDP_DROP);
		}
		return XDP_DROP;
	}

	return XDP_PASS;
}

SEC("tc")
int tc_moderator_redirect(struct __sk_buff *skb) {
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	__u32 zero = 0;
	struct moderator_config *cfg = bpf_map_lookup_elem(&config_map, &zero);

	struct iphdr *ip = NULL;
	if (cfg && cfg->is_l3) {
		ip = data;
		if ((void *)(ip + 1) > data_end) {
			return TC_ACT_OK;
		}
		if (ip->version != 4) {
			return TC_ACT_OK;
		}
	} else {
		struct ethhdr *eth = data;
		if ((void *)(eth + 1) > data_end) {
			return TC_ACT_OK;
		}
		if (eth->h_proto != bpf_htons(ETH_P_IP)) {
			return TC_ACT_OK;
		}
		ip = (void *)(eth + 1);
		if ((void *)(ip + 1) > data_end) {
			return TC_ACT_OK;
		}
	}

	inc_stat(STAT_TC_TOTAL);

	// 1. Blacklist fast-drop at TC layer
	if (is_ip_active(&blocked_ips, ip->daddr)) {
		inc_stat(STAT_TC_DROPPED);
		if (cfg && cfg->emit_events) {
			emit_flow_event(ip->saddr, ip->daddr, 0, 0, ip->protocol, EVENT_TC_DROP);
		}
		return TC_ACT_SHOT;
	}

	__u32 ip_hdr_len = (__u32)ip->ihl * 4;
	if (ip_hdr_len < sizeof(struct iphdr) || ip_hdr_len > 60) {
		return TC_ACT_OK;
	}
	if ((void *)ip + ip_hdr_len > data_end) {
		return TC_ACT_OK;
	}

	__u16 https_port = cfg && cfg->https_port ? cfg->https_port : 443;

	// 2. UDP/443 QUIC / HTTP/3 handling (passthrough, block, or native TPROXY inspect)
	if (ip->protocol == IPPROTO_UDP && cfg && cfg->quic_mode != QUIC_MODE_PASSTHROUGH) {
		struct udphdr *udp = (void *)ip + ip_hdr_len;
		if ((void *)(udp + 1) > data_end) {
			return TC_ACT_OK;
		}
		if (bpf_ntohs(udp->dest) != https_port) {
			return TC_ACT_OK;
		}
		if (is_ip_active(&bypass_ips, ip->daddr)) {
			inc_stat(STAT_TC_BYPASSED);
			return TC_ACT_OK;
		}
		if (cfg->quic_mode == QUIC_MODE_BLOCK) {
			inc_stat(STAT_TC_QUIC_DROPPED);
			return TC_ACT_SHOT;
		}
		if (cfg->quic_mode == QUIC_MODE_INSPECT && cfg->proxy_mark != 0) {
			skb->mark = cfg->proxy_mark;
			inc_stat(STAT_TC_QUIC_REDIRECT);
			return TC_ACT_OK;
		}
		return TC_ACT_OK;
	}

	if (ip->protocol != IPPROTO_TCP) {
		return TC_ACT_OK;
	}

	struct tcphdr *tcp = (void *)ip + ip_hdr_len;
	if ((void *)(tcp + 1) > data_end) {
		return TC_ACT_OK;
	}

	__u16 dport = bpf_ntohs(tcp->dest);
	__u16 http_port = cfg && cfg->http_port ? cfg->http_port : 80;

	if (dport != http_port && dport != https_port) {
		return TC_ACT_OK;
	}

	// 3. Whitelisted / TLS-bypass / local gateway IPs skip proxy mark
	if (is_ip_active(&bypass_ips, ip->daddr)) {
		inc_stat(STAT_TC_BYPASSED);
		if (cfg && cfg->emit_events && tcp->syn && !tcp->ack) {
			emit_flow_event(ip->saddr, ip->daddr, bpf_ntohs(tcp->source), dport, IPPROTO_TCP, EVENT_TC_BYPASS);
		}
		return TC_ACT_OK;
	}

	// 4. Mark uncategorized HTTP/HTTPS traffic for Linux TPROXY delivery to Go proxy
	if (cfg && cfg->enable_redirect && cfg->proxy_mark != 0) {
		skb->mark = cfg->proxy_mark;
		inc_stat(STAT_TC_REDIRECTED);
		if (cfg->emit_events && tcp->syn && !tcp->ack) {
			emit_flow_event(ip->saddr, ip->daddr, bpf_ntohs(tcp->source), dport, IPPROTO_TCP, EVENT_TC_REDIRECT);
		}
	}

	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
