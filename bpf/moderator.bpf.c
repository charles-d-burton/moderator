// SPDX-License-Identifier: GPL-2.0 OR MIT
// Moderator dual-stack (IPv4 + IPv6) eBPF fast-path with full Traffic Controls:
//   1. XDP ingress: immediately drops packets destined for blacklisted IPv4/IPv6 IPs.
//   2. TC ingress:
//      - Drops blacklisted IPv4/IPv6 IPs
//      - Passes whitelisted TLS-bypass & local gateway IPv4/IPv6 IPs untouched
//      - Enforces External DNS / DoT bypass blocking (UDP/TCP 53, TCP 853) when enabled
//      - Evaluates admin per-port allow/block overrides (`port_rules` hash map)
//      - Controls Plain HTTP (TCP/80): allow | inspect (TPROXY) | block
//      - Controls HTTPS (TCP/443): allow | inspect (TPROXY)
//      - Controls QUIC/HTTP3 (UDP/443): passthrough | block | inspect (UDP TPROXY)
//      - Controls all other non-web TCP/UDP/ICMP traffic: allow (default) | block (lockdown)

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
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
#define STAT_TC_DNS_BLOCKED    8
#define STAT_TC_OTHER_ALLOWED  9
#define STAT_TC_OTHER_DROPPED  10
#define STAT_MAX               11

#define EVENT_XDP_DROP         1
#define EVENT_TC_DROP          2
#define EVENT_TC_BYPASS        3
#define EVENT_TC_REDIRECT      4
#define EVENT_TC_QUIC_DROP     5
#define EVENT_TC_QUIC_REDIRECT 6

#define QUIC_MODE_PASSTHROUGH  0
#define QUIC_MODE_BLOCK        1
#define QUIC_MODE_INSPECT      2

#define HTTP_MODE_ALLOW        0
#define HTTP_MODE_INSPECT      1
#define HTTP_MODE_BLOCK        2

#define HTTPS_MODE_ALLOW       0
#define HTTPS_MODE_INSPECT     1

#define PORT_ACTION_ALLOW      1
#define PORT_ACTION_BLOCK      2

struct moderator_config {
	__u32 proxy_mark;
	__u16 http_port;
	__u16 https_port;
	__u32 enable_redirect;
	__u32 emit_events;
	__u32 quic_mode;
	__u32 is_l3;
	__u32 http_mode;
	__u32 https_mode;
	__u32 block_external_dns;
	__u32 default_other_block;
};

struct ipv6_key {
	__u8 addr[16];
};

struct port_key {
	__u16 port;
	__u8  proto; // IPPROTO_TCP (6), IPPROTO_UDP (17), or 0 (any)
	__u8  pad;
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
	__type(key, struct ipv6_key);
	__type(value, __u64);
} blocked_ips6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u64);
} bypass_ips SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__type(key, struct ipv6_key);
	__type(value, __u64);
} bypass_ips6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 2048);
	__type(key, struct port_key);
	__type(value, __u8);
} port_rules SEC(".maps");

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

static __always_inline int is_ipv6_active(void *map, const struct in6_addr *addr) {
	struct ipv6_key key;
	__builtin_memcpy(&key.addr, addr, 16);
	__u64 *expiry = bpf_map_lookup_elem(map, &key);
	if (!expiry) {
		return 0;
	}
	if (*expiry == 0) {
		return 1;
	}
	__u64 now = bpf_ktime_get_ns();
	return now < *expiry;
}

static __always_inline __u8 lookup_port_rule(__u16 port, __u8 proto) {
	struct port_key key = { .port = port, .proto = proto, .pad = 0 };
	__u8 *act = bpf_map_lookup_elem(&port_rules, &key);
	if (act) {
		return *act;
	}
	key.proto = 0;
	act = bpf_map_lookup_elem(&port_rules, &key);
	if (act) {
		return *act;
	}
	return 0;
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

	void *l3 = data;
	__u8 ip_ver = 0;

	if (cfg && cfg->is_l3) {
		if (data + 1 > data_end) {
			return XDP_PASS;
		}
		ip_ver = (*(__u8 *)data) >> 4;
	} else {
		struct ethhdr *eth = data;
		if ((void *)(eth + 1) > data_end) {
			return XDP_PASS;
		}
		if (eth->h_proto == bpf_htons(ETH_P_IP)) {
			ip_ver = 4;
		} else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
			ip_ver = 6;
		} else {
			return XDP_PASS;
		}
		l3 = (void *)(eth + 1);
	}

	if (ip_ver == 4) {
		struct iphdr *ip = l3;
		if ((void *)(ip + 1) > data_end) {
			return XDP_PASS;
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

	if (ip_ver == 6) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > data_end) {
			return XDP_PASS;
		}
		inc_stat(STAT_XDP_TOTAL);
		if (is_ipv6_active(&blocked_ips6, &ip6->daddr)) {
			inc_stat(STAT_XDP_DROPPED);
			return XDP_DROP;
		}
		return XDP_PASS;
	}

	return XDP_PASS;
}

static __always_inline int handle_tc_l4(
	struct __sk_buff *skb,
	struct moderator_config *cfg,
	void *l4,
	void *data_end,
	__u8 proto,
	int bypassed,
	__u32 src_ip4,
	__u32 dst_ip4,
	int emit_v4_event
) {
	// Traffic destined to local gateway IPs or explicit TLS-bypass IPs always passes untouched.
	if (bypassed) {
		inc_stat(STAT_TC_BYPASSED);
		return TC_ACT_OK;
	}

	__u16 http_port = cfg && cfg->http_port ? cfg->http_port : 80;
	__u16 https_port = cfg && cfg->https_port ? cfg->https_port : 443;

	if (proto == IPPROTO_UDP) {
		struct udphdr *udp = l4;
		if ((void *)(udp + 1) > data_end) {
			return TC_ACT_OK;
		}
		__u16 dport = bpf_ntohs(udp->dest);

		// External DNS bypass prevention (UDP/53 to non-gateway IPs)
		if (dport == 53 && cfg && cfg->block_external_dns) {
			inc_stat(STAT_TC_DNS_BLOCKED);
			return TC_ACT_SHOT;
		}

		// Explicit per-port admin override
		__u8 pact = lookup_port_rule(dport, IPPROTO_UDP);
		if (pact == PORT_ACTION_BLOCK) {
			inc_stat(STAT_TC_OTHER_DROPPED);
			return TC_ACT_SHOT;
		}
		if (pact == PORT_ACTION_ALLOW && dport != https_port) {
			inc_stat(STAT_TC_OTHER_ALLOWED);
			return TC_ACT_OK;
		}

		// UDP/443 QUIC / HTTP/3 handling
		if (dport == https_port && cfg) {
			if (cfg->quic_mode == QUIC_MODE_BLOCK) {
				inc_stat(STAT_TC_QUIC_DROPPED);
				return TC_ACT_SHOT;
			}
			if (cfg->quic_mode == QUIC_MODE_INSPECT && cfg->proxy_mark != 0) {
				skb->mark = cfg->proxy_mark;
				inc_stat(STAT_TC_QUIC_REDIRECT);
				return TC_ACT_OK;
			}
			inc_stat(STAT_TC_OTHER_ALLOWED);
			return TC_ACT_OK;
		}

		// All other UDP ports
		if (cfg && cfg->default_other_block) {
			inc_stat(STAT_TC_OTHER_DROPPED);
			return TC_ACT_SHOT;
		}
		inc_stat(STAT_TC_OTHER_ALLOWED);
		return TC_ACT_OK;
	}

	if (proto == IPPROTO_TCP) {
		struct tcphdr *tcp = l4;
		if ((void *)(tcp + 1) > data_end) {
			return TC_ACT_OK;
		}
		__u16 dport = bpf_ntohs(tcp->dest);

		// External DNS (TCP/53) and DNS-over-TLS (TCP/853) bypass prevention
		if ((dport == 53 || dport == 853) && cfg && cfg->block_external_dns) {
			inc_stat(STAT_TC_DNS_BLOCKED);
			return TC_ACT_SHOT;
		}

		// Explicit per-port admin override
		__u8 pact = lookup_port_rule(dport, IPPROTO_TCP);
		if (pact == PORT_ACTION_BLOCK) {
			inc_stat(STAT_TC_OTHER_DROPPED);
			return TC_ACT_SHOT;
		}
		if (pact == PORT_ACTION_ALLOW && dport != http_port && dport != https_port) {
			inc_stat(STAT_TC_OTHER_ALLOWED);
			return TC_ACT_OK;
		}

		// Plain HTTP (TCP/80)
		if (dport == http_port) {
			if (!cfg || cfg->http_mode == HTTP_MODE_INSPECT) {
				if (cfg && cfg->enable_redirect && cfg->proxy_mark != 0) {
					skb->mark = cfg->proxy_mark;
					inc_stat(STAT_TC_REDIRECTED);
					if (emit_v4_event && cfg->emit_events && tcp->syn && !tcp->ack) {
						emit_flow_event(src_ip4, dst_ip4, bpf_ntohs(tcp->source), dport, IPPROTO_TCP, EVENT_TC_REDIRECT);
					}
				}
				return TC_ACT_OK;
			}
			if (cfg->http_mode == HTTP_MODE_BLOCK) {
				inc_stat(STAT_TC_OTHER_DROPPED);
				return TC_ACT_SHOT;
			}
			// HTTP_MODE_ALLOW: pass directly without TPROXY/AI interception
			inc_stat(STAT_TC_OTHER_ALLOWED);
			return TC_ACT_OK;
		}

		// HTTPS (TCP/443)
		if (dport == https_port) {
			if (!cfg || cfg->https_mode == HTTPS_MODE_INSPECT) {
				if (cfg && cfg->enable_redirect && cfg->proxy_mark != 0) {
					skb->mark = cfg->proxy_mark;
					inc_stat(STAT_TC_REDIRECTED);
					if (emit_v4_event && cfg->emit_events && tcp->syn && !tcp->ack) {
						emit_flow_event(src_ip4, dst_ip4, bpf_ntohs(tcp->source), dport, IPPROTO_TCP, EVENT_TC_REDIRECT);
					}
				}
				return TC_ACT_OK;
			}
			// HTTPS_MODE_ALLOW: pass directly (DNS & IP blacklists still enforced!)
			inc_stat(STAT_TC_OTHER_ALLOWED);
			return TC_ACT_OK;
		}

		// All other TCP ports (SSH, IMAP/SMTP, custom school apps, etc.)
		if (cfg && cfg->default_other_block) {
			inc_stat(STAT_TC_OTHER_DROPPED);
			return TC_ACT_SHOT;
		}
		inc_stat(STAT_TC_OTHER_ALLOWED);
		return TC_ACT_OK;
	}

	// ICMP / ICMPv6 and other IP protocols
	inc_stat(STAT_TC_OTHER_ALLOWED);
	return TC_ACT_OK;
}

SEC("tc")
int tc_moderator_redirect(struct __sk_buff *skb) {
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	__u32 zero = 0;
	struct moderator_config *cfg = bpf_map_lookup_elem(&config_map, &zero);

	void *l3 = data;
	__u8 ip_ver = 0;

	if (cfg && cfg->is_l3) {
		if (data + 1 > data_end) {
			return TC_ACT_OK;
		}
		ip_ver = (*(__u8 *)data) >> 4;
	} else {
		struct ethhdr *eth = data;
		if ((void *)(eth + 1) > data_end) {
			return TC_ACT_OK;
		}
		if (eth->h_proto == bpf_htons(ETH_P_IP)) {
			ip_ver = 4;
		} else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
			ip_ver = 6;
		} else {
			return TC_ACT_OK;
		}
		l3 = (void *)(eth + 1);
	}

	if (ip_ver == 4) {
		struct iphdr *ip = l3;
		if ((void *)(ip + 1) > data_end) {
			return TC_ACT_OK;
		}
		inc_stat(STAT_TC_TOTAL);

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
		void *l4 = (void *)ip + ip_hdr_len;
		if (l4 > data_end) {
			return TC_ACT_OK;
		}

		int bypassed = is_ip_active(&bypass_ips, ip->daddr);
		return handle_tc_l4(skb, cfg, l4, data_end, ip->protocol, bypassed, ip->saddr, ip->daddr, 1);
	}

	if (ip_ver == 6) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > data_end) {
			return TC_ACT_OK;
		}
		inc_stat(STAT_TC_TOTAL);

		if (is_ipv6_active(&blocked_ips6, &ip6->daddr)) {
			inc_stat(STAT_TC_DROPPED);
			return TC_ACT_SHOT;
		}

		void *l4 = (void *)(ip6 + 1);
		int bypassed = is_ipv6_active(&bypass_ips6, &ip6->daddr);
		return handle_tc_l4(skb, cfg, l4, data_end, ip6->nexthdr, bypassed, 0, 0, 0);
	}

	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
