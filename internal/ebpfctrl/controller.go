package ebpfctrl

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/charles-d-burton/moderator/internal/config"
)

//go:embed moderator_bpfel.o
var bpfELF []byte

const (
	statXDPTotal         uint32 = 0
	statXDPDropped       uint32 = 1
	statTCTotal          uint32 = 2
	statTCDropped        uint32 = 3
	statTCBypassed       uint32 = 4
	statTCRedirected     uint32 = 5
	statTCQUICDropped    uint32 = 6
	statTCQUICRedirected uint32 = 7
	statTCDNSBlocked     uint32 = 8
	statTCOtherAllowed   uint32 = 9
	statTCOtherDropped   uint32 = 10
)

const (
	quicModePassthrough uint32 = 0
	quicModeBlock       uint32 = 1
	quicModeInspect     uint32 = 2

	httpModeAllow   uint32 = 0
	httpModeInspect uint32 = 1
	httpModeBlock   uint32 = 2

	httpsModeAllow   uint32 = 0
	httpsModeInspect uint32 = 1

	portActionAllow uint8 = 1
	portActionBlock uint8 = 2
)

// Atomic state bitmask manipulated with Go 1.23+ atomic.Uint32.Or / .And.
const (
	flagActive uint32 = 1 << iota
	flagXDPAttached
	flagTCAttached
	flagSingleNIC
	flagL3
)

type bpfConfig struct {
	ProxyMark         uint32
	HTTPPort          uint16
	HTTPSPort         uint16
	EnableRedirect    uint32
	EmitEvents        uint32
	QUICMode          uint32
	IsL3              uint32
	HTTPMode          uint32
	HTTPSMode         uint32
	BlockExternalDNS  uint32
	DefaultOtherBlock uint32
}

type bpfPortKey struct {
	Port  uint16
	Proto uint8
	Pad   uint8
}

type FlowEvent struct {
	SrcIP   net.IP `json:"src_ip"`
	DstIP   net.IP `json:"dst_ip"`
	SrcPort uint16 `json:"src_port"`
	DstPort uint16 `json:"dst_port"`
	Proto   uint8  `json:"proto"`
	Action  string `json:"action"`
}

type Stats struct {
	Active           bool   `json:"active"`
	Interface        string `json:"interface"`
	SingleNIC        bool   `json:"single_nic"`
	IsL3             bool   `json:"is_l3"`
	XDPAttached      bool   `json:"xdp_attached"`
	TCAttached       bool   `json:"tc_attached"`
	XDPTotal      uint64 `json:"xdp_total"`
	XDPDropped    uint64 `json:"xdp_dropped"`
	TCTotal       uint64 `json:"tc_total"`
	TCDropped     uint64 `json:"tc_dropped"`
	TCBypassed    uint64 `json:"tc_bypassed"`
	TCRedirected  uint64 `json:"tc_redirected"`
	TCQUICDropped      uint64 `json:"tc_quic_dropped"`
	TCQUICRedirected   uint64 `json:"tc_quic_redirected"`
	TCDNSBlocked       uint64 `json:"tc_dns_blocked"`
	TCOtherAllowed     uint64 `json:"tc_other_allowed"`
	TCOtherDropped     uint64 `json:"tc_other_dropped"`
	QUICMode           string `json:"quic_mode"`
	HTTPMode           string `json:"http_mode"`
	HTTPSMode          string `json:"https_mode"`
	DefaultOtherAction string `json:"default_other_action"`
	Error              string `json:"error,omitempty"`
}

// bpfMapRefs is published atomically via atomic.Pointer so hot-path IP map
// updates and per-CPU stat reads happen lock-free with zero channel hops.
type bpfMapRefs struct {
	blockedMap   *ebpf.Map
	blockedMap6  *ebpf.Map
	bypassMap    *ebpf.Map
	bypassMap6   *ebpf.Map
	portRulesMap *ebpf.Map
	configMap    *ebpf.Map
	statsMap     *ebpf.Map
}

type lifecycleState struct {
	coll    *ebpf.Collection
	xdpLink link.Link
	tcLink  link.Link
	rb      *ringbuf.Reader
}

type ctrlCmdKind uint8

const (
	cmdStart ctrlCmdKind = iota
	cmdClose
)

type ctrlCmd struct {
	kind    ctrlCmdKind
	ctx     context.Context
	errResp chan error
}

// Controller manages the lifecycle and maps of the Moderator XDP/TC eBPF programs
// using a channel actor for attach/close lifecycle and lock-free atomics
// (atomic.Pointer + atomic.Uint32.Or/And) for hot-path map/stats access.
type Controller struct {
	cfg           config.EBPFConfig
	logger        *slog.Logger
	cmdCh         chan ctrlCmd
	flags         atomic.Uint32
	resolvedIface atomic.Pointer[string]
	trafficPolicy atomic.Pointer[config.TrafficPolicy]
	maps          atomic.Pointer[bpfMapRefs]
	attachErr     atomic.Pointer[string]
	onEvent       atomic.Pointer[func(FlowEvent)]
}

func New(cfg config.EBPFConfig, logger *slog.Logger) *Controller {
	if logger == nil {
		logger = slog.Default()
	}
	pol := normalizeTrafficPolicy(cfg.Traffic, cfg.QUICMode, cfg.BlockQUIC)
	c := &Controller{
		cfg:    cfg,
		logger: logger,
		cmdCh:  make(chan ctrlCmd, 8),
	}
	c.trafficPolicy.Store(&pol)
	go c.runLifecycleActor()
	return c
}

// TrafficPolicy returns the active network traffic control policy lock-free.
func (c *Controller) TrafficPolicy() config.TrafficPolicy {
	if p := c.trafficPolicy.Load(); p != nil {
		return *p
	}
	return normalizeTrafficPolicy(c.cfg.Traffic, c.cfg.QUICMode, c.cfg.BlockQUIC)
}

// ApplyTrafficPolicy updates HTTP, HTTPS, QUIC, External DNS, non-web default,
// and per-port eBPF maps live without restarting the server.
func (c *Controller) ApplyTrafficPolicy(pol config.TrafficPolicy) error {
	pol = normalizeTrafficPolicy(pol, pol.QUICMode, false)
	c.trafficPolicy.Store(&pol)

	refs := c.maps.Load()
	if c.flags.Load()&flagActive == 0 || refs == nil {
		return nil
	}
	if err := c.writeConfigMap(refs.configMap, pol); err != nil {
		return err
	}
	if err := c.syncPortRulesMap(refs.portRulesMap, pol.PortRules); err != nil {
		return err
	}
	c.logger.Info("eBPF traffic policy updated live",
		"http_mode", pol.HTTPMode,
		"https_mode", pol.HTTPSMode,
		"quic_mode", pol.QUICMode,
		"block_external_dns", pol.BlockExternalDNS,
		"default_other_action", pol.DefaultOtherAction,
		"port_rules", len(pol.PortRules),
	)
	return nil
}

// LoadSpec parses and validates the embedded eBPF ELF without requiring root privileges.
func LoadSpec() (*ebpf.CollectionSpec, error) {
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfELF))
}

func (c *Controller) SetEventHandler(fn func(FlowEvent)) {
	if fn == nil {
		c.onEvent.Store(nil)
		return
	}
	c.onEvent.Store(&fn)
}

func (c *Controller) runLifecycleActor() {
	var st lifecycleState
	for cmd := range c.cmdCh {
		switch cmd.kind {
		case cmdStart:
			cmd.errResp <- c.handleStart(cmd.ctx, &st)
		case cmdClose:
			cmd.errResp <- c.handleClose(&st)
		}
	}
}

func (c *Controller) Start(ctx context.Context) error {
	ch := make(chan error, 1)
	c.cmdCh <- ctrlCmd{kind: cmdStart, ctx: ctx, errResp: ch}
	return <-ch
}

func (c *Controller) Close() error {
	ch := make(chan error, 1)
	c.cmdCh <- ctrlCmd{kind: cmdClose, errResp: ch}
	return <-ch
}

func (c *Controller) handleStart(ctx context.Context, st *lifecycleState) error {
	if !c.cfg.Enabled {
		c.logger.Info("eBPF fast-path disabled by configuration (running in userspace proxy mode)")
		return nil
	}

	if err := c.startKernel(ctx, st); err != nil {
		msg := err.Error()
		c.attachErr.Store(&msg)
		if c.cfg.RequireAttach {
			return err
		}
		c.logger.Warn("eBPF fast-path unavailable; continuing in userspace proxy mode", "err", err)
		return nil
	}
	return nil
}

func (c *Controller) startKernel(ctx context.Context, st *lifecycleState) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock rlimit: %w", err)
	}

	ifaceName, singleNIC, err := DetectGatewayInterface(c.cfg.Interface)
	if err != nil {
		return err
	}
	c.resolvedIface.Store(&ifaceName)
	if singleNIC {
		c.flags.Or(flagSingleNIC)
	} else {
		c.flags.And(^flagSingleNIC)
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("lookup interface %q: %w", ifaceName, err)
	}
	// Layer-3 tunnel interfaces (WireGuard wg0, TUN) carry raw IP packets with no
	// 14-byte Ethernet header (len(HardwareAddr) == 0).
	isL3 := len(iface.HardwareAddr) == 0
	if isL3 {
		c.flags.Or(flagL3)
	} else {
		c.flags.And(^flagL3)
	}

	spec, err := LoadSpec()
	if err != nil {
		return fmt.Errorf("load eBPF ELF spec: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("create eBPF collection (requires CAP_BPF/CAP_NET_ADMIN): %w", err)
	}

	st.coll = coll
	configMap := coll.Maps["config_map"]
	portRulesMap := coll.Maps["port_rules"]
	eventsMap := coll.Maps["events"]

	mark := c.cfg.ProxyMark
	if mark == 0 {
		mark = 1
	}
	pol := c.TrafficPolicy()
	if err := c.writeConfigMap(configMap, pol); err != nil {
		_ = c.handleClose(st)
		return fmt.Errorf("populate config_map: %w", err)
	}
	if err := c.syncPortRulesMap(portRulesMap, pol.PortRules); err != nil {
		_ = c.handleClose(st)
		return fmt.Errorf("populate port_rules: %w", err)
	}

	if c.cfg.AttachXDP {
		xdpProg := coll.Programs["xdp_moderator_filter"]
		l, err := link.AttachXDP(link.XDPOptions{
			Program:   xdpProg,
			Interface: iface.Index,
			Flags:     link.XDPGenericMode,
		})
		if err != nil {
			_ = c.handleClose(st)
			return fmt.Errorf("attach XDP to %s: %w", ifaceName, err)
		}
		st.xdpLink = l
		c.flags.Or(flagXDPAttached)
	}

	if c.cfg.AttachTC {
		tcProg := coll.Programs["tc_moderator_redirect"]
		l, err := link.AttachTCX(link.TCXOptions{
			Program:   tcProg,
			Interface: iface.Index,
			Attach:    ebpf.AttachTCXIngress,
		})
		if err != nil {
			_ = c.handleClose(st)
			return fmt.Errorf("attach TCX ingress to %s: %w", ifaceName, err)
		}
		st.tcLink = l
		c.flags.Or(flagTCAttached)
	}

	if eventsMap != nil {
		rb, err := ringbuf.NewReader(eventsMap)
		if err == nil {
			st.rb = rb
			go c.consumeEvents(ctx, rb)
		}
	}

	bypassMap := coll.Maps["bypass_ips"]
	bypassMap6 := coll.Maps["bypass_ips6"]
	// Auto-exclude all local host IPv4 & IPv6 addresses from TC TPROXY redirection & QUIC drops
	// so single-NIC (LAN == WAN) and dual-stack gateways never intercept traffic destined for the host itself.
	for _, ip := range localHostIPs() {
		if ip.To4() != nil {
			if bypassMap != nil {
				if err := putIPMap(bypassMap, ip, 0); err == nil {
					c.logger.Info("added local gateway IP to eBPF bypass_ips", "ip", ip.String())
				}
			}
		} else if ip.To16() != nil && bypassMap6 != nil {
			if err := putIPv6Map(bypassMap6, ip, 0); err == nil {
				c.logger.Info("added local gateway IPv6 to eBPF bypass_ips6", "ip", ip.String())
			}
		}
	}

	c.maps.Store(&bpfMapRefs{
		blockedMap:   coll.Maps["blocked_ips"],
		blockedMap6:  coll.Maps["blocked_ips6"],
		bypassMap:    bypassMap,
		bypassMap6:   bypassMap6,
		portRulesMap: portRulesMap,
		configMap:    configMap,
		statsMap:     coll.Maps["stats_map"],
	})
	c.flags.Or(flagActive)
	// Configure IPv4 TPROXY kernel sysctls automatically on Linux:
	//   - rp_filter=0 on all/default/lo/<iface>
	//   - accept_local=1 on <iface> and all (CRITICAL on hosts with Tailscale or
	//     WireGuard where src_valid_mark=1 causes fib_validate_source to treat
	//     fwmark-routed IPv4 SYNs as martian sources even when rp_filter=0!).
	configureLinuxTPROXYSysctls(ifaceName, c.logger)

	f := c.flags.Load()
	c.logger.Info("eBPF fast-path attached",
		"interface", ifaceName,
		"is_l3", isL3,
		"single_nic", singleNIC,
		"xdp", f&flagXDPAttached != 0,
		"tc", f&flagTCAttached != 0,
		"proxy_mark", mark,
	)
	return nil
}

func configureLinuxTPROXYSysctls(ifaceName string, logger *slog.Logger) {
	for _, dev := range []string{"all", "default", "lo", ifaceName} {
		setSysctlIfDifferent("/proc/sys/net/ipv4/conf/"+dev+"/rp_filter", "0", "rp_filter", dev, logger)
	}
	for _, dev := range []string{"all", ifaceName} {
		setSysctlIfDifferent("/proc/sys/net/ipv4/conf/"+dev+"/accept_local", "1", "accept_local", dev, logger)
	}
}

func setSysctlIfDifferent(path, want, name, dev string, logger *slog.Logger) {
	cur, err := os.ReadFile(path)
	if err != nil {
		return
	}
	prev := strings.TrimSpace(string(cur))
	if prev != want {
		if err := os.WriteFile(path, []byte(want+"\n"), 0o644); err == nil {
			logger.Info("configured IPv4 sysctl for TPROXY compatibility", "sysctl", name, "interface", dev, "previous", prev, "value", want)
		}
	}
}

func (c *Controller) consumeEvents(ctx context.Context, rb *ringbuf.Reader) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		rec, err := rb.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		if len(rec.RawSample) < 16 {
			continue
		}
		raw := rec.RawSample
		ev := FlowEvent{
			SrcIP:   net.IPv4(raw[0], raw[1], raw[2], raw[3]),
			DstIP:   net.IPv4(raw[4], raw[5], raw[6], raw[7]),
			SrcPort: binary.LittleEndian.Uint16(raw[8:10]),
			DstPort: binary.LittleEndian.Uint16(raw[10:12]),
			Proto:   raw[12],
			Action:  actionName(raw[13]),
		}
		if fnPtr := c.onEvent.Load(); fnPtr != nil && *fnPtr != nil {
			(*fnPtr)(ev)
		}
	}
}

func (c *Controller) writeConfigMap(m *ebpf.Map, pol config.TrafficPolicy) error {
	if m == nil {
		return nil
	}
	mark := c.cfg.ProxyMark
	if mark == 0 {
		mark = 1
	}
	var isL3Val, blockDNS, otherBlock uint32
	if c.flags.Load()&flagL3 != 0 {
		isL3Val = 1
	}
	if pol.BlockExternalDNS {
		blockDNS = 1
	}
	if pol.DefaultOtherAction == "block" {
		otherBlock = 1
	}
	bcfg := bpfConfig{
		ProxyMark:         mark,
		HTTPPort:          80,
		HTTPSPort:         443,
		EnableRedirect:    1,
		EmitEvents:        1,
		QUICMode:          parseQUICMode(pol.QUICMode, false),
		IsL3:              isL3Val,
		HTTPMode:          parseHTTPMode(pol.HTTPMode),
		HTTPSMode:         parseHTTPSMode(pol.HTTPSMode),
		BlockExternalDNS:  blockDNS,
		DefaultOtherBlock: otherBlock,
	}
	zero := uint32(0)
	return m.Put(&zero, &bcfg)
}

func (c *Controller) syncPortRulesMap(m *ebpf.Map, rules []config.PortRule) error {
	if m == nil {
		return nil
	}
	// Clear existing entries first.
	var keys []bpfPortKey
	var k bpfPortKey
	var v uint8
	iter := m.Iterate()
	for iter.Next(&k, &v) {
		keys = append(keys, k)
	}
	for _, old := range keys {
		_ = m.Delete(&old)
	}
	for _, r := range rules {
		if r.Port == 0 {
			continue
		}
		var proto uint8
		switch strings.ToLower(strings.TrimSpace(r.Proto)) {
		case "tcp":
			proto = 6
		case "udp":
			proto = 17
		default:
			proto = 0
		}
		act := portActionAllow
		if strings.EqualFold(strings.TrimSpace(r.Action), "block") {
			act = portActionBlock
		}
		pk := bpfPortKey{Port: r.Port, Proto: proto}
		if err := m.Put(&pk, &act); err != nil {
			return err
		}
	}
	return nil
}

func normalizeTrafficPolicy(pol config.TrafficPolicy, fallbackQUIC string, legacyBlockQUIC bool) config.TrafficPolicy {
	pol.HTTPMode = strings.ToLower(strings.TrimSpace(pol.HTTPMode))
	if pol.HTTPMode != "allow" && pol.HTTPMode != "block" && pol.HTTPMode != "inspect" {
		pol.HTTPMode = "inspect"
	}
	pol.HTTPSMode = strings.ToLower(strings.TrimSpace(pol.HTTPSMode))
	if pol.HTTPSMode != "allow" && pol.HTTPSMode != "inspect" {
		pol.HTTPSMode = "inspect"
	}
	q := strings.ToLower(strings.TrimSpace(pol.QUICMode))
	if q == "" {
		q = strings.ToLower(strings.TrimSpace(fallbackQUIC))
	}
	if q != "inspect" && q != "block" && q != "passthrough" {
		if legacyBlockQUIC {
			q = "block"
		} else {
			q = "inspect"
		}
	}
	pol.QUICMode = q
	pol.DefaultOtherAction = strings.ToLower(strings.TrimSpace(pol.DefaultOtherAction))
	if pol.DefaultOtherAction != "block" {
		pol.DefaultOtherAction = "allow"
	}
	return pol
}

func parseHTTPMode(mode string) uint32 {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "allow":
		return httpModeAllow
	case "block":
		return httpModeBlock
	default:
		return httpModeInspect
	}
}

func parseHTTPSMode(mode string) uint32 {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "allow":
		return httpsModeAllow
	default:
		return httpsModeInspect
	}
}

func parseQUICMode(mode string, legacyBlock bool) uint32 {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "inspect":
		return quicModeInspect
	case "passthrough":
		return quicModePassthrough
	case "block":
		return quicModeBlock
	default:
		if legacyBlock {
			return quicModeBlock
		}
		return quicModePassthrough
	}
}

func actionName(code uint8) string {
	switch code {
	case 1:
		return "xdp_drop"
	case 2:
		return "tc_drop"
	case 3:
		return "tc_bypass"
	case 4:
		return "tc_redirect"
	case 5:
		return "tc_quic_drop"
	case 6:
		return "tc_quic_redirect"
	default:
		return "unknown"
	}
}

// AddBlockedIP inserts an IPv4 or IPv6 address into the kernel blocked map lock-free.
func (c *Controller) AddBlockedIP(ip net.IP, ttl time.Duration) error {
	if c.flags.Load()&flagActive == 0 || ip == nil {
		return nil
	}
	refs := c.maps.Load()
	if refs == nil {
		return nil
	}
	if ip.To4() != nil {
		if refs.blockedMap == nil {
			return nil
		}
		return putIPMap(refs.blockedMap, ip, ttl)
	}
	if refs.blockedMap6 == nil {
		return nil
	}
	return putIPv6Map(refs.blockedMap6, ip, ttl)
}

func (c *Controller) RemoveBlockedIP(ip net.IP) error {
	if c.flags.Load()&flagActive == 0 || ip == nil {
		return nil
	}
	refs := c.maps.Load()
	if refs == nil {
		return nil
	}
	if ip.To4() != nil {
		if refs.blockedMap == nil {
			return nil
		}
		return delIPMap(refs.blockedMap, ip)
	}
	if refs.blockedMap6 == nil {
		return nil
	}
	return delIPv6Map(refs.blockedMap6, ip)
}

// AddBypassIP inserts an IPv4 or IPv6 address into the kernel bypass map lock-free.
func (c *Controller) AddBypassIP(ip net.IP, ttl time.Duration) error {
	if c.flags.Load()&flagActive == 0 || ip == nil {
		return nil
	}
	refs := c.maps.Load()
	if refs == nil {
		return nil
	}
	if ip.To4() != nil {
		if refs.bypassMap == nil {
			return nil
		}
		return putIPMap(refs.bypassMap, ip, ttl)
	}
	if refs.bypassMap6 == nil {
		return nil
	}
	return putIPv6Map(refs.bypassMap6, ip, ttl)
}

func (c *Controller) RemoveBypassIP(ip net.IP) error {
	if c.flags.Load()&flagActive == 0 || ip == nil {
		return nil
	}
	refs := c.maps.Load()
	if refs == nil {
		return nil
	}
	if ip.To4() != nil {
		if refs.bypassMap == nil {
			return nil
		}
		return delIPMap(refs.bypassMap, ip)
	}
	if refs.bypassMap6 == nil {
		return nil
	}
	return delIPv6Map(refs.bypassMap6, ip)
}

// Stats reads eBPF state and per-CPU packet counters lock-free.
func (c *Controller) Stats() Stats {
	f := c.flags.Load()
	iface := c.cfg.Interface
	if p := c.resolvedIface.Load(); p != nil && *p != "" {
		iface = *p
	}
	pol := c.TrafficPolicy()
	out := Stats{
		Active:             f&flagActive != 0,
		Interface:          iface,
		SingleNIC:          f&flagSingleNIC != 0,
		IsL3:               f&flagL3 != 0,
		XDPAttached:        f&flagXDPAttached != 0,
		TCAttached:         f&flagTCAttached != 0,
		QUICMode:           pol.QUICMode,
		HTTPMode:           pol.HTTPMode,
		HTTPSMode:          pol.HTTPSMode,
		DefaultOtherAction: pol.DefaultOtherAction,
	}
	if errPtr := c.attachErr.Load(); errPtr != nil {
		out.Error = *errPtr
	}
	refs := c.maps.Load()
	if !out.Active || refs == nil || refs.statsMap == nil {
		return out
	}
	out.XDPTotal = readPerCPUSum(refs.statsMap, statXDPTotal)
	out.XDPDropped = readPerCPUSum(refs.statsMap, statXDPDropped)
	out.TCTotal = readPerCPUSum(refs.statsMap, statTCTotal)
	out.TCDropped = readPerCPUSum(refs.statsMap, statTCDropped)
	out.TCBypassed = readPerCPUSum(refs.statsMap, statTCBypassed)
	out.TCRedirected = readPerCPUSum(refs.statsMap, statTCRedirected)
	out.TCQUICDropped = readPerCPUSum(refs.statsMap, statTCQUICDropped)
	out.TCQUICRedirected = readPerCPUSum(refs.statsMap, statTCQUICRedirected)
	out.TCDNSBlocked = readPerCPUSum(refs.statsMap, statTCDNSBlocked)
	out.TCOtherAllowed = readPerCPUSum(refs.statsMap, statTCOtherAllowed)
	out.TCOtherDropped = readPerCPUSum(refs.statsMap, statTCOtherDropped)
	return out
}

func (c *Controller) handleClose(st *lifecycleState) error {
	c.flags.And(^(flagActive | flagXDPAttached | flagTCAttached))
	c.maps.Store(nil)
	var errs []error
	if st.rb != nil {
		errs = append(errs, st.rb.Close())
		st.rb = nil
	}
	if st.xdpLink != nil {
		errs = append(errs, st.xdpLink.Close())
		st.xdpLink = nil
	}
	if st.tcLink != nil {
		errs = append(errs, st.tcLink.Close())
		st.tcLink = nil
	}
	if st.coll != nil {
		st.coll.Close()
		st.coll = nil
	}
	return errors.Join(errs...)
}

func putIPMap(m *ebpf.Map, ip net.IP, ttl time.Duration) error {
	key, ok := ipv4ToKey(ip)
	if !ok {
		return nil
	}
	expiry := expiryKtime(ttl)
	return m.Put(&key, &expiry)
}

func delIPMap(m *ebpf.Map, ip net.IP) error {
	key, ok := ipv4ToKey(ip)
	if !ok {
		return nil
	}
	err := m.Delete(&key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func readPerCPUSum(m *ebpf.Map, key uint32) uint64 {
	var perCPU []uint64
	if err := m.Lookup(&key, &perCPU); err != nil {
		return 0
	}
	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return sum
}

func ipv4ToKey(ip net.IP) (uint32, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return binary.LittleEndian.Uint32(v4), true
}

// DetectGatewayInterface resolves the target LAN interface and detects whether
// the host is operating in single-NIC mode (LAN == WAN).
// When configured is "" or "auto", it inspects active non-virtual IPv4 interfaces
// and Linux's default route (/proc/net/route) to pick the right interface automatically.
func DetectGatewayInterface(configured string) (ifaceName string, singleNIC bool, err error) {
	candidates := activePhysicalIPv4Interfaces()
	defaultIface := defaultRouteInterface()

	cfg := strings.TrimSpace(configured)
	if cfg != "" && !strings.EqualFold(cfg, "auto") {
		single := len(candidates) <= 1 || (defaultIface != "" && cfg == defaultIface)
		return cfg, single, nil
	}

	if len(candidates) == 0 {
		if defaultIface != "" {
			return defaultIface, true, nil
		}
		return "", false, errors.New("could not auto-detect an active IPv4 network interface; set ebpf.interface explicitly")
	}

	if len(candidates) == 1 {
		return candidates[0], true, nil
	}

	// Multi-NIC host: prefer the non-default-route (LAN) interface.
	for _, name := range candidates {
		if name != defaultIface {
			return name, false, nil
		}
	}
	return candidates[0], true, nil
}

func activePhysicalIPv4Interfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualInterfaceName(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		hasGlobalV4 := false
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
					hasGlobalV4 = true
					break
				}
			}
		}
		if hasGlobalV4 {
			out = append(out, ifc.Name)
		}
	}
	return out
}

func isVirtualInterfaceName(name string) bool {
	for _, p := range []string{"lo", "docker", "br-", "veth", "virbr", "tailscale", "wg", "tun", "tap", "cni", "flannel", "cali"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func defaultRouteInterface() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() { // skip header
		return ""
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[1] == "00000000" {
			return fields[0]
		}
	}
	return ""
}

func putIPv6Map(m *ebpf.Map, ip net.IP, ttl time.Duration) error {
	key, ok := ipv6ToKey(ip)
	if !ok {
		return nil
	}
	expiry := expiryKtime(ttl)
	return m.Put(&key, &expiry)
}

func delIPv6Map(m *ebpf.Map, ip net.IP) error {
	key, ok := ipv6ToKey(ip)
	if !ok {
		return nil
	}
	err := m.Delete(&key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func ipv6ToKey(ip net.IP) ([16]byte, bool) {
	var key [16]byte
	if ip == nil || ip.To4() != nil {
		return key, false
	}
	v6 := ip.To16()
	if v6 == nil {
		return key, false
	}
	copy(key[:], v6)
	return key, true
}

func localHostIPs() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
			continue
		}
		if v4 := ipNet.IP.To4(); v4 != nil {
			out = append(out, v4)
		} else if v6 := ipNet.IP.To16(); v6 != nil {
			out = append(out, v6)
		}
	}
	return out
}

func localHostIPv4s() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		v4 := ipNet.IP.To4()
		if v4 == nil || v4.IsLoopback() {
			continue
		}
		out = append(out, v4)
	}
	return out
}

func expiryKtime(ttl time.Duration) uint64 {
	if ttl <= 0 {
		return 0
	}
	return monotonicNowNs() + uint64(ttl.Nanoseconds())
}
