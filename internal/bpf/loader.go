package bpf

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
)

const (
	statRxValid   uint32 = 0
	statTxOK      uint32 = 1
	statDropDup   uint32 = 2
	statReplayDup uint32 = 3
	statPassOther uint32 = 4
	statErrMap    uint32 = 5
	statChainFwd  uint32 = 6
	statRingEmit  uint32 = 7
	statRingDrop  uint32 = 8
)

// Stats holds aggregated per-CPU counters from stats_map plus active slot and telemetry flag.
type Stats struct {
	RxValid          uint64 `json:"rx_valid"`
	TxOK             uint64 `json:"tx_ok"`
	DropDup          uint64 `json:"drop_dup"`
	ReplayDup        uint64 `json:"replay_dup"`
	PassOther        uint64 `json:"pass_other"`
	ErrMap           uint64 `json:"err_map"`
	ChainFwd         uint64 `json:"chain_fwd"`
	RingEmit         uint64 `json:"ring_emit"`
	RingDrop         uint64 `json:"ring_drop"`
	ActiveSlot       uint32 `json:"active_slot"`
	TelemetryEnabled bool   `json:"telemetry_enabled"`
}

// PeerState mirrors struct peer_state in dedup_map.
type PeerState struct {
	LastSeq uint32  `json:"last_seq"`
	LastOut [4]int8 `json:"last_out"`
}

// ChainConfig holds L2/L3 routing parameters for Node A in chained two-node inference.
type ChainConfig struct {
	InIface    string
	OutIface   string
	LocalInIP  net.IP
	LocalOutIP net.IP
	NextIP     net.IP
	NextMAC    net.HardwareAddr
	ClientMAC  net.HardwareAddr
}

// Runner manages loaded XDP program(s), BPF maps, and interface attachment(s).
type Runner struct {
	objs      xdpnnObjects
	links     []link.Link
	pinDir    string
	swapMu    sync.Mutex
	closeOnce sync.Once
	closeErr  error
	passProg  *ebpf.Program
}

func parseAttachMode(mode string) (link.XDPAttachFlags, error) {
	switch mode {
	case "generic", "":
		return link.XDPGenericMode, nil
	case "driver":
		return link.XDPDriverMode, nil
	case "offload":
		return link.XDPOffloadMode, nil
	case "auto":
		return 0, nil
	default:
		return 0, fmt.Errorf("unsupported XDP attach mode %q (want generic, driver, offload, or auto)", mode)
	}
}

func modelToBPF(m nn.Model) xdpnnNnModel {
	return xdpnnNnModel{
		W1:     m.W1,
		B1:     m.B1,
		W2:     m.W2,
		B2:     m.B2,
		Shift1: m.Shift1,
		Shift2: m.Shift2,
	}
}

func ipv4ToNativeBE(ip net.IP) (uint32, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, fmt.Errorf("invalid IPv4 address: %v", ip)
	}
	return binary.NativeEndian.Uint32(ip4), nil
}

// LoadAndAttach loads the standalone XDP MLP program, initializes double-buffered
// model_map[0], configures ringbuf telemetry, optionally pins maps, and attaches XDP.
func LoadAndAttach(ifaceName, mode, pinDir string, model nn.Model, telemetry bool) (*Runner, error) {
	return loadSingleProgram(ifaceName, mode, pinDir, model, telemetry, func(o *xdpnnObjects) *ebpf.Program {
		return o.XdpNnProg
	})
}

// LoadAndAttachStage2 loads Node B's Layer-2 XDP program onto ifaceName.
func LoadAndAttachStage2(ifaceName, mode, pinDir string, model nn.Model, telemetry bool) (*Runner, error) {
	return loadSingleProgram(ifaceName, mode, pinDir, model, telemetry, func(o *xdpnnObjects) *ebpf.Program {
		return o.XdpStage2Prog
	})
}

func loadSingleProgram(ifaceName, mode, pinDir string, model nn.Model, telemetry bool, pick func(*xdpnnObjects) *ebpf.Program) (*Runner, error) {
	if err := model.Validate(); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %q: %w", ifaceName, err)
	}
	flags, err := parseAttachMode(mode)
	if err != nil {
		return nil, err
	}

	var objs xdpnnObjects
	if err := loadXdpnnObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	if err := initModelMaps(objs.ModelMap, objs.ActiveMap, model, telemetry); err != nil {
		objs.Close()
		return nil, err
	}

	if pinDir != "" {
		if err := pinMaps(objs.xdpnnMaps, pinDir); err != nil {
			objs.Close()
			return nil, err
		}
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   pick(&objs),
		Interface: iface.Index,
		Flags:     flags,
	})
	if err != nil {
		if pinDir != "" {
			unpinMaps(pinDir)
		}
		objs.Close()
		return nil, fmt.Errorf("attach XDP (%s) to %s: %w", mode, ifaceName, err)
	}

	return &Runner{
		objs:   objs,
		links:  []link.Link{xdpLink},
		pinDir: pinDir,
	}, nil
}

// LoadAndAttachStage1 loads Node A's chained Layer-1 forwarder (inIface -> outIface)
// and return redirector (outIface -> inIface) sharing the same double-buffered model maps.
func LoadAndAttachStage1(cfg ChainConfig, mode, pinDir string, model nn.Model, telemetry bool) (*Runner, error) {
	if err := model.Validate(); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	inIf, err := net.InterfaceByName(cfg.InIface)
	if err != nil {
		return nil, fmt.Errorf("lookup in-iface %q: %w", cfg.InIface, err)
	}
	outIf, err := net.InterfaceByName(cfg.OutIface)
	if err != nil {
		return nil, fmt.Errorf("lookup out-iface %q: %w", cfg.OutIface, err)
	}
	if len(inIf.HardwareAddr) != 6 || len(outIf.HardwareAddr) != 6 {
		return nil, fmt.Errorf("interfaces must have 6-byte MAC addresses")
	}
	if len(cfg.NextMAC) != 6 || len(cfg.ClientMAC) != 6 {
		return nil, fmt.Errorf("next-mac and client-mac must be 6-byte MAC addresses")
	}

	localInIP, err := ipv4ToNativeBE(cfg.LocalInIP)
	if err != nil {
		return nil, fmt.Errorf("local-in-ip: %w", err)
	}
	localOutIP, err := ipv4ToNativeBE(cfg.LocalOutIP)
	if err != nil {
		return nil, fmt.Errorf("local-out-ip: %w", err)
	}
	nextIP, err := ipv4ToNativeBE(cfg.NextIP)
	if err != nil {
		return nil, fmt.Errorf("next-ip: %w", err)
	}

	flags, err := parseAttachMode(mode)
	if err != nil {
		return nil, err
	}

	var objs xdpnnObjects
	if err := loadXdpnnObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	if err := initModelMaps(objs.ModelMap, objs.ActiveMap, model, telemetry); err != nil {
		objs.Close()
		return nil, err
	}

	cc := xdpnnChainCfg{
		OutIfindex: uint32(outIf.Index),
		InIfindex:  uint32(inIf.Index),
		LocalOutIp: localOutIP,
		NextIp:     nextIP,
		LocalInIp:  localInIP,
	}
	copy(cc.LocalOutMac[:], outIf.HardwareAddr)
	copy(cc.NextMac[:], cfg.NextMAC)
	copy(cc.LocalInMac[:], inIf.HardwareAddr)
	copy(cc.ClientMac[:], cfg.ClientMAC)

	zero := uint32(0)
	if err := objs.ChainMap.Update(&zero, &cc, ebpf.UpdateAny); err != nil {
		objs.Close()
		return nil, fmt.Errorf("update chain_map: %w", err)
	}

	if pinDir != "" {
		if err := pinMaps(objs.xdpnnMaps, pinDir); err != nil {
			objs.Close()
			return nil, err
		}
	}

	inLink, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpStage1InProg,
		Interface: inIf.Index,
		Flags:     flags,
	})
	if err != nil {
		if pinDir != "" {
			unpinMaps(pinDir)
		}
		objs.Close()
		return nil, fmt.Errorf("attach stage1-in XDP to %s: %w", cfg.InIface, err)
	}

	outLink, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpStage1OutProg,
		Interface: outIf.Index,
		Flags:     flags,
	})
	if err != nil {
		_ = inLink.Close()
		if pinDir != "" {
			unpinMaps(pinDir)
		}
		objs.Close()
		return nil, fmt.Errorf("attach stage1-out XDP to %s: %w", cfg.OutIface, err)
	}

	return &Runner{
		objs:   objs,
		links:  []link.Link{inLink, outLink},
		pinDir: pinDir,
	}, nil
}

// AttachPassStub attaches the minimal XDP_PASS program to ifaceName (used on the
// peer veth end so native XDPDriverMode XDP_TX/bpf_redirect works on veth pairs).
func AttachPassStub(ifaceName, mode string) (*Runner, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %q: %w", ifaceName, err)
	}
	flags, err := parseAttachMode(mode)
	if err != nil {
		return nil, err
	}

	spec, err := loadXdpnn()
	if err != nil {
		return nil, fmt.Errorf("load eBPF spec: %w", err)
	}
	passSpec, ok := spec.Programs[xdpnnProgXdpPassProg]
	if !ok {
		return nil, fmt.Errorf("embedded spec missing %s", xdpnnProgXdpPassProg)
	}
	prog, err := ebpf.NewProgram(passSpec)
	if err != nil {
		return nil, fmt.Errorf("load xdp_pass_prog: %w", err)
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: iface.Index,
		Flags:     flags,
	})
	if err != nil {
		_ = prog.Close()
		return nil, fmt.Errorf("attach XDP pass stub (%s) to %s: %w", mode, ifaceName, err)
	}

	return &Runner{
		links:    []link.Link{xdpLink},
		passProg: prog,
	}, nil
}

// UpdateModel atomically hot-swaps the full model by writing the inactive slot
// of model_map and flipping active_map[0].Slot while preserving telemetry state.
func (r *Runner) UpdateModel(model nn.Model) (uint32, error) {
	if err := model.Validate(); err != nil {
		return 0, err
	}
	r.swapMu.Lock()
	defer r.swapMu.Unlock()
	if r.objs.ModelMap == nil || r.objs.ActiveMap == nil {
		return 0, fmt.Errorf("runner has no model maps loaded")
	}
	return atomicSwapModel(r.objs.ModelMap, r.objs.ActiveMap, model)
}

// Stats returns aggregated per-CPU kernel counters, active slot, and telemetry state.
func (r *Runner) Stats() (Stats, error) {
	if r.objs.StatsMap == nil || r.objs.ActiveMap == nil {
		return Stats{}, fmt.Errorf("runner has no stats maps loaded")
	}
	return readStats(r.objs.StatsMap, r.objs.ActiveMap)
}

// Close detaches all XDP links, removes pinned maps (if pinned), and closes all FDs.
func (r *Runner) Close() error {
	r.closeOnce.Do(func() {
		var firstErr error
		for _, l := range r.links {
			if l != nil {
				if err := l.Close(); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
		if r.pinDir != "" {
			unpinMaps(r.pinDir)
		}
		if r.passProg != nil {
			if err := r.passProg.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if err := r.objs.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.closeErr = firstErr
	})
	return r.closeErr
}

// HotSwapPinned atomically swaps weights, biases, and shifts on a running instance
// via its pinned double-buffered maps. Returns the newly active slot (0 or 1).
func HotSwapPinned(pinDir string, model nn.Model) (uint32, error) {
	if err := model.Validate(); err != nil {
		return 0, err
	}
	modelMap, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpnnMapModelMap), nil)
	if err != nil {
		return 0, fmt.Errorf("open pinned model_map: %w", err)
	}
	defer modelMap.Close()

	activeMap, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpnnMapActiveMap), nil)
	if err != nil {
		return 0, fmt.Errorf("open pinned active_map: %w", err)
	}
	defer activeMap.Close()

	return atomicSwapModel(modelMap, activeMap, model)
}

// ReadStatsPinned reads aggregated counters and composite peer dedup states from pinned maps.
func ReadStatsPinned(pinDir string) (Stats, map[string]PeerState, error) {
	sm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpnnMapStatsMap), nil)
	if err != nil {
		return Stats{}, nil, fmt.Errorf("open pinned stats_map: %w", err)
	}
	defer sm.Close()

	am, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpnnMapActiveMap), nil)
	if err != nil {
		return Stats{}, nil, fmt.Errorf("open pinned active_map: %w", err)
	}
	defer am.Close()

	st, err := readStats(sm, am)
	if err != nil {
		return Stats{}, nil, err
	}

	dm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpnnMapDedupMap), nil)
	if err != nil {
		return st, nil, fmt.Errorf("open pinned dedup_map: %w", err)
	}
	defer dm.Close()

	peers := make(map[string]PeerState)
	var key xdpnnPeerKey
	var val xdpnnPeerState
	iter := dm.Iterate()
	for iter.Next(&key, &val) {
		var ipBytes [4]byte
		binary.NativeEndian.PutUint32(ipBytes[:], key.SrcIp)
		var portBytes [2]byte
		binary.NativeEndian.PutUint16(portBytes[:], key.SrcPort)
		port := binary.BigEndian.Uint16(portBytes[:])
		endpoint := fmt.Sprintf("%s:%d", net.IP(ipBytes[:]).String(), port)
		peers[endpoint] = PeerState{
			LastSeq: val.LastSeq,
			LastOut: val.LastOut,
		}
	}
	if err := iter.Err(); err != nil {
		return st, nil, fmt.Errorf("iterate dedup_map: %w", err)
	}

	return st, peers, nil
}

func initModelMaps(modelMap, activeMap *ebpf.Map, model nn.Model, telemetry bool) error {
	slot0 := uint32(0)
	bm := modelToBPF(model)
	if err := modelMap.Update(&slot0, &bm, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("init model_map[0]: %w", err)
	}
	var telem uint32
	if telemetry {
		telem = 1
	}
	ac := xdpnnActiveCfg{Slot: 0, Telemetry: telem}
	if err := activeMap.Update(&slot0, &ac, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("init active_map[0]: %w", err)
	}
	return nil
}

func atomicSwapModel(modelMap, activeMap *ebpf.Map, model nn.Model) (uint32, error) {
	zero := uint32(0)
	var cur xdpnnActiveCfg
	if err := activeMap.Lookup(&zero, &cur); err != nil {
		return 0, fmt.Errorf("lookup active_map[0]: %w", err)
	}
	nextSlot := (cur.Slot & 1) ^ 1
	bm := modelToBPF(model)
	if err := modelMap.Update(&nextSlot, &bm, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("write inactive model_map[%d]: %w", nextSlot, err)
	}
	nextCfg := xdpnnActiveCfg{Slot: nextSlot, Telemetry: cur.Telemetry}
	if err := activeMap.Update(&zero, &nextCfg, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("flip active_map[0] -> %d: %w", nextSlot, err)
	}
	return nextSlot, nil
}

func readStats(statsMap, activeMap *ebpf.Map) (Stats, error) {
	sumKey := func(idx uint32) (uint64, error) {
		var perCPU []uint64
		if err := statsMap.Lookup(&idx, &perCPU); err != nil {
			return 0, fmt.Errorf("lookup stats_map[%d]: %w", idx, err)
		}
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		return total, nil
	}

	var s Stats
	var err error
	if s.RxValid, err = sumKey(statRxValid); err != nil {
		return s, err
	}
	if s.TxOK, err = sumKey(statTxOK); err != nil {
		return s, err
	}
	if s.DropDup, err = sumKey(statDropDup); err != nil {
		return s, err
	}
	if s.ReplayDup, err = sumKey(statReplayDup); err != nil {
		return s, err
	}
	if s.PassOther, err = sumKey(statPassOther); err != nil {
		return s, err
	}
	if s.ErrMap, err = sumKey(statErrMap); err != nil {
		return s, err
	}
	if s.ChainFwd, err = sumKey(statChainFwd); err != nil {
		return s, err
	}
	if s.RingEmit, err = sumKey(statRingEmit); err != nil {
		return s, err
	}
	if s.RingDrop, err = sumKey(statRingDrop); err != nil {
		return s, err
	}
	zero := uint32(0)
	var ac xdpnnActiveCfg
	if err := activeMap.Lookup(&zero, &ac); err == nil {
		s.ActiveSlot = ac.Slot
		s.TelemetryEnabled = ac.Telemetry != 0
	}
	return s, nil
}

func pinnedMapEntries(m xdpnnMaps) map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		xdpnnMapModelMap:  m.ModelMap,
		xdpnnMapActiveMap: m.ActiveMap,
		xdpnnMapChainMap:  m.ChainMap,
		xdpnnMapDedupMap:  m.DedupMap,
		xdpnnMapStatsMap:  m.StatsMap,
		xdpnnMapEventsRb:  m.EventsRb,
	}
}

func pinMaps(m xdpnnMaps, pinDir string) error {
	if err := os.MkdirAll(pinDir, 0o755); err != nil {
		return fmt.Errorf("mkdir pin dir %s: %w", pinDir, err)
	}
	for name, bm := range pinnedMapEntries(m) {
		p := filepath.Join(pinDir, name)
		_ = os.Remove(p)
		if err := bm.Pin(p); err != nil {
			unpinMaps(pinDir)
			return fmt.Errorf("pin map %s: %w", p, err)
		}
	}
	return nil
}

func unpinMaps(pinDir string) {
	names := []string{
		xdpnnMapModelMap,
		xdpnnMapActiveMap,
		xdpnnMapChainMap,
		xdpnnMapDedupMap,
		xdpnnMapStatsMap,
		xdpnnMapEventsRb,
	}
	for _, name := range names {
		_ = os.Remove(filepath.Join(pinDir, name))
	}
	_ = os.Remove(pinDir)
}
