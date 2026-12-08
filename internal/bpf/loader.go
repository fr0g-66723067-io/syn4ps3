package bpf

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"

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
)

// Stats holds aggregated per-CPU counters from stats_map.
type Stats struct {
	RxValid   uint64 `json:"rx_valid"`
	TxOK      uint64 `json:"tx_ok"`
	DropDup   uint64 `json:"drop_dup"`
	ReplayDup uint64 `json:"replay_dup"`
	PassOther uint64 `json:"pass_other"`
	ErrMap    uint64 `json:"err_map"`
}

// PeerState mirrors struct peer_state in dedup_map.
type PeerState struct {
	LastSeq uint32  `json:"last_seq"`
	LastOut [4]int8 `json:"last_out"`
}

// Runner manages the loaded XDP program, BPF maps, and interface attachment.
type Runner struct {
	objs   xdpnnObjects
	link   link.Link
	pinDir string
}

// LoadAndAttach loads the embedded XDP eBPF object, populates weights/biases,
// optionally pins maps for live hot-swapping/stats, and attaches XDP to ifaceName.
func LoadAndAttach(ifaceName, mode, pinDir string, model nn.Model) (*Runner, error) {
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

	var flags link.XDPAttachFlags
	switch mode {
	case "generic", "":
		flags = link.XDPGenericMode
	case "driver":
		flags = link.XDPDriverMode
	case "auto":
		flags = 0
	default:
		return nil, fmt.Errorf("unsupported XDP attach mode %q (want generic, driver, or auto)", mode)
	}

	var objs xdpnnObjects
	if err := loadXdpnnObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	if err := writeModelMaps(objs.W1Map, objs.B1Map, objs.W2Map, objs.B2Map, objs.CfgMap, model); err != nil {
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
		Program:   objs.XdpNnProg,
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
		link:   xdpLink,
		pinDir: pinDir,
	}, nil
}

// UpdateModel hot-swaps weights, biases, and shifts in the live BPF_MAP_TYPE_ARRAY maps.
func (r *Runner) UpdateModel(model nn.Model) error {
	if err := model.Validate(); err != nil {
		return err
	}
	return writeModelMaps(r.objs.W1Map, r.objs.B1Map, r.objs.W2Map, r.objs.B2Map, r.objs.CfgMap, model)
}

// Stats returns aggregated per-CPU kernel counters.
func (r *Runner) Stats() (Stats, error) {
	return readStats(r.objs.StatsMap)
}

// Close detaches the XDP program, removes pinned maps (if pinned), and closes all FDs.
func (r *Runner) Close() error {
	var firstErr error
	if r.link != nil {
		if err := r.link.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.pinDir != "" {
		unpinMaps(r.pinDir)
	}
	if err := r.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// HotSwapPinned updates weights, biases, and shifts on a running serve instance via pinned maps.
func HotSwapPinned(pinDir string, model nn.Model) error {
	if err := model.Validate(); err != nil {
		return err
	}
	open := func(name string) (*ebpf.Map, error) {
		m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, name), nil)
		if err != nil {
			return nil, fmt.Errorf("open pinned map %s: %w", name, err)
		}
		return m, nil
	}

	w1, err := open(xdpnnMapW1Map)
	if err != nil {
		return err
	}
	defer w1.Close()

	b1, err := open(xdpnnMapB1Map)
	if err != nil {
		return err
	}
	defer b1.Close()

	w2, err := open(xdpnnMapW2Map)
	if err != nil {
		return err
	}
	defer w2.Close()

	b2, err := open(xdpnnMapB2Map)
	if err != nil {
		return err
	}
	defer b2.Close()

	cfg, err := open(xdpnnMapCfgMap)
	if err != nil {
		return err
	}
	defer cfg.Close()

	return writeModelMaps(w1, b1, w2, b2, cfg, model)
}

// ReadStatsPinned reads aggregated counters and peer dedup states from pinned maps.
func ReadStatsPinned(pinDir string) (Stats, map[string]PeerState, error) {
	sm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpnnMapStatsMap), nil)
	if err != nil {
		return Stats{}, nil, fmt.Errorf("open pinned stats_map: %w", err)
	}
	defer sm.Close()

	st, err := readStats(sm)
	if err != nil {
		return Stats{}, nil, err
	}

	dm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpnnMapDedupMap), nil)
	if err != nil {
		return st, nil, fmt.Errorf("open pinned dedup_map: %w", err)
	}
	defer dm.Close()

	peers := make(map[string]PeerState)
	var key uint32
	var val xdpnnPeerState
	iter := dm.Iterate()
	for iter.Next(&key, &val) {
		var ipBytes [4]byte
		binary.NativeEndian.PutUint32(ipBytes[:], key)
		peers[net.IP(ipBytes[:]).String()] = PeerState{
			LastSeq: val.LastSeq,
			LastOut: val.LastOut,
		}
	}
	if err := iter.Err(); err != nil {
		return st, nil, fmt.Errorf("iterate dedup_map: %w", err)
	}

	return st, peers, nil
}

func writeModelMaps(w1Map, b1Map, w2Map, b2Map, cfgMap *ebpf.Map, model nn.Model) error {
	zero := uint32(0)

	w1 := xdpnnW1Mat{W: model.W1}
	if err := w1Map.Update(&zero, &w1, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update w1_map: %w", err)
	}
	b1 := xdpnnB1Vec{B: model.B1}
	if err := b1Map.Update(&zero, &b1, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update b1_map: %w", err)
	}
	w2 := xdpnnW2Mat{W: model.W2}
	if err := w2Map.Update(&zero, &w2, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update w2_map: %w", err)
	}
	b2 := xdpnnB2Vec{B: model.B2}
	if err := b2Map.Update(&zero, &b2, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update b2_map: %w", err)
	}
	cfg := xdpnnNnCfg{Shift1: model.Shift1, Shift2: model.Shift2}
	if err := cfgMap.Update(&zero, &cfg, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update cfg_map: %w", err)
	}
	return nil
}

func readStats(statsMap *ebpf.Map) (Stats, error) {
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
	return s, nil
}

func pinnedMapEntries(m xdpnnMaps) map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		xdpnnMapW1Map:    m.W1Map,
		xdpnnMapB1Map:    m.B1Map,
		xdpnnMapW2Map:    m.W2Map,
		xdpnnMapB2Map:    m.B2Map,
		xdpnnMapCfgMap:   m.CfgMap,
		xdpnnMapDedupMap: m.DedupMap,
		xdpnnMapStatsMap: m.StatsMap,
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
		xdpnnMapW1Map,
		xdpnnMapB1Map,
		xdpnnMapW2Map,
		xdpnnMapB2Map,
		xdpnnMapCfgMap,
		xdpnnMapDedupMap,
		xdpnnMapStatsMap,
	}
	for _, name := range names {
		_ = os.Remove(filepath.Join(pinDir, name))
	}
	_ = os.Remove(pinDir)
}
