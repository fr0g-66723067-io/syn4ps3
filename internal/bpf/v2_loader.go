//go:build linux

package bpf

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

const (
	v2StageL1 uint32 = 0
	v2StageL2 uint32 = 1
	v2StageL3 uint32 = 2

	v2StatRxValid       uint32 = 0
	v2StatTxOK          uint32 = 1
	v2StatPolicyDrop    uint32 = 2
	v2StatTailCalls     uint32 = 3
	v2StatWeightUpdate  uint32 = 4
	v2StatAuthFail      uint32 = 5
	v2StatFlowPackets   uint32 = 6
	v2StatRingEmit      uint32 = 7
	v2StatRingDrop      uint32 = 8
	v2StatErr           uint32 = 9
	v2StatInlineAllow   uint32 = 10
	v2StatInlineDrop    uint32 = 11
	v2StatPolicySet     uint32 = 12
	v2StatFlowReset     uint32 = 13
	v2StatSwarmDisp     uint32 = 14
	v2StatSwarmRej      uint32 = 15
	v2StatPluginCall    uint32 = 16
	v2StatPluginMiss    uint32 = 17
	v2StatXDPFwd        uint32 = 18
	v2StatFIBHit        uint32 = 19
	v2StatFIBFallback   uint32 = 20
	v2StatRingDropSwarm uint32 = 21
	v2StatRingDropFwd   uint32 = 22
	v2StatFlowErr       uint32 = 23
	v2StatAllowlistPass uint32 = 24
)

// V2Runner manages the 4-stage tail-called v2 XDP ML engine and hot-plugged kernel modules.
type V2Runner struct {
	objs      xdpv2Objects
	link      link.Link
	pinDir    string
	plugMu    sync.Mutex
	plugins   [wire.V2MaxPlugins]*ebpf.Program
	closeOnce sync.Once
	closeErr  error
}

func v2ModelToBPF(m nn.V2Model) xdpv2V2Model {
	return xdpv2V2Model{
		W1:     m.W1,
		B1:     m.B1,
		W2:     m.W2,
		B2:     m.B2,
		W3:     m.W3,
		B3:     m.B3,
		Shift1: m.Shift1,
		Shift2: m.Shift2,
		Shift3: m.Shift3,
		Flags:  m.Flags,
	}
}

func v2LutsToBPF(l nn.V2LUTs) xdpv2V2Luts {
	return xdpv2V2Luts{
		ActLut: l.ActLUT,
		ExpLut: l.ExpLUT,
	}
}

// LoadAndAttachV2 loads the 4-stage tail-called v2 XDP engine, populates LUTs,
// wires v2_progs (BPF_MAP_TYPE_PROG_ARRAY), loads up to 8 concurrent models,
// pins maps, and attaches xdp_v2_entry to ifaceName.
func LoadAndAttachV2(ifaceName, mode, pinDir string, models map[uint8]nn.V2Model, ctrls map[uint8]V2ModelCtrl) (*V2Runner, error) {
	// Validate models and control map IDs before allocating kernel resources.
	for mid, m := range models {
		if mid >= wire.V2MaxModels {
			return nil, fmt.Errorf("model_id %d >= %d", mid, wire.V2MaxModels)
		}
		if err := m.Validate(); err != nil {
			return nil, fmt.Errorf("model_id %d: %w", mid, err)
		}
	}
	for mid := range ctrls {
		if mid >= wire.V2MaxModels {
			return nil, fmt.Errorf("ctrl model_id %d >= %d", mid, wire.V2MaxModels)
		}
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("lookup iface %q: %w", ifaceName, err)
	}
	flags, err := parseAttachMode(mode)
	if err != nil {
		return nil, err
	}

	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load xdpv2 objects: %w", err)
	}

	// 1. Populate activation & softmax exp LUTs
	zero := uint32(0)
	luts := v2LutsToBPF(nn.DefaultV2LUTs())
	if err := objs.V2LutMap.Update(&zero, &luts, ebpf.UpdateAny); err != nil {
		objs.Close()
		return nil, fmt.Errorf("populate v2_lut_map: %w", err)
	}

	// 2. Wire tail-call stages in BPF_MAP_TYPE_PROG_ARRAY
	stages := map[uint32]*ebpf.Program{
		v2StageL1: objs.XdpV2Layer1,
		v2StageL2: objs.XdpV2Layer2,
		v2StageL3: objs.XdpV2Layer3,
	}
	for idx, prog := range stages {
		fd := uint32(prog.FD())
		if err := objs.V2Progs.Update(&idx, &fd, ebpf.UpdateAny); err != nil {
			objs.Close()
			return nil, fmt.Errorf("wire v2_progs[%d]: %w", idx, err)
		}
	}

	// 3. Populate all configured models (slot 0) and per-model control entries
	ctrlSet := make(map[uint8]bool, len(models)+len(ctrls)+1)
	for mid, m := range models {
		slot0Idx := uint32(mid) * 2
		bm := v2ModelToBPF(m)
		if err := objs.V2ModelMap.Update(&slot0Idx, &bm, ebpf.UpdateAny); err != nil {
			objs.Close()
			return nil, fmt.Errorf("init v2_model_map[%d]: %w", slot0Idx, err)
		}
		ctrlSet[mid] = true
	}
	for mid := range ctrls {
		ctrlSet[mid] = true
	}
	// Slot 0 ctrl always carries the node's shared SipHash key and inline defense config.
	ctrlSet[0] = true
	for mid := range ctrlSet {
		mc := ctrls[mid]
		key := uint32(mid)
		var inlineEn uint8
		if mc.InlineEnforce {
			inlineEn = 1
		}
		stride := mc.EvalStride
		if stride == 0 {
			stride = 8
		}
		bc := xdpv2V2ModelCtrl{
			ActiveSlot:    0,
			PolicyMask:    mc.PolicyMask,
			UpdateSeq:     0,
			InlineEnforce: inlineEn,
			EvalStride:    stride,
			ConfThreshold: mc.ConfThreshold,
			InlineModelId: mc.InlineModelID,
			AuthK0:        mc.AuthK0,
			AuthK1:        mc.AuthK1,
			PrevAuthK0:    mc.PrevAuthK0,
			PrevAuthK1:    mc.PrevAuthK1,
		}
		if err := objs.V2CtrlMap.Update(&key, &bc, ebpf.UpdateAny); err != nil {
			objs.Close()
			return nil, fmt.Errorf("init v2_ctrl_map[%d]: %w", mid, err)
		}
	}

	if pinDir != "" {
		if err := pinV2Maps(objs.xdpv2Maps, pinDir); err != nil {
			objs.Close()
			return nil, err
		}
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpV2Entry,
		Interface: iface.Index,
		Flags:     flags,
	})
	if err != nil {
		if pinDir != "" {
			unpinV2Maps(pinDir)
		}
		objs.Close()
		return nil, fmt.Errorf("attach xdp_v2_entry (%s) to %s: %w", mode, ifaceName, err)
	}

	return &V2Runner{
		objs:   objs,
		link:   xdpLink,
		pinDir: pinDir,
	}, nil
}

func (r *V2Runner) Stats() (V2Stats, error) {
	return readV2Stats(r.objs.V2StatsMap)
}

// HotSwapModel atomically hot-swaps modelID (0..7) on a live V2Runner without detaching XDP.
func (r *V2Runner) HotSwapModel(modelID uint8, model nn.V2Model) (uint32, error) {
	if modelID >= wire.V2MaxModels {
		return 0, fmt.Errorf("model_id %d out of range [0..7]", modelID)
	}
	if err := model.Validate(); err != nil {
		return 0, err
	}
	r.plugMu.Lock()
	defer r.plugMu.Unlock()
	mid := uint32(modelID)
	var ctrl xdpv2V2ModelCtrl
	if err := r.objs.V2CtrlMap.Lookup(&mid, &ctrl); err != nil {
		return 0, fmt.Errorf("lookup v2_ctrl_map[%d]: %w", modelID, err)
	}
	nextSlot := (ctrl.ActiveSlot & 1) ^ 1
	mapIdx := mid*2 + nextSlot
	bm := v2ModelToBPF(model)
	if err := r.objs.V2ModelMap.Update(&mapIdx, &bm, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("write v2_model_map[%d]: %w", mapIdx, err)
	}
	ctrl.ActiveSlot = nextSlot
	if err := r.objs.V2CtrlMap.Update(&mid, &ctrl, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("flip v2_ctrl_map[%d]: %w", modelID, err)
	}
	return nextSlot, nil
}

// RotateAuthKey updates the 128-bit SipHash-2-4 key across all model slots in v2_ctrl_map
// without detaching XDP. When keepPrev is true and the key actually changed, the previous
// active key is preserved in prev_auth_k0/k1 so in-flight peers finish cleanly; when keepPrev
// is false, prev_auth_k0/k1 are cleared to complete the rotation.
func (r *V2Runner) RotateAuthKey(newK0, newK1 uint64, keepPrev bool) error {
	if newK0 == 0 && newK1 == 0 {
		return wire.ErrZeroAuthKey
	}
	r.plugMu.Lock()
	defer r.plugMu.Unlock()
	return rotateAuthKeyMap(r.objs.V2CtrlMap, newK0, newK1, keepPrev)
}

// RotateAuthKeyPinned rotates the SipHash-2-4 auth key on a live pinned v2_ctrl_map.
func RotateAuthKeyPinned(pinDir string, newK0, newK1 uint64, keepPrev bool) error {
	if newK0 == 0 && newK1 == 0 {
		return wire.ErrZeroAuthKey
	}
	cm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2CtrlMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned v2_ctrl_map: %w", err)
	}
	defer cm.Close()
	return rotateAuthKeyMap(cm, newK0, newK1, keepPrev)
}

func rotateAuthKeyMap(cm *ebpf.Map, newK0, newK1 uint64, keepPrev bool) error {
	for mid := uint32(0); mid < wire.V2MaxModels; mid++ {
		var ctrl xdpv2V2ModelCtrl
		if err := cm.Lookup(&mid, &ctrl); err != nil {
			return fmt.Errorf("lookup v2_ctrl_map[%d]: %w", mid, err)
		}
		if ctrl.AuthK0 == 0 && ctrl.AuthK1 == 0 && mid != 0 {
			continue
		}
		if keepPrev {
			if ctrl.AuthK0 != newK0 || ctrl.AuthK1 != newK1 {
				ctrl.PrevAuthK0 = ctrl.AuthK0
				ctrl.PrevAuthK1 = ctrl.AuthK1
			}
		} else {
			ctrl.PrevAuthK0 = 0
			ctrl.PrevAuthK1 = 0
		}
		ctrl.AuthK0 = newK0
		ctrl.AuthK1 = newK1
		if err := cm.Update(&mid, &ctrl, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update v2_ctrl_map[%d]: %w", mid, err)
		}
	}
	return nil
}

func (r *V2Runner) Close() error {
	r.closeOnce.Do(func() {
		var firstErr error
		r.plugMu.Lock()
		for i := range r.plugins {
			if r.plugins[i] != nil {
				_ = r.plugins[i].Close()
				r.plugins[i] = nil
			}
		}
		r.plugMu.Unlock()
		if r.link != nil {
			if err := r.link.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if r.pinDir != "" {
			unpinV2Maps(r.pinDir)
		}
		if err := r.objs.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.closeErr = firstErr
	})
	return r.closeErr
}

// HotSwapV2Pinned atomically hot-swaps modelID (0..7) by writing its inactive slot
// in v2_model_map and flipping v2_ctrl_map[modelID].ActiveSlot.
func HotSwapV2Pinned(pinDir string, modelID uint8, model nn.V2Model) (uint32, error) {
	if modelID >= wire.V2MaxModels {
		return 0, fmt.Errorf("model_id %d out of range [0..7]", modelID)
	}
	if err := model.Validate(); err != nil {
		return 0, err
	}

	mm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2ModelMap), nil)
	if err != nil {
		return 0, err
	}
	defer mm.Close()

	cm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2CtrlMap), nil)
	if err != nil {
		return 0, err
	}
	defer cm.Close()

	mid := uint32(modelID)
	var ctrl xdpv2V2ModelCtrl
	if err := cm.Lookup(&mid, &ctrl); err != nil {
		return 0, fmt.Errorf("lookup v2_ctrl_map[%d]: %w", modelID, err)
	}
	nextSlot := (ctrl.ActiveSlot & 1) ^ 1
	mapIdx := mid*2 + nextSlot
	bm := v2ModelToBPF(model)
	if err := mm.Update(&mapIdx, &bm, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("write v2_model_map[%d]: %w", mapIdx, err)
	}
	ctrl.ActiveSlot = nextSlot
	if err := cm.Update(&mid, &ctrl, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("flip v2_ctrl_map[%d]: %w", modelID, err)
	}
	return nextSlot, nil
}

func ReadV2StatsPinned(pinDir string) (V2Stats, error) {
	sm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2StatsMap), nil)
	if err != nil {
		return V2Stats{}, err
	}
	defer sm.Close()
	return readV2Stats(sm)
}

func readV2Stats(statsMap *ebpf.Map) (V2Stats, error) {
	sum := func(idx uint32) (uint64, error) {
		var perCPU []uint64
		if err := statsMap.Lookup(&idx, &perCPU); err != nil {
			return 0, err
		}
		var tot uint64
		for _, v := range perCPU {
			tot += v
		}
		return tot, nil
	}
	var s V2Stats
	var err error
	if s.RxValid, err = sum(v2StatRxValid); err != nil {
		return s, err
	}
	if s.TxOK, err = sum(v2StatTxOK); err != nil {
		return s, err
	}
	if s.PolicyDrop, err = sum(v2StatPolicyDrop); err != nil {
		return s, err
	}
	if s.TailCalls, err = sum(v2StatTailCalls); err != nil {
		return s, err
	}
	if s.WeightUpdate, err = sum(v2StatWeightUpdate); err != nil {
		return s, err
	}
	if s.AuthFail, err = sum(v2StatAuthFail); err != nil {
		return s, err
	}
	if s.FlowPackets, err = sum(v2StatFlowPackets); err != nil {
		return s, err
	}
	if s.RingEmit, err = sum(v2StatRingEmit); err != nil {
		return s, err
	}
	if s.RingDrop, err = sum(v2StatRingDrop); err != nil {
		return s, err
	}
	if s.Err, err = sum(v2StatErr); err != nil {
		return s, err
	}
	if s.InlineAllow, err = sum(v2StatInlineAllow); err != nil {
		return s, err
	}
	if s.InlineDrop, err = sum(v2StatInlineDrop); err != nil {
		return s, err
	}
	if s.PolicySet, err = sum(v2StatPolicySet); err != nil {
		return s, err
	}
	if s.FlowReset, err = sum(v2StatFlowReset); err != nil {
		return s, err
	}
	if s.SwarmDispatch, err = sum(v2StatSwarmDisp); err != nil {
		return s, err
	}
	if s.SwarmReject, err = sum(v2StatSwarmRej); err != nil {
		return s, err
	}
	if s.PluginCalls, err = sum(v2StatPluginCall); err != nil {
		return s, err
	}
	if s.PluginMisses, err = sum(v2StatPluginMiss); err != nil {
		return s, err
	}
	if s.XDPForward, err = sum(v2StatXDPFwd); err != nil {
		return s, err
	}
	if s.FIBHits, err = sum(v2StatFIBHit); err != nil {
		return s, err
	}
	if s.FIBFallback, err = sum(v2StatFIBFallback); err != nil {
		return s, err
	}
	if s.RingDropSwarm, err = sum(v2StatRingDropSwarm); err != nil {
		return s, err
	}
	if s.RingDropFwd, err = sum(v2StatRingDropFwd); err != nil {
		return s, err
	}
	if s.FlowErr, err = sum(v2StatFlowErr); err != nil {
		return s, err
	}
	if s.AllowlistPass, err = sum(v2StatAllowlistPass); err != nil {
		return s, err
	}
	return s, nil
}

// parseAllowlistCIDR accepts either a CIDR ("10.0.0.0/8", "fd00::/8") or a bare IP
// ("10.0.0.1" -> /32, "fd00::1" -> /128) and returns its canonical masked network.
func parseAllowlistCIDR(raw string) (*net.IPNet, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty CIDR/IP")
	}
	if !strings.Contains(s, "/") {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP %q", raw)
		}
		if ip4 := ip.To4(); ip4 != nil {
			return &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}, nil
		}
		return &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}, nil
	}
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	return ipNet, nil
}

func lpmUpdateCIDR(m4, m6 *ebpf.Map, cidr string, del bool) (string, error) {
	ipNet, err := parseAllowlistCIDR(cidr)
	if err != nil {
		return "", err
	}
	ones, bits := ipNet.Mask.Size()
	val := uint8(1)
	if ip4 := ipNet.IP.To4(); ip4 != nil && bits == 32 {
		k := xdpv2V2Lpm4Key{Prefixlen: uint32(ones)}
		copy(k.Data[:], ip4)
		if del {
			if err := m4.Delete(&k); err != nil {
				return "", fmt.Errorf("delete IPv4 allowlist %s: %w", ipNet.String(), err)
			}
		} else {
			if err := m4.Update(&k, &val, ebpf.UpdateAny); err != nil {
				return "", fmt.Errorf("add IPv4 allowlist %s: %w", ipNet.String(), err)
			}
		}
		return ipNet.String(), nil
	}
	ip16 := ipNet.IP.To16()
	if ip16 == nil {
		return "", fmt.Errorf("invalid IPv6 CIDR %q", cidr)
	}
	k := xdpv2V2Lpm6Key{Prefixlen: uint32(ones)}
	copy(k.Data[:], ip16)
	if del {
		if err := m6.Delete(&k); err != nil {
			return "", fmt.Errorf("delete IPv6 allowlist %s: %w", ipNet.String(), err)
		}
	} else {
		if err := m6.Update(&k, &val, ebpf.UpdateAny); err != nil {
			return "", fmt.Errorf("add IPv6 allowlist %s: %w", ipNet.String(), err)
		}
	}
	return ipNet.String(), nil
}

func lpmListCIDRs(m4, m6 *ebpf.Map) ([]string, error) {
	var out []string
	if m4 != nil {
		var k xdpv2V2Lpm4Key
		var v uint8
		it := m4.Iterate()
		for it.Next(&k, &v) {
			if v != 0 {
				ip := net.IPv4(k.Data[0], k.Data[1], k.Data[2], k.Data[3]).To4()
				out = append(out, fmt.Sprintf("%s/%d", ip.String(), k.Prefixlen))
			}
		}
		if err := it.Err(); err != nil {
			return nil, fmt.Errorf("iterate v2_allow4_map: %w", err)
		}
	}
	if m6 != nil {
		var k xdpv2V2Lpm6Key
		var v uint8
		it := m6.Iterate()
		for it.Next(&k, &v) {
			if v != 0 {
				ip := net.IP(append([]byte(nil), k.Data[:]...))
				out = append(out, fmt.Sprintf("%s/%d", ip.String(), k.Prefixlen))
			}
		}
		if err := it.Err(); err != nil {
			return nil, fmt.Errorf("iterate v2_allow6_map: %w", err)
		}
	}
	sort.Strings(out)
	return out, nil
}

// AddAllowlistCIDR inserts an IPv4 or IPv6 CIDR (or bare IP) into the kernel LPM allowlist.
func (r *V2Runner) AddAllowlistCIDR(cidr string) (string, error) {
	return lpmUpdateCIDR(r.objs.V2Allow4Map, r.objs.V2Allow6Map, cidr, false)
}

// DelAllowlistCIDR removes an IPv4 or IPv6 CIDR (or bare IP) from the kernel LPM allowlist.
func (r *V2Runner) DelAllowlistCIDR(cidr string) (string, error) {
	return lpmUpdateCIDR(r.objs.V2Allow4Map, r.objs.V2Allow6Map, cidr, true)
}

// ListAllowlistCIDRs returns all IPv4 and IPv6 CIDRs currently in the kernel LPM allowlist.
func (r *V2Runner) ListAllowlistCIDRs() ([]string, error) {
	return lpmListCIDRs(r.objs.V2Allow4Map, r.objs.V2Allow6Map)
}

// AddAllowlistCIDRPinned inserts an IPv4/IPv6 CIDR into pinned v2_allow4_map / v2_allow6_map.
func AddAllowlistCIDRPinned(pinDir, cidr string) (string, error) {
	m4, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2Allow4Map), nil)
	if err != nil {
		return "", fmt.Errorf("open pinned v2_allow4_map: %w", err)
	}
	defer m4.Close()
	m6, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2Allow6Map), nil)
	if err != nil {
		return "", fmt.Errorf("open pinned v2_allow6_map: %w", err)
	}
	defer m6.Close()
	return lpmUpdateCIDR(m4, m6, cidr, false)
}

// DelAllowlistCIDRPinned removes an IPv4/IPv6 CIDR from pinned v2_allow4_map / v2_allow6_map.
func DelAllowlistCIDRPinned(pinDir, cidr string) (string, error) {
	m4, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2Allow4Map), nil)
	if err != nil {
		return "", fmt.Errorf("open pinned v2_allow4_map: %w", err)
	}
	defer m4.Close()
	m6, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2Allow6Map), nil)
	if err != nil {
		return "", fmt.Errorf("open pinned v2_allow6_map: %w", err)
	}
	defer m6.Close()
	return lpmUpdateCIDR(m4, m6, cidr, true)
}

// ListAllowlistCIDRsPinned enumerates all IPv4/IPv6 CIDRs in pinned v2_allow4_map / v2_allow6_map.
func ListAllowlistCIDRsPinned(pinDir string) ([]string, error) {
	m4, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2Allow4Map), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned v2_allow4_map: %w", err)
	}
	defer m4.Close()
	m6, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2Allow6Map), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned v2_allow6_map: %w", err)
	}
	defer m6.Close()
	return lpmListCIDRs(m4, m6)
}

// ReadV2FlowsPinned enumerates all live tracked flows and autonomous verdicts from v2_flow_map.
func ReadV2FlowsPinned(pinDir string) ([]V2FlowEntry, error) {
	fm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2FlowMap), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned v2_flow_map: %w", err)
	}
	defer fm.Close()

	var out []V2FlowEntry
	var key xdpv2V2FlowKey
	var val xdpv2V2FlowState
	iter := fm.Iterate()
	for iter.Next(&key, &val) {
		var srcIP string
		if key.Family == 10 { // AF_INET6
			srcIP = net.IP(append([]byte(nil), key.Addr[:]...)).String()
		} else {
			srcIP = net.IPv4(key.Addr[0], key.Addr[1], key.Addr[2], key.Addr[3]).String()
		}
		verdict := "ALLOW"
		if val.Verdict == 1 {
			verdict = "DROP"
		}
		predName := "unknown"
		if int(val.LastPred) < len(nn.V2ClassNames) {
			predName = nn.V2ClassNames[val.LastPred]
		}
		out = append(out, V2FlowEntry{
			SrcIP:       srcIP,
			Packets:     val.PktCount,
			Bytes:       val.ByteCount,
			EwmaIATUs:   val.EwmaIatUs,
			EwmaLen:     val.EwmaLen,
			PortChanges: val.PortChanges,
			Verdict:     verdict,
			LastPred:    val.LastPred,
			PredName:    predName,
			LastConf:    val.LastConf,
		})
	}
	if err := iter.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func WatchV2Events(ctx context.Context, pinDir string, handler func(V2Event) bool) error {
	rbMap, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2EventsRb), nil)
	if err != nil {
		return fmt.Errorf("open pinned v2_events_rb: %w", err)
	}
	defer rbMap.Close()

	rd, err := ringbuf.NewReader(rbMap)
	if err != nil {
		return err
	}
	defer rd.Close()

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = rd.Close()
		case <-stopCh:
		}
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ev, err := DecodeV2Event(rec.RawSample)
		if err != nil {
			continue
		}
		if !handler(ev) {
			return nil
		}
	}
}

// WatchSwarmEvents consumes binary swarm dispatch records from the live v2_swarm_rb ring buffer.
func (r *V2Runner) WatchSwarmEvents(ctx context.Context, handler func(SwarmEvent) bool) error {
	return watchSwarmMap(ctx, r.objs.V2SwarmRb, handler)
}

// WatchFwdFallbacks consumes cold-neighbor fallback packets from v2_fwd_rb so swarm-node
// can transmit them via a normal Linux UDP socket (resolving ARP with zero packet drops).
func (r *V2Runner) WatchFwdFallbacks(ctx context.Context, handler func(FwdFallbackEvent) bool) error {
	rd, err := ringbuf.NewReader(r.objs.V2FwdRb)
	if err != nil {
		return err
	}
	defer rd.Close()

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = rd.Close()
		case <-stopCh:
		}
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ev, err := DecodeFwdFallback(rec.RawSample)
		if err != nil {
			continue
		}
		if !handler(ev) {
			return nil
		}
	}
}

func watchSwarmMap(ctx context.Context, rbMap *ebpf.Map, handler func(SwarmEvent) bool) error {
	rd, err := ringbuf.NewReader(rbMap)
	if err != nil {
		return err
	}
	defer rd.Close()

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = rd.Close()
		case <-stopCh:
		}
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ev, err := DecodeSwarmEvent(rec.RawSample)
		if err != nil {
			continue
		}
		if !handler(ev) {
			return nil
		}
	}
}

func pinV2Maps(m xdpv2Maps, pinDir string) error {
	if err := os.MkdirAll(pinDir, 0o755); err != nil {
		return err
	}
	entries := map[string]*ebpf.Map{
		xdpv2MapV2ModelMap:     m.V2ModelMap,
		xdpv2MapV2CtrlMap:      m.V2CtrlMap,
		xdpv2MapV2RuntimeMap:   m.V2RuntimeMap,
		xdpv2MapV2LutMap:       m.V2LutMap,
		xdpv2MapV2FlowMap:      m.V2FlowMap,
		xdpv2MapV2StatsMap:     m.V2StatsMap,
		xdpv2MapV2EventsRb:     m.V2EventsRb,
		xdpv2MapV2SwarmRb:      m.V2SwarmRb,
		xdpv2MapV2FwdRb:        m.V2FwdRb,
		xdpv2MapV2Plugins:      m.V2Plugins,
		xdpv2MapV2PluginCfgMap: m.V2PluginCfgMap,
		xdpv2MapV2PeerMap:      m.V2PeerMap,
		xdpv2MapV2Allow4Map:    m.V2Allow4Map,
		xdpv2MapV2Allow6Map:    m.V2Allow6Map,
	}
	for name, bm := range entries {
		p := filepath.Join(pinDir, name)
		_ = os.Remove(p)
		if err := bm.Pin(p); err != nil {
			unpinV2Maps(pinDir)
			return fmt.Errorf("pin %s: %w", p, err)
		}
	}
	return nil
}

func unpinV2Maps(pinDir string) {
	for _, name := range []string{
		xdpv2MapV2ModelMap,
		xdpv2MapV2CtrlMap,
		xdpv2MapV2RuntimeMap,
		xdpv2MapV2LutMap,
		xdpv2MapV2FlowMap,
		xdpv2MapV2StatsMap,
		xdpv2MapV2EventsRb,
		xdpv2MapV2SwarmRb,
		xdpv2MapV2FwdRb,
		xdpv2MapV2Plugins,
		xdpv2MapV2PluginCfgMap,
		xdpv2MapV2PeerMap,
		xdpv2MapV2Allow4Map,
		xdpv2MapV2Allow6Map,
	} {
		_ = os.Remove(filepath.Join(pinDir, name))
	}
	_ = os.Remove(pinDir)
}

// VerifyV2All audits CO-RE BTF sections and kernel verifier proof stats for all 4 v2 programs.
func VerifyV2All() (VerifyReport, error) {
	ef, err := elf.NewFile(bytes.NewReader(_Xdpv2Bytes))
	if err != nil {
		return VerifyReport{}, fmt.Errorf("parse xdpv2 ELF: %w", err)
	}
	defer ef.Close()

	var rep VerifyReport
	if sec := ef.Section(".BTF"); sec != nil {
		rep.HasBTF = true
		rep.BTFBytes = sec.Size
	}
	if sec := ef.Section(".BTF.ext"); sec != nil {
		rep.HasBTFExt = true
		rep.BTFExtBytes = sec.Size
	}
	if !rep.HasBTF || !rep.HasBTFExt {
		return rep, fmt.Errorf("v2 missing CO-RE BTF metadata")
	}

	spec, err := loadXdpv2()
	if err != nil {
		return rep, err
	}

	names := make([]string, 0, len(spec.Programs))
	for name := range spec.Programs {
		names = append(names, name)
	}
	sort.Strings(names)

	var coll *ebpf.Collection
	if hasBPFVerifyCap() {
		if err := rlimit.RemoveMemlock(); err != nil {
			return rep, err
		}
		coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				LogLevel: ebpf.LogLevelStats,
			},
		})
		if err != nil {
			return rep, fmt.Errorf("kernel verifier rejected xdpv2: %+v", err)
		}
		defer coll.Close()
	}

	for _, name := range names {
		ps := spec.Programs[name]
		pr := ProgVerifyReport{
			Name:          name,
			BytecodeInsns: len(ps.Instructions),
			FloatOps:      0,
		}
		if coll != nil {
			log := coll.Programs[name].VerifierLog
			pr.VerifiedInKernel = true
			pr.ProcessedInsns = parseMatchInt(reProcessed, log)
			pr.StackDepthBytes = parseMatchInt(reStack, log)
			pr.MaxStatesPerInsn = parseMatchInt(reMaxStates, log)
			pr.TotalStates = parseMatchInt(reTotalState, log)
			pr.PeakStates = parseMatchInt(rePeakState, log)
			for _, line := range splitLines(log) {
				if reProcessed.MatchString(line) {
					pr.VerifierStatsLine = line
					break
				}
			}
			if pr.StackDepthBytes > 512 {
				return rep, fmt.Errorf("v2 program %s stack %d > 512", name, pr.StackDepthBytes)
			}
			if pr.ProcessedInsns <= 0 || pr.ProcessedInsns >= 1_000_000 {
				return rep, fmt.Errorf("v2 program %s processed insns out of bounds: %d", name, pr.ProcessedInsns)
			}
		}
		rep.Programs = append(rep.Programs, pr)
	}
	return rep, nil
}
