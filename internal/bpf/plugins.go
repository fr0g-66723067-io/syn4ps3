package bpf

import (
	"bytes"
	"debug/elf"
	"fmt"
	"os"
	"sort"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// AvailablePlugins lists the dynamically loadable eBPF XDP kernel modules embedded in xdpplug_bpfel.o.
var AvailablePlugins = []string{
	xdpplugProgModEntropyProbe,
	xdpplugProgModXorCipher,
	xdpplugProgModPatternGuard,
	xdpplugProgModLatencyBeacon,
}

// PluginSlotTelemetry captures live in-kernel execution & adaptation counters for one plugin slot.
type PluginSlotTelemetry struct {
	Slot        uint8  `json:"slot"`
	Active      bool   `json:"active"`
	Param0      uint32 `json:"param0"`
	Param1      uint32 `json:"param1"`
	Hits        uint32 `json:"hits"`
	AnomalyHits uint32 `json:"anomaly_hits"`
	EWMAScore   uint32 `json:"ewma_score"`
	LastScore   uint32 `json:"last_score"`
	AdaptThresh uint32 `json:"adapt_thresh"`
	AdaptStep   uint32 `json:"adapt_step"`
	AdaptEvents uint32 `json:"adapt_events"`
}

// ModelRuntimeState captures the live kernel control state for model_id=0.
type ModelRuntimeState struct {
	ModelID       uint8  `json:"model_id"`
	ActiveSlot    uint32 `json:"active_slot"`
	ConfThreshold uint8  `json:"conf_threshold"`
	UpdateSeq     uint32 `json:"update_seq"`
	InlineEnforce bool   `json:"inline_enforce"`
	PolicyMask    uint32 `json:"policy_mask"`
}

// LoadPlugin dynamically verifies and hot-plugs a named eBPF XDP kernel module into
// v2_plugins[slot] (0..7) on a live running V2Runner — sharing v2_plugin_cfg_map and
// v2_ctrl_map with zero XDP detach or data-plane restart.
func (r *V2Runner) LoadPlugin(slot uint32, moduleName string, param0, param1 uint32) error {
	return r.LoadPluginWithAdapt(slot, moduleName, param0, param1, 0, 0)
}

// LoadPluginWithAdapt hot-plugs a plugin module with optional autonomous in-kernel
// model-threshold adaptation parameters (adaptThresh anomalies -> +adaptStep conf_threshold).
func (r *V2Runner) LoadPluginWithAdapt(slot uint32, moduleName string, param0, param1, adaptThresh, adaptStep uint32) error {
	if slot >= wire.V2MaxPlugins {
		return fmt.Errorf("plugin slot %d out of range [0..%d]", slot, wire.V2MaxPlugins-1)
	}
	spec, err := loadXdpplug()
	if err != nil {
		return fmt.Errorf("load plugin bundle spec: %w", err)
	}
	progSpec, ok := spec.Programs[moduleName]
	if !ok {
		return fmt.Errorf("unknown eBPF plugin %q (available: %v)", moduleName, AvailablePlugins)
	}

	minSpec := &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			xdpplugMapV2PluginCfgMap: spec.Maps[xdpplugMapV2PluginCfgMap].Copy(),
			xdpplugMapV2CtrlMap:      spec.Maps[xdpplugMapV2CtrlMap].Copy(),
		},
		Programs: map[string]*ebpf.ProgramSpec{
			moduleName: progSpec.Copy(),
		},
		ByteOrder: spec.ByteOrder,
	}

	coll, err := ebpf.NewCollectionWithOptions(minSpec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{
			xdpplugMapV2PluginCfgMap: r.objs.V2PluginCfgMap,
			xdpplugMapV2CtrlMap:      r.objs.V2CtrlMap,
		},
	})
	if err != nil {
		return fmt.Errorf("load plugin %q into kernel: %w", moduleName, err)
	}
	prog, err := coll.Programs[moduleName].Clone()
	coll.Close()
	if err != nil {
		return fmt.Errorf("clone plugin %q FD: %w", moduleName, err)
	}

	cfg := xdpv2V2PluginCfg{
		Active:      1,
		Param0:      param0,
		Param1:      param1,
		AdaptThresh: adaptThresh,
		AdaptStep:   adaptStep,
	}
	if err := r.objs.V2PluginCfgMap.Update(&slot, &cfg, ebpf.UpdateAny); err != nil {
		prog.Close()
		return fmt.Errorf("update v2_plugin_cfg_map[%d]: %w", slot, err)
	}

	fd := uint32(prog.FD())
	if err := r.objs.V2Plugins.Update(&slot, &fd, ebpf.UpdateAny); err != nil {
		prog.Close()
		return fmt.Errorf("install plugin %q into v2_plugins[%d]: %w", moduleName, slot, err)
	}

	r.plugMu.Lock()
	old := r.plugins[slot]
	r.plugins[slot] = prog
	r.plugMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// ConfigurePluginAdapt updates autonomous adaptation thresholds on an already-loaded plugin slot.
func (r *V2Runner) ConfigurePluginAdapt(slot, adaptThresh, adaptStep uint32) error {
	if slot >= wire.V2MaxPlugins {
		return fmt.Errorf("plugin slot %d out of range [0..%d]", slot, wire.V2MaxPlugins-1)
	}
	var cfg xdpv2V2PluginCfg
	if err := r.objs.V2PluginCfgMap.Lookup(&slot, &cfg); err != nil {
		return fmt.Errorf("lookup v2_plugin_cfg_map[%d]: %w", slot, err)
	}
	cfg.AdaptThresh = adaptThresh
	cfg.AdaptStep = adaptStep
	if err := r.objs.V2PluginCfgMap.Update(&slot, &cfg, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update v2_plugin_cfg_map[%d]: %w", slot, err)
	}
	return nil
}

// PluginTelemetry reads live in-kernel plugin telemetry across all 8 slots and model_id=0 ctrl state.
func (r *V2Runner) PluginTelemetry(modelID uint8) ([]PluginSlotTelemetry, ModelRuntimeState, error) {
	slots := make([]PluginSlotTelemetry, wire.V2MaxPlugins)
	for i := uint32(0); i < wire.V2MaxPlugins; i++ {
		var cfg xdpv2V2PluginCfg
		if err := r.objs.V2PluginCfgMap.Lookup(&i, &cfg); err != nil {
			return nil, ModelRuntimeState{}, fmt.Errorf("lookup plugin cfg slot %d: %w", i, err)
		}
		slots[i] = PluginSlotTelemetry{
			Slot:        uint8(i),
			Active:      cfg.Active != 0,
			Param0:      cfg.Param0,
			Param1:      cfg.Param1,
			Hits:        cfg.Hits,
			AnomalyHits: cfg.AnomalyHits,
			EWMAScore:   cfg.EwmaScore >> 8,
			LastScore:   cfg.LastScore,
			AdaptThresh: cfg.AdaptThresh,
			AdaptStep:   cfg.AdaptStep,
			AdaptEvents: cfg.AdaptEvents,
		}
	}

	mid := uint32(modelID & (wire.V2MaxModels - 1))
	var ctrl xdpv2V2ModelCtrl
	if err := r.objs.V2CtrlMap.Lookup(&mid, &ctrl); err != nil {
		return nil, ModelRuntimeState{}, fmt.Errorf("lookup v2_ctrl_map[%d]: %w", mid, err)
	}
	st := ModelRuntimeState{
		ModelID:       uint8(mid),
		ActiveSlot:    ctrl.ActiveSlot & 1,
		ConfThreshold: ctrl.ConfThreshold,
		UpdateSeq:     ctrl.UpdateSeq,
		InlineEnforce: ctrl.InlineEnforce != 0,
		PolicyMask:    ctrl.PolicyMask,
	}
	return slots, st, nil
}

// ApplyMicroUpdate performs an atomic double-buffered online micro-update on modelID:
// clones the active slot into the inactive slot, applies bounded int8 weight/bias deltas
// to output neuron, flips active_slot, and optionally sets a new conf_threshold.
func (r *V2Runner) ApplyMicroUpdate(modelID, neuron uint8, w3Delta [nn.V2H2Dim]int8, b3Delta int32, newConfThreshold uint8) (uint32, uint8, error) {
	if modelID >= wire.V2MaxModels {
		return 0, 0, fmt.Errorf("model_id %d out of range", modelID)
	}
	if neuron >= wire.V2OutDim {
		return 0, 0, fmt.Errorf("neuron %d out of range", neuron)
	}

	r.plugMu.Lock()
	defer r.plugMu.Unlock()

	mid := uint32(modelID)
	var ctrl xdpv2V2ModelCtrl
	if err := r.objs.V2CtrlMap.Lookup(&mid, &ctrl); err != nil {
		return 0, 0, fmt.Errorf("lookup v2_ctrl_map[%d]: %w", mid, err)
	}
	curSlot := ctrl.ActiveSlot & 1
	nextSlot := curSlot ^ 1
	curIdx := mid*2 + curSlot
	nextIdx := mid*2 + nextSlot

	var m xdpv2V2Model
	if err := r.objs.V2ModelMap.Lookup(&curIdx, &m); err != nil {
		return 0, 0, fmt.Errorf("lookup v2_model_map[%d]: %w", curIdx, err)
	}
	for j := 0; j < nn.V2H2Dim; j++ {
		nw := int32(m.W3[neuron][j]) + int32(w3Delta[j])
		if nw < -127 {
			nw = -127
		} else if nw > 127 {
			nw = 127
		}
		m.W3[neuron][j] = int8(nw)
	}
	m.B3[neuron] += b3Delta

	if err := r.objs.V2ModelMap.Update(&nextIdx, &m, ebpf.UpdateAny); err != nil {
		return 0, 0, fmt.Errorf("write inactive v2_model_map[%d]: %w", nextIdx, err)
	}
	ctrl.ActiveSlot = nextSlot
	if newConfThreshold > 0 {
		ctrl.ConfThreshold = newConfThreshold
	}
	if err := r.objs.V2CtrlMap.Update(&mid, &ctrl, ebpf.UpdateAny); err != nil {
		return 0, 0, fmt.Errorf("atomic flip v2_ctrl_map[%d]: %w", mid, err)
	}
	return nextSlot, ctrl.ConfThreshold, nil
}

// UnloadPlugin removes the dynamically loaded eBPF module from v2_plugins[slot] live.
func (r *V2Runner) UnloadPlugin(slot uint32) error {
	if slot >= wire.V2MaxPlugins {
		return fmt.Errorf("plugin slot %d out of range [0..%d]", slot, wire.V2MaxPlugins-1)
	}
	_ = r.objs.V2Plugins.Delete(&slot)
	zeroCfg := xdpv2V2PluginCfg{}
	_ = r.objs.V2PluginCfgMap.Update(&slot, &zeroCfg, ebpf.UpdateAny)

	r.plugMu.Lock()
	old := r.plugins[slot]
	r.plugins[slot] = nil
	r.plugMu.Unlock()
	if old != nil {
		return old.Close()
	}
	return nil
}

// VerifyPluginsAll audits CO-RE BTF metadata and kernel verifier proof stats for all 4 plugin modules.
func VerifyPluginsAll() (VerifyReport, error) {
	ef, err := elf.NewFile(bytes.NewReader(_XdpplugBytes))
	if err != nil {
		return VerifyReport{}, fmt.Errorf("parse xdpplug ELF: %w", err)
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
		return rep, fmt.Errorf("xdpplug missing CO-RE BTF metadata")
	}

	spec, err := loadXdpplug()
	if err != nil {
		return rep, err
	}

	names := make([]string, 0, len(spec.Programs))
	for name := range spec.Programs {
		names = append(names, name)
	}
	sort.Strings(names)

	var coll *ebpf.Collection
	if os.Geteuid() == 0 {
		if err := rlimit.RemoveMemlock(); err != nil {
			return rep, err
		}
		coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				LogLevel: ebpf.LogLevelStats,
			},
		})
		if err != nil {
			return rep, fmt.Errorf("kernel verifier rejected xdpplug: %+v", err)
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
			if pr.StackDepthBytes > 512 {
				return rep, fmt.Errorf("plugin %s stack %d > 512", name, pr.StackDepthBytes)
			}
			if pr.ProcessedInsns <= 0 || pr.ProcessedInsns >= 1_000_000 {
				return rep, fmt.Errorf("plugin %s processed insns out of bounds: %d", name, pr.ProcessedInsns)
			}
		}
		rep.Programs = append(rep.Programs, pr)
	}
	return rep, nil
}
