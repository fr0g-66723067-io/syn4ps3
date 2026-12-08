package bpf

import (
	"bytes"
	"debug/elf"
	"fmt"
	"os"
	"sort"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// AvailablePlugins lists the dynamically loadable eBPF XDP kernel modules embedded in xdpplug_bpfel.o.
var AvailablePlugins = []string{
	xdpplugProgModEntropyProbe,
	xdpplugProgModXorCipher,
	xdpplugProgModPatternGuard,
	xdpplugProgModLatencyBeacon,
}

// LoadPlugin dynamically verifies and hot-plugs a named eBPF XDP kernel module into
// v2_plugins[slot] (0..7) on a live running V2Runner — sharing v2_plugin_cfg_map with
// zero XDP detach or data-plane restart.
func (r *V2Runner) LoadPlugin(slot uint32, moduleName string, param0, param1 uint32) error {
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
		},
		Programs: map[string]*ebpf.ProgramSpec{
			moduleName: progSpec.Copy(),
		},
		ByteOrder: spec.ByteOrder,
	}

	coll, err := ebpf.NewCollectionWithOptions(minSpec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{
			xdpplugMapV2PluginCfgMap: r.objs.V2PluginCfgMap,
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
		Active: 1,
		Param0: param0,
		Param1: param1,
		Hits:   0,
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
