package bpf

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
)

// OffloadRunner manages a hardware-offloaded XDP MLP (XDP_FLAGS_HW_MODE / SmartNIC).
type OffloadRunner struct {
	modelMap  *ebpf.Map
	prog      *ebpf.Program
	link      link.Link
	pinDir    string
	closeOnce sync.Once
	closeErr  error
}

// NICProbe summarizes a network interface's driver and XDP hardware-offload capability.
type NICProbe struct {
	Name              string `json:"name"`
	Index             int    `json:"index"`
	Driver            string `json:"driver"`
	Flags             string `json:"flags"`
	MAC               string `json:"mac"`
	OffloadLoadOK     bool   `json:"offload_load_ok"`
	OffloadDetail     string `json:"offload_detail"`
	HostProgOffloadOK bool   `json:"host_prog_offload_ok"`
	HostProgDetail    string `json:"host_prog_detail"`
}

// bpfMapCreateOffloadAttr matches struct bpf_attr's map-create fields up to map_ifindex.
type bpfMapCreateOffloadAttr struct {
	mapType      uint32
	keySize      uint32
	valueSize    uint32
	maxEntries   uint32
	mapFlags     uint32
	innerMapFD   uint32
	numaNode     uint32
	mapName      [16]byte
	mapIfindex   uint32
	btfFD        uint32
	btfKeyTypeID uint32
	btfValTypeID uint32
}

func createOffloadedArrayMap(name string, keySize, valueSize, maxEntries, ifindex uint32) (*ebpf.Map, error) {
	var attr bpfMapCreateOffloadAttr
	attr.mapType = uint32(ebpf.Array)
	attr.keySize = keySize
	attr.valueSize = valueSize
	attr.maxEntries = maxEntries
	attr.mapIfindex = ifindex
	// BPF_OBJ_NAME_LEN is 16 bytes including mandatory trailing NUL terminator
	copy(attr.mapName[:15], name)

	fd, _, errno := unix.Syscall(
		unix.SYS_BPF,
		uintptr(unix.BPF_MAP_CREATE),
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
	)
	if errno != 0 {
		return nil, fmt.Errorf("BPF_MAP_CREATE(map_ifindex=%d): %w", ifindex, errno)
	}
	m, err := ebpf.NewMapFromFD(int(fd))
	if err != nil {
		_ = unix.Close(int(fd))
		return nil, err
	}
	return m, nil
}

// LoadAndAttachOffload allocates an offloaded BPF_MAP_TYPE_ARRAY (map_ifindex),
// loads xdp_nn_offload_prog bound to prog_ifindex, populates weights, and attaches
// with link.XDPOffloadMode (XDP_FLAGS_HW_MODE).
func LoadAndAttachOffload(ifaceName, pinDir string, model nn.Model) (*OffloadRunner, error) {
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

	spec, err := loadXdpnn()
	if err != nil {
		return nil, err
	}
	mapSpec, ok := spec.Maps[xdpnnMapOffloadModelMap]
	if !ok {
		return nil, fmt.Errorf("embedded spec missing %s", xdpnnMapOffloadModelMap)
	}
	progSpec, ok := spec.Programs[xdpnnProgXdpNnOffloadProg]
	if !ok {
		return nil, fmt.Errorf("embedded spec missing %s", xdpnnProgXdpNnOffloadProg)
	}

	offMap, err := createOffloadedArrayMap(
		xdpnnMapOffloadModelMap,
		mapSpec.KeySize,
		mapSpec.ValueSize,
		mapSpec.MaxEntries,
		uint32(iface.Index),
	)
	if err != nil {
		return nil, fmt.Errorf("create offloaded model map on %s: %w", ifaceName, err)
	}

	zero := uint32(0)
	bm := modelToBPF(model)
	if err := offMap.Update(&zero, &bm, ebpf.UpdateAny); err != nil {
		offMap.Close()
		return nil, fmt.Errorf("populate offloaded model map: %w", err)
	}

	// Build a minimal CollectionSpec containing ONLY xdp_nn_offload_prog + offload_model_map.
	offProgSpec := progSpec.Copy()
	offProgSpec.Ifindex = uint32(iface.Index)
	minSpec := &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			xdpnnMapOffloadModelMap: mapSpec.Copy(),
		},
		Programs: map[string]*ebpf.ProgramSpec{
			xdpnnProgXdpNnOffloadProg: offProgSpec,
		},
		ByteOrder: spec.ByteOrder,
	}

	coll, err := ebpf.NewCollectionWithOptions(minSpec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{
			xdpnnMapOffloadModelMap: offMap,
		},
	})
	if err != nil {
		offMap.Close()
		return nil, fmt.Errorf("load offloaded XDP program on %s (prog_ifindex=%d): %w", ifaceName, iface.Index, err)
	}
	prog := coll.Programs[xdpnnProgXdpNnOffloadProg]
	// Detach prog ownership from collection before closing collection map refs
	progClone, err := prog.Clone()
	coll.Close()
	if err != nil {
		offMap.Close()
		return nil, fmt.Errorf("clone offloaded prog: %w", err)
	}

	if pinDir != "" {
		if err := os.MkdirAll(pinDir, 0o755); err != nil {
			progClone.Close()
			offMap.Close()
			return nil, fmt.Errorf("mkdir pin dir %s: %w", pinDir, err)
		}
		p := filepath.Join(pinDir, xdpnnMapOffloadModelMap)
		_ = os.Remove(p)
		if err := offMap.Pin(p); err != nil {
			progClone.Close()
			offMap.Close()
			return nil, fmt.Errorf("pin offloaded map: %w", err)
		}
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   progClone,
		Interface: iface.Index,
		Flags:     link.XDPOffloadMode,
	})
	if err != nil {
		if pinDir != "" {
			_ = os.Remove(filepath.Join(pinDir, xdpnnMapOffloadModelMap))
			_ = os.Remove(pinDir)
		}
		progClone.Close()
		offMap.Close()
		return nil, DiagnoseBPFError(fmt.Sprintf("attach XDP_FLAGS_HW_MODE on %s", ifaceName), err)
	}

	return &OffloadRunner{
		modelMap: offMap,
		prog:     progClone,
		link:     xdpLink,
		pinDir:   pinDir,
	}, nil
}

// Close detaches hardware-offloaded XDP and closes all FDs.
func (o *OffloadRunner) Close() error {
	o.closeOnce.Do(func() {
		var firstErr error
		if o.link != nil {
			if err := o.link.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if o.pinDir != "" {
			_ = os.Remove(filepath.Join(o.pinDir, xdpnnMapOffloadModelMap))
			_ = os.Remove(o.pinDir)
		}
		if o.prog != nil {
			if err := o.prog.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if o.modelMap != nil {
			if err := o.modelMap.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		o.closeErr = firstErr
	})
	return o.closeErr
}

// ProbeInterfaces inspects network interfaces (or a single named iface when filter != "")
// and tests SmartNIC XDP hardware offload eligibility via BPF_MAP_CREATE(map_ifindex) +
// BPF_PROG_LOAD(prog_ifindex) without disrupting live traffic.
func ProbeInterfaces(filter string) ([]NICProbe, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	spec, err := loadXdpnn()
	if err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, DiagnoseBPFError("remove memlock rlimit", err)
	}

	var out []NICProbe
	for _, iface := range ifaces {
		if filter != "" && iface.Name != filter {
			continue
		}
		if iface.Flags&net.FlagLoopback != 0 && filter == "" {
			continue
		}

		driver := readInterfaceDriver(iface.Name)
		p := NICProbe{
			Name:   iface.Name,
			Index:  iface.Index,
			Driver: driver,
			Flags:  iface.Flags.String(),
			MAC:    iface.HardwareAddr.String(),
		}

		// Test 1: hardware-offloadable MLP (xdp_nn_offload_prog + offload_model_map)
		if ok, detail := testProgramOffloadLoad(spec, iface.Index, xdpnnProgXdpNnOffloadProg, xdpnnMapOffloadModelMap); ok {
			p.OffloadLoadOK = true
			p.OffloadDetail = detail
		} else {
			p.OffloadDetail = detail
		}

		// Test 2: full host program with ringbuf/percpu (expected rejected by HW offload)
		if ok, detail := testHostProgramOffloadLoad(spec, iface.Index); ok {
			p.HostProgOffloadOK = true
			p.HostProgDetail = detail
		} else {
			p.HostProgDetail = detail
		}

		out = append(out, p)
	}
	return out, nil
}

func readInterfaceDriver(name string) string {
	drvPath, err := os.Readlink(filepath.Join("/sys/class/net", name, "device", "driver"))
	if err == nil {
		return filepath.Base(drvPath)
	}
	// Fallback for virtual interfaces (bridge, veth, netdevsim)
	uevent, err := os.ReadFile(filepath.Join("/sys/class/net", name, "uevent"))
	if err == nil {
		for _, line := range splitLines(string(uevent)) {
			if len(line) > 8 && line[:8] == "DEVTYPE=" {
				return line[8:]
			}
		}
	}
	return "virtual/unknown"
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func testProgramOffloadLoad(spec *ebpf.CollectionSpec, ifindex int, progName, mapName string) (bool, string) {
	mapSpec := spec.Maps[mapName]
	progSpec := spec.Programs[progName]
	if mapSpec == nil || progSpec == nil {
		return false, "missing spec"
	}
	offMap, err := createOffloadedArrayMap(mapName, mapSpec.KeySize, mapSpec.ValueSize, mapSpec.MaxEntries, uint32(ifindex))
	if err != nil {
		return false, err.Error()
	}
	defer offMap.Close()

	ps := progSpec.Copy()
	ps.Ifindex = uint32(ifindex)
	minSpec := &ebpf.CollectionSpec{
		Maps:      map[string]*ebpf.MapSpec{mapName: mapSpec.Copy()},
		Programs:  map[string]*ebpf.ProgramSpec{progName: ps},
		ByteOrder: spec.ByteOrder,
	}
	coll, err := ebpf.NewCollectionWithOptions(minSpec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{mapName: offMap},
	})
	if err != nil {
		return false, err.Error()
	}
	coll.Close()
	return true, "verified BPF_MAP_CREATE(map_ifindex) + BPF_PROG_LOAD(prog_ifindex)"
}

func testHostProgramOffloadLoad(spec *ebpf.CollectionSpec, ifindex int) (bool, string) {
	progSpec := spec.Programs[xdpnnProgXdpNnProg]
	if progSpec == nil {
		return false, "missing xdp_nn_prog"
	}
	ps := progSpec.Copy()
	ps.Ifindex = uint32(ifindex)
	minSpec := &ebpf.CollectionSpec{
		Maps:      spec.Maps,
		Programs:  map[string]*ebpf.ProgramSpec{xdpnnProgXdpNnProg: ps},
		ByteOrder: spec.ByteOrder,
	}
	coll, err := ebpf.NewCollection(minSpec)
	if err != nil {
		return false, err.Error()
	}
	coll.Close()
	return true, "offload accepted"
}
