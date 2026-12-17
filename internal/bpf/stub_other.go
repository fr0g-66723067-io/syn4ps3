//go:build !linux

package bpf

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
)

// Runner is a non-Linux stub for the v1 XDP program manager.
type Runner struct{}

// V2Runner is a non-Linux stub for the v2 XDP tail-call engine manager.
type V2Runner struct{}

// OffloadRunner is a non-Linux stub for hardware-offloaded XDP.
type OffloadRunner struct{}

func LoadAndAttach(ifaceName, mode, pinDir string, model nn.Model, telemetry bool) (*Runner, error) {
	return nil, ErrLinuxOnly
}

func LoadAndAttachStage1(cfg ChainConfig, mode, pinDir string, model nn.Model, telemetry bool) (*Runner, error) {
	return nil, ErrLinuxOnly
}

func LoadAndAttachStage2(ifaceName, mode, pinDir string, model nn.Model, telemetry bool) (*Runner, error) {
	return nil, ErrLinuxOnly
}

func AttachPassStub(ifaceName, mode string) (*Runner, error) {
	return nil, ErrLinuxOnly
}

func (r *Runner) UpdateModel(model nn.Model) (uint32, error) { return 0, ErrLinuxOnly }
func (r *Runner) Stats() (Stats, error)                      { return Stats{}, ErrLinuxOnly }
func (r *Runner) Close() error                               { return nil }

func HotSwapPinned(pinDir string, model nn.Model) (uint32, error) { return 0, ErrLinuxOnly }
func ReadStatsPinned(pinDir string) (Stats, map[string]PeerState, error) {
	return Stats{}, nil, ErrLinuxOnly
}
func WatchEvents(ctx context.Context, pinDir string, handler func(Event) bool) error {
	return ErrLinuxOnly
}

func LoadAndAttachOffload(ifaceName, pinDir string, model nn.Model) (*OffloadRunner, error) {
	return nil, ErrLinuxOnly
}
func (o *OffloadRunner) Close() error { return nil }

func ProbeInterfaces(filter string) ([]NICProbe, error) { return nil, ErrLinuxOnly }

func LoadAndAttachV2(ifaceName, mode, pinDir string, models map[uint8]nn.V2Model, ctrls map[uint8]V2ModelCtrl) (*V2Runner, error) {
	return nil, ErrLinuxOnly
}

func (r *V2Runner) Stats() (V2Stats, error) { return V2Stats{}, ErrLinuxOnly }
func (r *V2Runner) HotSwapModel(modelID uint8, model nn.V2Model) (uint32, error) {
	return 0, ErrLinuxOnly
}
func (r *V2Runner) RotateAuthKey(newK0, newK1 uint64, keepPrev bool) error { return ErrLinuxOnly }
func (r *V2Runner) AddAllowlistCIDR(cidr string) (string, error)           { return "", ErrLinuxOnly }
func (r *V2Runner) DelAllowlistCIDR(cidr string) (string, error)           { return "", ErrLinuxOnly }
func (r *V2Runner) ListAllowlistCIDRs() ([]string, error)                  { return nil, ErrLinuxOnly }
func (r *V2Runner) Close() error                                           { return nil }
func (r *V2Runner) WatchSwarmEvents(ctx context.Context, handler func(SwarmEvent) bool) error {
	return ErrLinuxOnly
}
func (r *V2Runner) WatchFwdFallbacks(ctx context.Context, handler func(FwdFallbackEvent) bool) error {
	return ErrLinuxOnly
}
func (r *V2Runner) LoadPlugin(slot uint32, moduleName string, param0, param1 uint32) error {
	return ErrLinuxOnly
}
func (r *V2Runner) LoadPluginWithAdapt(slot uint32, moduleName string, param0, param1, adaptThresh, adaptStep uint32, extraParam ...uint32) error {
	return ErrLinuxOnly
}
func (r *V2Runner) UnloadPlugin(slot uint32) error { return ErrLinuxOnly }
func (r *V2Runner) ConfigurePluginAdapt(slot, adaptThresh, adaptStep uint32) error {
	return ErrLinuxOnly
}
func (r *V2Runner) PluginTelemetry(modelID uint8) ([]PluginSlotTelemetry, ModelRuntimeState, error) {
	return nil, ModelRuntimeState{}, ErrLinuxOnly
}
func (r *V2Runner) ApplyMicroUpdate(modelID, neuron uint8, w3Delta [nn.V2H2Dim]int8, b3Delta int32, newConfThreshold uint8) (uint32, uint8, error) {
	return 0, 0, ErrLinuxOnly
}
func (r *V2Runner) SetForwardPeer(slot uint32, dstIP net.IP, dstPort uint16, dstMAC, srcMAC net.HardwareAddr, useFIB bool) error {
	return ErrLinuxOnly
}
func (r *V2Runner) ExportModelRaw(modelID uint8) ([]byte, error) { return nil, ErrLinuxOnly }
func (r *V2Runner) HotSwapModelRaw(modelID uint8, raw []byte) (uint32, error) {
	return 0, ErrLinuxOnly
}

func HotSwapV2Pinned(pinDir string, modelID uint8, model nn.V2Model) (uint32, error) {
	return 0, ErrLinuxOnly
}
func RotateAuthKeyPinned(pinDir string, newK0, newK1 uint64, keepPrev bool) error {
	return ErrLinuxOnly
}
func AddAllowlistCIDRPinned(pinDir, cidr string) (string, error) { return "", ErrLinuxOnly }
func DelAllowlistCIDRPinned(pinDir, cidr string) (string, error) { return "", ErrLinuxOnly }
func ListAllowlistCIDRsPinned(pinDir string) ([]string, error)   { return nil, ErrLinuxOnly }
func ReadV2StatsPinned(pinDir string) (V2Stats, error)           { return V2Stats{}, ErrLinuxOnly }
func ReadV2FlowsPinned(pinDir string) ([]V2FlowEntry, error)     { return nil, ErrLinuxOnly }
func WatchV2Events(ctx context.Context, pinDir string, handler func(V2Event) bool) error {
	return ErrLinuxOnly
}

func DiagnoseBPFError(action string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", action, err)
}

// VerifyAll performs static CO-RE ELF (.BTF/.BTF.ext + bytecode) verification on non-Linux hosts.
func VerifyAll() (VerifyReport, error) {
	return verifyELFStatic("xdpnn", _XdpnnBytes, loadXdpnn)
}

// VerifyV2All performs static CO-RE ELF (.BTF/.BTF.ext + bytecode) verification on non-Linux hosts.
func VerifyV2All() (VerifyReport, error) {
	return verifyELFStatic("xdpv2", _Xdpv2Bytes, loadXdpv2)
}

// VerifyPluginsAll performs static CO-RE ELF (.BTF/.BTF.ext + bytecode) verification on non-Linux hosts.
func VerifyPluginsAll() (VerifyReport, error) {
	return verifyELFStatic("xdpplug", _XdpplugBytes, loadXdpplug)
}

// SysRunner is a non-Linux stub for the sys behavioral tracer manager.
type SysRunner struct{}

func HasBPFLSM() bool { return false }

func ResolveCgroupID(cgroupPath string) (uint64, error) { return 0, ErrLinuxOnly }

func ResolveBinaryInode(path string) (SysInodeKey, error) { return SysInodeKey{}, ErrLinuxOnly }

func ResolvePIDExeInode(pid uint32) (SysInodeKey, error) { return SysInodeKey{}, ErrLinuxOnly }

func LoadAndAttachSys(opts SysLoadOptions) (*SysRunner, error) { return nil, ErrLinuxOnly }

func (r *SysRunner) LSMAttached() bool    { return false }
func (r *SysRunner) FentryAttached() bool { return false }
func (r *SysRunner) Stats() (SysStats, error) {
	return SysStats{}, ErrLinuxOnly
}
func (r *SysRunner) HotSwapModel(modelID uint8, model nn.V2Model) (uint32, error) {
	return 0, ErrLinuxOnly
}
func (r *SysRunner) SetCtrl(modelID uint8, ctrl SysCtrl) error { return ErrLinuxOnly }
func (r *SysRunner) AddAllowPID(pid uint32) error              { return ErrLinuxOnly }
func (r *SysRunner) DelAllowPID(pid uint32) error              { return ErrLinuxOnly }
func (r *SysRunner) AddAllowCgroup(cgid uint64) error          { return ErrLinuxOnly }
func (r *SysRunner) DelAllowCgroup(cgid uint64) error          { return ErrLinuxOnly }
func (r *SysRunner) AddAllowComm(comm string) error            { return ErrLinuxOnly }
func (r *SysRunner) DelAllowComm(comm string) error            { return ErrLinuxOnly }
func (r *SysRunner) AddAllowInode(key SysInodeKey) error       { return ErrLinuxOnly }
func (r *SysRunner) DelAllowInode(key SysInodeKey) error       { return ErrLinuxOnly }
func (r *SysRunner) ListAllowlist() (SysAllowlistSnapshot, error) {
	return SysAllowlistSnapshot{}, ErrLinuxOnly
}
func (r *SysRunner) ListProcs() ([]SysProcEntry, error) { return nil, ErrLinuxOnly }
func (r *SysRunner) WatchEvents(ctx context.Context, handler func(SysEvent) bool) error {
	return ErrLinuxOnly
}
func (r *SysRunner) WatchSamples(ctx context.Context, handler func(SysSampleEvent) bool) error {
	return ErrLinuxOnly
}
func (r *SysRunner) Close() error { return nil }

func ReadSysStatsPinned(pinDir string) (SysStats, error) {
	return SysStats{}, ErrLinuxOnly
}
func ReadSysProcsPinned(pinDir string) ([]SysProcEntry, error) { return nil, ErrLinuxOnly }
func HotSwapSysPinned(pinDir string, modelID uint8, model nn.V2Model) (uint32, error) {
	return 0, ErrLinuxOnly
}
func ReadSysCtrlPinned(pinDir string, modelID uint8) (SysCtrl, error) {
	return SysCtrl{}, ErrLinuxOnly
}
func SetSysCtrlPinned(pinDir string, modelID uint8, ctrl SysCtrl) error {
	return ErrLinuxOnly
}
func WatchSysEvents(ctx context.Context, pinDir string, handler func(SysEvent) bool) error {
	return ErrLinuxOnly
}
func AddSysAllowPIDPinned(pinDir string, pid uint32) error        { return ErrLinuxOnly }
func DelSysAllowPIDPinned(pinDir string, pid uint32) error        { return ErrLinuxOnly }
func AddSysAllowCgroupPinned(pinDir string, cgid uint64) error    { return ErrLinuxOnly }
func DelSysAllowCgroupPinned(pinDir string, cgid uint64) error    { return ErrLinuxOnly }
func AddSysAllowCommPinned(pinDir string, comm string) error      { return ErrLinuxOnly }
func DelSysAllowCommPinned(pinDir string, comm string) error      { return ErrLinuxOnly }
func AddSysAllowInodePinned(pinDir string, key SysInodeKey) error { return ErrLinuxOnly }
func DelSysAllowInodePinned(pinDir string, key SysInodeKey) error { return ErrLinuxOnly }
func ListSysAllowlistPinned(pinDir string) (SysAllowlistSnapshot, error) {
	return SysAllowlistSnapshot{}, ErrLinuxOnly
}
func TightenXDPFromSysPinned(xdpPinDir string, bump uint8) error { return ErrLinuxOnly }
func QuarantineXDPPeerFromSysPinned(xdpPinDir string, peerIP net.IP, pred uint8, conf uint8) error {
	return ErrLinuxOnly
}
func AddSuspectPeerPinned(sysPinDir string, ip netip.Addr, score uint32, ttl time.Duration) error {
	return ErrLinuxOnly
}
func RemoveSuspectPeerPinned(sysPinDir string, ip netip.Addr) error { return ErrLinuxOnly }
func ListSuspectPeersPinned(sysPinDir string) ([]SysSuspectPeerEntry, error) {
	return nil, ErrLinuxOnly
}
func SetCgroupPolicyPinned(pinDir string, cgroupID uint64, pol SysCgroupPolicy) error {
	return ErrLinuxOnly
}
func RemoveCgroupPolicyPinned(pinDir string, cgroupID uint64) error { return ErrLinuxOnly }
func ListCgroupPoliciesPinned(pinDir string) ([]SysCgroupPolicyEntry, error) {
	return nil, ErrLinuxOnly
}
func LoadSysModelSlotPinned(pinDir string, modelID uint8, m nn.V2Model) error {
	return ErrLinuxOnly
}
func UnquarantineXDPPeerPinned(xdpPinDir string, ip netip.Addr) error {
	return ErrLinuxOnly
}
func ListQuarantinedXDPPeersPinned(xdpPinDir string) ([]XDPQuarantineEntry, error) {
	return nil, ErrLinuxOnly
}

// VerifySysAll performs static CO-RE ELF (.BTF/.BTF.ext + bytecode) verification on non-Linux hosts.
func VerifySysAll() (VerifyReport, error) {
	return verifyELFStatic("sysv2", _Sysv2Bytes, loadSysv2)
}
