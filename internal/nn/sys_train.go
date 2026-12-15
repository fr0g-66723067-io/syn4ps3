package nn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/bits"
	rand "math/rand/v2"
	"strconv"
)

// SysClassNames maps output classes 0..7 to host process/credential/exploit classes.
var SysClassNames = [V2OutDim]string{
	"benign_sys",
	"priv_escalation",
	"mem_corruption",
	"code_injection",
	"fileless_exec",
	"container_escape",
	"kernel_tamper",
	"cred_exfil_shell",
}

// Hook IDs mirroring bpf/sys_core.h SYS_HOOK_* (1..16).
const (
	SysHookFork        uint8 = 1
	SysHookExec        uint8 = 2
	SysHookExit        uint8 = 3
	SysHookSignal      uint8 = 4
	SysHookCommitCreds uint8 = 5
	SysHookMprotect    uint8 = 6
	SysHookMmap        uint8 = 7
	SysHookMemfd       uint8 = 8
	SysHookPtrace      uint8 = 9
	SysHookSetuid      uint8 = 10
	SysHookNs          uint8 = 11
	SysHookBpf         uint8 = 12
	SysHookKmod        uint8 = 13
	SysHookFileOpen    uint8 = 14
	SysHookSockConnect uint8 = 15
	SysHookExploitPrim uint8 = 16
)

// Per-process state flag bits mirroring bpf/sys_core.h SYS_PFLAG_* (bits 0..11).
const (
	SysPFlagMemfdExec      uint32 = 1 << 0
	SysPFlagTmpExec        uint32 = 1 << 1
	SysPFlagDeletedExec    uint32 = 1 << 2
	SysPFlagRwxSeen        uint32 = 1 << 3
	SysPFlagPtraceSeen     uint32 = 1 << 4
	SysPFlagKmodSeen       uint32 = 1 << 5
	SysPFlagBpfSeen        uint32 = 1 << 6
	SysPFlagCredDrift      uint32 = 1 << 7
	SysPFlagSensitiveOpen  uint32 = 1 << 8
	SysPFlagNsChange       uint32 = 1 << 9
	SysPFlagInContainer    uint32 = 1 << 10
	SysPFlagParentPrivJump uint32 = 1 << 11
)

// SysSampleState mirrors bpf/sys_core.h struct sys_proc_state fields consumed by
// sys_proc_to_features().
type SysSampleState struct {
	StartCaps  uint64
	LastCaps   uint64
	EventCount uint64

	StartEuid      uint32
	LastEuid       uint32
	EwmaIATUs      uint32
	EwmaSeverity   uint32
	Flags          uint32
	SyscallCatMask uint32

	ExecCount          uint32
	ForkCount          uint32
	SetuidCount        uint32
	CapableCount       uint32
	NsCount            uint32
	SigsegvCount       uint32
	SigabortCount      uint32
	MprotectExecCount  uint32
	MmapRWXCount       uint32
	MemfdCount         uint32
	PtraceCount        uint32
	ExploitPrimCount   uint32
	SensitiveOpenCount uint32
	BpfKmodCount       uint32
	SockConnectCount   uint32
	CrashRespawnCount  uint32
	RwxSeqCount        uint32

	PidNsLevel    uint8
	RecentEvTypes [16]int8
	RecentEvIats  [16]int8
}

func sysScaleU32(v uint32, shift uint, bias int64) int8 {
	cap := uint64(v)
	if cap > 1024 {
		cap = 1024
	}
	return v2ClampS8S64(int64(cap<<shift) + bias)
}

// SysStateToFeatures mirrors bpf/sys_core.h sys_proc_to_features() bit-for-bit.
func SysStateToFeatures(ps SysSampleState, triggerHook uint8) [V2InDim]int8 {
	var out [V2InDim]int8
	flags := uint64(ps.Flags)
	gainedCaps := ps.LastCaps &^ ps.StartCaps

	// Block A: identity / privilege / control.
	switch {
	case ps.StartEuid != 0 && ps.LastEuid == 0:
		out[0] = 120
	case ps.StartEuid != ps.LastEuid:
		out[0] = 70
	default:
		out[0] = -40
	}
	if (flags & uint64(SysPFlagCredDrift)) != 0 {
		out[1] = 120
	} else {
		out[1] = -40
	}
	out[2] = sysScaleU32(uint32(bits.OnesCount64(gainedCaps)), 4, -40)
	out[3] = sysScaleU32(ps.SetuidCount, 4, -40)
	out[4] = sysScaleU32(ps.CapableCount, 3, -40)
	out[5] = sysScaleU32(ps.NsCount, 4, -40)
	if ps.PidNsLevel > 0 || (flags&uint64(SysPFlagInContainer)) != 0 {
		out[6] = 90
	} else {
		out[6] = -40
	}
	if (flags & uint64(SysPFlagParentPrivJump)) != 0 {
		out[7] = 110
	} else {
		out[7] = -40
	}
	out[8] = sysScaleU32(ps.ExecCount, 3, -40)
	out[9] = sysScaleU32(ps.ForkCount, 2, -40)
	out[10] = v2ClampS8S64(100 - int64(ps.EwmaIATUs>>6))
	out[11] = sysScaleU32(uint32(bits.OnesCount64(ps.LastCaps)), 2, -40)
	out[12] = v2ClampS8S64((int64(triggerHook) << 3) - 64)

	f13 := int64(0)
	if (flags & uint64(SysPFlagMemfdExec)) != 0 {
		f13 += 60
	}
	if (flags & uint64(SysPFlagTmpExec)) != 0 {
		f13 += 40
	}
	if (flags & uint64(SysPFlagDeletedExec)) != 0 {
		f13 += 60
	}
	out[13] = v2ClampS8S64(f13 - 40)

	f14 := int64(0)
	if (flags & uint64(SysPFlagPtraceSeen)) != 0 {
		f14 += 40
	}
	if (flags & uint64(SysPFlagKmodSeen)) != 0 {
		f14 += 60
	}
	if (flags & uint64(SysPFlagBpfSeen)) != 0 {
		f14 += 60
	}
	if (flags & uint64(SysPFlagNsChange)) != 0 {
		f14 += 40
	}
	out[14] = v2ClampS8S64(f14 - 40)

	evCap := ps.EventCount
	if evCap > 1024 {
		evCap = 1024
	}
	out[15] = v2ClampS8S64(int64(evCap>>1) - 40)

	// Block B: memory / injection / kernel / network.
	out[16] = sysScaleU32(ps.SigsegvCount, 5, -40)
	out[17] = sysScaleU32(ps.SigabortCount, 5, -40)
	out[18] = sysScaleU32(ps.MprotectExecCount, 4, -40)
	out[19] = sysScaleU32(ps.MmapRWXCount, 4, -40)
	out[20] = sysScaleU32(ps.MemfdCount, 5, -40)
	if (flags & uint64(SysPFlagRwxSeen)) != 0 {
		out[21] = 100
	} else {
		out[21] = -40
	}
	out[22] = sysScaleU32(ps.PtraceCount, 5, -40)
	out[23] = sysScaleU32(ps.ExploitPrimCount, 5, -40)
	out[24] = sysScaleU32(ps.RwxSeqCount, 5, -40)
	out[25] = sysScaleU32(ps.CrashRespawnCount, 5, -40)
	out[26] = sysScaleU32(ps.SensitiveOpenCount, 5, -40)
	out[27] = sysScaleU32(ps.BpfKmodCount, 5, -40)
	out[28] = sysScaleU32(ps.SockConnectCount, 4, -40)
	if ps.SockConnectCount > 0 &&
		(ps.SensitiveOpenCount > 0 || ps.MemfdCount > 0 ||
			(flags&uint64(SysPFlagRwxSeen|SysPFlagCredDrift|SysPFlagMemfdExec|SysPFlagSensitiveOpen)) != 0) {
		out[29] = 120
	} else {
		out[29] = -40
	}
	out[30] = sysScaleU32(uint32(bits.OnesCount64(uint64(ps.SyscallCatMask))), 4, -40)
	sevCap := ps.EwmaSeverity
	if sevCap > 1024 {
		sevCap = 1024
	}
	out[31] = v2ClampS8S64(int64(sevCap) - 40)

	// Block C: recent event history.
	for i := 0; i < 16; i++ {
		out[32+i] = v2ClampS8(int32(ps.RecentEvTypes[i]))
		out[48+i] = v2ClampS8(int32(ps.RecentEvIats[i]))
	}
	return out
}

func clampI(v float64, lo, hi int) int {
	r := int(math.Round(v))
	if r < lo {
		return lo
	}
	if r > hi {
		return hi
	}
	return r
}

func sysHistFromHooks(ps *SysSampleState, hooks []uint8, iatBase int, rng *rand.Rand) {
	for i := 0; i < 16; i++ {
		if i < len(hooks) {
			ps.RecentEvTypes[i] = int8(hooks[i])
			ps.RecentEvIats[i] = int8(clampI(float64(iatBase+i)+rng.NormFloat64()*2, -128, 127))
		}
	}
}

// GenerateSysCalibratedDataset produces a deterministic balanced 8-class dataset
// on the exact 64-feature distribution emitted by SysStateToFeatures().
func GenerateSysCalibratedDataset(seed int64, perClass int) []V2Sample {
	if perClass <= 0 {
		return nil
	}
	rng := rand.New(rand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15))
	samples := make([]V2Sample, 0, perClass*V2OutDim)
	chance := func(p float64) bool { return rng.Float64() < p }

	for cls := 0; cls < V2OutDim; cls++ {
		for n := 0; n < perClass; n++ {
			var ps SysSampleState
			var hook uint8
			ps.StartEuid = 1000
			ps.LastEuid = 1000

			switch cls {
			case 0: // benign_sys: shells/daemons, compilers, JIT runtimes, root daemons
				// Real workstation captures (Linux 7.0) show benign processes with:
				//   - full root capability sets (last_caps popcount ~41 -> f11=124)
				//   - benign bpf() syscalls (BPF_SEEN, bpf_kmod_count<=5, no KMOD_SEEN,
				//     low severity and slow/cold-start cadence)
				//   - idle daemons whose EWMA IAT saturates f10=-128, plus cold-start
				//     first-event bursts where ewma_iat_us=0 -> f10=100
				//   - saturated recent-event IAT history (127 = slow event gap)
				// Cover all of these so the classifier does not mistake legitimate
				// high-cap daemons or benign bpf/signal activity for kernel_tamper.
				benignIATBase := func() int {
					switch rng.IntN(4) {
					case 0:
						return 42
					case 1:
						return 100
					case 2:
						return 125
					default:
						return 127
					}
				}
				benignSlowIAT := func() uint32 {
					switch rng.IntN(4) {
					case 0:
						return 0 // cold start: first-event iat_us=0 -> f10=100
					case 1:
						return uint32(clampI(5+rng.Float64()*300, 1, 400))
					case 2:
						return uint32(clampI(15000+rng.Float64()*120000, 15000, 500000))
					default:
						return uint32(clampI(300+rng.Float64()*1200, 200, 2000))
					}
				}
				switch rng.IntN(8) {
				case 0: // normal shell/daemon
					ps.StartEuid = uint32(1000 + rng.IntN(500))
					ps.LastEuid = ps.StartEuid
					ps.ExecCount = uint32(clampI(1+rng.Float64()*3, 1, 6))
					ps.ForkCount = uint32(clampI(rng.Float64()*4, 0, 6))
					ps.CapableCount = uint32(rng.IntN(3))
					ps.SensitiveOpenCount = uint32(rng.IntN(2))
					if chance(0.3) {
						ps.SockConnectCount = uint32(1 + rng.IntN(2))
					}
					ps.EwmaIATUs = benignSlowIAT()
					ps.EwmaSeverity = uint32(clampI(8+rng.NormFloat64()*8, 0, 30))
					ps.StartCaps, ps.LastCaps = 0, 0
					ps.EventCount = uint64(clampI(8+rng.Float64()*20, 4, 40))
					ps.SyscallCatMask = 0x1
					hook = SysHookExec
					sysHistFromHooks(&ps, []uint8{SysHookExec, SysHookExec, SysHookExec}, benignIATBase(), rng)
				case 1: // compiler: high fork/exec, moderate IAT, no cred drift/RWX
					ps.StartEuid = uint32(1000 + rng.IntN(500))
					ps.LastEuid = ps.StartEuid
					ps.ExecCount = uint32(clampI(20+rng.Float64()*50, 12, 90))
					ps.ForkCount = uint32(clampI(25+rng.Float64()*60, 15, 110))
					ps.CapableCount = uint32(clampI(2+rng.Float64()*4, 1, 8))
					ps.SensitiveOpenCount = uint32(rng.IntN(2))
					ps.EwmaIATUs = uint32(clampI(60+rng.Float64()*400, 20, 1200))
					ps.EwmaSeverity = uint32(clampI(14+rng.NormFloat64()*10, 0, 40))
					ps.StartCaps, ps.LastCaps = 0, 0
					ps.EventCount = uint64(clampI(60+rng.Float64()*60, 30, 140))
					ps.SyscallCatMask = 0x3
					hook = SysHookFork
					sysHistFromHooks(&ps, []uint8{SysHookFork, SysHookExec, SysHookFork, SysHookExec}, benignIATBase(), rng)
				case 2: // JIT runtime: occasional mprotect_exec <= 2, no crashes/cred drift
					ps.StartEuid = uint32(1000 + rng.IntN(500))
					ps.LastEuid = ps.StartEuid
					ps.ExecCount = uint32(clampI(1+rng.Float64()*2, 1, 4))
					ps.ForkCount = uint32(rng.IntN(3))
					ps.MprotectExecCount = uint32(1 + rng.IntN(3))
					if chance(0.6) {
						ps.Flags |= SysPFlagRwxSeen
					}
					if chance(0.5) {
						ps.ExploitPrimCount = uint32(rng.IntN(3))
					}
					ps.CapableCount = uint32(rng.IntN(3))
					ps.EwmaIATUs = benignSlowIAT()
					ps.EwmaSeverity = uint32(clampI(16+rng.NormFloat64()*10, 0, 40))
					ps.EventCount = uint64(clampI(15+rng.Float64()*25, 6, 60))
					ps.SyscallCatMask = 0x7
					hook = SysHookMprotect
					sysHistFromHooks(&ps, []uint8{SysHookMmap, SysHookMprotect, SysHookExec}, benignIATBase(), rng)
				case 3: // legitimate root daemon (full realistic root capability set)
					ps.StartEuid = 0
					ps.LastEuid = 0
					ps.ExecCount = uint32(clampI(1+rng.Float64()*2, 1, 4))
					ps.ForkCount = uint32(rng.IntN(3))
					ps.CapableCount = uint32(clampI(1+rng.Float64()*3, 0, 5))
					ps.SensitiveOpenCount = uint32(rng.IntN(2))
					ps.StartCaps = 0x1
					ps.LastCaps = 0x1 // unchanged caps -> gained=0
					if chance(0.5) {
						ps.LastCaps = 0x1FFFFFFFFFF // full root caps (popcount 41 -> f11=124)
					}
					ps.EwmaIATUs = benignSlowIAT()
					ps.EwmaSeverity = uint32(clampI(10+rng.NormFloat64()*8, 0, 32))
					ps.EventCount = uint64(clampI(10+rng.Float64()*30, 4, 60))
					ps.SyscallCatMask = 0x1
					hook = SysHookExec
					sysHistFromHooks(&ps, []uint8{SysHookExec, SysHookFileOpen, SysHookExec}, benignIATBase(), rng)
				case 4: // root daemon issuing benign bpf() calls (no kmod load, low severity, slow cadence)
					ps.StartEuid = 0
					ps.LastEuid = 0
					ps.ExecCount = uint32(clampI(1+rng.Float64()*2, 1, 4))
					ps.ForkCount = uint32(rng.IntN(3))
					ps.CapableCount = uint32(clampI(1+rng.Float64()*3, 0, 5))
					ps.SensitiveOpenCount = uint32(rng.IntN(2))
					ps.StartCaps = 0x1
					ps.LastCaps = 0x1FFFFFFFFFF // full root caps
					if chance(0.3) {
						ps.LastCaps = 0x3FFFFFFFFF
					}
					ps.Flags = SysPFlagBpfSeen // no KMOD_SEEN
					ps.BpfKmodCount = uint32(clampI(1+rng.Float64()*4, 1, 5))
					ps.EwmaIATUs = benignSlowIAT()
					ps.EwmaSeverity = uint32(clampI(9+rng.NormFloat64()*6, 0, 22))
					ps.EventCount = uint64(clampI(4+rng.Float64()*18, 2, 30))
					ps.SyscallCatMask = 0x5
					if chance(0.5) {
						hook = SysHookBpf
					} else {
						hook = SysHookFileOpen
					}
					sysHistFromHooks(&ps, []uint8{SysHookFileOpen, SysHookBpf, SysHookFileOpen, SysHookBpf}, benignIATBase(), rng)
				case 5: // cold-start process: first event at iat_us=0 burst, few events
					ps.StartEuid = uint32(1000 + rng.IntN(500))
					ps.LastEuid = ps.StartEuid
					ps.ExecCount = uint32(clampI(1+rng.Float64()*2, 1, 4))
					ps.ForkCount = uint32(rng.IntN(3))
					ps.CapableCount = uint32(rng.IntN(3))
					ps.SensitiveOpenCount = uint32(rng.IntN(3))
					ps.EwmaIATUs = 0 // first-event iat_us=0 -> f10=100
					ps.EwmaSeverity = uint32(clampI(4+rng.NormFloat64()*5, 0, 18))
					ps.EventCount = uint64(clampI(1+rng.Float64()*8, 1, 10))
					ps.SyscallCatMask = 0x3
					switch rng.IntN(3) {
					case 0:
						hook = SysHookExec
					case 1:
						hook = SysHookSignal
					default:
						hook = SysHookFileOpen
					}
					sysHistFromHooks(&ps, []uint8{hook, SysHookExec, SysHookFileOpen}, 127, rng)
				case 6: // benign signal-heavy process (handler/supervisor), low severity
					ps.StartEuid = uint32(1000 + rng.IntN(500))
					ps.LastEuid = ps.StartEuid
					ps.ExecCount = uint32(clampI(rng.Float64()*2, 0, 3))
					ps.ForkCount = uint32(rng.IntN(3))
					ps.CapableCount = uint32(rng.IntN(3))
					ps.SensitiveOpenCount = uint32(rng.IntN(2))
					ps.EwmaIATUs = benignSlowIAT()
					ps.EwmaSeverity = uint32(clampI(11+rng.NormFloat64()*7, 0, 25))
					ps.EventCount = uint64(clampI(8+rng.Float64()*20, 4, 40))
					ps.SyscallCatMask = 0x1
					hook = SysHookSignal
					sysHistFromHooks(&ps, []uint8{SysHookSignal, SysHookFileOpen, SysHookSignal}, benignIATBase(), rng)
				default: // benign JIT/loader with mprotect/RWX and exploit-prim-like counters, low severity
					ps.StartEuid = uint32(1000 + rng.IntN(500))
					ps.LastEuid = ps.StartEuid
					ps.ExecCount = uint32(clampI(1+rng.Float64()*2, 1, 4))
					ps.ForkCount = uint32(rng.IntN(3))
					ps.MprotectExecCount = uint32(rng.IntN(3))
					if chance(0.5) {
						ps.ExploitPrimCount = uint32(clampI(1+rng.Float64()*3, 1, 4))
					}
					if chance(0.4) {
						ps.Flags |= SysPFlagRwxSeen
					}
					ps.CapableCount = uint32(rng.IntN(3))
					ps.EwmaIATUs = benignSlowIAT()
					ps.EwmaSeverity = uint32(clampI(13+rng.NormFloat64()*8, 0, 28))
					ps.EventCount = uint64(clampI(6+rng.Float64()*14, 3, 30))
					ps.SyscallCatMask = 0x7
					if chance(0.5) {
						hook = SysHookExploitPrim
					} else {
						hook = SysHookMprotect
					}
					sysHistFromHooks(&ps, []uint8{SysHookMprotect, SysHookMmap, SysHookSignal}, benignIATBase(), rng)
				}

			case 1: // priv_escalation: non-root -> root jump, cred drift, gained caps
				ps.StartEuid = uint32(1000 + rng.IntN(500))
				ps.LastEuid = 0
				ps.Flags = SysPFlagCredDrift
				if chance(0.7) {
					ps.Flags |= SysPFlagParentPrivJump
				}
				ps.StartCaps = uint64(rng.IntN(2))
				ps.LastCaps = uint64(0x1FFFFFFFFFF) << uint(rng.IntN(3))
				ps.SetuidCount = uint32(clampI(2+rng.Float64()*5, 1, 10))
				ps.CapableCount = uint32(clampI(5+rng.Float64()*8, 2, 16))
				ps.ExecCount = uint32(clampI(2+rng.Float64()*4, 1, 8))
				ps.ForkCount = uint32(clampI(1+rng.Float64()*4, 0, 8))
				ps.SensitiveOpenCount = uint32(rng.IntN(3))
				ps.EwmaIATUs = uint32(clampI(14+rng.NormFloat64()*10, 3, 40))
				ps.EwmaSeverity = uint32(clampI(95+rng.NormFloat64()*15, 55, 127))
				ps.EventCount = uint64(clampI(35+rng.Float64()*40, 15, 100))
				ps.SyscallCatMask = 0x0F
				if chance(0.4) {
					ps.PidNsLevel = 1
				}
				if chance(0.5) {
					hook = SysHookSetuid
				} else {
					hook = SysHookCommitCreds
				}
				sysHistFromHooks(&ps, []uint8{SysHookCommitCreds, SysHookSetuid, SysHookExec, SysHookCommitCreds, SysHookSetuid}, 6, rng)

			case 2: // mem_corruption: crash bursts, exploit primitives, RWX, fast IAT
				ps.StartEuid = uint32(1000 + rng.IntN(500))
				ps.LastEuid = ps.StartEuid
				ps.SigsegvCount = uint32(clampI(1+rng.Float64()*7, 1, 12))
				ps.SigabortCount = uint32(clampI(rng.Float64()*4, 0, 8))
				ps.CrashRespawnCount = uint32(clampI(1+rng.Float64()*3, 1, 6))
				ps.MprotectExecCount = uint32(clampI(3+rng.Float64()*7, 1, 12))
				ps.MmapRWXCount = uint32(clampI(2+rng.Float64()*6, 1, 10))
				ps.ExploitPrimCount = uint32(clampI(1+rng.Float64()*4, 1, 6))
				ps.Flags = SysPFlagRwxSeen
				if chance(0.5) {
					ps.Flags |= SysPFlagMemfdExec
				}
				if chance(0.4) {
					ps.Flags |= SysPFlagTmpExec
				}
				ps.RwxSeqCount = uint32(rng.IntN(3))
				if chance(0.4) {
					ps.PtraceCount = 1
				}
				ps.ExecCount = uint32(clampI(1+rng.Float64()*3, 1, 5))
				ps.ForkCount = uint32(clampI(rng.Float64()*3, 0, 5))
				ps.ExecCount = uint32(clampI(1+rng.Float64()*3, 1, 5))
				ps.NsCount = uint32(rng.IntN(2))
				ps.SensitiveOpenCount = uint32(rng.IntN(3))
				if chance(0.4) {
					ps.SockConnectCount = uint32(1 + rng.IntN(2))
				}
				ps.EwmaIATUs = uint32(clampI(8+rng.NormFloat64()*6, 2, 30))
				ps.EwmaSeverity = uint32(clampI(105+rng.NormFloat64()*15, 65, 127))
				ps.EventCount = uint64(clampI(60+rng.Float64()*50, 30, 140))
				ps.SyscallCatMask = 0x33
				hook = SysHookExploitPrim
				if chance(0.3) {
					hook = SysHookMprotect
				}
				sysHistFromHooks(&ps, []uint8{SysHookMprotect, SysHookMmap, SysHookMemfd, SysHookExploitPrim, SysHookSignal, SysHookMprotect}, 5, rng)

			case 3: // code_injection: ptrace, rwx sequences, mprotect_exec
				ps.StartEuid = uint32(1000 + rng.IntN(500))
				ps.LastEuid = ps.StartEuid
				ps.PtraceCount = uint32(clampI(2+rng.Float64()*6, 1, 12))
				ps.RwxSeqCount = uint32(clampI(3+rng.Float64()*7, 2, 12))
				ps.MprotectExecCount = uint32(clampI(2+rng.Float64()*5, 1, 9))
				ps.MmapRWXCount = uint32(clampI(1+rng.Float64()*4, 0, 8))
				ps.Flags = SysPFlagPtraceSeen | SysPFlagRwxSeen
				ps.ExploitPrimCount = uint32(rng.IntN(2))
				ps.SigsegvCount = uint32(rng.IntN(2))
				ps.ExecCount = uint32(clampI(1+rng.Float64()*3, 1, 5))
				ps.ForkCount = uint32(clampI(rng.Float64()*3, 0, 4))
				ps.CapableCount = uint32(rng.IntN(3))
				ps.SensitiveOpenCount = uint32(rng.IntN(2))
				if chance(0.3) {
					ps.SockConnectCount = uint32(rng.IntN(2))
				}
				ps.EwmaIATUs = uint32(clampI(18+rng.NormFloat64()*12, 4, 50))
				ps.EwmaSeverity = uint32(clampI(85+rng.NormFloat64()*15, 50, 125))
				ps.EventCount = uint64(clampI(30+rng.Float64()*40, 12, 100))
				ps.SyscallCatMask = 0x27
				hook = SysHookPtrace
				if chance(0.3) {
					hook = SysHookMprotect
				}
				sysHistFromHooks(&ps, []uint8{SysHookPtrace, SysHookMprotect, SysHookMmap, SysHookPtrace}, 12, rng)

			case 4: // fileless_exec: memfd/tmp/deleted exec, mmap_rwx, socket connect
				ps.StartEuid = uint32(1000 + rng.IntN(500))
				ps.LastEuid = ps.StartEuid
				ps.MemfdCount = uint32(clampI(2+rng.Float64()*6, 1, 10))
				ps.Flags = SysPFlagMemfdExec
				if chance(0.5) {
					ps.Flags |= SysPFlagTmpExec
				}
				if chance(0.5) {
					ps.Flags |= SysPFlagDeletedExec
				}
				ps.MmapRWXCount = uint32(clampI(1+rng.Float64()*4, 0, 8))
				ps.SockConnectCount = uint32(clampI(2+rng.Float64()*5, 1, 10))
				ps.ExecCount = uint32(clampI(1+rng.Float64()*3, 1, 5))
				ps.ForkCount = uint32(clampI(rng.Float64()*2, 0, 3))
				ps.SensitiveOpenCount = uint32(rng.IntN(2))
				if chance(0.3) {
					ps.MprotectExecCount = uint32(1 + rng.IntN(2))
				}
				ps.EwmaIATUs = uint32(clampI(20+rng.NormFloat64()*12, 5, 50))
				ps.EwmaSeverity = uint32(clampI(70+rng.NormFloat64()*14, 35, 110))
				ps.EventCount = uint64(clampI(25+rng.Float64()*35, 10, 90))
				ps.SyscallCatMask = 0x19
				hook = SysHookMemfd
				if chance(0.3) {
					hook = SysHookExec
				}
				sysHistFromHooks(&ps, []uint8{SysHookMemfd, SysHookMmap, SysHookExec, SysHookSockConnect}, 16, rng)

			case 5: // container_escape: namespace churn, ns_change, capable, sensitive opens
				if chance(0.6) {
					ps.StartEuid = 0
					ps.LastEuid = 0
				} else {
					ps.StartEuid = uint32(1000 + rng.IntN(500))
					ps.LastEuid = ps.StartEuid
				}
				ps.PidNsLevel = uint8(clampI(1+rng.Float64()*3, 1, 5))
				ps.Flags = SysPFlagInContainer | SysPFlagNsChange
				ps.NsCount = uint32(clampI(1+rng.Float64()*5, 1, 9))
				ps.CapableCount = uint32(clampI(3+rng.Float64()*7, 2, 14))
				ps.SetuidCount = uint32(rng.IntN(2))
				ps.SensitiveOpenCount = uint32(clampI(1+rng.Float64()*4, 0, 7))
				ps.ExecCount = uint32(clampI(1+rng.Float64()*3, 1, 5))
				ps.ForkCount = uint32(clampI(1+rng.Float64()*3, 0, 5))
				ps.SockConnectCount = uint32(rng.IntN(2))
				ps.StartCaps = uint64(rng.IntN(2))
				ps.LastCaps = uint64(0xFF) << uint(rng.IntN(3))
				ps.EwmaIATUs = uint32(clampI(35+rng.NormFloat64()*18, 10, 90))
				ps.EwmaSeverity = uint32(clampI(75+rng.NormFloat64()*14, 40, 115))
				ps.EventCount = uint64(clampI(30+rng.Float64()*40, 12, 100))
				ps.SyscallCatMask = 0x1B
				hook = SysHookNs
				if chance(0.3) {
					hook = SysHookFileOpen
				}
				sysHistFromHooks(&ps, []uint8{SysHookNs, SysHookSetuid, SysHookNs, SysHookSetuid, SysHookFileOpen}, 14, rng)

			case 6: // kernel_tamper: bpf/kmod loads, sensitive opens
				ps.StartEuid = 0
				ps.LastEuid = 0
				ps.BpfKmodCount = uint32(clampI(2+rng.Float64()*6, 1, 10))
				ps.Flags = SysPFlagBpfSeen | SysPFlagKmodSeen
				if chance(0.5) {
					ps.Flags = SysPFlagBpfSeen
				} else if chance(0.3) {
					ps.Flags = SysPFlagKmodSeen
				}
				ps.SensitiveOpenCount = uint32(clampI(1+rng.Float64()*5, 1, 8))
				ps.CapableCount = uint32(clampI(1+rng.Float64()*4, 0, 6))
				ps.ExecCount = uint32(clampI(1+rng.Float64()*2, 1, 4))
				ps.ForkCount = uint32(rng.IntN(3))
				ps.StartCaps = 0x1
				ps.LastCaps = 0x1
				if chance(0.4) {
					ps.LastCaps = 0x1FFFFFFFFFF // root tamper with full caps is realistic
				}
				if chance(0.2) {
					ps.SockConnectCount = uint32(rng.IntN(2))
				}
				ps.EwmaIATUs = uint32(clampI(30+rng.NormFloat64()*18, 8, 80))
				ps.EwmaSeverity = uint32(clampI(90+rng.NormFloat64()*15, 50, 125))
				ps.EventCount = uint64(clampI(25+rng.Float64()*35, 10, 90))
				ps.SyscallCatMask = 0x2D
				if chance(0.5) {
					hook = SysHookBpf
				} else {
					hook = SysHookKmod
				}
				sysHistFromHooks(&ps, []uint8{SysHookFileOpen, SysHookBpf, SysHookKmod, SysHookFileOpen}, 20, rng)

			default: // cred_exfil_shell: sensitive opens, socket connects, execs
				ps.StartEuid = uint32(1000 + rng.IntN(500))
				ps.LastEuid = ps.StartEuid
				ps.SensitiveOpenCount = uint32(clampI(3+rng.Float64()*7, 2, 12))
				ps.Flags = SysPFlagSensitiveOpen
				ps.SockConnectCount = uint32(clampI(3+rng.Float64()*7, 2, 12))
				ps.ExecCount = uint32(clampI(2+rng.Float64()*6, 1, 9))
				ps.ForkCount = uint32(clampI(1+rng.Float64()*4, 0, 6))
				ps.CapableCount = uint32(rng.IntN(3))
				if chance(0.25) {
					ps.Flags |= SysPFlagTmpExec
				}
				ps.EwmaIATUs = uint32(clampI(35+rng.NormFloat64()*18, 10, 90))
				ps.EwmaSeverity = uint32(clampI(70+rng.NormFloat64()*14, 35, 110))
				ps.EventCount = uint64(clampI(30+rng.Float64()*40, 12, 100))
				ps.SyscallCatMask = 0x15
				if chance(0.5) {
					hook = SysHookFileOpen
				} else {
					hook = SysHookSockConnect
				}
				sysHistFromHooks(&ps, []uint8{SysHookFileOpen, SysHookSockConnect, SysHookExec, SysHookSockConnect}, 22, rng)
			}

			// Realistic noise: occasional dropped/small counters and benign-ish cadence jitter.
			if cls != 0 && chance(0.08) && ps.ExecCount > 0 {
				ps.ExecCount--
			}
			if chance(0.05) {
				ps.EwmaIATUs = uint32(clampI(float64(ps.EwmaIATUs)+rng.NormFloat64()*15, 2, 300))
			}

			samples = append(samples, V2Sample{
				Features: SysStateToFeatures(ps, hook),
				Label:    cls,
			})
		}
	}
	rng.Shuffle(len(samples), func(i, j int) {
		samples[i], samples[j] = samples[j], samples[i]
	})
	return samples
}

// generateSysCalibratedDataset is retained as an internal alias.
func generateSysCalibratedDataset(seed int64, perClass int) []V2Sample {
	return GenerateSysCalibratedDataset(seed, perClass)
}

// TrainV2SysModel trains a 3-layer residual GELU MLP on the exact 64-feature
// distribution emitted by bpf/sys_core.h sys_proc_to_features().
func TrainV2SysModel(seed int64, epochs int) (V2Model, V2TrainReport, error) {
	if epochs <= 0 {
		epochs = 220
	}
	trainSet := GenerateSysCalibratedDataset(seed, 160)
	testSet := GenerateSysCalibratedDataset(seed+1, 30)
	rep, err := trainV2OnDataset(seed, epochs, trainSet, testSet)
	if err != nil {
		return V2Model{}, V2TrainReport{}, err
	}
	return rep.Model, rep, nil
}

// WriteSysSamplesCSV atomically writes labeled v2 sys samples as CSV
// (header f0..f63,label; compatible with LoadV2Dataset / v2-train --dataset).
func WriteSysSamplesCSV(path string, samples []V2Sample) error {
	var buf bytes.Buffer
	for i := 0; i < V2InDim; i++ {
		buf.WriteString("f")
		buf.WriteString(strconv.Itoa(i))
		buf.WriteByte(',')
	}
	buf.WriteString("label\n")
	for _, s := range samples {
		if s.Label < 0 || s.Label >= V2OutDim {
			return fmt.Errorf("sys sample label %d out of range [0..%d]", s.Label, V2OutDim-1)
		}
		for i := 0; i < V2InDim; i++ {
			buf.WriteString(strconv.Itoa(int(s.Features[i])))
			buf.WriteByte(',')
		}
		buf.WriteString(strconv.Itoa(s.Label))
		buf.WriteByte('\n')
	}
	if err := writeFileAtomic(path, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write sys samples csv %s: %w", path, err)
	}
	return nil
}

type sysJSONLSample struct {
	Features [V2InDim]int8 `json:"features"`
	Label    int           `json:"label"`
}

// WriteSysSamplesJSONL atomically writes labeled v2 sys samples as JSONL
// ({"features":[...],"label":N}), compatible with LoadV2Dataset.
func WriteSysSamplesJSONL(path string, samples []V2Sample) error {
	var buf bytes.Buffer
	for _, s := range samples {
		if s.Label < 0 || s.Label >= V2OutDim {
			return fmt.Errorf("sys sample label %d out of range [0..%d]", s.Label, V2OutDim-1)
		}
		line, err := json.Marshal(sysJSONLSample{Features: s.Features, Label: s.Label})
		if err != nil {
			return fmt.Errorf("encode sys sample jsonl: %w", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := writeFileAtomic(path, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write sys samples jsonl %s: %w", path, err)
	}
	return nil
}
