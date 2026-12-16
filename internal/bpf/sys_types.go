package bpf

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
)

// Capacity and layout constants mirroring bpf/sys_core.h.
const (
	SysMaxModels       = 4
	SysProcMaxEntries  = 16384
	SysAllowMaxEntries = 1024
	SysAllowCommMax    = 256

	SysCGPolicyMaxEntries = 1024
	SysCGPolicyFlagActive = 1

	SysEventSize       = 128
	SysSampleEventSize = 128
	SysProcStateSize   = 208
	SysCtrlSize        = 32

	SysCommLen     = 16
	SysPathHintLen = 32
	SysHistLen     = 16
)

// Enforcement modes (SYS_ENFORCE_*).
const (
	SysEnforceAudit   uint8 = 0
	SysEnforceLSM     uint8 = 1
	SysEnforceSigStop uint8 = 2
	SysEnforceSigKill uint8 = 3
)

// Control flags (SYS_FLAG_*).
const (
	SysFlagAuditAll       uint32 = 1 << 0
	SysFlagRecordFeatures uint32 = 1 << 1
	SysFlagLSMAttached    uint32 = 1 << 2
	SysFlagFastFilter     uint32 = 1 << 4
)

// Hook IDs (SYS_HOOK_*).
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

// Decision actions (SYS_ACT_*).
const (
	SysActAuditAllow uint8 = 1
	SysActAuditAlert uint8 = 2
	SysActLSMDeny    uint8 = 3
	SysActSigStop    uint8 = 4
	SysActSigKill    uint8 = 5
)

// Per-process state flags (SYS_PFLAG_*).
const (
	SysPFlagMemfdExec      uint32 = 1 << 0
	SysPFlagTmpExec        uint32 = 1 << 1
	SysPFlagDeletedExec    uint32 = 1 << 2
	SysPFlagRWXSeen        uint32 = 1 << 3
	SysPFlagPtraceSeen     uint32 = 1 << 4
	SysPFlagKmodSeen       uint32 = 1 << 5
	SysPFlagBpfSeen        uint32 = 1 << 6
	SysPFlagCredDrift      uint32 = 1 << 7
	SysPFlagSensitiveOpen  uint32 = 1 << 8
	SysPFlagNsChange       uint32 = 1 << 9
	SysPFlagInContainer    uint32 = 1 << 10
	SysPFlagParentPrivJump uint32 = 1 << 11
	SysPFlagXDPPeerTaint   uint32 = 1 << 12
	SysPFlagShellFromSvc   uint32 = 1 << 13
)

// Stats array indices (SYS_STAT_*); backing map has SysStatMax entries.
const (
	SysStatEventsTotal    = 0
	SysStatEvalCount      = 1
	SysStatAlertCount     = 2
	SysStatLSMDeny        = 3
	SysStatSigStop        = 4
	SysStatSigKill        = 5
	SysStatAllowlistSkip  = 6
	SysStatReentrantSkip  = 7
	SysStatRingEmit       = 8
	SysStatRingDrop       = 9
	SysStatSampleEmit     = 10
	SysStatSampleDrop     = 11
	SysStatCredDriftHits  = 12
	SysStatMemAnomHits    = 13
	SysStatProcInsert     = 14
	SysStatProcExit       = 15
	SysStatScopeBypass    = 16
	SysStatErr            = 17
	SysStatInodeAllowSkip = 18
	SysStatCgroupTaint    = 19
	SysStatFastFilterSkip = 20
	SysStatXDPPeerTaint   = 21
	SysStatMax            = 22
)

// V2VerdictDrop is the v2_flow_map verdict value marking a quarantined peer.
const V2VerdictDrop uint8 = 1

// SysClassNames maps the 8 sys model output classes to behavioral names.
var SysClassNames = [nn.V2OutDim]string{
	"benign_sys",
	"priv_escalation",
	"mem_corruption",
	"code_injection",
	"fileless_exec",
	"container_escape",
	"kernel_tamper",
	"cred_exfil_shell",
}

// SysEnforceModeName returns the canonical name for a SYS_ENFORCE_* mode.
func SysEnforceModeName(mode uint8) string {
	switch mode {
	case SysEnforceAudit:
		return "audit"
	case SysEnforceLSM:
		return "lsm"
	case SysEnforceSigStop:
		return "sigstop"
	case SysEnforceSigKill:
		return "sigkill"
	default:
		return fmt.Sprintf("unknown(%d)", mode)
	}
}

// ParseSysEnforceMode parses a canonical enforcement mode name.
func ParseSysEnforceMode(s string) (uint8, error) {
	switch s {
	case "audit":
		return SysEnforceAudit, nil
	case "lsm":
		return SysEnforceLSM, nil
	case "sigstop":
		return SysEnforceSigStop, nil
	case "sigkill":
		return SysEnforceSigKill, nil
	default:
		return 0, fmt.Errorf("unknown sys enforce mode %q", s)
	}
}

// SysActionName returns the canonical name for a SYS_ACT_* action.
func SysActionName(a uint8) string {
	switch a {
	case SysActAuditAllow:
		return "audit_allow"
	case SysActAuditAlert:
		return "audit_alert"
	case SysActLSMDeny:
		return "lsm_deny"
	case SysActSigStop:
		return "sig_stop"
	case SysActSigKill:
		return "sig_kill"
	default:
		return fmt.Sprintf("unknown(%d)", a)
	}
}

// SysHookName returns the canonical name for a SYS_HOOK_* id.
func SysHookName(id uint8) string {
	switch id {
	case SysHookFork:
		return "fork"
	case SysHookExec:
		return "exec"
	case SysHookExit:
		return "exit"
	case SysHookSignal:
		return "signal"
	case SysHookCommitCreds:
		return "commit_creds"
	case SysHookMprotect:
		return "mprotect"
	case SysHookMmap:
		return "mmap"
	case SysHookMemfd:
		return "memfd"
	case SysHookPtrace:
		return "ptrace"
	case SysHookSetuid:
		return "setuid"
	case SysHookNs:
		return "ns"
	case SysHookBpf:
		return "bpf"
	case SysHookKmod:
		return "kmod"
	case SysHookFileOpen:
		return "file_open"
	case SysHookSockConnect:
		return "sock_connect"
	case SysHookExploitPrim:
		return "exploit_prim"
	default:
		return fmt.Sprintf("unknown(%d)", id)
	}
}

// SysClassName returns the behavioral class name for a sys model prediction.
func SysClassName(c uint8) string {
	if int(c) < len(SysClassNames) {
		return SysClassNames[c]
	}
	return "unknown"
}

// SysCtrl is the Go representation of struct sys_ctrl.
type SysCtrl struct {
	ActiveSlot    uint32 `json:"active_slot"`
	PolicyMask    uint32 `json:"policy_mask"`
	SelfTgid      uint32 `json:"self_tgid"`
	Flags         uint32 `json:"flags"`
	ScopeCgroupID uint64 `json:"scope_cgroup_id"`
	EnforceMode   uint8  `json:"enforce_mode"`
	EvalStride    uint8  `json:"eval_stride"`
	ConfThreshold uint8  `json:"conf_threshold"`
	ActiveModelID uint8  `json:"active_model_id"`
}

// SysLoadOptions configures loading and attaching the sys tracer.
type SysLoadOptions struct {
	PinDir       string
	Models       map[uint8]nn.V2Model
	Ctrl         SysCtrl
	EnableLSM    bool
	RequireLSM   bool
	FastFilter   bool
	AllowPIDs    []uint32
	AllowCgroups []uint64
	AllowComms   []string
	AllowInodes  []SysInodeKey
}

// SysConfig is an alias for SysLoadOptions.
type SysConfig = SysLoadOptions

// SysInodeKey identifies a binary by device and inode number.
type SysInodeKey struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}

// SysPeerKey is a normalized 16-byte peer address key (IPv4 as
// ::ffff:a.b.c.d, IPv6 as raw 16 bytes).
type SysPeerKey struct {
	Addr [16]byte `json:"addr"`
}

// SysSuspectPeer mirrors struct sys_suspect_peer in sys_suspect_peer_map.
type SysSuspectPeer struct {
	ExpiresNS uint64 `json:"expires_ns"`
	Score     uint32 `json:"score"`
	Hits      uint32 `json:"hits"`
}

// SysSuspectPeerEntry is a listed entry from sys_suspect_peer_map.
type SysSuspectPeerEntry struct {
	IP        string `json:"ip"`
	Score     uint32 `json:"score"`
	Hits      uint32 `json:"hits"`
	ExpiresNS uint64 `json:"expires_ns"`
}

// SysCgroupPolicy mirrors struct sys_cgroup_policy in sys_cg_policy_map.
type SysCgroupPolicy struct {
	PolicyMask    uint32 `json:"policy_mask"`
	EnforceMode   uint8  `json:"enforce_mode"`
	ModelID       uint8  `json:"model_id"`
	ConfThreshold uint8  `json:"conf_threshold"`
	Flags         uint8  `json:"flags"`
}

// SysCgroupPolicyEntry is a listed entry from sys_cg_policy_map.
type SysCgroupPolicyEntry struct {
	CgroupID uint64          `json:"cgroup_id"`
	Policy   SysCgroupPolicy `json:"policy"`
}

// XDPQuarantineEntry is a DROP-verdict flow from a pinned v2_flow_map.
type XDPQuarantineEntry struct {
	PeerIP   string `json:"peer_ip"`
	Family   uint8  `json:"family"`
	Verdict  uint8  `json:"verdict"`
	LastPred uint8  `json:"last_pred"`
	LastConf uint8  `json:"last_conf"`
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
}

// NormalizePeerKey maps an address to the 16-byte sys_peer_key layout:
// IPv4 becomes ::ffff:a.b.c.d, IPv6 is copied verbatim.
func NormalizePeerKey(ip netip.Addr) (SysPeerKey, error) {
	var k SysPeerKey
	if !ip.IsValid() {
		return k, fmt.Errorf("invalid peer address")
	}
	if ip.Is4() {
		a := ip.As4()
		k.Addr[10] = 0xff
		k.Addr[11] = 0xff
		copy(k.Addr[12:], a[:])
		return k, nil
	}
	if ip.Is6() {
		a := ip.As16()
		copy(k.Addr[:], a[:])
		return k, nil
	}
	return k, fmt.Errorf("unsupported peer address %v", ip)
}

// SysStats holds aggregated per-CPU counters and runtime state for the sys tracer.
type SysStats struct {
	EventsTotal    uint64 `json:"events_total"`
	EvalCount      uint64 `json:"eval_count"`
	AlertCount     uint64 `json:"alert_count"`
	LSMDeny        uint64 `json:"lsm_deny"`
	SigStop        uint64 `json:"sig_stop"`
	SigKill        uint64 `json:"sig_kill"`
	AllowlistSkip  uint64 `json:"allowlist_skip"`
	ReentrantSkip  uint64 `json:"reentrant_skip"`
	RingEmit       uint64 `json:"ring_emit"`
	RingDrop       uint64 `json:"ring_drop"`
	SampleEmit     uint64 `json:"sample_emit"`
	SampleDrop     uint64 `json:"sample_drop"`
	CredDriftHits  uint64 `json:"cred_drift_hits"`
	MemAnomHits    uint64 `json:"mem_anom_hits"`
	ProcInsert     uint64 `json:"proc_insert"`
	ProcExit       uint64 `json:"proc_exit"`
	ScopeBypass    uint64 `json:"scope_bypass"`
	Err            uint64 `json:"err"`
	InodeAllowSkip uint64 `json:"inode_allow_skip"`
	CgroupTaint    uint64 `json:"cgroup_taint"`
	FastFilterSkip uint64 `json:"fast_filter_skip"`
	XDPPeerTaint   uint64 `json:"xdp_peer_taint"`

	ActiveSlot    uint32 `json:"active_slot"`
	ActiveModelID uint8  `json:"active_model_id"`
	EnforceMode   string `json:"enforce_mode"`
	LSMAttached   bool   `json:"lsm_attached"`
	ScopeCgroupID uint64 `json:"scope_cgroup_id"`
	PolicyMask    uint32 `json:"policy_mask"`
	ConfThreshold uint8  `json:"conf_threshold"`
}

// SysEvent is a decoded 128-byte struct sys_event.
type SysEvent struct {
	TimestampNS    uint64  `json:"ts_ns"`
	CgroupID       uint64  `json:"cgroup_id"`
	TGID           uint32  `json:"tgid"`
	PID            uint32  `json:"pid"`
	PPID           uint32  `json:"ppid"`
	UID            uint32  `json:"uid"`
	EUID           uint32  `json:"euid"`
	PeerIP         string  `json:"peer_ip"`
	PeerPort       uint16  `json:"peer_port"`
	HookID         uint8   `json:"hook_id"`
	HookName       string  `json:"hook_name"`
	Action         uint8   `json:"action"`
	ActionName     string  `json:"action_name"`
	ModelID        uint8   `json:"model_id"`
	ActiveSlot     uint8   `json:"active_slot"`
	PredClass      uint8   `json:"pred_class"`
	PredName       string  `json:"pred_name"`
	Confidence     uint8   `json:"confidence"`
	EnforceApplied uint8   `json:"enforce_applied"`
	PeerFamily     uint8   `json:"peer_family"`
	Logits         [8]int8 `json:"logits"`
	Comm           string  `json:"comm"`
	PathHint       string  `json:"path_hint"`
}

// SysSampleEvent is a decoded 128-byte struct sys_sample_event.
type SysSampleEvent struct {
	TimestampNS uint64   `json:"ts_ns"`
	CgroupID    uint64   `json:"cgroup_id"`
	TGID        uint32   `json:"tgid"`
	UID         uint32   `json:"uid"`
	EUID        uint32   `json:"euid"`
	HookID      uint8    `json:"hook_id"`
	HookName    string   `json:"hook_name"`
	PredClass   uint8    `json:"pred_class"`
	PredName    string   `json:"pred_name"`
	Confidence  uint8    `json:"confidence"`
	Comm        string   `json:"comm"`
	Features    [64]int8 `json:"features"`
}

// SysProcEntry summarizes one tracked process from sys_proc_map.
type SysProcEntry struct {
	TGID               uint32 `json:"tgid"`
	PPID               uint32 `json:"ppid"`
	Comm               string `json:"comm"`
	StartEUID          uint32 `json:"start_euid"`
	LastEUID           uint32 `json:"last_euid"`
	CgroupID           uint64 `json:"cgroup_id"`
	EventCount         uint64 `json:"event_count"`
	Flags              uint32 `json:"flags"`
	SigsegvCount       uint32 `json:"sigsegv_count"`
	MprotectExecCount  uint32 `json:"mprotect_exec_count"`
	MmapRWXCount       uint32 `json:"mmap_rwx_count"`
	PtraceCount        uint32 `json:"ptrace_count"`
	SensitiveOpenCount uint32 `json:"sensitive_open_count"`
	SockConnectCount   uint32 `json:"sock_connect_count"`
	LastPred           uint8  `json:"last_pred"`
	PredName           string `json:"pred_name"`
	LastConf           uint8  `json:"last_conf"`
	LastVerdict        uint8  `json:"last_verdict"`
	EvalSkipStreak     uint8  `json:"eval_skip_streak"`
	LastEvalRiskSig    uint32 `json:"last_eval_risk_sig"`
}

// SysProcState is a Go view of struct sys_proc_state entries.
type SysProcState = SysProcEntry

// SysAllowlistSnapshot lists allowlisted PIDs, cgroups and comms.
type SysAllowlistSnapshot struct {
	PIDs    []uint32      `json:"pids"`
	Cgroups []uint64      `json:"cgroups"`
	Comms   []string      `json:"comms"`
	Inodes  []SysInodeKey `json:"inodes"`
}

func trimCString(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func sysPeerIP(v uint32, raw []byte) string {
	if v == 0 {
		return ""
	}
	return net.IPv4(raw[0], raw[1], raw[2], raw[3]).String()
}

// DecodeSysEvent parses a raw 128-byte ringbuf record matching struct sys_event.
func DecodeSysEvent(raw []byte) (SysEvent, error) {
	if len(raw) < SysEventSize {
		return SysEvent{}, fmt.Errorf("sys event too short: got %d, want %d", len(raw), SysEventSize)
	}
	var logits [8]int8
	for i := range logits {
		logits[i] = int8(raw[56+i])
	}
	hook := raw[42]
	act := raw[43]
	pred := raw[46]
	peerFamily := raw[49]
	var peerIP string
	if peerFamily == 10 { // AF_INET6
		var v6 [16]byte
		copy(v6[:], raw[112:128])
		if v6 != ([16]byte{}) {
			peerIP = net.IP(v6[:]).String()
		}
	} else {
		peerIP = sysPeerIP(binary.LittleEndian.Uint32(raw[36:40]), raw[36:40])
	}
	return SysEvent{
		TimestampNS:    binary.LittleEndian.Uint64(raw[0:8]),
		CgroupID:       binary.LittleEndian.Uint64(raw[8:16]),
		TGID:           binary.LittleEndian.Uint32(raw[16:20]),
		PID:            binary.LittleEndian.Uint32(raw[20:24]),
		PPID:           binary.LittleEndian.Uint32(raw[24:28]),
		UID:            binary.LittleEndian.Uint32(raw[28:32]),
		EUID:           binary.LittleEndian.Uint32(raw[32:36]),
		PeerIP:         peerIP,
		PeerPort:       binary.BigEndian.Uint16(raw[40:42]),
		HookID:         hook,
		HookName:       SysHookName(hook),
		Action:         act,
		ActionName:     SysActionName(act),
		ModelID:        raw[44],
		ActiveSlot:     raw[45],
		PredClass:      pred,
		PredName:       SysClassName(pred),
		Confidence:     raw[47],
		EnforceApplied: raw[48],
		PeerFamily:     peerFamily,
		Logits:         logits,
		Comm:           trimCString(raw[64:80]),
		PathHint:       trimCString(raw[80:112]),
	}, nil
}

// DecodeSysSampleEvent parses a raw 128-byte ringbuf record matching struct sys_sample_event.
func DecodeSysSampleEvent(raw []byte) (SysSampleEvent, error) {
	if len(raw) < SysSampleEventSize {
		return SysSampleEvent{}, fmt.Errorf("sys sample event too short: got %d, want %d", len(raw), SysSampleEventSize)
	}
	var features [64]int8
	for i := range features {
		features[i] = int8(raw[48+i])
	}
	hook := raw[28]
	pred := raw[29]
	return SysSampleEvent{
		TimestampNS: binary.LittleEndian.Uint64(raw[0:8]),
		CgroupID:    binary.LittleEndian.Uint64(raw[8:16]),
		TGID:        binary.LittleEndian.Uint32(raw[16:20]),
		UID:         binary.LittleEndian.Uint32(raw[20:24]),
		EUID:        binary.LittleEndian.Uint32(raw[24:28]),
		HookID:      hook,
		HookName:    SysHookName(hook),
		PredClass:   pred,
		PredName:    SysClassName(pred),
		Confidence:  raw[30],
		Comm:        trimCString(raw[32:48]),
		Features:    features,
	}, nil
}
