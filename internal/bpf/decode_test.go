package bpf

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func TestDecodeEventAndShortBuffer(t *testing.T) {
	if _, err := DecodeEvent(make([]byte, synEventSize-1)); err == nil {
		t.Fatalf("expected error on short v1 event")
	}
	raw := make([]byte, synEventSize)
	binary.NativeEndian.PutUint64(raw[0:8], 123456789)
	copy(raw[8:12], []byte{10, 99, 0, 1})
	binary.NativeEndian.PutUint32(raw[12:16], 42)
	binary.NativeEndian.PutUint32(raw[16:20], 7)
	binary.BigEndian.PutUint16(raw[20:22], 5555)
	raw[22] = ActionChainFwd
	raw[23] = 1
	raw[24], raw[25], raw[26], raw[27] = 1, 2, 3, 4
	raw[28] = 2

	ev, err := DecodeEvent(raw)
	if err != nil {
		t.Fatalf("DecodeEvent: %v", err)
	}
	if ev.TimestampNS != 123456789 || ev.SrcIP != "10.99.0.1" || ev.SrcPort != 5555 ||
		ev.Seq != 42 || ev.IngressIfindex != 7 || ev.ActionName != "chain_fwd" || ev.PredClass != 2 {
		t.Fatalf("unexpected decoded v1 event: %+v", ev)
	}
}

func TestDecodeV2EventAndAction12(t *testing.T) {
	if _, err := DecodeV2Event(make([]byte, v2EventSize-1)); err == nil {
		t.Fatalf("expected error on short v2 event")
	}
	raw := make([]byte, v2EventSize)
	binary.NativeEndian.PutUint64(raw[0:8], 999)
	copy(raw[8:12], []byte{10, 99, 5, 2})
	binary.NativeEndian.PutUint32(raw[12:16], 77)
	binary.BigEndian.PutUint16(raw[16:18], 9998)
	raw[18] = 12 // V2_ACT_XDP_FORWARD
	raw[19] = wire.V2OpSwarmForward
	raw[20] = 1
	raw[21] = 1
	raw[22] = 3
	raw[23] = 240
	raw[24] = 12

	ev, err := DecodeV2Event(raw)
	if err != nil {
		t.Fatalf("DecodeV2Event: %v", err)
	}
	if ev.ActionName != "xdp_forward" || ev.SrcIP != "10.99.5.2" || ev.SrcPort != 9998 || ev.Confidence != 240 || ev.Logits[0] != 12 {
		t.Fatalf("unexpected v2 event: %+v", ev)
	}
}

func TestDecodeSwarmEventAndFwdFallback(t *testing.T) {
	if _, err := DecodeSwarmEvent(make([]byte, v2SwarmEventSize-1)); err == nil {
		t.Fatalf("expected error on short swarm event")
	}
	raw := make([]byte, v2SwarmEventSize)
	binary.NativeEndian.PutUint64(raw[0:8], 555)
	copy(raw[8:12], []byte{10, 0, 0, 1})
	binary.NativeEndian.PutUint32(raw[12:16], 11)
	binary.NativeEndian.PutUint32(raw[16:20], 22)
	binary.BigEndian.PutUint16(raw[20:22], 4000)
	binary.NativeEndian.PutUint16(raw[22:24], 5000)
	binary.NativeEndian.PutUint16(raw[28:30], 9999) // exceeds SwarmOperandMax -> must clamp
	copy(raw[40:44], []byte("test"))

	sev, err := DecodeSwarmEvent(raw)
	if err != nil {
		t.Fatalf("DecodeSwarmEvent: %v", err)
	}
	if int(sev.OperandLen) != wire.SwarmOperandMax || len(sev.Operand) != wire.SwarmOperandMax || string(sev.Operand[:4]) != "test" {
		t.Fatalf("unexpected clamped swarm event: len=%d", sev.OperandLen)
	}

	if _, err := DecodeFwdFallback(make([]byte, v2FwdFallbackSize-1)); err == nil {
		t.Fatalf("expected error on short fwd fallback")
	}
	fraw := make([]byte, v2FwdFallbackSize)
	copy(fraw[0:4], []byte{10, 99, 8, 2})
	binary.BigEndian.PutUint16(fraw[4:6], 9998)
	fraw[6] = 1
	fraw[7] = 7
	fraw[8] = 0 // IPv4
	fraw[28] = 0x53
	fev, err := DecodeFwdFallback(fraw)
	if err != nil {
		t.Fatalf("DecodeFwdFallback IPv4: %v", err)
	}
	if fev.DstIP.String() != "10.99.8.2" || fev.DstPort != 9998 || fev.Hop != 1 || len(fev.Frame) != wire.V2FrameSize || fev.Frame[0] != 0x53 {
		t.Fatalf("unexpected IPv4 fwd fallback: %+v", fev)
	}

	fraw6 := make([]byte, v2FwdFallbackSize)
	binary.BigEndian.PutUint16(fraw6[4:6], 9998)
	fraw6[6] = 2
	fraw6[7] = 7
	fraw6[8] = 1 // IPv6
	copy(fraw6[12:28], net.ParseIP("fd00:5359:4e35::9").To16())
	fraw6[28] = 0x59
	fev6, err := DecodeFwdFallback(fraw6)
	if err != nil {
		t.Fatalf("DecodeFwdFallback IPv6: %v", err)
	}
	if !fev6.DstIP.Equal(net.ParseIP("fd00:5359:4e35::9")) || fev6.DstPort != 9998 || fev6.Hop != 2 || fev6.Frame[0] != 0x59 {
		t.Fatalf("unexpected IPv6 fwd fallback: %+v", fev6)
	}
}

func TestVerifyStaticELFAll14Programs(t *testing.T) {
	r1, err := VerifyAll()
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	r2, err := VerifyV2All()
	if err != nil {
		t.Fatalf("VerifyV2All: %v", err)
	}
	r3, err := VerifyPluginsAll()
	if err != nil {
		t.Fatalf("VerifyPluginsAll: %v", err)
	}
	total := len(r1.Programs) + len(r2.Programs) + len(r3.Programs)
	if total != 14 {
		t.Fatalf("expected 14 embedded eBPF programs (6+4+4), got %d (%d+%d+%d)",
			total, len(r1.Programs), len(r2.Programs), len(r3.Programs))
	}
	for _, rep := range []VerifyReport{r1, r2, r3} {
		if !rep.HasBTF || !rep.HasBTFExt || rep.BTFBytes == 0 || rep.BTFExtBytes == 0 {
			t.Fatalf("missing CO-RE BTF metadata: %+v", rep)
		}
		for _, p := range rep.Programs {
			if p.BytecodeInsns <= 0 || p.FloatOps != 0 {
				t.Fatalf("invalid program audit: %+v", p)
			}
		}
	}
}

func TestDecodeSysEvent(t *testing.T) {
	if _, err := DecodeSysEvent(make([]byte, SysEventSize-1)); err == nil {
		t.Fatalf("expected error on short sys event")
	}
	raw := make([]byte, SysEventSize)
	binary.LittleEndian.PutUint64(raw[0:8], 111222333)
	binary.LittleEndian.PutUint64(raw[8:16], 0xdeadbeef)
	binary.LittleEndian.PutUint32(raw[16:20], 1001)
	binary.LittleEndian.PutUint32(raw[20:24], 1002)
	binary.LittleEndian.PutUint32(raw[24:28], 1000)
	binary.LittleEndian.PutUint32(raw[28:32], 1000)
	binary.LittleEndian.PutUint32(raw[32:36], 0)
	copy(raw[36:40], []byte{10, 20, 30, 40})
	binary.BigEndian.PutUint16(raw[40:42], 443)
	raw[42] = SysHookSockConnect
	raw[43] = SysActAuditAlert
	raw[44] = 2
	raw[45] = 1
	raw[46] = 7
	raw[47] = 231
	raw[48] = 1
	for i := range 8 {
		raw[56+i] = byte(int8(i - 3))
	}
	copy(raw[64:80], "curl\x00garbage")
	copy(raw[80:112], "/tmp/dropper\x00rest")

	ev, err := DecodeSysEvent(raw)
	if err != nil {
		t.Fatalf("DecodeSysEvent: %v", err)
	}
	if ev.TimestampNS != 111222333 || ev.CgroupID != 0xdeadbeef || ev.TGID != 1001 ||
		ev.PID != 1002 || ev.PPID != 1000 || ev.UID != 1000 || ev.EUID != 0 ||
		ev.PeerIP != "10.20.30.40" || ev.PeerPort != 443 ||
		ev.HookID != SysHookSockConnect || ev.HookName != "sock_connect" ||
		ev.Action != SysActAuditAlert || ev.ActionName != "audit_alert" ||
		ev.ModelID != 2 || ev.ActiveSlot != 1 || ev.PredClass != 7 ||
		ev.PredName != "cred_exfil_shell" || ev.Confidence != 231 ||
		ev.EnforceApplied != 1 || ev.Comm != "curl" || ev.PathHint != "/tmp/dropper" {
		t.Fatalf("unexpected decoded sys event: %+v", ev)
	}
	if ev.Logits[0] != -3 || ev.Logits[7] != 4 {
		t.Fatalf("unexpected logits: %v", ev.Logits)
	}

	// Zero peer IP stays empty.
	zero := make([]byte, SysEventSize)
	zev, err := DecodeSysEvent(zero)
	if err != nil {
		t.Fatalf("DecodeSysEvent zero: %v", err)
	}
	if zev.PeerIP != "" || zev.Comm != "" || zev.PathHint != "" {
		t.Fatalf("expected empty strings for zero event: %+v", zev)
	}
}

func TestDecodeSysEventIPv6(t *testing.T) {
	raw := make([]byte, SysEventSize)
	raw[42] = SysHookSockConnect
	raw[49] = 10
	binary.BigEndian.PutUint16(raw[40:42], 8443)
	copy(raw[112:128], net.ParseIP("2001:db8::42").To16())
	ev, err := DecodeSysEvent(raw)
	if err != nil {
		t.Fatalf("DecodeSysEvent: %v", err)
	}
	if ev.PeerFamily != 10 {
		t.Fatalf("PeerFamily = %d, want 10", ev.PeerFamily)
	}
	if ev.PeerIP != "2001:db8::42" {
		t.Fatalf("PeerIP = %q, want 2001:db8::42", ev.PeerIP)
	}
	if ev.PeerPort != 8443 {
		t.Fatalf("PeerPort = %d, want 8443", ev.PeerPort)
	}
}

func TestDecodeSysSampleEvent(t *testing.T) {
	if _, err := DecodeSysSampleEvent(make([]byte, SysSampleEventSize-1)); err == nil {
		t.Fatalf("expected error on short sys sample event")
	}
	raw := make([]byte, SysSampleEventSize)
	binary.LittleEndian.PutUint64(raw[0:8], 987654321)
	binary.LittleEndian.PutUint64(raw[8:16], 42)
	binary.LittleEndian.PutUint32(raw[16:20], 777)
	binary.LittleEndian.PutUint32(raw[20:24], 1000)
	binary.LittleEndian.PutUint32(raw[24:28], 0)
	raw[28] = SysHookMprotect
	raw[29] = 4
	raw[30] = 200
	copy(raw[32:48], "python3\x00junk")
	for i := range 64 {
		raw[48+i] = byte(int8(i % 128))
	}

	ev, err := DecodeSysSampleEvent(raw)
	if err != nil {
		t.Fatalf("DecodeSysSampleEvent: %v", err)
	}
	if ev.TimestampNS != 987654321 || ev.CgroupID != 42 || ev.TGID != 777 ||
		ev.UID != 1000 || ev.EUID != 0 || ev.HookID != SysHookMprotect ||
		ev.HookName != "mprotect" || ev.PredClass != 4 || ev.PredName != "fileless_exec" ||
		ev.Confidence != 200 || ev.Comm != "python3" {
		t.Fatalf("unexpected decoded sys sample event: %+v", ev)
	}
	if ev.Features[0] != 0 || ev.Features[63] != 63 {
		t.Fatalf("unexpected features: %v", ev.Features)
	}
}

func TestSysEnforceModeNamesAndParse(t *testing.T) {
	cases := []struct {
		mode uint8
		name string
	}{
		{SysEnforceAudit, "audit"},
		{SysEnforceLSM, "lsm"},
		{SysEnforceSigStop, "sigstop"},
		{SysEnforceSigKill, "sigkill"},
	}
	for _, tc := range cases {
		if got := SysEnforceModeName(tc.mode); got != tc.name {
			t.Fatalf("SysEnforceModeName(%d) = %q, want %q", tc.mode, got, tc.name)
		}
		got, err := ParseSysEnforceMode(tc.name)
		if err != nil || got != tc.mode {
			t.Fatalf("ParseSysEnforceMode(%q) = (%d, %v), want (%d, nil)", tc.name, got, err, tc.mode)
		}
	}
	if _, err := ParseSysEnforceMode("bogus"); err == nil {
		t.Fatalf("expected error for unknown enforce mode")
	}
	if got := SysEnforceModeName(99); got != "unknown(99)" {
		t.Fatalf("unknown enforce mode name = %q", got)
	}
}

func TestSysHookAndActionNames(t *testing.T) {
	if SysHookName(SysHookFork) != "fork" || SysHookName(SysHookExploitPrim) != "exploit_prim" {
		t.Fatalf("unexpected hook names: %q %q", SysHookName(SysHookFork), SysHookName(SysHookExploitPrim))
	}
	if SysHookName(0) != "unknown(0)" || SysHookName(17) != "unknown(17)" {
		t.Fatalf("unexpected unknown hook names: %q %q", SysHookName(0), SysHookName(17))
	}
	if SysActionName(SysActAuditAllow) != "audit_allow" ||
		SysActionName(SysActAuditAlert) != "audit_alert" ||
		SysActionName(SysActLSMDeny) != "lsm_deny" ||
		SysActionName(SysActSigStop) != "sig_stop" ||
		SysActionName(SysActSigKill) != "sig_kill" {
		t.Fatalf("unexpected action names: %q %q %q %q %q",
			SysActionName(1), SysActionName(2), SysActionName(3), SysActionName(4), SysActionName(5))
	}
	if SysActionName(0) != "unknown(0)" {
		t.Fatalf("unknown action name = %q", SysActionName(0))
	}
	if SysClassName(0) != "benign_sys" || SysClassName(7) != "cred_exfil_shell" || SysClassName(8) != "unknown" {
		t.Fatalf("unexpected class names: %q %q %q", SysClassName(0), SysClassName(7), SysClassName(8))
	}
}
