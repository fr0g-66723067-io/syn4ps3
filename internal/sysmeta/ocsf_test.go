package sysmeta

import (
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseProcStatPPID(t *testing.T) {
	cases := []struct {
		name string
		stat string
		comm string
		ppid uint32
		ok   bool
	}{
		{
			name: "spaces and parens in comm",
			stat: "1234 (foo (bar) baz) S 567 1234 1234 0 -1",
			comm: "foo (bar) baz",
			ppid: 567,
			ok:   true,
		},
		{
			name: "plain comm",
			stat: "42 (bash) R 1 42 42 0 -1",
			comm: "bash",
			ppid: 1,
			ok:   true,
		},
		{
			name: "malformed no close",
			stat: "42 (bash R 1",
			ok:   false,
		},
		{
			name: "malformed no ppid",
			stat: "42 (bash) R",
			ok:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			comm, ppid, ok := parseProcStatLine(tc.stat)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if !ok {
				return
			}
			if comm != tc.comm || ppid != tc.ppid {
				t.Fatalf("got comm=%q ppid=%d, want comm=%q ppid=%d", comm, ppid, tc.comm, tc.ppid)
			}
			gotPPID, pok := parseProcStatPPID(tc.stat)
			if !pok || gotPPID != tc.ppid {
				t.Fatalf("parseProcStatPPID = %d,%v, want %d,true", gotPPID, pok, tc.ppid)
			}
		})
	}
}

func TestResolveProcessLineage(t *testing.T) {
	if runtime.GOOS != "linux" {
		if got := ResolveProcessLineage(uint32(os.Getpid()), 4); got != nil {
			t.Fatalf("non-linux lineage = %v, want nil", got)
		}
		return
	}
	self := uint32(os.Getpid())
	got := ResolveProcessLineage(self, 4)
	if len(got) < 1 {
		t.Fatalf("lineage empty")
	}
	if got[0].PID != self {
		t.Fatalf("first pid = %d, want %d", got[0].PID, self)
	}
	if got[0].Exe == "" {
		t.Fatalf("first ancestor exe is empty")
	}
	// Cycle/default depth sanity: maxDepth 1 returns only self.
	one := ResolveProcessLineage(self, 1)
	if len(one) != 1 {
		t.Fatalf("maxDepth=1 len = %d, want 1", len(one))
	}
}

func sampleAlertInput() AlertInput {
	return AlertInput{
		Timestamp:      time.Date(2026, 12, 15, 10, 20, 30, 123456789, time.UTC),
		Node:           "node-1",
		TGID:           1000,
		PID:            1001,
		PPID:           500,
		UID:            0,
		EUID:           1000,
		Comm:           "curl",
		PathHint:       "/usr/bin/curl",
		HookName:       "sys_enter_execve",
		ActionName:     "block",
		PredClass:      "reverse_shell",
		ModelID:        2,
		ActiveSlot:     1,
		Confidence:     220,
		EnforceApplied: true,
		PeerIP:         "203.0.113.9",
		PeerPort:       4444,
		CgroupID:       12345,
		Workload: &WorkloadMeta{
			CgroupID:    12345,
			Runtime:     "containerd",
			Namespace:   "prod",
			PodUID:      "12345678-1234-1234-1234-123456789abc",
			PodName:     "web-0",
			ContainerID: "abcdef0123456789",
			Image:       "docker.io/library/nginx@sha256:abc",
		},
		Lineage: []ProcessAncestor{
			{PID: 1001, PPID: 500, Comm: "curl", Exe: "/usr/bin/curl", Cmdline: "curl http://x"},
			{PID: 500, PPID: 1, Comm: "bash", Exe: "/bin/bash", Cmdline: "bash"},
			{PID: 1, PPID: 0, Comm: "systemd", Exe: "/sbin/init"},
		},
	}
}

func TestFormatOCSFDetectionFinding(t *testing.T) {
	in := sampleAlertInput()
	f := FormatOCSFDetectionFinding(in)
	if f["class_uid"] != 2004 {
		t.Fatalf("class_uid = %v, want 2004", f["class_uid"])
	}
	if f["category_uid"] != 2 || f["activity_id"] != 1 || f["type_uid"] != 200401 {
		t.Fatalf("unexpected category/activity/type: %v %v %v", f["category_uid"], f["activity_id"], f["type_uid"])
	}
	if f["severity_id"] != 5 {
		t.Fatalf("severity_id = %v, want 5", f["severity_id"])
	}
	mi := f["metadata"].(map[string]any)
	if mi["version"] != "1.1.0" {
		t.Fatalf("metadata.version = %v", mi["version"])
	}
	if _, ok := f["container"]; !ok {
		t.Fatalf("container missing")
	}
	if img, ok := f["container"].(map[string]any)["image"].(map[string]any); !ok || img["name"] != "docker.io/library/nginx@sha256:abc" {
		t.Fatalf("container.image.name = %v, want workload image", f["container"])
	}
	if _, ok := f["dst_endpoint"]; !ok {
		t.Fatalf("dst_endpoint missing")
	}
	actor := f["actor"].(map[string]any)["process"].(map[string]any)
	if actor["name"] != "curl" {
		t.Fatalf("actor.process.name = %v", actor["name"])
	}
	if _, ok := actor["parent_process"]; !ok {
		t.Fatalf("parent_process missing")
	}
	if anc, ok := actor["ancestry"].([]map[string]any); !ok || len(anc) != 2 {
		t.Fatalf("ancestry = %v", actor["ancestry"])
	}
	// Marshal must succeed.
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("json.Marshal OCSF: %v", err)
	}
	if !strings.Contains(string(b), `"class_uid":2004`) {
		t.Fatalf("marshaled output missing class_uid: %s", b)
	}

	// Severity transitions.
	in.EnforceApplied = false
	in.Confidence = 200
	if got := FormatOCSFDetectionFinding(in)["severity_id"]; got != 4 {
		t.Fatalf("severity with confidence 200 = %v, want 4", got)
	}
	in.Confidence = 100
	if got := FormatOCSFDetectionFinding(in)["severity_id"]; got != 3 {
		t.Fatalf("severity with confidence 100 = %v, want 3", got)
	}
}

func TestFormatECSAlert(t *testing.T) {
	in := sampleAlertInput()
	f := FormatECSAlert(in)
	if f["ecs.version"] != "8.11" {
		t.Fatalf("ecs.version = %v, want 8.11", f["ecs.version"])
	}
	if f["host.name"] != "node-1" {
		t.Fatalf("host.name = %v", f["host.name"])
	}
	if f["@timestamp"] != "2026-12-15T10:20:30.123456789Z" {
		t.Fatalf("@timestamp = %v", f["@timestamp"])
	}
	if _, ok := f["kubernetes"]; !ok {
		t.Fatalf("kubernetes missing")
	}
	if _, ok := f["container"]; !ok {
		t.Fatalf("container missing")
	}
	if img, ok := f["container"].(map[string]any)["image"].(map[string]any); !ok || img["name"] != "docker.io/library/nginx@sha256:abc" {
		t.Fatalf("container.image.name = %v, want workload image", f["container"])
	}
	if _, ok := f["destination"]; !ok {
		t.Fatalf("destination missing")
	}
	s := f["syn4ps3"].(map[string]any)
	if s["class"] != "reverse_shell" || s["enforced"] != true {
		t.Fatalf("syn4ps3 block = %v", s)
	}
	proc := f["process"].(map[string]any)
	if proc["name"] != "curl" || proc["ppid"] != uint32(500) {
		t.Fatalf("process = %v", proc)
	}
	if _, ok := proc["ancestry"]; !ok {
		t.Fatalf("process ancestry missing")
	}
	user := f["user"].(map[string]any)
	if user["id"] != "0" {
		t.Fatalf("user.id = %v", user["id"])
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("json.Marshal ECS: %v", err)
	}
	if !strings.Contains(string(b), `"ecs.version":"8.11"`) {
		t.Fatalf("marshaled output missing ecs.version: %s", b)
	}

	// Single-entry lineage: the alerting process is not its own ancestor.
	single := in
	single.Lineage = in.Lineage[:1]
	if _, ok := FormatOCSFDetectionFinding(single)["actor"].(map[string]any)["process"].(map[string]any)["ancestry"]; ok {
		t.Fatalf("OCSF ancestry should be omitted for single-entry lineage")
	}
	if _, ok := FormatECSAlert(single)["process"].(map[string]any)["ancestry"]; ok {
		t.Fatalf("ECS ancestry should be omitted for single-entry lineage")
	}

	// Optional sections omitted when absent.
	minimal := AlertInput{Timestamp: in.Timestamp, PID: 7, Comm: "true"}
	mf := FormatECSAlert(minimal)
	if _, ok := mf["host.name"]; ok {
		t.Fatalf("host.name should be omitted")
	}
	if _, ok := mf["destination"]; ok {
		t.Fatalf("destination should be omitted")
	}
	if _, ok := mf["kubernetes"]; ok {
		t.Fatalf("kubernetes should be omitted")
	}
	mo := FormatOCSFDetectionFinding(minimal)
	if _, ok := mo["container"]; ok {
		t.Fatalf("container should be omitted")
	}

	// Empty image omits container.image in both ECS and OCSF.
	noImage := sampleAlertInput()
	noImage.Workload.Image = ""
	if _, ok := FormatECSAlert(noImage)["container"].(map[string]any)["image"]; ok {
		t.Fatalf("ECS container.image should be omitted when image is empty")
	}
	if _, ok := FormatOCSFDetectionFinding(noImage)["container"].(map[string]any)["image"]; ok {
		t.Fatalf("OCSF container.image should be omitted when image is empty")
	}
	if _, ok := mo["dst_endpoint"]; ok {
		t.Fatalf("dst_endpoint should be omitted")
	}
}
