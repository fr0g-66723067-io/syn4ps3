package sysmeta

import (
	"fmt"
	"time"
)

// AlertInput carries the process, network and workload context for a sys MLP
// alert to be rendered in OCSF or Elastic ECS form.
type AlertInput struct {
	Timestamp      time.Time
	Node           string
	TGID           uint32
	PID            uint32
	PPID           uint32
	UID            uint32
	EUID           uint32
	Comm           string
	PathHint       string
	HookName       string
	ActionName     string
	PredClass      string
	ModelID        uint8
	ActiveSlot     uint8
	Confidence     uint8
	EnforceApplied bool
	PeerIP         string
	PeerPort       uint16
	CgroupID       uint64
	Workload       *WorkloadMeta
	Lineage        []ProcessAncestor
}

func lineageMaps(lineage []ProcessAncestor) []map[string]any {
	if len(lineage) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(lineage))
	for _, a := range lineage {
		m := map[string]any{
			"pid":  a.PID,
			"ppid": a.PPID,
		}
		if a.Comm != "" {
			m["name"] = a.Comm
		}
		if a.Exe != "" {
			m["executable"] = a.Exe
		}
		if a.Cmdline != "" {
			m["command_line"] = a.Cmdline
		}
		out = append(out, m)
	}
	return out
}

// selfCmdline returns the command line of the alerting process, if the
// lineage includes it as the first entry.
func selfCmdline(lineage []ProcessAncestor) string {
	if len(lineage) > 0 {
		return lineage[0].Cmdline
	}
	return ""
}

// parentAncestor returns the immediate parent process, which is the second
// lineage entry when present.
func parentAncestor(lineage []ProcessAncestor) (ProcessAncestor, bool) {
	if len(lineage) > 1 {
		return lineage[1], true
	}
	return ProcessAncestor{}, false
}

// FormatOCSFDetectionFinding renders an alert as an OCSF v1.1.0 Detection
// Finding (class_uid 2004).
func FormatOCSFDetectionFinding(in AlertInput) map[string]any {
	severity := 3
	if in.EnforceApplied {
		severity = 5
	} else if in.Confidence >= 200 {
		severity = 4
	}

	process := map[string]any{
		"pid":      in.PID,
		"name":     in.Comm,
		"uid":      in.UID,
		"cmd_line": selfCmdline(in.Lineage),
	}
	if in.PathHint != "" {
		process["file"] = map[string]any{"path": in.PathHint}
	}
	if parent, ok := parentAncestor(in.Lineage); ok {
		process["parent_process"] = map[string]any{
			"pid":  parent.PID,
			"name": parent.Comm,
		}
	}
	if len(in.Lineage) > 1 {
		process["ancestry"] = lineageMaps(in.Lineage)[1:]
	}

	title := in.PredClass
	if in.Comm != "" {
		title = fmt.Sprintf("%s: %s", in.PredClass, in.Comm)
	}
	findingInfo := map[string]any{
		"uid":   fmt.Sprintf("%d-%d-%d", in.TGID, in.PID, in.Timestamp.UnixNano()),
		"title": title,
		"types": []string{in.PredClass},
		"analytic": map[string]any{
			"name":    "syn4ps3-sys-mlp",
			"type":    "Machine Learning",
			"version": fmt.Sprintf("model-%d-slot-%d", in.ModelID, in.ActiveSlot),
		},
	}

	out := map[string]any{
		"class_uid":    2004,
		"category_uid": 2,
		"activity_id":  1,
		"type_uid":     200401,
		"time":         in.Timestamp.UnixMilli(),
		"severity_id":  severity,
		"finding_info": findingInfo,
		"metadata": map[string]any{
			"version": "1.1.0",
			"product": map[string]any{
				"name":        "syn4ps3",
				"vendor_name": "fr0g-66723067-io",
			},
		},
		"actor": map[string]any{
			"process": process,
		},
		"unmapped": map[string]any{
			"hook":            in.HookName,
			"action":          in.ActionName,
			"confidence":      in.Confidence,
			"enforce_applied": in.EnforceApplied,
			"cgroup_id":       in.CgroupID,
			"path_hint":       in.PathHint,
		},
	}

	if in.Workload != nil {
		container := map[string]any{
			"uid":     in.Workload.ContainerID,
			"runtime": in.Workload.Runtime,
			"pod": map[string]any{
				"uid":       in.Workload.PodUID,
				"name":      in.Workload.PodName,
				"namespace": in.Workload.Namespace,
			},
		}
		if in.Workload.Image != "" {
			container["image"] = map[string]any{"name": in.Workload.Image}
		}
		out["container"] = container
	}

	if in.PeerIP != "" {
		out["dst_endpoint"] = map[string]any{
			"ip":   in.PeerIP,
			"port": in.PeerPort,
		}
	}

	return out
}

// FormatECSAlert renders an alert in Elastic Common Schema (ECS 8.11) form.
func FormatECSAlert(in AlertInput) map[string]any {
	outcome := "detected"
	if in.EnforceApplied {
		outcome = "blocked"
	}

	process := map[string]any{
		"pid":          in.PID,
		"ppid":         in.PPID,
		"name":         in.Comm,
		"executable":   in.PathHint,
		"command_line": selfCmdline(in.Lineage),
	}
	if parent, ok := parentAncestor(in.Lineage); ok {
		process["parent"] = map[string]any{
			"pid":  parent.PID,
			"name": parent.Comm,
		}
	}
	if len(in.Lineage) > 1 {
		process["ancestry"] = lineageMaps(in.Lineage)[1:]
	}

	out := map[string]any{
		"@timestamp":  in.Timestamp.UTC().Format(time.RFC3339Nano),
		"ecs.version": "8.11",
		"event": map[string]any{
			"kind":     "alert",
			"category": []string{"process", "intrusion_detection"},
			"type":     []string{"indicator"},
			"action":   in.ActionName,
			"outcome":  outcome,
		},
		"process": process,
		"user": map[string]any{
			"id":        fmt.Sprintf("%d", in.UID),
			"effective": map[string]any{"id": fmt.Sprintf("%d", in.EUID)},
		},
		"syn4ps3": map[string]any{
			"class":       in.PredClass,
			"hook":        in.HookName,
			"confidence":  in.Confidence,
			"model_id":    in.ModelID,
			"active_slot": in.ActiveSlot,
			"enforced":    in.EnforceApplied,
			"cgroup_id":   in.CgroupID,
			"path_hint":   in.PathHint,
		},
	}

	if in.Node != "" {
		out["host.name"] = in.Node
	}
	if in.PeerIP != "" {
		out["destination"] = map[string]any{
			"ip":   in.PeerIP,
			"port": in.PeerPort,
		}
	}
	if in.Workload != nil {
		out["kubernetes"] = map[string]any{
			"namespace": in.Workload.Namespace,
			"pod": map[string]any{
				"uid":  in.Workload.PodUID,
				"name": in.Workload.PodName,
			},
		}
		container := map[string]any{
			"id":      in.Workload.ContainerID,
			"runtime": in.Workload.Runtime,
		}
		if in.Workload.Image != "" {
			container["image"] = map[string]any{"name": in.Workload.Image}
		}
		out["container"] = container
	}

	return out
}
