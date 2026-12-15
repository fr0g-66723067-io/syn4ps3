package sysmeta

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestParseCgroupPath(t *testing.T) {
	const uid = "12345678-1234-1234-1234-123456789abc"
	const uidEsc = "12345678_1234_1234_1234_123456789abc"
	const cid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	tests := []struct {
		name string
		path string
		want WorkloadMeta
	}{
		{
			name: "systemd burstable cri-containerd",
			path: "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uidEsc + ".slice/cri-containerd-" + cid + ".scope",
			want: WorkloadMeta{
				CgroupPath:  "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uidEsc + ".slice/cri-containerd-" + cid + ".scope",
				Runtime:     "containerd",
				PodUID:      uid,
				ContainerID: cid,
			},
		},
		{
			name: "systemd besteffort crio",
			path: "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + uidEsc + ".slice/crio-" + cid + ".scope",
			want: WorkloadMeta{
				CgroupPath:  "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + uidEsc + ".slice/crio-" + cid + ".scope",
				Runtime:     "crio",
				PodUID:      uid,
				ContainerID: cid,
			},
		},
		{
			name: "systemd guaranteed docker",
			path: "/kubepods.slice/kubepods-guaranteed.slice/kubepods-guaranteed-pod" + uidEsc + ".slice/docker-" + cid + ".scope",
			want: WorkloadMeta{
				CgroupPath:  "/kubepods.slice/kubepods-guaranteed.slice/kubepods-guaranteed-pod" + uidEsc + ".slice/docker-" + cid + ".scope",
				Runtime:     "docker",
				PodUID:      uid,
				ContainerID: cid,
			},
		},
		{
			name: "systemd pod direct slice no qos",
			path: "/kubepods.slice/kubepods-pod" + uidEsc + ".slice/cri-containerd-" + cid + ".scope",
			want: WorkloadMeta{
				CgroupPath:  "/kubepods.slice/kubepods-pod" + uidEsc + ".slice/cri-containerd-" + cid + ".scope",
				Runtime:     "containerd",
				PodUID:      uid,
				ContainerID: cid,
			},
		},
		{
			name: "cgroupfs burstable",
			path: "/kubepods/burstable/pod" + uid + "/" + cid,
			want: WorkloadMeta{
				CgroupPath:  "/kubepods/burstable/pod" + uid + "/" + cid,
				PodUID:      uid,
				ContainerID: cid,
			},
		},
		{
			name: "cgroupfs besteffort",
			path: "/kubepods/besteffort/pod" + uid + "/" + cid,
			want: WorkloadMeta{
				CgroupPath:  "/kubepods/besteffort/pod" + uid + "/" + cid,
				PodUID:      uid,
				ContainerID: cid,
			},
		},
		{
			name: "cgroupfs no qos",
			path: "/kubepods/pod" + uid + "/" + cid,
			want: WorkloadMeta{
				CgroupPath:  "/kubepods/pod" + uid + "/" + cid,
				PodUID:      uid,
				ContainerID: cid,
			},
		},
		{
			name: "standalone systemd docker scope",
			path: "/system.slice/docker-" + cid + ".scope",
			want: WorkloadMeta{
				CgroupPath:  "/system.slice/docker-" + cid + ".scope",
				Runtime:     "docker",
				ContainerID: cid,
			},
		},
		{
			name: "standalone cgroupfs docker",
			path: "/docker/" + cid,
			want: WorkloadMeta{
				CgroupPath:  "/docker/" + cid,
				Runtime:     "docker",
				ContainerID: cid,
			},
		},
		{
			name: "standalone podman libpod scope",
			path: "/machine.slice/libpod-" + cid + ".scope",
			want: WorkloadMeta{
				CgroupPath:  "/machine.slice/libpod-" + cid + ".scope",
				Runtime:     "podman",
				ContainerID: cid,
			},
		},
		{
			name: "systemd unit",
			path: "/system.slice/containerd.service",
			want: WorkloadMeta{
				CgroupPath: "/system.slice/containerd.service",
				Runtime:    "systemd",
				Unit:       "containerd.service",
			},
		},
		{
			name: "systemd generic unit",
			path: "/system.slice/sshd.service",
			want: WorkloadMeta{
				CgroupPath: "/system.slice/sshd.service",
				Runtime:    "systemd",
				Unit:       "sshd.service",
			},
		},
		{
			name: "host root slash",
			path: "/",
			want: WorkloadMeta{CgroupPath: "/", Runtime: "host"},
		},
		{
			name: "host root empty",
			path: "",
			want: WorkloadMeta{CgroupPath: "", Runtime: "host"},
		},
		{
			name: "host init slice",
			path: "/init.scope",
			want: WorkloadMeta{CgroupPath: "/init.scope", Runtime: "host"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseCgroupPath(tc.path)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseCgroupPath(%q)\n got: %+v\nwant: %+v", tc.path, got, tc.want)
			}
		})
	}
}

func TestLoadPodMetaFile(t *testing.T) {
	dir := t.TempDir()
	uid := "12345678-1234-1234-1234-123456789abc"

	arrayPath := filepath.Join(dir, "array.json")
	arr, _ := json.Marshal([]PodMetaEntry{{PodUID: uid, Namespace: "prod", PodName: "web-0"}})
	if err := os.WriteFile(arrayPath, arr, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadPodMetaFile(arrayPath)
	if err != nil {
		t.Fatal(err)
	}
	if got[uid].Namespace != "prod" || got[uid].PodName != "web-0" {
		t.Fatalf("array load mismatch: %+v", got)
	}

	mapPath := filepath.Join(dir, "map.json")
	m := map[string]PodMetaEntry{uid: {Namespace: "staging", PodName: "api-1"}}
	mb, _ := json.Marshal(m)
	if err := os.WriteFile(mapPath, mb, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = LoadPodMetaFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if got[uid].PodUID != uid || got[uid].Namespace != "staging" || got[uid].PodName != "api-1" {
		t.Fatalf("map load mismatch: %+v", got)
	}
}

func TestResolverLiveWalk(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("live cgroup inode walk requires linux")
	}
	root := t.TempDir()
	uid := "12345678-1234-1234-1234-123456789abc"
	uidEsc := "12345678_1234_1234_1234_123456789abc"
	cid := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// Build nested kubepods systemd layout under root.
	podSliceDir := filepath.Join(root,
		"kubepods.slice", "kubepods-burstable.slice",
		"kubepods-burstable-pod"+uidEsc+".slice")
	containerDir := filepath.Join(podSliceDir, "cri-containerd-"+cid+".scope")
	if err := os.MkdirAll(containerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Also a standalone docker cgroup and a systemd unit.
	dockerDir := filepath.Join(root, "system.slice", "docker-"+cid+".scope")
	if err := os.MkdirAll(dockerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pod metadata file.
	metaPath := filepath.Join(t.TempDir(), "pods.json")
	metaJSON, _ := json.Marshal([]PodMetaEntry{{PodUID: uid, Namespace: "prod", PodName: "web-0"}})
	if err := os.WriteFile(metaPath, metaJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	r := NewResolver(root, metaPath, time.Minute)

	containerFI, err := os.Stat(containerDir)
	if err != nil {
		t.Fatal(err)
	}
	containerIno, ok := fileInode(containerFI)
	if !ok {
		t.Fatal("fileInode failed on linux")
	}

	meta, ok := r.Resolve(containerIno)
	if !ok {
		t.Fatalf("Resolve(%d) missed", containerIno)
	}
	if meta.Runtime != "containerd" {
		t.Errorf("Runtime = %q, want containerd", meta.Runtime)
	}
	if meta.PodUID != uid {
		t.Errorf("PodUID = %q, want %q", meta.PodUID, uid)
	}
	if meta.ContainerID != cid {
		t.Errorf("ContainerID = %q, want %q", meta.ContainerID, cid)
	}
	if meta.Namespace != "prod" || meta.PodName != "web-0" {
		t.Errorf("enrichment = ns %q pod %q, want prod/web-0", meta.Namespace, meta.PodName)
	}
	if meta.CgroupID != containerIno {
		t.Errorf("CgroupID = %d, want %d", meta.CgroupID, containerIno)
	}

	ids := r.LookupByNamespace("prod")
	if len(ids) != 1 || ids[0] != containerIno {
		t.Fatalf("LookupByNamespace(prod) = %v, want [%d]", ids, containerIno)
	}
	if got := r.LookupByNamespace("other"); len(got) != 0 {
		t.Fatalf("LookupByNamespace(other) = %v, want empty", got)
	}

	dockerFI, err := os.Stat(dockerDir)
	if err != nil {
		t.Fatal(err)
	}
	dockerIno, ok := fileInode(dockerFI)
	if !ok {
		t.Fatal("fileInode failed on linux")
	}
	dmeta, ok := r.Resolve(dockerIno)
	if !ok {
		t.Fatalf("Resolve(%d) docker missed", dockerIno)
	}
	if dmeta.Runtime != "docker" || dmeta.ContainerID != cid {
		t.Errorf("docker meta = %+v", dmeta)
	}
	// Verify LookupByNamespace returns sorted stable set for multiple ids.
	if got := r.LookupByNamespace("prod"); len(got) != 1 {
		t.Errorf("docker should not be in prod namespace: %v", got)
	}
}
