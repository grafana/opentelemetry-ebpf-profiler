//go:build linux

package selector

import (
	"maps"
	"os"
	"syscall"
	"testing"

	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestPIDBitmap(t *testing.T) {
	chunks, err := pidBitmap([]uint32{1, 63, 64, 130}, 192)
	if err != nil {
		t.Fatal(err)
	}
	want := map[uint32]uint64{0: 1<<1 | 1<<63, 1: 1 << 0, 2: 1 << 2}
	if !maps.Equal(chunks, want) {
		t.Errorf("got %v, want %v", chunks, want)
	}
	if _, err := pidBitmap([]uint32{192}, 192); err == nil {
		t.Error("PID beyond the bitmap: want an error")
	}
}

func TestChangedChunks(t *testing.T) {
	old := map[uint32]uint64{0: 0b11, 1: 0b1, 5: 0b100}
	new := map[uint32]uint64{0: 0b11, 1: 0b10, 7: 0b1}
	// 0 unchanged, 1 changed, 5 cleared, 7 added.
	want := map[uint32]uint64{1: 0b10, 5: 0, 7: 0b1}
	if got := changedChunks(old, new); !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseCgroupV2(t *testing.T) {
	path, err := parseCgroupV2("12:pids:/legacy\n0::/kubepods.slice/cri-containerd-abc.scope\n")
	if err != nil || path != "/kubepods.slice/cri-containerd-abc.scope" {
		t.Errorf("got %q, %v", path, err)
	}
	if _, err := parseCgroupV2("12:pids:/legacy\n"); err == nil {
		t.Error("no cgroup v2 entry: want an error")
	}
}

// The cgroup ID of this test process is the inode of its cgroup directory.
func TestOwnCgroupID(t *testing.T) {
	path, err := ProcessCgroup(uint32(os.Getpid()))
	if err != nil {
		t.Skipf("no cgroup v2: %v", err)
	}
	id, err := CgroupID(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(CgroupRoot + path)
	if err != nil {
		t.Fatal(err)
	}
	if ino := fi.Sys().(*syscall.Stat_t).Ino; id != ino || id == 0 {
		t.Errorf("cgroup ID %d, inode %d", id, ino)
	}
}

// The tracer's eBPF code declares what New and ProbeMaps use.
func TestTracerDeclaresSelection(t *testing.T) {
	spec, err := support.LoadCollectionSpec()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range MapNames {
		if spec.Maps[name] == nil {
			t.Errorf("map %s missing", name)
		}
	}
	if spec.Variables[EnabledVarName] == nil {
		t.Errorf("variable %s missing", EnabledVarName)
	}
	if got := spec.Maps[PIDsMapName].ValueSize; got != 8 {
		t.Errorf("PID bitmap chunks are %d bytes, want 8", got)
	}
}
