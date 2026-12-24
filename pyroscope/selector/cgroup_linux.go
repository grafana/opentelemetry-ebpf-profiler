//go:build linux

package selector // import "go.opentelemetry.io/ebpf-profiler/pyroscope/selector"

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// CgroupRoot is where cgroup v2 is mounted.
const CgroupRoot = "/sys/fs/cgroup"

// CgroupID returns the cgroup v2 ID of path, the inode of its directory. path
// is relative to CgroupRoot, as in /proc/<pid>/cgroup.
func CgroupID(path string) (uint64, error) {
	fi, err := os.Stat(filepath.Join(CgroupRoot, path))
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("no inode for %s", path)
	}
	return st.Ino, nil
}

// ProcessCgroup returns the cgroup v2 path of pid, relative to CgroupRoot.
func ProcessCgroup(pid uint32) (string, error) {
	data, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cgroup")
	if err != nil {
		return "", err
	}
	return parseCgroupV2(string(data))
}

// parseCgroupV2 returns the path of the cgroup v2 entry ("0::<path>").
func parseCgroupV2(data string) (string, error) {
	for line := range strings.SplitSeq(data, "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok {
			return path, nil
		}
	}
	return "", errors.New("no cgroup v2 entry")
}
