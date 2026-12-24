// Package selector holds the process selection shared by probes (Grafana
// fork): a set of cgroups and a bitmap of PIDs that the eBPF programs of the
// oncpu, offcpu and heap probes check with selector_allows() from
// support/ebpf/selector.h. Create one Selector and pass it to every probe, so
// they all share the same selection.
package selector // import "go.opentelemetry.io/ebpf-profiler/pyroscope/selector"

import (
	"errors"
	"fmt"
	"sync"

	cebpf "github.com/cilium/ebpf"

	"go.opentelemetry.io/ebpf-profiler/support"
)

// Names of the maps and of the RODATA variable in support/ebpf/selector.ebpf.c.
const (
	CgroupsMapName = "selector_cgroups"
	PIDsMapName    = "selector_pids"
	EnabledVarName = "selector_enabled"
)

// MapNames are the maps a probe requests with ProbeContext.CollectionSpecWith.
var MapNames = []string{CgroupsMapName, PIDsMapName}

// Selector owns the shared maps and the selection written to them.
type Selector struct {
	cgroups *cebpf.Map
	pids    *cebpf.Map
	// maxPID is the first PID the bitmap can't hold.
	maxPID uint32

	mu sync.Mutex
	// pidBits mirrors the non-zero chunks of the PID bitmap, by pid/64.
	pidBits map[uint32]uint64
	// cgroupIDs mirrors the selected cgroups.
	cgroupIDs map[uint64]struct{}
}

// New creates the shared maps, as declared in the tracer's eBPF code, with
// nothing selected.
func New() (*Selector, error) {
	spec, err := support.LoadCollectionSpec()
	if err != nil {
		return nil, err
	}
	cgroups, err := cebpf.NewMap(spec.Maps[CgroupsMapName])
	if err != nil {
		return nil, fmt.Errorf("creating %s: %w", CgroupsMapName, err)
	}
	pids, err := cebpf.NewMap(spec.Maps[PIDsMapName])
	if err != nil {
		cgroups.Close()
		return nil, fmt.Errorf("creating %s: %w", PIDsMapName, err)
	}
	return &Selector{
		cgroups:   cgroups,
		pids:      pids,
		maxPID:    pids.MaxEntries() * 64,
		pidBits:   make(map[uint32]uint64),
		cgroupIDs: make(map[uint64]struct{}),
	}, nil
}

// ProbeMaps sets EnabledVarName in coll, the collection spec of a probe that
// requested MapNames and EnabledVarName, and returns the maps to pass to
// ProbeContext.RewriteMaps. A nil s disables the selection, so every task is
// selected; the returned maps are then placeholders. Call release once the
// probe's programs are loaded.
func ProbeMaps(coll *cebpf.CollectionSpec, s *Selector) (maps map[string]*cebpf.Map, release func(), err error) {
	if err := coll.Variables[EnabledVarName].Set(s != nil); err != nil {
		return nil, nil, fmt.Errorf("set %s: %w", EnabledVarName, err)
	}
	if s != nil {
		return s.MapReplacements(), func() {}, nil
	}
	maps = make(map[string]*cebpf.Map, len(MapNames))
	release = func() {
		for _, m := range maps {
			m.Close()
		}
	}
	for _, name := range MapNames {
		spec := coll.Maps[name].Copy()
		spec.MaxEntries = 1
		m, err := cebpf.NewMap(spec)
		if err != nil {
			release()
			return nil, nil, fmt.Errorf("creating placeholder %s: %w", name, err)
		}
		maps[name] = m
	}
	return maps, release, nil
}

// MapReplacements returns the shared maps by name.
func (s *Selector) MapReplacements() map[string]*cebpf.Map {
	return map[string]*cebpf.Map{CgroupsMapName: s.cgroups, PIDsMapName: s.pids}
}

// SetPIDs replaces the selected host PIDs (TGIDs). Only changed bitmap chunks
// are written.
func (s *Selector) SetPIDs(pids []uint32) error {
	next, err := pidBitmap(pids, s.maxPID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for idx, bits := range changedChunks(s.pidBits, next) {
		if err := s.pids.Put(idx, bits); err != nil {
			return fmt.Errorf("writing PID bitmap chunk %d: %w", idx, err)
		}
	}
	s.pidBits = next
	return nil
}

// SetCgroups replaces the selected cgroups, given by cgroup v2 ID (see CgroupID).
func (s *Selector) SetCgroups(ids []uint64) error {
	want := make(map[uint64]struct{}, len(ids))
	for _, id := range ids {
		want[id] = struct{}{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range want {
		if _, ok := s.cgroupIDs[id]; ok {
			continue
		}
		if err := s.cgroups.Put(id, uint8(1)); err != nil {
			return fmt.Errorf("selecting cgroup %d: %w", id, err)
		}
		s.cgroupIDs[id] = struct{}{}
	}
	for id := range s.cgroupIDs {
		if _, ok := want[id]; ok {
			continue
		}
		if err := s.cgroups.Delete(id); err != nil && !errors.Is(err, cebpf.ErrKeyNotExist) {
			return fmt.Errorf("unselecting cgroup %d: %w", id, err)
		}
		delete(s.cgroupIDs, id)
	}
	return nil
}

// Close releases the maps. Probes that loaded them keep their own references.
func (s *Selector) Close() error {
	return errors.Join(s.cgroups.Close(), s.pids.Close())
}

// pidBitmap builds the non-zero chunks of the PID bitmap for pids, by pid/64.
func pidBitmap(pids []uint32, maxPID uint32) (map[uint32]uint64, error) {
	chunks := make(map[uint32]uint64)
	for _, pid := range pids {
		if pid >= maxPID {
			return nil, fmt.Errorf("PID %d does not fit in the bitmap (max %d)", pid, maxPID-1)
		}
		chunks[pid/64] |= 1 << (pid % 64)
	}
	return chunks, nil
}

// changedChunks returns the chunks to write to go from old to new, with 0 for
// chunks that are no longer used.
func changedChunks(old, new map[uint32]uint64) map[uint32]uint64 {
	changed := make(map[uint32]uint64)
	for idx, bits := range new {
		if old[idx] != bits {
			changed[idx] = bits
		}
	}
	for idx := range old {
		if _, ok := new[idx]; !ok {
			changed[idx] = 0
		}
	}
	return changed
}
