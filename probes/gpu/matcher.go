// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu // import "go.opentelemetry.io/ebpf-profiler/probes/gpu"

import (
	"sync"
	"time"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

const (
	// A launch is kept after its first work: all kernels of a CUDA graph
	// share its correlation id.
	launchTTL = 10 * time.Second
	// Work waits this long for its launch stack, which travels through the
	// slower trace pipeline.
	workTTL = 5 * time.Second
	// Bounds each table; producers sample, so this is only hit by broken ones.
	maxPending = 1 << 17
)

type key struct {
	pid           libpf.PID
	correlationID uint32
}

type heldLaunch struct {
	*launch
	seen time.Time
}

type heldWork struct {
	work
	seen time.Time
}

// pair is a launch stack and one piece of the work it caused.
type pair struct {
	launch *launch
	work   work
}

// matcher pairs launch stacks and GPU work by process and correlation id.
// They arrive through different pipelines in either order.
type matcher struct {
	mu       sync.Mutex
	launches map[key]heldLaunch
	works    map[key][]heldWork
}

func newMatcher() *matcher {
	return &matcher{
		launches: make(map[key]heldLaunch),
		works:    make(map[key][]heldWork),
	}
}

// addLaunch keeps l and returns the work that waited for it.
func (m *matcher) addLaunch(l *launch, now time.Time) []pair {
	k := key{l.pid, l.correlationID}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.launches) >= maxPending {
		return nil
	}
	m.launches[k] = heldLaunch{l, now}
	waiting := m.works[k]
	delete(m.works, k)
	pairs := make([]pair, 0, len(waiting))
	for _, w := range waiting {
		pairs = append(pairs, pair{l, w.work})
	}
	return pairs
}

// addWork pairs w with its launch, or keeps it until the launch arrives.
func (m *matcher) addWork(w work, now time.Time) []pair {
	k := key{w.pid, w.correlationID}
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.launches[k]; ok {
		return []pair{{l.launch, w}}
	}
	// shortcut: work whose launch never arrives is dropped, the RFC counts it
	// for the process without a stack; needs a way to report stackless samples.
	if len(m.works) < maxPending {
		m.works[k] = append(m.works[k], heldWork{w, now})
	}
	return nil
}

// expire drops launches and work held for longer than their TTL.
func (m *matcher) expire(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, l := range m.launches {
		if now.Sub(l.seen) > launchTTL {
			delete(m.launches, k)
		}
	}
	for k, ws := range m.works {
		if now.Sub(ws[0].seen) > workTTL {
			delete(m.works, k)
		}
	}
}

// forget drops everything held for an exited process.
func (m *matcher) forget(pid libpf.PID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.launches {
		if k.pid == pid {
			delete(m.launches, k)
		}
	}
	for k := range m.works {
		if k.pid == pid {
			delete(m.works, k)
		}
	}
}
