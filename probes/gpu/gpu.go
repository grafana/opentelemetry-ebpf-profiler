// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package gpu implements the profiler side of the otel_gpu_v1 contract (see
// design-docs/00004-gpu-profiling): GPU time under the stack of the code that
// launched it. A producer library inside the application fires the
// otel_gpu_v1:event USDT probe; this probe captures the stack of each LAUNCH
// event and pairs it with the GPU work reported later for the same call.
package gpu // import "go.opentelemetry.io/ebpf-profiler/probes/gpu"

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/tracer"
	"go.opentelemetry.io/ebpf-profiler/usdt"
	"go.opentelemetry.io/ebpf-profiler/util"
)

const (
	provider   = "otel_gpu_v1"
	probeName  = "event"
	progName   = "uprobe_gpu_event"
	originVar  = "origin_id_gpu_launch"
	eventsMap  = "gpu_events"
	scratchMap = "gpu_event_scratch"
)

// Probe implements tracer.Probe, processmanager.ProbeAttacher and, for
// LAUNCH traces, tracer.TraceHandlerHooks.
type Probe struct {
	tracer.StubTraceHandlerHooks

	prog       *cebpf.Program
	maps       []*cebpf.Map
	reader     *ringbuf.Reader
	discoverer *usdt.Discoverer
	report     func(*libpf.EbpfTrace)

	kernelOrigin uint16
	memoryOrigin uint16

	matcher  *matcher
	launches chan *launch
	done     chan struct{}

	mu       sync.Mutex
	unloaded bool
	links    map[libpf.PID]map[util.OnDiskFileIdentifier]io.Closer
}

// New creates a GPU probe.
func New() *Probe {
	return &Probe{
		matcher:  newMatcher(),
		launches: make(chan *launch, 4096),
		done:     make(chan struct{}),
		links:    make(map[libpf.PID]map[util.OnDiskFileIdentifier]io.Closer),
	}
}

// appendMemoryValues appends the GPU time and bytes of memory work.
func appendMemoryValues(dst []int64, meta *samples.TraceEventMeta) []int64 {
	if len(meta.ContextValues) < 2 {
		return append(dst, 0, 0)
	}
	return append(dst, int64(meta.ContextValues[0]), int64(meta.ContextValues[1]))
}

// Load implements tracer.Probe.
func (p *Probe) Load(_ context.Context, reg tracer.ProbeRegistrar,
	pctx *tracer.ProbeContext,
) (err error) {
	launchOrigin, err := reg.Register(&tracer.OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "gpu_launches", Unit: "count"}},
			ReportValues: true,
			AppendValues: samples.AppendFirstContextValue,
		},
		Hooks: p,
	})
	if err != nil {
		return err
	}
	p.kernelOrigin, err = reg.Register(&tracer.OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "gpu_kernel_time", Unit: "nanoseconds"}},
			ReportValues: true,
			AppendValues: samples.AppendFirstContextValue,
		},
	})
	if err != nil {
		return err
	}
	p.memoryOrigin, err = reg.Register(&tracer.OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes: []samples.SampleType{
				{Type: "gpu_mem_time", Unit: "nanoseconds"},
				{Type: "gpu_mem_bytes", Unit: "bytes"},
			},
			ReportValues: true,
			AppendValues: appendMemoryValues,
		},
	})
	if err != nil {
		return err
	}

	coll, err := pctx.CollectionSpecWith(
		[]string{eventsMap, scratchMap}, []string{progName}, []string{originVar})
	if err != nil {
		return err
	}
	if err := coll.Variables[originVar].Set(launchOrigin); err != nil {
		return err
	}

	restoreRlimit, err := rlimit.MaximizeMemlock()
	if err != nil {
		return fmt.Errorf("adjusting memlock rlimit: %w", err)
	}
	defer restoreRlimit()

	defer func() {
		if err != nil {
			p.close()
		}
	}()
	probeMaps := make(map[string]*cebpf.Map, 2)
	for _, name := range []string{eventsMap, scratchMap} {
		m, err := cebpf.NewMap(coll.Maps[name])
		if err != nil {
			return fmt.Errorf("creating %s: %w", name, err)
		}
		p.maps = append(p.maps, m)
		probeMaps[name] = m
	}
	if err := pctx.RewriteMaps(coll, probeMaps); err != nil {
		return err
	}
	progs := make(map[string]*cebpf.Program, 1)
	if err := pctx.LoadProbeUnwinders(coll, progs, []tracer.ProgLoaderHelper{{
		Name:             progName,
		NoTailCallTarget: true,
		Enable:           true,
	}}, 0); err != nil {
		return err
	}
	p.prog = progs[progName]

	if p.reader, err = ringbuf.NewReader(probeMaps[eventsMap]); err != nil {
		return err
	}
	if p.discoverer, err = usdt.NewDiscoverer(); err != nil {
		return err
	}
	p.report = pctx.ReportTrace
	if err := pctx.AddAttacher(p); err != nil {
		return err
	}

	go p.readWork()
	go p.matchLaunches()
	return nil
}

// PreHandleTrace implements tracer.TraceHandlerHooks for LAUNCH traces. The
// trace continues to the gpu_launches profile, and a copy goes to the
// matcher. Runs inside trace handling, so it must not report traces itself.
func (p *Probe) PreHandleTrace(t *libpf.EbpfTrace) bool {
	if len(t.ContextValues) == 2 {
		select {
		case p.launches <- newLaunch(t):
		default:
			log.Debugf("gpu probe: matcher busy, dropping launch of PID %d", t.PID)
		}
	}
	return true
}

func (p *Probe) reportPairs(pairs []pair) {
	for _, pr := range pairs {
		origin := p.memoryOrigin
		if pr.work.kind == kindKernel {
			origin = p.kernelOrigin
		}
		p.report(pr.launch.trace(&pr.work, origin))
	}
}

// matchLaunches feeds launch stacks to the matcher until Unload.
func (p *Probe) matchLaunches() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case l := <-p.launches:
			p.reportPairs(p.matcher.addLaunch(l, time.Now()))
		case now := <-ticker.C:
			p.matcher.expire(now)
		case <-p.done:
			return
		}
	}
}

// readWork feeds GPU work from eBPF to the matcher until Unload.
func (p *Probe) readWork() {
	for {
		record, err := p.reader.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return
		}
		if err != nil {
			log.Warnf("gpu probe: reading event: %v", err)
			continue
		}
		w, err := decodeWork(record.RawSample)
		if err != nil {
			log.Warnf("gpu probe: dropping broken event: %v", err)
			continue
		}
		// shortcut: work without a host call (correlation id 0) is dropped, the
		// RFC counts it for the process; needs a way to report stackless samples.
		if w.correlationID == 0 || w.frameName() == "" {
			continue
		}
		p.reportPairs(p.matcher.addWork(w, time.Now()))
	}
}

// checkEventProbe enforces the contract: one site per library, passing the
// event pointer in rax (x86-64) or x0 (arm64), which the eBPF program reads.
func checkEventProbe(points []usdt.AttachmentPoint) error {
	if len(points) != 1 {
		return fmt.Errorf("%s:%s fired from %d places, want 1", provider, probeName, len(points))
	}
	spec, err := usdt.ParseArguments(points[0].Arguments, points[0].Machine)
	if err != nil {
		return err
	}
	want := usdt.RegisterRAX
	if points[0].Machine == elf.EM_AARCH64 {
		want = usdt.RegisterX0
	}
	arg := spec.Arguments[0]
	if spec.ArgumentCount != 1 || arg.Kind != usdt.ArgumentRegister ||
		arg.Register != want || arg.Size() != 8 {
		return fmt.Errorf("%s:%s arguments %q, want one pointer in rax or x0",
			provider, probeName, points[0].Arguments)
	}
	return nil
}

// Match implements processmanager.ProbeAttacher: a producer can be any library.
func (p *Probe) Match(process.Process, *process.RawMapping) bool {
	return true
}

// Attach implements processmanager.ProbeAttacher.
func (p *Probe) Attach(pr process.Process, mapping *process.RawMapping,
	fileID libpf.FileID, elfRef *pfelf.Reference,
) error {
	all, err := p.discoverer.Discover(elfRef, fileID)
	if err != nil && len(all) == 0 {
		// Other libraries' broken notes, e.g. PyTorch's libc10_cuda.so without
		// .stapsdt.base: a producer emits valid ones, so this is not one.
		log.Debugf("gpu probe: skipping %s: %v", mapping.Path, err)
		return nil
	}
	var points []usdt.AttachmentPoint
	for _, point := range all {
		if point.Provider == provider && point.Name == probeName {
			points = append(points, point)
		}
	}
	if len(points) == 0 {
		return nil
	}
	if err := checkEventProbe(points); err != nil {
		return fmt.Errorf("refusing producer %s: %w", mapping.Path, err)
	}

	pid := pr.PID()
	file := mapping.GetOnDiskFileIdentifier()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unloaded || p.links[pid][file] != nil {
		// Unloaded, or another mapping of the same file is already attached.
		return nil
	}

	f, err := pr.OpenMappingFile(mapping)
	if err != nil {
		return err
	}
	defer f.Close()
	fd, ok := f.(interface{ Fd() uintptr })
	if !ok {
		return fmt.Errorf("mapping %s has no file descriptor", mapping.Path)
	}
	// Through the fd, so deleted files and other mount namespaces work.
	ex, err := link.OpenExecutable(fmt.Sprintf("/proc/self/fd/%d", fd.Fd()))
	if err != nil {
		return err
	}
	// RefCtrOffset raises the producer's semaphore, so it reports while attached.
	lnk, err := ex.Uprobe("", p.prog, &link.UprobeOptions{
		PID:          int(pid),
		Address:      points[0].Location,
		RefCtrOffset: points[0].SemaphoreOffset,
	})
	if err != nil {
		return fmt.Errorf("attaching to %s in PID %d: %w", mapping.Path, pid, err)
	}
	if p.links[pid] == nil {
		p.links[pid] = make(map[util.OnDiskFileIdentifier]io.Closer)
	}
	p.links[pid][file] = lnk
	return nil
}

// Detach implements processmanager.ProbeAttacher.
func (p *Probe) Detach(pid libpf.PID) {
	p.mu.Lock()
	links := p.links[pid]
	delete(p.links, pid)
	p.mu.Unlock()
	for _, lnk := range links {
		if err := lnk.Close(); err != nil {
			log.Warnf("gpu probe: detaching PID %d: %v", pid, err)
		}
	}
	p.matcher.forget(pid)
}

// Unload implements tracer.Probe.
func (p *Probe) Unload() error {
	p.mu.Lock()
	if p.unloaded {
		p.mu.Unlock()
		return nil
	}
	p.unloaded = true
	links := p.links
	p.links = nil
	p.mu.Unlock()

	var errs error
	for _, byFile := range links {
		for _, lnk := range byFile {
			errs = errors.Join(errs, lnk.Close())
		}
	}
	close(p.done)
	return errors.Join(errs, p.close())
}

// close releases the eBPF objects and the ring buffer reader.
func (p *Probe) close() error {
	var errs error
	if p.reader != nil {
		errs = errors.Join(errs, p.reader.Close())
	}
	if p.prog != nil {
		errs = errors.Join(errs, p.prog.Close())
	}
	for _, m := range p.maps {
		errs = errors.Join(errs, m.Close())
	}
	return errs
}
