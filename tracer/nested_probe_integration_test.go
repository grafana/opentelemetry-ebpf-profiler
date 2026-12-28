//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer_test

import (
	"context"
	"maps"
	"runtime/pprof"
	"slices"
	"sync"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/internal/linux"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

// labelHooks counts the received traces, and keeps the labels of those which do not
// have exactly the want labels.
type labelHooks struct {
	pm.StubTraceHandlerHooks
	want map[string]string

	mu    sync.Mutex
	good  int
	wrong []map[string]string
}

func (h *labelHooks) PostHandleTrace(_ *pm.TraceContext, trace *libpf.Trace) {
	got := make(map[string]string, len(trace.CustomLabels))
	for k, v := range trace.CustomLabels {
		got[k.String()] = v.String()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if maps.Equal(got, h.want) {
		h.good++
	} else {
		h.wrong = append(h.wrong, got)
	}
}

// reset returns the traces received since the last call.
func (h *labelHooks) reset() (good int, wrong []map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	good, wrong = h.good, h.wrong
	h.good, h.wrong = 0, nil
	return good, wrong
}

// globalProbe attaches kprobe__generic to spec for all processes.
type globalProbe struct {
	spec  *tracer.ProbeSpec
	hooks pm.TraceHandlerHooks
	prog  *cebpf.Program
	link  link.Link
}

func (p *globalProbe) Load(_ context.Context, reg tracer.ProbeRegistrar,
	probeCtx *tracer.ProbeContext,
) error {
	originID, err := reg.Register(&pm.OriginEntry{Meta: &samples.TypeMetadata{
		SampleTypes:  []samples.SampleType{{Type: "events", Unit: "count"}},
		AppendValues: samples.AppendFirstContextValue,
	}, Hooks: p.hooks})
	if err != nil {
		return err
	}
	const progName = "kprobe__generic"
	coll, err := probeCtx.CollectionSpecWith(nil, []string{progName}, []string{"origin_id_probe"})
	if err != nil {
		return err
	}
	if err = coll.Variables["origin_id_probe"].Set(originID); err != nil {
		return err
	}
	if err = probeCtx.RewriteMaps(coll, nil); err != nil {
		return err
	}
	progs := make(map[string]*cebpf.Program)
	if err = probeCtx.LoadProbeUnwinders(coll, progs, []tracer.ProgLoaderHelper{
		{Name: progName, NoTailCallTarget: true, Enable: true},
	}, 0); err != nil {
		return err
	}
	p.prog = progs[progName]
	p.link, err = tracer.AttachProbe(p.prog, p.spec)
	return err
}

func (p *globalProbe) Unload() error {
	if p.link != nil {
		_ = p.link.Close()
	}
	if p.prog != nil {
		_ = p.prog.Close()
	}
	return nil
}

//go:noinline
func nestedProbeTarget() {}

func nestedEventDrops(t *testing.T, tr *tracer.Tracer) uint64 {
	t.Helper()
	id := slices.Index(support.MetricsTranslation, metrics.MetricID(metrics.IDNestedEventDrop))
	require.NotEqual(t, -1, id)
	var perCPU []uint64
	require.NoError(t, tr.GetEbpfMaps()["metrics"].Lookup(uint32(id), &perCPU))
	var sum uint64
	for _, n := range perCPU {
		sum += n
	}
	return sum
}

// TestKprobeNestedInUprobe verifies that a kprobe hitting while a uprobe is being
// unwound on the same CPU neither drops an event nor corrupts the uprobe's trace. To
// not depend on preemption, the kprobe is on the kernel function with which the
// unwinder programs read user memory.
//
// unwind_stop does such reads for each Go label, with the length of the label kept on
// its stack. If the kprobe's run of unwind_stop shares that stack, which is the case
// for BPF private stacks, it leaves the length of its last label there, and the
// uprobe's label is cut to it. Hence the first label has to be the longer one.
func TestKprobeNestedInUprobe(t *testing.T) {
	major, _, _, err := linux.GetCurrentKernelVersion()
	require.NoError(t, err)
	if major < 6 {
		t.Skip("before Linux 6.0 no kprobe program runs on top of a uprobe one")
	}

	restoreRlimit, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	defer restoreRlimit()

	tr, err := tracer.NewTracer(t.Context(), &tracer.Config{
		Intervals:              &mockIntervals{},
		InterpretersConfig:     interpreterconfig.AllInterpreters(),
		SamplesPerSecond:       20,
		ProbabilisticInterval:  100,
		ProbabilisticThreshold: 100,
	})
	require.NoError(t, err)
	defer tr.Close()
	tr.StartPIDEventProcessor(t.Context())
	require.NoError(t, tr.StartMapMonitors(t.Context()))

	stats, err := cebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
	require.NoError(t, err)
	defer stats.Close()

	hooks := &labelHooks{want: map[string]string{"a_long_key": "a_long_value", "b": "b"}}
	uprobe := &globalProbe{hooks: hooks, spec: &tracer.ProbeSpec{
		Mode:   tracer.ProbeModeUprobe,
		Target: "/proc/self/exe",
		Symbol: "go.opentelemetry.io/ebpf-profiler/tracer_test.nestedProbeTarget",
	}}
	defer uprobe.Unload()
	require.NoError(t, tr.Enable(t.Context(), uprobe))

	pprof.Do(t.Context(), pprof.Labels("a_long_key", "a_long_value", "b", "b"),
		func(context.Context) {
			// hitUntil hits the uprobe until done returns true.
			hitUntil := func(done func() bool, msg string) {
				t.Helper()
				for deadline := time.Now().Add(20 * time.Second); !done(); {
					require.True(t, time.Now().Before(deadline), msg)
					for range 10 {
						nestedProbeTarget()
					}
					time.Sleep(10 * time.Millisecond)
				}
			}

			// Until this process is known there are no traces, or ones without labels.
			hitUntil(func() bool {
				good, _ := hooks.reset()
				return good > 0
			}, "no uprobe trace with labels")

			kprobe := &globalProbe{spec: &tracer.ProbeSpec{
				Mode: tracer.ProbeModeKprobe, Symbol: "copy_from_user_nofault",
			}}
			defer kprobe.Unload()
			require.NoError(t, tr.Enable(t.Context(), kprobe))
			hooks.reset()

			var good int
			var wrong []map[string]string
			hitUntil(func() bool {
				g, w := hooks.reset()
				good, wrong = good+g, append(wrong, w...)
				return good+len(wrong) >= 200
			}, "not enough uprobe traces")

			s, err := kprobe.prog.Stats()
			require.NoError(t, err)
			require.NotZero(t, s.RunCount, "kprobe did not run nested in the uprobe")
			require.Zero(t, nestedEventDrops(t, tr), "nested events were dropped")
			if len(wrong) > 0 {
				require.Failf(t, "corrupted uprobe traces", "%d of %d, the first with labels %q",
					len(wrong), good+len(wrong), wrong[0])
			}
		})
}
