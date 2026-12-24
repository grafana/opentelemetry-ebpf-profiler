// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package oncpu // import "go.opentelemetry.io/ebpf-profiler/probes/oncpu"

import (
	"context"
	"errors"
	"fmt"
	"os"

	cebpf "github.com/cilium/ebpf"
	"github.com/elastic/go-perf"

	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
	"go.opentelemetry.io/ebpf-profiler/pyroscope/selector"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

type probe struct {
	samplesPerSecond int
	sel              *selector.Selector
	prog             *cebpf.Program
	events           []*perf.Event
}

func (p *probe) Load(_ context.Context, reg tracer.ProbeRegistrar, probeCtx *tracer.ProbeContext) (err error) {
	// The profiler does not call Unload if Load fails.
	defer func() {
		if err != nil {
			err = errors.Join(err, p.Unload())
		}
	}()

	// Same sample type and period as the profiler's own sampling.
	originID, err := reg.Register(&pm.OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes: []samples.SampleType{{
				Type: "samples",
				Unit: "count",
				Period: &samples.Period{
					Type:  "cpu",
					Unit:  "nanoseconds",
					Value: 1e9 / int64(p.samplesPerSecond),
				},
			}},
			AppendValues: samples.AppendFirstContextValue,
		},
	})
	if err != nil {
		return fmt.Errorf("registering oncpu origin: %w", err)
	}

	coll, err := probeCtx.CollectionSpecWith(
		selector.MapNames,
		[]string{progName},
		[]string{originVar, selector.EnabledVarName},
	)
	if err != nil {
		return err
	}
	if err := coll.Variables[originVar].Set(originID); err != nil {
		return fmt.Errorf("set %s: %w", originVar, err)
	}

	probeMaps, release, err := selector.ProbeMaps(coll, p.sel)
	if err != nil {
		return err
	}
	defer release()
	if err := probeCtx.RewriteMaps(coll, probeMaps); err != nil {
		return err
	}

	ebpfProgs := make(map[string]*cebpf.Program)
	if err := probeCtx.LoadProbeUnwinders(coll, ebpfProgs, []tracer.ProgLoaderHelper{
		{Name: progName, NoTailCallTarget: true, Enable: true},
	}, 0); err != nil {
		return err
	}
	p.prog = ebpfProgs[progName]

	// Same perf event as the profiler's own sampling (tracer.AttachTracer).
	online, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return err
	}
	cpus, err := tracer.ReadCPURange(string(online))
	if err != nil {
		return err
	}
	attr := new(perf.Attr)
	attr.Options.Disabled = true
	attr.SetSampleFreq(uint64(p.samplesPerSecond))
	if err := perf.CPUClock.Configure(attr); err != nil {
		return fmt.Errorf("configuring perf event: %w", err)
	}
	for _, cpu := range cpus {
		ev, err := perf.Open(attr, perf.AllThreads, cpu, nil)
		if err != nil {
			return fmt.Errorf("opening perf event on CPU %d: %w", cpu, err)
		}
		p.events = append(p.events, ev)
		if err := ev.SetBPF(uint32(p.prog.FD())); err != nil {
			return fmt.Errorf("attaching to perf event on CPU %d: %w", cpu, err)
		}
		if err := ev.Enable(); err != nil {
			return fmt.Errorf("enabling perf event on CPU %d: %w", cpu, err)
		}
	}
	return nil
}

func (p *probe) Unload() error {
	var errs []error
	for _, ev := range p.events {
		errs = append(errs, ev.Disable(), ev.Close())
	}
	p.events = nil
	if p.prog != nil {
		errs = append(errs, p.prog.Close())
		p.prog = nil
	}
	return errors.Join(errs...)
}
