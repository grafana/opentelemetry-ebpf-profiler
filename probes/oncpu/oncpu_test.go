// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oncpu

import (
	"testing"

	cebpf "github.com/cilium/ebpf"

	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestConfigValidate(t *testing.T) {
	for samples, wantErr := range map[int]bool{20: false, 1: false, 0: true, -1: true} {
		err := (&Config{SamplesPerSecond: samples}).Validate()
		if (err != nil) != wantErr {
			t.Errorf("samples_per_second %d: got err %v, want err %v", samples, err, wantErr)
		}
	}
}

// The tracer's eBPF code declares the program and variable the probe loads.
func TestTracerDeclaresProbe(t *testing.T) {
	spec, err := support.LoadCollectionSpec()
	if err != nil {
		t.Fatal(err)
	}
	prog := spec.Programs[progName]
	if prog == nil {
		t.Fatalf("program %s missing", progName)
	}
	if prog.Type != cebpf.PerfEvent {
		t.Errorf("program %s has type %v, want perf_event", progName, prog.Type)
	}
	if spec.Variables[originVar] == nil {
		t.Errorf("variable %s missing", originVar)
	}
}
