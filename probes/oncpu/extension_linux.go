// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package oncpu // import "go.opentelemetry.io/ebpf-profiler/probes/oncpu"

import (
	"context"

	"go.opentelemetry.io/collector/component"

	"go.opentelemetry.io/ebpf-profiler/tracer"
)

// onCPUExtension is an OTel Collector extension that exposes a tracer.Probe
// for use by the ebpf_profiler receiver.
type onCPUExtension struct {
	p *probe
}

func (e *onCPUExtension) Start(_ context.Context, _ component.Host) error { return nil }
func (e *onCPUExtension) Shutdown(_ context.Context) error                { return nil }

// Probe returns the tracer.Probe that this extension provides.
func (e *onCPUExtension) Probe() tracer.Probe { return e.p }
