// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package oncpu // import "go.opentelemetry.io/ebpf-profiler/probes/oncpu"

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"

	"go.opentelemetry.io/ebpf-profiler/probes/oncpu/internal/metadata"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

// NewFactory returns an extension.Factory for the oncpu extension.
func NewFactory() extension.Factory {
	return extension.NewFactory(
		metadata.Type,
		func() component.Config { return &Config{SamplesPerSecond: tracer.DefaultSamplesPerSecond} },
		createExtension,
		metadata.ExtensionStability,
	)
}

func createExtension(_ context.Context, _ extension.Settings, cfg component.Config) (extension.Extension, error) {
	c := cfg.(*Config)
	return &onCPUExtension{p: &probe{samplesPerSecond: c.SamplesPerSecond, sel: c.Selector}}, nil
}
