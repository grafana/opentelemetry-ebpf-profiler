// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package gpu // import "go.opentelemetry.io/ebpf-profiler/probes/gpu"

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"

	"go.opentelemetry.io/ebpf-profiler/probes/gpu/internal/metadata"
)

// Config configures the GPU probe. It has no options yet.
type Config struct{}

// Validate checks the configuration; the gpu probe has no options.
func (*Config) Validate() error { return nil }

// NewFactory returns an extension.Factory for the gpu extension.
func NewFactory() extension.Factory {
	return extension.NewFactory(
		metadata.Type,
		func() component.Config { return &Config{} },
		func(context.Context, extension.Settings, component.Config) (extension.Extension, error) {
			return &gpuExtension{p: New()}, nil
		},
		metadata.ExtensionStability,
	)
}
