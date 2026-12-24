// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package oncpu implements a CPU sampling probe (Grafana fork): the profiler's
// frequency based sampling limited to the processes of a selector.Selector.
// Run it with the profiler's samples_per_second set to 0.
package oncpu // import "go.opentelemetry.io/ebpf-profiler/probes/oncpu"

import (
	"fmt"

	"go.opentelemetry.io/ebpf-profiler/pyroscope/selector"
)

// Names in support/ebpf/oncpu.ebpf.c.
const (
	progName  = "perf_event__oncpu"
	originVar = "origin_id_oncpu"
)

// Config holds the YAML configuration for the oncpu probe.
//
//	extensions:
//	  oncpu:
//	    samples_per_second: 20
type Config struct {
	SamplesPerSecond int `mapstructure:"samples_per_second"`

	// Selector limits sampling to the selected processes. Nil samples every
	// process.
	Selector *selector.Selector `mapstructure:"-"`
}

// Validate implements confmap.Validator.
func (c *Config) Validate() error {
	if c.SamplesPerSecond < 1 {
		return fmt.Errorf("oncpu: invalid samples_per_second: %d", c.SamplesPerSecond)
	}
	return nil
}
