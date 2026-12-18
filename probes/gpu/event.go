// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu // import "go.opentelemetry.io/ebpf-profiler/probes/gpu"

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"unique"

	"github.com/ianlancetaylor/demangle"
	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/protobuf/encoding/protowire"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// Kinds and payload fields of the otel_gpu_v1 contract.
const (
	kindLaunch = 1
	kindKernel = 2
	kindFill   = 3

	fieldGPU        = 1
	fieldName       = 2
	fieldDurationNs = 4
	fieldBytes      = 5
	fieldRuntime    = 6
	// Not in the contract yet: proposed on the RFC.
	fieldGPUName = 8
	// Not in the contract yet: where a MIG slice is (hw.parent and the GPU instance).
	fieldGPUParent   = 9
	fieldGPUInstance = 10

	payloadMax = 4096
	// GPUEvent of gpu.ebpf.c: pid, padding, then the contract's 16-byte header.
	recordHeaderSize = 24
)

// Leaf frame names of memory work, by kind.
var memoryFrameNames = [...]string{
	kindFill: "memset",
	4:        "memcpy:HtoD",
	5:        "memcpy:DtoH",
	6:        "memcpy:DtoD",
	7:        "memcpy:HtoH",
}

// work is GPU work the producer reported for one call.
type work struct {
	pid           libpf.PID
	correlationID uint32
	weight        uint32
	kind          uint16
	name          string
	durationNs    uint64
	bytes         uint64
	runtime       uint64
	gpu           string
	gpuName       string
	gpuParent     string
	gpuInstance   uint64
}

// Vendors by the runtime that reported the work, as hw.vendor names them.
var vendors = map[uint64]string{1: "nvidia", 2: "amd"}

// gpuAttrs are the attributes of the GPU that did the work, as the GPU metrics
// of Beyla and DCGM carry them, so that profiles and metrics can be joined.
// Empty when the producer does not name the GPU.
func (w *work) gpuAttrs() attribute.Set {
	if w.gpu == "" {
		return attribute.Set{}
	}
	attrs := []attribute.KeyValue{
		attribute.String("hw.id", w.gpu),
		attribute.String("hw.name", w.gpuName),
		attribute.String("hw.vendor", vendors[w.runtime]),
		attribute.String("hw.type", "gpu"),
	}
	// A MIG slice also names its GPU and GPU instance, which DCGM labels UUID and
	// GPU_I_ID. The instance can be 0, so the parent tells a slice apart.
	if w.gpuParent != "" {
		attrs = append(attrs,
			attribute.String("hw.parent", w.gpuParent),
			attribute.Int64("nvidia.mig.gpu_instance.id", int64(w.gpuInstance)),
		)
	}
	return attribute.NewSet(attrs...)
}

// decodeWork decodes a GPUEvent record of the gpu_events ring buffer.
func decodeWork(raw []byte) (work, error) {
	if len(raw) < recordHeaderSize {
		return work{}, fmt.Errorf("record of %d bytes too small", len(raw))
	}
	w := work{
		pid: libpf.PID(binary.LittleEndian.Uint32(raw)),
		// The profiler tells calls apart by the low 32 bits.
		correlationID: uint32(binary.LittleEndian.Uint64(raw[8:])),
		weight:        max(binary.LittleEndian.Uint32(raw[16:]), 1),
		kind:          binary.LittleEndian.Uint16(raw[20:]),
	}
	size := int(binary.LittleEndian.Uint16(raw[22:]))
	if size > payloadMax || recordHeaderSize+size > len(raw) {
		return work{}, fmt.Errorf("payload of %d bytes too large", size)
	}

	b := raw[recordHeaderSize : recordHeaderSize+size]
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return work{}, protowire.ParseError(n)
		}
		b = b[n:]
		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			return work{}, protowire.ParseError(n)
		}
		value := b[:n]
		b = b[n:]
		// Unknown fields are skipped, so producers can add new ones.
		switch {
		case num == fieldName && typ == protowire.BytesType:
			name, _ := protowire.ConsumeBytes(value)
			w.name = string(name)
		case num == fieldDurationNs && typ == protowire.VarintType:
			w.durationNs, _ = protowire.ConsumeVarint(value)
		case num == fieldBytes && typ == protowire.VarintType:
			w.bytes, _ = protowire.ConsumeVarint(value)
		case num == fieldRuntime && typ == protowire.VarintType:
			w.runtime, _ = protowire.ConsumeVarint(value)
		case num == fieldGPU && typ == protowire.BytesType:
			gpu, _ := protowire.ConsumeBytes(value)
			w.gpu = string(gpu)
		case num == fieldGPUName && typ == protowire.BytesType:
			name, _ := protowire.ConsumeBytes(value)
			w.gpuName = string(name)
		case num == fieldGPUParent && typ == protowire.BytesType:
			parent, _ := protowire.ConsumeBytes(value)
			w.gpuParent = string(parent)
		case num == fieldGPUInstance && typ == protowire.VarintType:
			w.gpuInstance, _ = protowire.ConsumeVarint(value)
		}
	}
	return w, nil
}

// frameName names the leaf frame of the work, or returns "" for kinds that
// are not work, such as DEVICE, or that this profiler does not know.
func (w *work) frameName() string {
	switch {
	case w.kind == kindKernel && w.name != "":
		// Without parameter and template lists, so one kernel keeps one name. A
		// name cut short that no longer demangles stays as it came.
		return demangle.Filter(w.name, demangle.NoParams, demangle.NoTemplateParams,
			demangle.NoEnclosingParams, demangle.NoClones)
	case w.kind == kindKernel:
		return "[unknown kernel]"
	case int(w.kind) < len(memoryFrameNames):
		return memoryFrameNames[w.kind]
	}
	return ""
}

// launch is the stack of a sampled call, kept to pair it with its work.
type launch struct {
	pid           libpf.PID
	tid           libpf.PID
	correlationID uint32
	comm          libpf.Comm
	labels        map[libpf.String]libpf.String
	frameData     []uint64
	numFrames     uint16
	ktime         int64
	cpu           uint32
	traceID       libpf.TraceID
	spanID        libpf.SpanID
}

// newLaunch copies what is needed of a LAUNCH trace, whose context values
// are the sample weight and the correlation id.
func newLaunch(t *libpf.EbpfTrace) *launch {
	return &launch{
		pid:           t.PID,
		tid:           t.TID,
		correlationID: uint32(t.ContextValues[1]),
		comm:          t.Comm,
		labels:        t.CustomLabels,
		// FrameData aliases the pooled trace.
		frameData: append([]uint64(nil), t.FrameData...),
		numFrames: t.NumFrames,
		ktime:     t.KTime,
		cpu:       t.CpuID,
		traceID:   t.TraceID,
		spanID:    t.SpanID,
	}
}

// trace builds the trace of the work w on the launch stack, under origin,
// with the attributes of the GPU that did it. Its context values are the
// work's GPU time, then its bytes for memory work, multiplied by the sample
// weight.
func (l *launch) trace(w *work, origin uint16) *libpf.EbpfTrace {
	values := []uint64{weighted(w.durationNs, w.weight)}
	if w.kind != kindKernel {
		values = append(values, weighted(w.bytes, w.weight))
	}
	return &libpf.EbpfTrace{
		CustomLabels:  l.labels,
		Comm:          l.comm,
		ContextValues: values,
		FrameData:     l.frameData,
		KTime:         l.ktime,
		CpuID:         l.cpu,
		TID:           l.tid,
		PID:           l.pid,
		NumFrames:     l.numFrames,
		Origin:        origin,
		TraceID:       l.traceID,
		SpanID:        l.spanID,
		LeafFrames: libpf.Frames{unique.Make(libpf.Frame{
			Type:         libpf.CUDAFrame,
			FunctionName: libpf.Intern(w.frameName()),
		})},
		SampleAttrs: w.gpuAttrs(),
	}
}

// weighted multiplies v by weight, clamped to what an int64 sample value holds.
func weighted(v uint64, weight uint32) uint64 {
	hi, lo := bits.Mul64(v, uint64(weight))
	if hi != 0 || lo > math.MaxInt64 {
		return math.MaxInt64
	}
	return lo
}
