// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu // import "go.opentelemetry.io/ebpf-profiler/probes/gpu"

import (
	"debug/elf"
	"encoding/binary"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/protobuf/encoding/protowire"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/usdt"
)

// record builds a gpu_events record as gpu.ebpf.c writes it.
func record(pid, corr, weight uint32, kind uint16, payload []byte) []byte {
	raw := make([]byte, recordHeaderSize+payloadMax)
	binary.LittleEndian.PutUint32(raw, pid)
	binary.LittleEndian.PutUint64(raw[8:], 1<<32|uint64(corr))
	binary.LittleEndian.PutUint32(raw[16:], weight)
	binary.LittleEndian.PutUint16(raw[20:], kind)
	binary.LittleEndian.PutUint16(raw[22:], uint16(len(payload)))
	copy(raw[recordHeaderSize:], payload)
	return raw
}

func TestDecodeWork(t *testing.T) {
	var payload []byte
	payload = protowire.AppendTag(payload, 99, protowire.BytesType) // unknown field
	payload = protowire.AppendString(payload, "skipped")
	payload = protowire.AppendTag(payload, fieldDurationNs, protowire.VarintType)
	payload = protowire.AppendVarint(payload, 1500)
	payload = protowire.AppendTag(payload, fieldName, protowire.BytesType)
	payload = protowire.AppendString(payload, "_Z7vec_addPKfS0_Pfi")

	w, err := decodeWork(record(7, 42, 0, kindKernel, payload))
	require.NoError(t, err)
	assert.Equal(t, work{
		pid: 7, correlationID: 42, weight: 1, kind: kindKernel,
		name: "_Z7vec_addPKfS0_Pfi", durationNs: 1500,
	}, w)
	assert.Equal(t, "vec_add", w.frameName())

	raw := record(7, 42, 1, kindKernel, nil)
	binary.LittleEndian.PutUint16(raw[22:], payloadMax+1)
	_, err = decodeWork(raw)
	require.Error(t, err)

	_, err = decodeWork(record(7, 42, 1, kindKernel, []byte{0xff}))
	require.Error(t, err)
}

func TestKernelNames(t *testing.T) {
	for name, want := range map[string]string{
		"_ZN5cudnn17winograd_nonfused22winogradForwardData4x4IffEEvNS0_18WinogradDataParamsIT_T0_EE":           "cudnn::winograd_nonfused::winogradForwardData4x4",
		"_ZN2at6native29vectorized_elementwise_kernelILi4ENS0_11FillFunctorIfEESt5arrayIPcLm1EELb0EEEviT0_T1_": "at::native::vectorized_elementwise_kernel",
		"volta_sgemm_128x64_nn": "volta_sgemm_128x64_nn",
		// Cut short by the producer's 4 KiB payload limit.
		"_ZN2at6native29vectorized_elementwise_kernelILi4ENS0_11Fill": "_ZN2at6native29vectorized_elementwise_kernelILi4ENS0_11Fill",
	} {
		w := work{kind: kindKernel, name: name}
		assert.Equal(t, want, w.frameName())
	}
}

func TestFrameName(t *testing.T) {
	for kind, want := range map[uint16]string{
		kindKernel: "[unknown kernel]",
		kindFill:   "memset",
		4:          "memcpy:HtoD",
		7:          "memcpy:HtoH",
		8:          "", // DEVICE
		100:        "",
	} {
		w := work{kind: kind}
		assert.Equal(t, want, w.frameName(), "kind %d", kind)
	}
}

func TestLaunchTrace(t *testing.T) {
	l := &launch{pid: 7, frameData: []uint64{1, 2}}
	kernel := l.trace(&work{kind: kindKernel, durationNs: 10, weight: 3, name: "k"}, 5)
	assert.Equal(t, []uint64{30}, kernel.ContextValues)
	assert.Equal(t, uint16(5), kernel.Origin)
	require.Len(t, kernel.LeafFrames, 1)
	assert.Equal(t, libpf.CUDAFrame, kernel.LeafFrames[0].Value().Type)
	assert.Equal(t, "k", kernel.LeafFrames[0].Value().FunctionName.String())

	copyWork := l.trace(&work{kind: 4, durationNs: 10, bytes: 100, weight: 2}, 6)
	assert.Equal(t, []uint64{20, 200}, copyWork.ContextValues)

	assert.Equal(t, uint64(math.MaxInt64), weighted(math.MaxUint64, 2))
}

func TestMatcher(t *testing.T) {
	m := newMatcher()
	now := time.Now()
	l := &launch{pid: 1, correlationID: 42}
	kernel := work{pid: 1, correlationID: 42, kind: kindKernel}

	// Work first, then its launch.
	assert.Empty(t, m.addWork(kernel, now))
	assert.Equal(t, []pair{{l, kernel}}, m.addLaunch(l, now))

	// The launch stays for more work, e.g. the other kernels of a CUDA graph.
	assert.Equal(t, []pair{{l, kernel}}, m.addWork(kernel, now))

	// Another process with the same correlation id waits for its own launch.
	assert.Empty(t, m.addWork(work{pid: 2, correlationID: 42}, now))

	m.expire(now.Add(launchTTL + time.Second))
	assert.Empty(t, m.launches)
	assert.Empty(t, m.works)

	m.addLaunch(l, now)
	m.addWork(work{pid: 1, correlationID: 43}, now)
	m.forget(1)
	assert.Empty(t, m.launches)
	assert.Empty(t, m.works)
}

func TestGPUAttributes(t *testing.T) {
	var payload []byte
	payload = protowire.AppendTag(payload, fieldGPU, protowire.BytesType)
	payload = protowire.AppendString(payload, "GPU-ef7d1b2a-0a4b-1122-3344-556677889900")
	payload = protowire.AppendTag(payload, fieldRuntime, protowire.VarintType)
	payload = protowire.AppendVarint(payload, 1)
	payload = protowire.AppendTag(payload, fieldGPUName, protowire.BytesType)
	payload = protowire.AppendString(payload, "Tesla T4")
	w, err := decodeWork(record(7, 42, 0, kindKernel, payload))
	require.NoError(t, err)

	attrs := (&launch{pid: 7}).trace(&w, 5).SampleAttrs
	for k, want := range map[attribute.Key]string{
		"hw.id":     "GPU-ef7d1b2a-0a4b-1122-3344-556677889900",
		"hw.name":   "Tesla T4",
		"hw.vendor": "nvidia",
		"hw.type":   "gpu",
	} {
		got, _ := attrs.Value(k)
		assert.Equal(t, want, got.AsString(), k)
	}

	// A whole GPU has no parent.
	_, ok := attrs.Value("hw.parent")
	assert.False(t, ok)

	// Work that does not name its GPU has no GPU attributes.
	assert.Zero(t, (&launch{}).trace(&work{kind: kindKernel}, 5).SampleAttrs.Len())
}

// A GPU split into two 3g.40gb halves, as DCGM labels them
// (UUID, GPU_I_ID), and a full-size slice, which can be GPU instance 0.
func TestMIGAttributes(t *testing.T) {
	for _, instance := range []uint64{0, 1, 2} {
		var payload []byte
		payload = protowire.AppendTag(payload, fieldGPU, protowire.BytesType)
		payload = protowire.AppendString(payload, "MIG-ef7d1b2a-0a4b-1122-3344-556677889900")
		payload = protowire.AppendTag(payload, fieldGPUParent, protowire.BytesType)
		payload = protowire.AppendString(payload, "GPU-5a0c4e7b-93d2-4f6a-8b1e-2c7d9f3a6e10")
		payload = protowire.AppendTag(payload, fieldGPUInstance, protowire.VarintType)
		payload = protowire.AppendVarint(payload, instance)
		w, err := decodeWork(record(7, 42, 0, kindKernel, payload))
		require.NoError(t, err)

		attrs := (&launch{pid: 7}).trace(&w, 5).SampleAttrs
		id, _ := attrs.Value("hw.id")
		assert.Equal(t, "MIG-ef7d1b2a-0a4b-1122-3344-556677889900", id.AsString())
		parent, _ := attrs.Value("hw.parent")
		assert.Equal(t, "GPU-5a0c4e7b-93d2-4f6a-8b1e-2c7d9f3a6e10", parent.AsString())
		gi, ok := attrs.Value("nvidia.mig.gpu_instance.id")
		assert.True(t, ok)
		assert.Equal(t, int64(instance), gi.AsInt64())
	}
}

func TestCheckEventProbe(t *testing.T) {
	point := usdt.AttachmentPoint{Arguments: "8@%rax", Machine: elf.EM_X86_64}
	require.NoError(t, checkEventProbe([]usdt.AttachmentPoint{point}))
	require.Error(t, checkEventProbe([]usdt.AttachmentPoint{point, point}))

	arm := usdt.AttachmentPoint{Arguments: "8@x0", Machine: elf.EM_AARCH64}
	require.NoError(t, checkEventProbe([]usdt.AttachmentPoint{arm}))

	for _, args := range []string{"8@%rdi", "4@%rax", "8@%rax 8@%rdi", "8@8(%rax)"} {
		bad := usdt.AttachmentPoint{Arguments: args, Machine: elf.EM_X86_64}
		require.Error(t, checkEventProbe([]usdt.AttachmentPoint{bad}), args)
	}
}
