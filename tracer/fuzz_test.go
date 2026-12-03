// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"encoding/binary"
	"errors"
	"testing"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
)

// rawTraceRecord encodes hdr followed by frame words the way the eBPF code
// writes a trace into the perf event buffer.
func rawTraceRecord(hdr *support.Trace, frames ...uint64) []byte {
	raw := make([]byte, support.Sizeof_TraceHeader, int(support.Sizeof_TraceHeader)+8*len(frames))
	copy(raw, unsafe.Slice((*byte)(unsafe.Pointer(hdr)), support.Sizeof_TraceHeader))
	for _, w := range frames {
		raw = binary.LittleEndian.AppendUint64(raw, w)
	}
	return raw
}

func validTraceHeader(origin uint16, frameDataLen, numKernelFrames uint16) *support.Trace {
	hdr := &support.Trace{
		Pid:               1000,
		Tid:               1001,
		Ktime:             123456789,
		Frame_data_len:    frameDataLen,
		Num_frames:        frameDataLen,
		Num_kernel_frames: numKernelFrames,
		Origin:            origin,
		Value:             1,
		Cpu_id:            3,
	}
	copy(hdr.Comm[:], "fuzz")
	hdr.Custom_labels.Len = 1
	copy(hdr.Custom_labels.Labels[0].Key[:], "key")
	copy(hdr.Custom_labels.Labels[0].Val[:], "value")
	return hdr
}

func newFuzzTracer(tb testing.TB) (*Tracer, uint16) {
	tr := &Tracer{
		tracePool: newTracePool(),
		origins:   &originRegistry{},
	}
	origin, err := tr.origins.Register(&samples.TypeMetadata{})
	if err != nil {
		tb.Fatal(err)
	}
	return tr, origin
}

// FuzzLoadBpfTrace feeds arbitrary perf event records to the trace record
// parser. It must never panic, and any record it accepts must be internally
// consistent so the process manager can walk it safely.
func FuzzLoadBpfTrace(f *testing.F) {
	_, origin := newFuzzTracer(f)

	native := libpf.NewEbpfFrame(libpf.NativeFrame, 0, 2, 0x222a0)
	native[1] = 0xdeadbeefcafebabe
	kernel := uint64(0xffffffff81000010)

	f.Add(rawTraceRecord(validTraceHeader(origin, 3, 1), kernel, native[0], native[1]), uint8(0))
	f.Add(rawTraceRecord(validTraceHeader(origin, 0, 0)), uint8(4))
	f.Add(rawTraceRecord(validTraceHeader(origin, 0, 0))[:support.Sizeof_TraceHeader-1], uint8(0))
	f.Add(rawTraceRecord(validTraceHeader(origin+1, 0, 0)), uint8(0))
	f.Add(rawTraceRecord(validTraceHeader(origin, 0xffff, 0)), uint8(0))
	f.Add(rawTraceRecord(validTraceHeader(origin, 1, 2), kernel), uint8(0))
	hdr := validTraceHeader(origin, 0, 0)
	hdr.Custom_labels.Len = uint32(len(hdr.Custom_labels.Labels) + 1)
	f.Add(rawTraceRecord(hdr), uint8(0))
	hdr = validTraceHeader(origin, 0, 0)
	hdr.Custom_labels.Len = 0xffffffff
	f.Add(rawTraceRecord(hdr), uint8(0))
	// Frame data length past the trace buffer, with the bytes to back it.
	hdr = validTraceHeader(origin, 3073, 0)
	f.Add(rawTraceRecord(hdr, make([]uint64, 3073)...), uint8(0))

	f.Fuzz(func(t *testing.T, raw []byte, misalign uint8) {
		tr, origin := newFuzzTracer(t)

		// Perf records are not necessarily 8 byte aligned in the ring buffer.
		buf := make([]byte, int(misalign%8)+len(raw))
		copy(buf[misalign%8:], raw)
		raw = buf[misalign%8:]

		trace, err := tr.loadBpfTrace(raw)
		if err != nil {
			if !errors.Is(err, errRecordTooSmall) && !errors.Is(err, errRecordUnexpectedSize) &&
				!errors.Is(err, errRecordCorrupt) && !errors.Is(err, errOriginUnexpected) {
				t.Fatalf("unexpected error type: %v", err)
			}
			if trace != nil {
				t.Fatalf("non-nil trace returned with error %v", err)
			}
			return
		}
		if trace.Origin != origin {
			t.Fatalf("accepted unregistered origin %d", trace.Origin)
		}
		if len(trace.FrameData) > len(trace.FrameDataBuf) {
			t.Fatalf("frame data length %d exceeds buffer", len(trace.FrameData))
		}
		if int(trace.NumKernelFrames) > len(trace.FrameData) {
			t.Fatalf("kernel frames %d exceed frame data %d",
				trace.NumKernelFrames, len(trace.FrameData))
		}
		if len(trace.CustomLabels) > len(support.CustomLabelsArray{}.Labels) {
			t.Fatalf("too many custom labels: %d", len(trace.CustomLabels))
		}
		tr.tracePool.Put(trace)
	})
}

// FuzzTriggerReportEvent feeds arbitrary report_events records to the event
// dispatcher. It must never panic or read past the record.
func FuzzTriggerReportEvent(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1})
	f.Add(binary.LittleEndian.AppendUint32(nil, uint32(support.EventTypeGenericPID)))
	f.Add(binary.LittleEndian.AppendUint32(nil, 0xffffffff))

	f.Fuzz(func(_ *testing.T, data []byte) {
		tr := &Tracer{triggerPIDProcessing: make(chan bool, 1)}
		// Copy into an exactly sized allocation so reads past the end are
		// caught by checkptr in race mode.
		tr.triggerReportEvent(append([]byte(nil), data...))
	})
}
