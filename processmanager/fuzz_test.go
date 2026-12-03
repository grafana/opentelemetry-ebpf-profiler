// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager

import (
	"encoding/binary"
	"testing"

	lru "github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// variableReadingInstance symbolizes every non-native frame by reading all
// variables its header claims to carry, like the real interpreter
// implementations do.
type variableReadingInstance struct {
	interpreter.InstanceStubs
}

func (*variableReadingInstance) Detach(interpreter.EbpfHandler, libpf.PID) error {
	return nil
}

func (*variableReadingInstance) Symbolize(ef libpf.EbpfFrame, frames *libpf.Frames,
	_ libpf.FrameMapping) error {
	var sum uint64
	for i := range 16 {
		sum += ef.Variable(i)
	}
	frames.Append(&libpf.Frame{
		Type:            ef.Type(),
		AddressOrLineno: libpf.AddressOrLineno(ef.Data() + sum),
	})
	return nil
}

type discardReporter struct{}

func (discardReporter) ReportTraceEvent(*libpf.Trace, *samples.TraceEventMeta) error {
	return nil
}

func frameWords(words ...[]uint64) []byte {
	var out []byte
	for _, w := range words {
		for _, v := range w {
			out = binary.LittleEndian.AppendUint64(out, v)
		}
	}
	return out
}

// FuzzHandleTrace feeds arbitrary frame data, as it arrives from the kernel,
// through the process manager trace conversion. It must never panic or hang.
func FuzzHandleTrace(f *testing.F) {
	const pid = libpf.PID(1000)
	fileID, err := host.FileIDFromBytes([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE})
	if err != nil {
		f.Fatal(err)
	}

	native := libpf.NewEbpfFrame(libpf.NativeFrame, 0, 2, 0x222a0)
	native[1] = uint64(fileID)
	python := libpf.NewEbpfFrame(libpf.PythonFrame, 0, 3, 0x10)
	python[1], python[2] = 0x7f0000001000, 0x0000002a00000007
	errFrame := libpf.NewEbpfFrame(libpf.NativeFrame, libpf.FrameFlags(support.FrameFlagError), 1, 4)
	kernel := []uint64{0xffffffff81000010, 0xffffffff81000020}

	f.Add(frameWords(kernel, native, python, errFrame), uint16(2), uint16(4), false)
	f.Add(frameWords(native, python), uint16(0), uint16(2), true)
	// Header claiming zero length.
	f.Add(frameWords([]uint64{libpf.NewEbpfFrameHeader(libpf.PythonFrame, 0, 0, 1)}),
		uint16(0), uint16(1), false)
	// Header claiming more words than present.
	f.Add(frameWords([]uint64{libpf.NewEbpfFrameHeader(libpf.RubyFrame, 0, 15, 1)}),
		uint16(0), uint16(1), false)
	// Native frame without its file ID word.
	f.Add(frameWords([]uint64{libpf.NewEbpfFrameHeader(libpf.NativeFrame, 0, 1, 1)}),
		uint16(0), uint16(1), false)
	// More kernel frames claimed than present.
	f.Add(frameWords(kernel), uint16(100), uint16(0xffff), false)

	f.Fuzz(func(t *testing.T, data []byte, numKernelFrames, numFrames uint16, filterErrors bool) {
		var bpfTrace libpf.EbpfTrace
		nwords := min(len(data)/8, len(bpfTrace.FrameDataBuf))
		for i := range nwords {
			bpfTrace.FrameDataBuf[i] = binary.LittleEndian.Uint64(data[i*8:])
		}
		bpfTrace.FrameData = bpfTrace.FrameDataBuf[:nwords]
		bpfTrace.PID = pid
		bpfTrace.TID = pid
		bpfTrace.NumKernelFrames = numKernelFrames
		bpfTrace.NumFrames = numFrames

		frameCache, err := lru.New[frameCacheKey, libpf.Frames](64, hashFrameCacheKey)
		if err != nil {
			t.Fatal(err)
		}
		pm := &ProcessManager{
			pidToProcessInfo: map[libpf.PID]*processInfo{
				pid: {mappings: []Mapping{{FrameMapping: libpf.NewFrameMapping(
					libpf.FrameMappingData{
						File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
							FileID:   libpf.NewFileID(uint64(fileID), 0),
							FileName: libpf.Intern("libc.so.6"),
						}),
						Start: 0,
						End:   0xFFFFFFF,
					})}}},
			},
			interpreters: map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance{
				pid: {{}: &variableReadingInstance{}},
			},
			frameCache:        frameCache,
			kernelSymbols:     fakeKernelSymbols{},
			traceReporter:     discardReporter{},
			filterErrorFrames: filterErrors,
		}

		// Run twice so the second pass goes through the frame cache.
		for range 2 {
			trace := pm.HandleTrace(&bpfTrace, nil)
			if trace == nil {
				t.Fatal("HandleTrace returned nil")
			}
		}
	})
}
