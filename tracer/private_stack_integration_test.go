//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer_test

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

// memberOffset returns the offset in bytes of a member of the kernel struct typ.
func memberOffset(t *testing.T, typ *btf.Struct, name string) (offset int16, ok bool) {
	t.Helper()
	for _, m := range typ.Members {
		if m.Name == name {
			require.Zero(t, m.BitfieldSize)
			return int16(m.Offset.Bytes()), true
		}
	}
	return 0, false
}

// privateStackPrograms returns for each loaded eBPF program whether the kernel runs it
// on a private stack. This is not part of the program info, so it is read from
// bpf_prog->aux->jits_use_priv_stack with a program iterator.
func privateStackPrograms(t *testing.T) map[cebpf.ProgramID]bool {
	t.Helper()
	spec, err := btf.LoadKernelSpec()
	require.NoError(t, err)
	var prog, aux *btf.Struct
	require.NoError(t, spec.TypeByName("bpf_prog", &prog))
	require.NoError(t, spec.TypeByName("bpf_prog_aux", &aux))
	auxOffset, ok := memberOffset(t, prog, "aux")
	require.True(t, ok)
	idOffset, ok := memberOffset(t, aux, "id")
	require.True(t, ok)
	privOffset, ok := memberOffset(t, aux, "jits_use_priv_stack")
	if !ok {
		t.Skip("kernel has no eBPF private stacks")
	}

	iterProg, err := cebpf.NewProgram(&cebpf.ProgramSpec{
		Type:       cebpf.Tracing,
		AttachType: cebpf.AttachTraceIter,
		AttachTo:   "bpf_prog",
		License:    "GPL",
		Instructions: asm.Instructions{
			// ctx is struct bpf_iter__bpf_prog { struct bpf_iter_meta *meta; struct bpf_prog *prog; }
			asm.Mov.Reg(asm.R6, asm.R1),
			asm.LoadMem(asm.R7, asm.R6, 8, asm.DWord),
			asm.JEq.Imm(asm.R7, 0, "exit"),
			asm.LoadMem(asm.R7, asm.R7, auxOffset, asm.DWord),
			asm.LoadMem(asm.R1, asm.R7, idOffset, asm.Word),
			asm.StoreMem(asm.RFP, -8, asm.R1, asm.Word),
			asm.LoadMem(asm.R1, asm.R7, privOffset, asm.Byte),
			asm.StoreMem(asm.RFP, -4, asm.R1, asm.Word),
			// bpf_seq_write(ctx->meta->seq, fp - 8, 8)
			asm.LoadMem(asm.R1, asm.R6, 0, asm.DWord),
			asm.LoadMem(asm.R1, asm.R1, 0, asm.DWord),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -8),
			asm.Mov.Imm(asm.R3, 8),
			asm.FnSeqWrite.Call(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
			asm.Return(),
		},
	})
	require.NoError(t, err)
	defer iterProg.Close()
	iter, err := link.AttachIter(link.IterOptions{Program: iterProg})
	require.NoError(t, err)
	defer iter.Close()
	r, err := iter.Open()
	require.NoError(t, err)
	defer r.Close()

	progs := make(map[cebpf.ProgramID]bool)
	for {
		var entry struct{ ID, Private uint32 }
		err := binary.Read(r, binary.NativeEndian, &entry)
		if errors.Is(err, io.EOF) {
			return progs
		}
		require.NoError(t, err)
		progs[cebpf.ProgramID(entry.ID)] = entry.Private != 0
	}
}

// TestProbeUnwindersPrivateStack verifies that no unwinder for probes runs on a private
// stack, which kernels 6.13 to 7.4 give to kprobe programs. There is only one per CPU
// and program, but uprobes are preemptible: if another probe then hits on the CPU, it
// overwrites the stack of the unwinder that got preempted.
func TestProbeUnwindersPrivateStack(t *testing.T) {
	restoreRlimit, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	defer restoreRlimit()

	// A kprobe program which uses enough stack to get a private one, if any does.
	control, err := cebpf.NewProgram(&cebpf.ProgramSpec{
		Type: cebpf.Kprobe,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.StoreMem(asm.RFP, -256, asm.R0, asm.DWord),
			asm.Return(),
		},
	})
	require.NoError(t, err)
	defer control.Close()
	info, err := control.Info()
	require.NoError(t, err)
	controlID, ok := info.ID()
	require.True(t, ok)

	tr, err := tracer.NewTracer(t.Context(), &tracer.Config{
		Intervals:              &mockIntervals{},
		InterpretersConfig:     interpreterconfig.AllInterpreters(),
		SamplesPerSecond:       20,
		ProbabilisticInterval:  100,
		ProbabilisticThreshold: 100,
	})
	require.NoError(t, err)
	defer tr.Close()

	private := privateStackPrograms(t)
	require.Contains(t, private, controlID)
	if !private[controlID] {
		t.Skip("kernel does not run kprobe programs on private stacks")
	}

	unwinders := 0
	var index, id uint32
	for entries := tr.GetEbpfMaps()["kprobe_progs"].Iterate(); entries.Next(&index, &id); {
		unwinders++
		require.Contains(t, private, cebpf.ProgramID(id))
		if private[cebpf.ProgramID(id)] {
			prog, err := cebpf.NewProgramFromID(cebpf.ProgramID(id))
			require.NoError(t, err)
			assert.Failf(t, "unwinder uses a private stack", "%s", prog)
			prog.Close()
		}
	}
	require.NotZero(t, unwinders)
}
