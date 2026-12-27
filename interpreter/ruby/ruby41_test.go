// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ruby // import "go.opentelemetry.io/ebpf-profiler/interpreter/ruby"

import (
	"encoding/binary"
	"io"
	"testing"

	"github.com/elastic/go-freelru"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

// sparseMemory is a ReaderAt over a few memory blocks, zero elsewhere.
type sparseMemory map[uint64][]byte

func (m sparseMemory) ReadAt(p []byte, off int64) (int, error) {
	clear(p)
	for base, data := range m {
		start, end := uint64(off), uint64(off)+uint64(len(p))
		if end <= base || start >= base+uint64(len(data)) {
			continue
		}
		lo, hi := max(start, base), min(end, base+uint64(len(data)))
		copy(p[lo-start:hi-start], data[lo-base:hi-base])
	}
	return len(p), nil
}

var _ io.ReaderAt = sparseMemory{}

// newRuby41Instance returns an instance with the Ruby 4.1.0 amd64 offsets of a
// build with YJIT or ZJIT, as printed by gdb for rb_iseq_constant_body.
func newRuby41Instance(mem sparseMemory) *rubyInstance {
	rd := &rubyData{version: rubyVersion(4, 1, 0)}
	vms := &rd.vmStructs
	vms.size_of_value = 8
	vms.iseq_struct.body = 8
	vms.iseq_constant_body.encoded = 8
	vms.iseq_constant_body.location = 40
	vms.iseq_constant_body.insn_info_body = 80
	vms.iseq_constant_body.variable = 120
	vms.iseq_constant_body.packed_flags = 128
	vms.iseq_constant_body.size_of_iseq_constant_body = 144
	vms.iseq_constant_body.local_iseq = 152
	vms.iseq_insn_info_entry.size_of_iseq_insn_info_entry = 8
	vms.succ_index_table_struct.small_block_ranks = 8
	vms.succ_index_table_struct.block_bits = 16
	vms.succ_index_table_struct.succ_part = 48
	vms.succ_index_table_struct.size_of_succ_dict_block = 80
	vms.size_of_immediate_table = 54
	return &rubyInstance{r: rd, rm: remotememory.RemoteMemory{ReaderAt: mem}}
}

const (
	testBodyAddr    = 0x1000
	testEncodedAddr = 0x2000
	testInfoAddr    = 0x3000
	testFirstLineno = 100
	testIseqSize    = 10
)

func testIseqBody(packed bool) []byte {
	body := make([]byte, 144)
	binary.LittleEndian.PutUint64(body[8:], testEncodedAddr)
	binary.LittleEndian.PutUint32(body[40+16:], testFirstLineno)
	binary.LittleEndian.PutUint64(body[80:], testInfoAddr)
	flags := uint64(1) | uint64(testIseqSize)<<rubyIseqSizePackedShift // ISEQ_TYPE_METHOD
	if packed {
		flags |= 1 << rubyIseqInsnsInfoPackedBit
	}
	binary.LittleEndian.PutUint64(body[128:], flags)
	return body
}

func TestGetRubyLineNoV41Packed(t *testing.T) {
	// Slot k keeps the line of the instruction before k, slot 0 the line of
	// the last instruction.
	deltas := []int16{9, 0, 0, 2, 2, 3, -1, -1, 5, 5}
	encoded := make([]byte, 8*testIseqSize)
	for i, d := range deltas {
		binary.LittleEndian.PutUint64(encoded[8*i:], uint64(uint16(d))<<rubyInsnLinenoShift|0x42)
	}
	r := newRuby41Instance(sparseMemory{
		testBodyAddr:    testIseqBody(true),
		testEncodedAddr: encoded,
	})

	for _, tc := range []struct {
		slot uint64
		want uint32
	}{
		{0, testFirstLineno},
		{3, testFirstLineno + 2},
		{6, testFirstLineno - 1},
		{testIseqSize, testFirstLineno + 9},
	} {
		line, err := r.getRubyLineNoV41(testBodyAddr, testEncodedAddr+8*tc.slot)
		require.NoError(t, err)
		assert.Equal(t, tc.want, line, "slot %d", tc.slot)
	}

	_, err := r.getRubyLineNoV41(testBodyAddr, testEncodedAddr+8*(testIseqSize+1))
	require.Error(t, err)
	_, err = r.getRubyLineNoV41(testBodyAddr, testEncodedAddr-8)
	require.Error(t, err)
}

func TestGetRubyLineNoV41Table(t *testing.T) {
	// Three entries at positions 0, 2 and 5, three bytes of node ids, then
	// the succinct index table 8 byte aligned.
	info := make([]byte, 40+48)
	binary.LittleEndian.PutUint32(info[0:], 3)
	binary.LittleEndian.PutUint32(info[4:], 3)
	for i, line := range []uint32{100, 101, 105} {
		binary.LittleEndian.PutUint32(info[8+8*i:], line)
	}
	// imm_part[0]: 7 bits of rank (entries with position <= pos) per pos.
	var imm uint64
	for pos, rank := range []uint64{1, 1, 2, 2, 2, 3, 3, 3, 3} {
		imm |= rank << (7 * pos)
	}
	binary.LittleEndian.PutUint64(info[40:], imm)
	binary.LittleEndian.PutUint64(info[48:], 3) // imm_part[1], pos 9

	r := newRuby41Instance(sparseMemory{
		testBodyAddr: testIseqBody(false),
		testInfoAddr: info,
	})
	for _, tc := range []struct {
		n    uint64
		want uint32
	}{
		{0, 100},
		{1, 100},
		{2, 100},
		{3, 101},
		{4, 101},
		{6, 105},
		{testIseqSize, 105},
	} {
		line, err := r.getRubyLineNoV41(testBodyAddr, testEncodedAddr+8*tc.n)
		require.NoError(t, err)
		assert.Equal(t, tc.want, line, "pc slot %d", tc.n)
	}
}

func TestReadIseqBodyV41LocalIseq(t *testing.T) {
	// A block iseq whose parent link points at a method iseq: the base label
	// and method name come from the method.
	rstring := func(s string) []byte {
		b := make([]byte, 40)
		binary.LittleEndian.PutUint64(b, rubyTString)
		copy(b[24:], s)
		return b
	}
	const (
		blockBody  = 0x1000
		methodIseq = 0x4000
		methodBody = 0x5000
		pathStr    = 0x6000
		blockLabel = 0x6100
		methodName = 0x6200
	)
	block := make([]byte, 160)
	binary.LittleEndian.PutUint64(block[40:], pathStr)
	binary.LittleEndian.PutUint64(block[48:], blockLabel)
	binary.LittleEndian.PutUint64(block[128:], 3|1<<rubyIseqHasParentBit) // ISEQ_TYPE_BLOCK
	binary.LittleEndian.PutUint64(block[152:], methodIseq)
	iseq := make([]byte, 16)
	binary.LittleEndian.PutUint64(iseq[8:], methodBody)
	method := make([]byte, 144)
	binary.LittleEndian.PutUint64(method[48:], methodName)
	binary.LittleEndian.PutUint64(method[128:], 1) // ISEQ_TYPE_METHOD

	r := newRuby41Instance(sparseMemory{
		blockBody:  block,
		methodIseq: iseq,
		methodBody: method,
		pathStr:    rstring("/app/x.rb"),
		blockLabel: rstring("block in compute"),
		methodName: rstring("compute"),
	})
	var err error
	r.addrToString, err = freelru.New[libpf.Address, libpf.String](16, libpf.Address.Hash32)
	require.NoError(t, err)
	r.r.vmStructs.iseq_location_struct.label = 8
	r.r.vmStructs.iseq_location_struct.size_of_iseq_location_struct = 16
	r.r.vmStructs.rstring_struct.as_ary = 24

	got, err := r.readIseqBodyV41(blockBody, 0)
	require.NoError(t, err)
	assert.Equal(t, "/app/x.rb", got.sourceFileName.String())
	assert.Equal(t, "block in compute", got.label.String())
	assert.Equal(t, "compute", got.baseLabel.String())
	assert.Equal(t, "compute", got.methodName.String())
	assert.Equal(t, libpf.Intern("block in Foo#compute"),
		profileFrameFullLabel(libpf.Intern("Foo"), got.label, got.baseLabel,
			got.methodName, false, false))
}
