// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0
//
// Handler of the otel_gpu_v1:event USDT probe, fired by GPU producer libraries
// loaded into applications (see design-docs/00004-gpu-profiling). The only
// argument is a pointer to a struct otel_gpu_event, always in rax (x86-64) or
// x0 (arm64), which the gpu probe checks before attaching.
//
// LAUNCH events unwind the stack of the calling thread. Every other event is
// copied whole to userspace, which pairs it with the launch by correlation id.

#include "bpfdefs.h"
#include "tracemgmt.h"
#include "types.h"

#define OTEL_GPU_LAUNCH      1
#define OTEL_GPU_PAYLOAD_MAX 4096

// Header of struct otel_gpu_event of the otel_gpu_v1 contract.
typedef struct GPUEventHeader {
  u64 correlation_id;
  u32 sample_weight;
  u16 kind;
  u16 payload_size;
} GPUEventHeader;

// One event for userspace: the producer's struct otel_gpu_event, copied whole.
typedef struct GPUEvent {
  u32 pid;
  u32 pad;
  GPUEventHeader header;
  u8 payload[OTEL_GPU_PAYLOAD_MAX];
} GPUEvent;

BPF_RODATA_VAR(u16, origin_id_gpu_launch, 0)

struct gpu_events_t {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 24);
} gpu_events SEC(".maps");

// GPUEvent is too large for the eBPF stack.
struct gpu_event_scratch_t {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, u32);
  __type(value, GPUEvent);
  __uint(max_entries, 1);
} gpu_event_scratch SEC(".maps");

SEC("uprobe/gpu_event")
int uprobe_gpu_event(struct pt_regs *ctx)
{
  u32 pid          = 0;
  u32 tid          = 0;
  u64 group_leader = 0;
  if (!get_pid_tgid_leader(&pid, &tid, &group_leader)) {
    return 0;
  }

#if defined(__x86_64__)
  const void *event = (const void *)ctx->ax;
#elif defined(__aarch64__)
  const void *event = (const void *)ctx->regs[0];
#else
  #error "Unsupported architecture"
#endif

  GPUEventHeader header;
  if (bpf_probe_read_user(&header, sizeof(header), event)) {
    return 0;
  }
  u32 weight = header.sample_weight ? header.sample_weight : 1;

  if (header.kind == OTEL_GPU_LAUNCH) {
    PerCPURecord *record =
      prepare_trace(origin_id_gpu_launch, pid, tid, group_leader, bpf_ktime_get_boot_ns());
    if (!record) {
      return 0;
    }
    u64 *values = push_context_values(&record->trace, 2);
    if (!values) {
      return 0;
    }
    values[0] = weight;
    values[1] = header.correlation_id;
    // A uprobe runs in user context: no kernel frames, see heap_usdt.ebpf.c.
    return unwind_trace(ctx, record, false);
  }

  u32 key        = 0;
  GPUEvent *copy = bpf_map_lookup_elem(&gpu_event_scratch, &key);
  if (!copy) {
    return 0;
  }
  copy->pid = pid;
  // The contract's struct always holds the full payload array.
  if (bpf_probe_read_user(&copy->header, sizeof(copy->header) + sizeof(copy->payload), event)) {
    return 0;
  }
  bpf_ringbuf_output(&gpu_events, copy, sizeof(*copy), 0);
  return 0;
}
