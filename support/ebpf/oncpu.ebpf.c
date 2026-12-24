// Grafana fork: CPU sampling probe, the profiler's frequency based sampling
// (native_tracer_entry) limited to the tasks selected by selector.h.

#include "bpfdefs.h"
#include "selector.h"
#include "tracemgmt.h"
#include "types.h"

// origin_id_oncpu is set during load time.
BPF_RODATA_VAR(u16, origin_id_oncpu, 0)

SEC("perf_event/oncpu")
int perf_event__oncpu(struct bpf_perf_event_data *ctx)
{
  u32 pid          = 0;
  u32 tid          = 0;
  u64 group_leader = 0;
  if (!get_pid_tgid_leader(&pid, &tid, &group_leader)) {
    return 0;
  }

  // Idle is never reported: it belongs to no selected process.
  if (pid == 0 || !selector_allows(pid)) {
    return 0;
  }

  u64 ts = bpf_ktime_get_boot_ns();

  return collect_trace((struct pt_regs *)&ctx->regs, origin_id_oncpu, pid, tid, group_leader, ts);
}
