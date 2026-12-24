// Grafana fork: process selection shared by probes. The maps are created by
// pyroscope/selector in user space and shared by every probe that calls
// selector_allows.

#ifndef OPTI_SELECTOR_H
#define OPTI_SELECTOR_H

#include "bpfdefs.h"

// Defined in selector.ebpf.c.
extern struct selector_cgroups_t selector_cgroups;
extern struct selector_pids_t selector_pids;
extern bool selector_enabled;

// selector_allows returns true if the current task is selected, by its cgroup
// or by pid as returned by get_pid_tgid_leader.
static EBPF_INLINE bool selector_allows(u32 pid)
{
  if (!selector_enabled) {
    return true;
  }
  u64 cgroup = bpf_get_current_cgroup_id();
  if (bpf_map_lookup_elem(&selector_cgroups, &cgroup)) {
    return true;
  }
  u32 chunk = pid / 64;
  u64 *bits = bpf_map_lookup_elem(&selector_pids, &chunk);
  return bits && (*bits & (1ULL << (pid % 64)));
}

#endif // OPTI_SELECTOR_H
