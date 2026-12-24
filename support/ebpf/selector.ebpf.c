// Grafana fork: maps and settings of the process selection shared by probes,
// see selector.h and pyroscope/selector.

#include "bpfdefs.h"

// selector_cgroups holds the cgroup v2 IDs whose tasks are selected.
struct selector_cgroups_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, u64);
  __type(value, u8);
  __uint(max_entries, 4096);
} selector_cgroups SEC(".maps");

// selector_pids is a bitmap of selected PIDs: bit pid%64 of chunk pid/64.
struct selector_pids_t {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, u32);
  __type(value, u64);
  __uint(max_entries, 65536);
} selector_pids SEC(".maps");

// selector_enabled is set during load time by each probe. When false, every
// task is selected.
BPF_RODATA_VAR(bool, selector_enabled, false)
