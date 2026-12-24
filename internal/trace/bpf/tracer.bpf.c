// TOOLCHAIN SMOKE TEST ONLY: proves clang + vmlinux.h + bpf2go work.
// Replace with your real tracer while working through guide §20.
//go:build ignore
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} exec_count SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int count_exec(void *ctx) {
	u32 k = 0;
	u64 *v = bpf_map_lookup_elem(&exec_count, &k);
	if (v) __sync_fetch_and_add(v, 1);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
