//go:build ignore
// Stillsuit's tracer (guide §9, §20.1): execve/execveat, openat, file_open (BPF LSM) and connect
// from sandbox cgroups only. The cgroup filter runs in the kernel, so events from anything else in the VM
// never reach user space. Events go out through one ring buffer; drops are counted.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#define AF_INET 2
#define AF_INET6 10
enum { EV_EXEC = 1, EV_OPEN = 2, EV_CONNECT = 3, EV_EXEC_RET = 4, EV_FILE_OPEN = 5 };
#define FMODE_WRITE 0x2
#define FMODE_BACKING (1u << 24) // measured on the lab kernel: set on overlayfs's backing-file opens

struct event {
	u64 ts_ns, cgroup;
	u32 type, pid, ppid, uid;
	s32 flags;   // openat/file_open flags; for EV_EXEC_RET the syscall's return value (0 = the exec succeeded)
	s32 dfd;     // openat/execveat dirfd: AT_FDCWD (-100) means a relative path is relative to the cwd
	u16 family, port;      // connect
	u8 addr[16];           // IPv4 in the first 4 bytes, or IPv6
	char comm[16];         // process name (the thread's, at the time of the syscall)
	char path[256];        // file path or program path
	char arg1[64], arg2[64]; // execve argv[1], argv[2] (best effort)
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u64);
	__type(value, u8);
} watched SEC(".maps"); // cgroup IDs of running sandboxes; written by Go

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); // 16 MiB, about 36k events
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} dropped SEC(".maps"); // events lost because the ring buffer was full

// Force bpf2go to emit a Go type for struct event (-type event).
const struct event *unused_event __attribute__((unused));

static __always_inline struct event *new_event(u32 type)
{
	u64 cg = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&watched, &cg))
		return NULL; // not a sandbox: ignore

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		u32 k = 0;
		u64 *d = bpf_map_lookup_elem(&dropped, &k);
		if (d)
			__sync_fetch_and_add(d, 1);
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	e->ts_ns = bpf_ktime_get_ns();
	e->cgroup = cg;
	e->type = type;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ppid = BPF_CORE_READ(t, real_parent, tgid); // CO-RE: works across kernel versions
	e->uid = (u32)bpf_get_current_uid_gid();
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	return e;
}

static __always_inline void read_argv(struct event *e, const char *const *argv)
{
	const char *a = NULL;
	if (bpf_probe_read_user(&a, sizeof(a), &argv[1]) == 0 && a)
		bpf_probe_read_user_str(e->arg1, sizeof(e->arg1), a);
	a = NULL;
	if (bpf_probe_read_user(&a, sizeof(a), &argv[2]) == 0 && a)
		bpf_probe_read_user_str(e->arg2, sizeof(e->arg2), a);
}

// execve(filename, argv, envp)
SEC("tracepoint/syscalls/sys_enter_execve")
int on_execve(struct trace_event_raw_sys_enter *ctx)
{
	struct event *e = new_event(EV_EXEC);
	if (!e)
		return 0;
	e->dfd = -100;
	bpf_probe_read_user_str(e->path, sizeof(e->path), (const char *)ctx->args[0]);
	read_argv(e, (const char *const *)ctx->args[1]);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// execveat(dirfd, pathname, argv, envp, flags): a second way to run a program
SEC("tracepoint/syscalls/sys_enter_execveat")
int on_execveat(struct trace_event_raw_sys_enter *ctx)
{
	struct event *e = new_event(EV_EXEC);
	if (!e)
		return 0;
	e->dfd = (s32)ctx->args[0];
	e->flags = (s32)ctx->args[4];
	bpf_probe_read_user_str(e->path, sizeof(e->path), (const char *)ctx->args[1]);
	read_argv(e, (const char *const *)ctx->args[2]);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Exit of execve/execveat: the return value says whether the exec above it succeeded. Failed
// ones are mostly PATH search (sh tries /usr/local/sbin/node, /usr/local/bin/node, ...). On success
// this fires in the new program, so comm is already the new name.
static __always_inline int exec_ret(struct trace_event_raw_sys_exit *ctx)
{
	struct event *e = new_event(EV_EXEC_RET);
	if (!e)
		return 0;
	e->flags = (s32)ctx->ret;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_execve")
int on_execve_exit(struct trace_event_raw_sys_exit *ctx) { return exec_ret(ctx); }

SEC("tracepoint/syscalls/sys_exit_execveat")
int on_execveat_exit(struct trace_event_raw_sys_exit *ctx) { return exec_ret(ctx); }

// openat(dirfd, pathname, flags, mode)
SEC("tracepoint/syscalls/sys_enter_openat")
int on_openat(struct trace_event_raw_sys_enter *ctx)
{
	struct event *e = new_event(EV_OPEN);
	if (!e)
		return 0;
	e->dfd = (s32)ctx->args[0];
	bpf_probe_read_user_str(e->path, sizeof(e->path), (const char *)ctx->args[1]);
	e->flags = (s32)ctx->args[2];
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// BPF LSM file_open (guide §20, day 12): the file the kernel actually opened. The openat tracepoint
// above reads the path from user memory before the kernel does, so a second thread can swap it
// in between (TOCTOU, the "Phantom" attack); here the path comes from the kernel's own struct file,
// resolved to an absolute path (relative paths, dirfds, symlinks, open/openat2/io_uring alike) by
// bpf_d_path, relative to the opener's root (the container's). It only observes: it always
// returns 0, so it can never deny an open. Opens that fail before this point (ENOENT, EACCES on
// the path walk) never reach it; the tracepoint still records those attempts.
SEC("lsm/file_open")
int BPF_PROG(on_file_open, struct file *file)
{
	// the container's root is overlayfs: each open of an overlay file also opens the real file
	// below it, which passes this hook a second time. Skip that copy (it doubled the event rate).
	if (BPF_CORE_READ(file, f_mode) & FMODE_BACKING)
		return 0;
	struct event *e = new_event(EV_FILE_OPEN);
	if (!e)
		return 0;
	e->flags = (s32)BPF_CORE_READ(file, f_flags); // O_CREAT/O_TRUNC are still set at this hook
	if (BPF_CORE_READ(file, f_mode) & FMODE_WRITE)
		e->flags |= 0x2; // O_RDWR: opened for writing, whatever the flags said
	e->dfd = -100;
	if (bpf_d_path(&file->f_path, e->path, sizeof(e->path)) < 0)
		e->path[0] = 0; // too long for the buffer: user space sees an empty path
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// connect(fd, addr, addrlen). The family is checked before reserving, so unix sockets never cost a slot.
SEC("tracepoint/syscalls/sys_enter_connect")
int on_connect(struct trace_event_raw_sys_enter *ctx)
{
	struct sockaddr *sa = (struct sockaddr *)ctx->args[1];
	u16 fam = 0;
	bpf_probe_read_user(&fam, sizeof(fam), &sa->sa_family);
	if (fam != AF_INET && fam != AF_INET6)
		return 0;
	struct event *e = new_event(EV_CONNECT);
	if (!e)
		return 0;
	e->family = fam;
	if (fam == AF_INET) {
		struct sockaddr_in in = {};
		bpf_probe_read_user(&in, sizeof(in), sa);
		e->port = bpf_ntohs(in.sin_port);
		__builtin_memcpy(e->addr, &in.sin_addr.s_addr, 4);
	} else {
		struct sockaddr_in6 in6 = {};
		bpf_probe_read_user(&in6, sizeof(in6), sa);
		e->port = bpf_ntohs(in6.sin6_port);
		__builtin_memcpy(e->addr, &in6.sin6_addr, 16);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
