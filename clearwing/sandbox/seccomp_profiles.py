"""Seccomp profiles for sourcehunt sandbox containers.

Both profiles deny every system call that is not listed here, so a call added
to a future kernel stays blocked until someone allows it.

HUNTER is used for all hunt containers. EXPLOIT also allows new namespaces, for
exploit development that needs them.

The list is Docker's default profile, copied from
https://github.com/moby/profiles/blob/seccomp/v0.3.0/seccomp/default.json
with these differences:

- Removed: fanotify_mark, name_to_handle_at, listmount and statmount, which
  only serve privileged or mount-inspection tools; modify_ldt; and kcmp,
  pidfd_getfd and process_madvise, which Docker adds with CAP_SYS_PTRACE.
- Refused by an explicit rule: socketcall, the 32-bit call that would bypass the
  socket family filter. Leaving it off the list is not enough, see _profile.
- Narrowed: socket is limited to the four families listed below, and socketpair
  to AF_UNIX.
- Added: personality(ADDR_NO_RANDOMIZE), so debuggers can turn off address
  randomization for the program they start.
- Docker's rules that depend on other capabilities are left out, because these
  containers only ever get CAP_SYS_PTRACE. That is what blocks mount, fsopen,
  bpf, perf_event_open, setns and unshare. io_uring, userfaultfd and the kernel
  keyring calls are not in Docker's list at all.
"""

from __future__ import annotations

import json
from pathlib import Path

_ALLOWED_SYSCALLS = """
    _llseek _newselect accept accept4 access adjtimex alarm bind brk cachestat capget capset
    chdir chmod chown chown32 clock_adjtime clock_adjtime64 clock_getres clock_getres_time64
    clock_gettime clock_gettime64 clock_nanosleep clock_nanosleep_time64 close close_range
    connect copy_file_range creat dup dup2 dup3 epoll_create epoll_create1 epoll_ctl
    epoll_ctl_old epoll_pwait epoll_pwait2 epoll_wait epoll_wait_old eventfd eventfd2 execve
    execveat exit exit_group faccessat faccessat2 fadvise64 fadvise64_64 fallocate fchdir fchmod
    fchmodat fchmodat2 fchown fchown32 fchownat fcntl fcntl64 fdatasync fgetxattr flistxattr
    flock fork fremovexattr fsetxattr fstat fstat64 fstatat64 fstatfs fstatfs64 fsync ftruncate
    ftruncate64 futex futex_requeue futex_time64 futex_wait futex_waitv futex_wake futimesat
    get_robust_list get_thread_area getcpu getcwd getdents getdents64 getegid getegid32 geteuid
    geteuid32 getgid getgid32 getgroups getgroups32 getitimer getpeername getpgid getpgrp getpid
    getppid getpriority getrandom getresgid getresgid32 getresuid getresuid32 getrlimit
    getrusage getsid getsockname getsockopt gettid gettimeofday getuid getuid32 getxattr
    getxattrat inotify_add_watch inotify_init inotify_init1 inotify_rm_watch io_cancel
    io_destroy io_getevents io_pgetevents io_pgetevents_time64 io_setup io_submit ioctl
    ioprio_get ioprio_set ipc kill landlock_add_rule landlock_create_ruleset
    landlock_restrict_self lchown lchown32 lgetxattr link linkat listen listxattr listxattrat
    llistxattr lremovexattr lseek lsetxattr lstat lstat64 madvise map_shadow_stack membarrier
    memfd_create memfd_secret mincore mkdir mkdirat mknod mknodat mlock mlock2 mlockall mmap
    mmap2 mprotect mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64
    mq_timedsend mq_timedsend_time64 mq_unlink mremap mseal msgctl msgget msgrcv msgsnd msync
    munlock munlockall munmap nanosleep newfstatat open openat openat2 pause pidfd_open
    pidfd_send_signal pipe pipe2 pkey_alloc pkey_free pkey_mprotect poll ppoll ppoll_time64
    prctl pread64 preadv preadv2 prlimit64 process_mrelease pselect6 pselect6_time64 pwrite64
    pwritev pwritev2 read readahead readlink readlinkat readv recv recvfrom recvmmsg
    recvmmsg_time64 recvmsg remap_file_pages removexattr removexattrat rename renameat renameat2
    restart_syscall riscv_hwprobe rmdir rseq rt_sigaction rt_sigpending rt_sigprocmask
    rt_sigqueueinfo rt_sigreturn rt_sigsuspend rt_sigtimedwait rt_sigtimedwait_time64
    rt_tgsigqueueinfo sched_get_priority_max sched_get_priority_min sched_getaffinity
    sched_getattr sched_getparam sched_getscheduler sched_rr_get_interval
    sched_rr_get_interval_time64 sched_setaffinity sched_setattr sched_setparam
    sched_setscheduler sched_yield seccomp select semctl semget semop semtimedop
    semtimedop_time64 send sendfile sendfile64 sendmmsg sendmsg sendto set_robust_list
    set_thread_area set_tid_address setfsgid setfsgid32 setfsuid setfsuid32 setgid setgid32
    setgroups setgroups32 setitimer setpgid setpriority setregid setregid32 setresgid
    setresgid32 setresuid setresuid32 setreuid setreuid32 setrlimit setsid setsockopt setuid
    setuid32 setxattr setxattrat shmat shmctl shmdt shmget shutdown sigaltstack signalfd
    signalfd4 sigprocmask sigreturn splice stat stat64 statfs statfs64 statx symlink
    symlinkat sync sync_file_range syncfs sysinfo tee tgkill time timer_create timer_delete
    timer_getoverrun timer_gettime timer_gettime64 timer_settime timer_settime64 timerfd_create
    timerfd_gettime timerfd_gettime64 timerfd_settime timerfd_settime64 times tkill truncate
    truncate64 ugetrlimit umask uname unlink unlinkat uretprobe utime utimensat utimensat_time64
    utimes vfork vmsplice wait4 waitid waitpid write writev
    arch_prctl
    arm_fadvise64_64 arm_sync_file_range breakpoint cacheflush set_tls sync_file_range2
    process_vm_readv process_vm_writev ptrace
""".split()

# AF_UNIX, AF_INET, AF_INET6, AF_NETLINK. Hunt containers have no network, but
# targets still use local and loopback sockets. The other families only expose
# more kernel code (AF_ALG, AF_PACKET, AF_VSOCK, ...).
_AF_UNIX = 1
_SOCKET_FAMILIES = (_AF_UNIX, 2, 10, 16)

# Docker's five values, plus ADDR_NO_RANDOMIZE (0x40000) for gdb and setarch -R.
_PERSONALITIES = (0x0, 0x8, 0x20000, 0x20008, 0x40000, 0xFFFFFFFF)

# Every CLONE_NEW* flag except CLONE_NEWTIME, which clone() cannot take. The
# call is allowed only when none of them is set.
_CLONE_NAMESPACE_FLAGS = 0x7E020000

_EPERM = 1
_ENOSYS = 38


def _allow(names: list[str], *args: dict) -> dict:
    return {"names": names, "action": "SCMP_ACT_ALLOW", "args": list(args)}


def _first_arg_is(value: int) -> dict:
    return {"index": 0, "value": value, "op": "SCMP_CMP_EQ"}


def _profile(namespace_rule: dict) -> dict:
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": _EPERM,
        # 32-bit programs run under the same rules as 64-bit ones.
        "archMap": [
            {
                "architecture": "SCMP_ARCH_X86_64",
                "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"],
            },
            {"architecture": "SCMP_ARCH_AARCH64", "subArchitectures": ["SCMP_ARCH_ARM"]},
        ],
        "syscalls": [
            _allow(_ALLOWED_SYSCALLS),
            *[_allow(["socket"], _first_arg_is(family)) for family in _SOCKET_FAMILIES],
            _allow(["socketpair"], _first_arg_is(_AF_UNIX)),
            # On x86, libseccomp also turns each allowed socket rule into a rule
            # for the 32-bit socketcall, and its first argument check becomes
            # "is this SYS_SOCKET", which loses the family. A 64-bit program can
            # reach that call through int 0x80, so refuse it outright. The errno
            # must differ from the default: runc skips a rule whose action is
            # the same as the default action.
            {"names": ["socketcall"], "action": "SCMP_ACT_ERRNO", "errnoRet": _ENOSYS},
            *[_allow(["personality"], _first_arg_is(value)) for value in _PERSONALITIES],
            namespace_rule,
            # clone3 passes its flags in memory, where seccomp cannot read them.
            # "Not implemented" makes glibc fall back to clone, whose flags can
            # be checked; EPERM would make every thread creation fail.
            {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": _ENOSYS},
        ],
    }


HUNTER_SECCOMP: dict = _profile(
    _allow(
        ["clone"],
        {
            "index": 0,
            "value": _CLONE_NAMESPACE_FLAGS,
            "valueTwo": 0,
            "op": "SCMP_CMP_MASKED_EQ",
        },
    )
)

EXPLOIT_SECCOMP: dict = _profile(_allow(["clone", "setns", "unshare"]))


def get_seccomp_profile(mode: str = "hunter") -> dict:
    if mode == "exploit":
        return EXPLOIT_SECCOMP
    return HUNTER_SECCOMP


def write_seccomp_profile(mode: str, path: Path) -> str:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    profile = get_seccomp_profile(mode)
    path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
    return str(path)
