#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#include "svc_arch.h"

// Keep all direct system calls behind the architecture-specific allowlist.

namespace {

// Keep this table synchronized with SyscallAllowlist. Reject unknown operations before entering the
// kernel.
constexpr long kAllowedNrs[] = {
#if defined(__aarch64__)
    56L,    // openat
    57L,    // close
    79L,    // newfstatat
    48L,    // faccessat
    43L,    // Filesystem type check.
    142L,   // The ordinary kernel denies the request without boot privileges.
    167L,   // Legacy behavior observation.
    117L,   // Parent tracing state.
    45L,    // Architecture-specific behavior check.
#else
    // Use ARM EABI numbers, never the arm64 table. On ARM, 300 means semctl and 46 means setgid.
    322L,   // openat (arm32)
    6L,     // close (arm32)
    327L,   // ARM uses fstatat64 for the corresponding stat operation.
    334L,   // faccessat (arm32)
    266L,   // statfs64 (arm32)
    88L,    // reboot (arm32)
    172L,   // prctl (arm32)
    26L,    // ptrace (arm32)
    // No supported 32-bit interface.
#endif
};

bool nr_allowed(long nr) {
    for (long allowed : kAllowedNrs) {
        if (allowed == nr) return true;
    }
    return false;
}

long guarded(long nr, long a0, long a1, long a2, long a3, bool need4) {
    if (!nr_allowed(nr)) {
        // Reject impossible paths without entering the kernel.
        return -EPERM;
    }
    return need4 ? da_syscall4(nr, a0, a1, a2, a3) : da_syscall3(nr, a0, a1, a2);
}

int errno_of(long ret) {
    return (ret < 0 && ret >= -4095L) ? static_cast<int>(-ret) : 0;
}

}  // namespace

// Direct syscall wrappers exposed through JNI.

long da_svc_fstatat(int dirfd, const char *path, struct stat *st, int flags) {
#if defined(__aarch64__)
    constexpr long kNr = 79L;   // newfstatat
#else
    constexpr long kNr = 327L;  // ARM EABI stat layout.
#endif
    return guarded(kNr, dirfd, reinterpret_cast<long>(path), reinterpret_cast<long>(st), flags, true);
}

long da_svc_faccessat(int dirfd, const char *path, int mode) {
#if defined(__aarch64__)
    constexpr long kNr = 48L;
#else
    constexpr long kNr = 334L;
#endif
    return guarded(kNr, dirfd, reinterpret_cast<long>(path), mode, 0, false);
}

long da_svc_openat(int dirfd, const char *path, int flags, int mode) {
#if defined(__aarch64__)
    constexpr long kNr = 56L;
#else
    constexpr long kNr = 322L;
#endif
    return guarded(kNr, dirfd, reinterpret_cast<long>(path), flags, mode, true);
}

long da_svc_close(int fd) {
#if defined(__aarch64__)
    constexpr long kNr = 57L;
#else
    constexpr long kNr = 6L;
#endif
    return guarded(kNr, fd, 0, 0, 0, false);
}

// Use libc as an independent view of the same facts.

long da_libc_fstatat(int dirfd, const char *path, struct stat *st, int flags) {
    return fstatat(dirfd, path, st, flags);
}

long da_libc_faccessat(int dirfd, const char *path, int mode) {
    return faccessat(dirfd, path, mode, 0);
}

long da_libc_openat(int dirfd, const char *path, int flags, int mode) {
    return openat(dirfd, path, flags, mode);
}

// Expose the guard decision through JNI.
bool da_svc_nr_allowed(long nr) { return nr_allowed(nr); }

// Compare the reported filesystem type.

long da_svc_statfs(const char *path, unsigned long *f_type, unsigned long *bsize, unsigned long *blocks) {
#if defined(__aarch64__)
    constexpr long kNr = 43L;
    struct statfs st {};
    const long ret = guarded(kNr, reinterpret_cast<long>(path), reinterpret_cast<long>(&st), 0, 0, false);
#else
    constexpr long kNr = 266L;
    struct statfs64 st {};
    // Pass the structure size to statfs64 to avoid EINVAL.
    const long ret = guarded(kNr, reinterpret_cast<long>(path), sizeof(st), reinterpret_cast<long>(&st), 0, false);
#endif
    if (ret == 0) {
        *f_type = static_cast<unsigned long>(st.f_type);
        *bsize = static_cast<unsigned long>(st.f_bsize);
        *blocks = static_cast<unsigned long>(st.f_blocks);
    }
    return ret;
}

// Behavior observations.

// Observe any newly returned driver descriptors.
long da_ksu_reboot_supercall(long magic1, long magic2, long magic3, long arg4) {
#if defined(__aarch64__)
    constexpr long kNr = 142L;
#else
    constexpr long kNr = 88L;
#endif
    return guarded(kNr, magic1, magic2, magic3, arg4, true);
}

// Legacy interface for older kernels.
long da_legacy_prctl_probe(long option, long arg2, long arg3, long arg4, long arg5) {
#if defined(__aarch64__)
    constexpr long kNr = 167L;
#else
    constexpr long kNr = 172L;
#endif
    if (!nr_allowed(kNr)) return -EPERM;
    return da_syscall5(kNr, option, arg2, arg3, arg4, arg5);
}

// Return the result and elapsed time separately.
long da_apatch_supercall(const char *key, long ver_and_cmd, long arg3, long arg4) {
#if defined(__aarch64__)
    constexpr long kNr = 45L;
    return guarded(kNr, reinterpret_cast<long>(key), ver_and_cmd, arg3, arg4, true);
#else
    // Do not perform this call on arm32. Its compatibility table maps the number to an unrelated
    // operation.
    (void) key;
    (void) ver_and_cmd;
    (void) arg3;
    (void) arg4;
    return -ENOSYS;
#endif
}

// The guard rejects unavailable timing operations.
long da_svc_ftruncate(int fd, long length) {
#if defined(__aarch64__)
    constexpr long kNr = 46L;
#else
    constexpr long kNr = 93L;
#endif
    return guarded(kNr, fd, length, 0, 0, true);
}

// Report median times and iteration counts for the disabled timing experiment.
int da_supercall_timing(long *out_truncate_ns, long *out_ftruncate_ns, long *out_getpid_ns, int iterations) {
    if (iterations <= 0 || iterations > 10000) iterations = 1000;

    struct timespec ts {};
    auto now_ns = [&ts]() -> long {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return ts.tv_sec * 1000000000L + ts.tv_nsec;
    };

    // ---- truncate (syscall 45, APatch hooked) ----
    long total_tr = 0;
    for (int i = 0; i < iterations; i++) {
        long t0 = now_ns();
        da_apatch_supercall("detectany_timing_probe_not_a_key", 0, 0, 0);
        total_tr += now_ns() - t0;
    }
    *out_truncate_ns = total_tr / iterations;

    // ---- ftruncate (syscall 46, NOT hooked) ----
    long total_ftr = 0;
    for (int i = 0; i < iterations; i++) {
        long t0 = now_ns();
        da_svc_ftruncate(-1, 0); // invalid fd → EBADF, same cost class
        total_ftr += now_ns() - t0;
    }
    *out_ftruncate_ns = total_ftr / iterations;

    // ---- getpid (baseline, cheapest syscall) ----
    long total_pid = 0;
    for (int i = 0; i < iterations; i++) {
        long t0 = now_ns();
#if defined(__aarch64__)
        guarded(172L /*getpid*/, 0, 0, 0, 0, false); // 172 on arm64
#else
        guarded(20L /*getpid*/, 0, 0, 0, 0, false);   // 20 on arm32
#endif
        total_pid += now_ns() - t0;
    }
    *out_getpid_ns = total_pid / iterations;

    return 0;
}

// Read parent tracing state.
long da_raw_ptrace(long request, long pid, long addr, long data) {
#if defined(__aarch64__)
    constexpr long kNr = 117L;
#else
    constexpr long kNr = 26L;
#endif
    return guarded(kNr, request, pid, addr, data, true);
}
