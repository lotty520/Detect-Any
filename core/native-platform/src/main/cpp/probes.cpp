#include <dirent.h>
#include <signal.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "maps_visibility.h"

// Keep process observations bounded and avoid changing the caller's security context.

long da_ksu_reboot_supercall(long magic1, long magic2, long magic3, long arg4);
long da_apatch_supercall(const char *key, long ver_and_cmd, long arg3, long arg4);
long da_raw_ptrace(long request, long pid, long addr, long data);

namespace {

std::vector<std::string> scan_fds(bool *complete = nullptr) {
    std::vector<std::string> names;
    DIR *d = opendir("/proc/self/fd");
    if (d == nullptr) return names;
    struct dirent *de;
    char link[512];
    bool reliable = true;
    while (true) {
        errno = 0;
        de = readdir(d);
        if (de == nullptr) {
            if (complete != nullptr) *complete = reliable && errno == 0;
            break;
        }
        if (de->d_name[0] == '.') continue;
        snprintf(link, sizeof(link), "/proc/self/fd/%s", de->d_name);
        char buf[512];
        const ssize_t n = readlink(link, buf, sizeof(buf) - 1);
        if (n <= 0 || n == sizeof(buf) - 1) reliable = false;
        if (n > 0) {
            buf[n] = '\0';
            names.emplace_back(buf);
        }
    }
    closedir(d);
    return names;
}

long now_ns() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<long>(ts.tv_sec) * 1000000000L + ts.tv_nsec;
}

}  // namespace

// Share descriptor enumeration and link resolution.
int da_fd_names(std::vector<std::string> *out) {
    *out = scan_fds();
    return 0;
}

// Isolate operations that may be denied by the Android syscall filter.
int da_ksu_probe(long magic1, long magic2, long magic3, long arg4,
                 long *ret, int *err, std::vector<std::string> *new_fds) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    const pid_t child = fork();
    if (child < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (child == 0) {
        close(pipefd[0]);
        // Account for signal termination as well as ordinary errors.
        struct sigaction sa {};
        sa.sa_handler = [](int) { _exit(86); };
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_NODEFER;
        sigaction(31 /*SIGSYS*/, &sa, nullptr);
        bool before_ok = false, after_ok = false;
        const auto before = scan_fds(&before_ok);
        errno = 0;
        const long r = da_ksu_reboot_supercall(magic1, magic2, magic3, arg4);
        const int e = errno;
        const auto after = scan_fds(&after_ok);
        char head[96];
        snprintf(head, sizeof(head), "ret=%ld;errno=%d\n", r, e);
        if (write(pipefd[1], head, strlen(head)) != static_cast<ssize_t>(strlen(head))) _exit(3);
        for (const auto &name : after) {
            if (std::find(before.begin(), before.end(), name) == before.end()) {
                char line[513];
                snprintf(line, sizeof(line), "%s\n", name.c_str());
                if (name.find('\n') != std::string::npos) after_ok = false;
                if (write(pipefd[1], line, strlen(line)) != static_cast<ssize_t>(strlen(line))) _exit(3);
            }
        }
        close(pipefd[1]);
        _exit(before_ok && after_ok ? 0 : 4);
    }
    close(pipefd[1]);
    // Read the pipe and reap the child.
    std::string report;
    char buf[512];
    ssize_t n;
    while ((n = read(pipefd[0], buf, sizeof(buf) - 1)) > 0) {
        buf[n] = '\0';
        report += buf;
    }
    close(pipefd[0]);
    int status = 0;
    const pid_t waited = waitpid(child, &status, 0);
    if ((WIFEXITED(status) && WEXITSTATUS(status) == 86) ||
        (WIFSIGNALED(status) && WTERMSIG(status) == 31 /*SIGSYS*/)) {
        *ret = 0;
        *err = 0;
        new_fds->clear();
        return -2;  // A blocked operation is inconclusive.
    }
    // Decode the child result.
    size_t pos = 0;
    bool first = true;
    while (pos < report.size()) {
        size_t nl = report.find('\n', pos);
        if (nl == std::string::npos) nl = report.size();
        std::string line = report.substr(pos, nl - pos);
        pos = nl + 1;
        if (line.empty()) continue;
        if (first) {
            *ret = strtol(line.c_str() + 4, nullptr, 10);
            const char *ep = strstr(line.c_str(), "errno=");
            if (ep != nullptr) *err = atoi(ep + 6);
            first = false;
        } else {
            new_fds->push_back(line);
        }
    }
    // Keep original observations for scoring even when the transcript is incomplete.
    const bool complete = waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
        n == 0 && !report.empty() && report.back() == '\n';
    return complete ? 0 : -1;
}

// Direct calls return the kernel error independently of libc errno.
static constexpr int apatch_errno(long ret) {
    return ret < 0 && ret >= -4095L ? static_cast<int>(-ret) : 0;
}
static_assert(apatch_errno(-1) == 1 && apatch_errno(-4095) == 4095 &&
              apatch_errno(-4096) == 0 && apatch_errno(0) == 0 &&
              apatch_errno(42) == 0 && apatch_errno(0x11581158L) == 0, "raw errno");

int da_apatch_probe(const char *key, long ver_and_cmd, long *ret, int *err, long *elapsed_ns) {
    const long t0 = now_ns();
    *ret = da_apatch_supercall(key, ver_and_cmd, 0, 0);
    *elapsed_ns = now_ns() - t0;
    *err = apatch_errno(*ret);
    return 0;
}

// Propagate the error for policy-aware interpretation.
long da_selinux_label_probe(const char *label, int *out_errno) {
    const char *kPaths[] = {"/proc/thread-self/attr/current", nullptr};
    char fallback[128];
    const long tid = static_cast<long>(gettid());
    snprintf(fallback, sizeof(fallback), "/proc/self/task/%ld/attr/current", tid);
    int fd = -1;
    for (const char *p : kPaths) {
        fd = open(p, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) break;
    }
    if (fd < 0) {
        fd = open(fallback, O_WRONLY | O_CLOEXEC);
    }
    if (fd < 0) {
        *out_errno = errno;
        return -1;
    }
    errno = 0;
    const long r = write(fd, label, strlen(label));
    *out_errno = errno;
    close(fd);
    return r;
}

// Check native bridge availability.
int da_nativebridge_error() {
    const char *kCandidates[] = {
        "/apex/com.android.art/lib64/libnativebridge.so",
        "/apex/com.android.art/lib/libnativebridge.so",
        "libnativebridge.so",
    };
    void *handle = nullptr;
    for (const char *path : kCandidates) {
        handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
        if (handle != nullptr) break;
    }
    if (handle == nullptr) return -1;
    using Fn = bool (*)();
    const auto fn = reinterpret_cast<Fn>(dlsym(handle, "NativeBridgeError"));
    if (fn == nullptr) {
        dlclose(handle);
        return -1;
    }
    const bool hadError = fn();
    dlclose(handle);
    return hadError ? 1 : 0;
}

// A negative value means tracing state could not be determined.
long da_ptrace_parent_eventmsg() {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    const pid_t parent = getppid();
    const pid_t child = fork();
    if (child < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (child == 0) {
        // Child process.
        close(pipefd[0]);
        long msg = -1;
        errno = 0;
        if (da_raw_ptrace(16 /*PTRACE_ATTACH*/, parent, 0, 0) == 0) {
            int status = 0;
            waitpid(parent, &status, 0);
            errno = 0;
            if (da_raw_ptrace(0x4201 /*PTRACE_GETEVENTMSG*/, parent, 0,
                              reinterpret_cast<long>(&msg)) != 0) {
                msg = -1;
            }
            da_raw_ptrace(17 /*PTRACE_DETACH*/, parent, 0, 0);
        }
        const auto m = static_cast<uint64_t>(msg);
        if (write(pipefd[1], &m, sizeof(m)) != static_cast<ssize_t>(sizeof(m))) {
            _exit(2);
        }
        _exit(0);
    }
    // Parent process.
    close(pipefd[1]);
    uint64_t msg = 0xFFFFFFFFFFFFFFFFULL;
    const ssize_t n = read(pipefd[0], &msg, sizeof(msg));
    close(pipefd[0]);
    int status = 0;
    waitpid(child, &status, 0);
    return (n == static_cast<ssize_t>(sizeof(msg))) ? static_cast<long>(msg) : -1;
}

// Read the current process safely for code verification.
long da_mem_read(unsigned long addr, void *buf, size_t len) {
    struct iovec local {buf, len};
    struct iovec remote {reinterpret_cast<void *>(addr), len};
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
}

// Handle execute-only text using the runtime page size and restore original protections.
static int parse_perm_char(char c) {
    switch (c) {
        case 'r': return PROT_READ;
        case 'w': return PROT_WRITE;
        case 'x': return PROT_EXEC;
        default: return 0;
    }
}

long da_text_read(unsigned long addr, void *buf, size_t len) {
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return -1;
    const unsigned long astart = addr & ~static_cast<unsigned long>(page - 1);
    const unsigned long aend = (addr + len + page - 1) & ~static_cast<unsigned long>(page - 1);

    // Find the mapping covering the full range and record its original permissions.
    FILE *f = fopen("/proc/self/maps", "re");
    if (f == nullptr) return -1;
    unsigned long bestStart = 0, bestEnd = 0;
    int bestProt = -1;
    char line[1024];
    while (fgets(line, sizeof(line), f) != nullptr) {
        unsigned long s = strtoul(line, nullptr, 16);
        unsigned long e = strtoul(strchr(line, '-') + 1, nullptr, 16);
        if (s <= astart && aend <= e) {
            const char *perms = strchr(line, ' ') + 1;
            bestProt = parse_perm_char(perms[0]) | parse_perm_char(perms[1]) | parse_perm_char(perms[2]);
            bestStart = s;
            bestEnd = e;
            break;
        }
    }
    fclose(f);
    if (bestProt < 0) return -1;  // Reject unallocated or partially mapped ranges.

    if ((bestProt & PROT_READ) == 0) {
        if (mprotect(reinterpret_cast<void *>(bestStart), bestEnd - bestStart, bestProt | PROT_READ) != 0) {
            return -1;
        }
    }
    memcpy(buf, reinterpret_cast<void *>(addr), len);
    if ((bestProt & PROT_READ) == 0) {
        mprotect(reinterpret_cast<void *>(bestStart), bestEnd - bestStart, bestProt);
    }
    return static_cast<long>(len);
}

// Report loaded objects using the first mapped segment address.
struct SoListSink {
    std::vector<std::string> *out;
};

int da_solist_cb(struct dl_phdr_info *info, size_t /*size*/, void *data) {
    auto *out = static_cast<std::vector<std::string> *>(data);
    char line[640];
    const char *name = (info->dlpi_name != nullptr && info->dlpi_name[0] != '\0') ? info->dlpi_name : "[anon-linker]";
    // Use the minimum loadable address or the load bias for an empty object.
    unsigned long minVaddr = 0;
    bool hasSeg = false;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = info->dlpi_phdr + i;
        if (ph->p_type == PT_LOAD && ph->p_memsz > 0) {
            const unsigned long v = static_cast<unsigned long>(ph->p_vaddr);
            if (!hasSeg || v < minVaddr) {
                minVaddr = v;
                hasSeg = true;
            }
        }
    }
    const unsigned long firstMapped = static_cast<unsigned long>(info->dlpi_addr) + minVaddr;
    snprintf(line, sizeof(line), "%s\t%lu", name, firstMapped);
    out->emplace_back(line);
    return 0;
}

int da_solist(std::vector<std::string> *out) {
    out->clear();
    dl_iterate_phdr(da_solist_cb, out);
    return 0;
}

// Use the runtime page size for the controlled mapping, including on 16 KB devices.
int da_rwx_self_probe() {
    const long pg = sysconf(_SC_PAGESIZE);
    if (pg <= 0) return -1;
    const size_t psz = static_cast<size_t>(pg);
    void *page = mmap(nullptr, psz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return -1;
    if (mprotect(page, psz, PROT_READ | PROT_EXEC) != 0) {
        munmap(page, psz);
        return -1;
    }
    FILE *f = fopen("/proc/self/maps", "re");
    const int visible = da_maps_visibility(f, reinterpret_cast<uintptr_t>(page));
    if (f) fclose(f);
    munmap(page, psz);
    return visible;
}

// Keep process file reads separate from the raw syscall allowlist.

// Read a small process file. Distinguish open failure from read failure.
int da_read_self_file(const char *path, size_t max_len, std::vector<char> *out) {
    FILE *f = fopen(path, "re");
    if (f == nullptr) return -1;
    out->clear();
    char buf[4096];
    size_t total = 0;
    while (total < max_len) {
        const size_t want = std::min(sizeof(buf), max_len - total);
        const size_t n = fread(buf, 1, want, f);
        if (n == 0) break;
        out->insert(out->end(), buf, buf + n);
        total += n;
    }
    const int e = ferror(f);
    fclose(f);
    return e ? -2 : 0;
}

// Enumerate thread names and surface an unavailable task directory.
int da_thread_comms(std::vector<std::string> *out) {
    out->clear();
    DIR *d = opendir("/proc/self/task");
    if (d == nullptr) return -1;
    struct dirent *de;
    char path[300];
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;  // Skip dot entries.
        snprintf(path, sizeof(path), "/proc/self/task/%s/comm", de->d_name);
        FILE *f = fopen(path, "re");
        if (f == nullptr) continue;
        char line[64];
        if (fgets(line, sizeof(line), f) != nullptr) {
            char *nl = strchr(line, '\n');
            if (nl != nullptr) *nl = '\0';
            out->emplace_back(line);
        }
        fclose(f);
    }
    closedir(d);
    return 0;
}
