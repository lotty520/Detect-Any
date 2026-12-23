#pragma once

#include "../../main/cpp/maps_parser.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <tuple>
#include <vector>

namespace coverage {

// Labels describe mapping names only. All categories participate in the comparison.
enum Kind { Load, Jit, Art, Vdso, Apk, Shared, Memfd, Anonymous, File, Count };
constexpr const char *names[] = {"load", "jit", "art", "vdso", "apk", "so", "memfd", "anon", "file"};
static_assert(sizeof(names) / sizeof(*names) == Count, "Missing coverage label");

struct Span {
    uint64_t lo, hi;
    Kind kind;

    bool operator<(const Span &s) const {
        return std::tie(lo, hi, kind) < std::tie(s.lo, s.hi, s.kind);
    }
};
using Spans = std::vector<Span>;

inline bool addLoad(Spans &loads, uint64_t base, uint64_t offset, uint64_t size,
                    uint64_t page, uint64_t limit = UINTPTR_MAX) {
    if (!size || !page || (page & (page - 1)) || base > limit || offset > limit - base ||
        loads.size() >= da_maps::kMaxRows) return false;
    const auto start = base + offset;
    const auto mask = page - 1;
    if (size > limit - start || mask > limit - start - size) return false;
    loads.push_back({start & ~mask, (start + size + mask) & ~mask, Load});
    return true;
}

inline bool ends(const std::string &s, const char *suffix) {
    const size_t n = strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

inline Kind classify(std::string path) {
    if (ends(path, " (deleted)")) path.resize(path.size() - 10);
    if (path == "[vdso]") return Vdso;
    if (path == "/memfd:jit-cache" || path == "/memfd:jit-zygote-cache" ||
        path == "[anon:dalvik-jit-code-cache]" || path == "[anon:dalvik-jit-zygote-cache]" ||
        path == "/dev/ashmem/dalvik-jit-code-cache") return Jit;
    if (path.find("/memfd:") == 0) return Memfd;
    if (path.empty() || path.front() == '[') return Anonymous;
    if (ends(path, ".oat") || ends(path, ".odex") || ends(path, ".art")) return Art;
    if (ends(path, ".apk")) return Apk;
    if (ends(path, ".so")) return Shared;
    return File;
}

// Require all fixed fields, even on non-executable rows. Never keep a partial snapshot.
inline bool readRow(const char *line, size_t len, uint64_t page, uint64_t &previous, Spans &maps) {
    if (!len || !page || line[len - 1] != '\n' || memchr(line, '\0', len)) return false;
    const char *p = line, *end = line + len - 1;
    auto spaces = [&]() {
        const auto first = p;
        while (p < end && *p == ' ') ++p;
        return p != first;
    };
    int64_t start, stop, unused;
    if (!da_maps::read_hex(p, end, start) || p == end || *p++ != '-' ||
        !da_maps::read_hex(p, end, stop) || start >= stop || uint64_t(start) < previous ||
        start % page || stop % page || !spaces() || end - p < 5 ||
        !strchr("r-", p[0]) || !strchr("w-", p[1]) ||
        !strchr("x-", p[2]) || !strchr("ps", p[3])) return false;
    const bool exec = p[2] == 'x';
    p += 4;
    if (!spaces() || !da_maps::read_hex(p, end, unused) || !spaces() ||
        !da_maps::read_hex(p, end, unused) || p == end || *p++ != ':' ||
        !da_maps::read_hex(p, end, unused) || !spaces()) return false;
    const char *inode = p;
    while (p < end && *p >= '0' && *p <= '9') ++p;
    if (p == inode || (p != end && !spaces())) return false;
    previous = stop;
    if (exec) maps.push_back({uint64_t(start), uint64_t(stop), classify(std::string(p, end))});
    return true;
}

// Combine overlapping or adjacent ELF pages before subtraction. Keep maps row boundaries.
inline void normalize(Spans &loads) {
    std::sort(loads.begin(), loads.end());
    size_t n = 0;
    for (const auto &s : loads) {
        if (n && loads[n - 1].hi >= s.lo) loads[n - 1].hi = std::max(loads[n - 1].hi, s.hi);
        else loads[n++] = s;
    }
    loads.resize(n);
}

// Both inputs are sorted and disjoint. A single covering span may cross several rows.
inline Spans subtract(const Spans &source, const Spans &cover) {
    Spans gaps;
    size_t i = 0;
    for (auto s : source) {
        while (i < cover.size() && cover[i].hi <= s.lo) ++i;
        for (size_t j = i; j < cover.size() && cover[j].lo < s.hi; ++j) {
            if (s.lo < cover[j].lo) gaps.push_back({s.lo, cover[j].lo, s.kind});
            s.lo = std::max(s.lo, cover[j].hi);
        }
        if (s.lo < s.hi) gaps.push_back(s);
    }
    return gaps;
}

struct Sample {
    Spans forward, reverse;
    size_t segments = 0, executableRows = 0;
    uint64_t apkPages = 0, coveredApkPages = 0;

    bool compare(Spans &loads, const Spans &maps, uint64_t page) {
        if (loads.empty() || maps.empty() || !page) return false;
        segments = loads.size();
        executableRows = maps.size();
        normalize(loads);
        forward = subtract(loads, maps);
        reverse = subtract(maps, loads);
        for (auto s : maps) if (s.kind == Apk) apkPages += (s.hi - s.lo) / page;
        coveredApkPages = apkPages;
        for (auto s : reverse) if (s.kind == Apk) coveredApkPages -= (s.hi - s.lo) / page;
        return true;
    }
};

struct Tally {
    uint64_t fragments = 0, pages = 0;
    void add(Span s, uint64_t page) {
        ++fragments;
        pages += (s.hi - s.lo) / page;
    }
};

struct Delta {
    Tally repeated, appeared, disappeared;
    std::array<Tally, Count> byKind{};

    void compare(const Spans &a, const Spans &b, uint64_t page) {
        size_t i = 0, j = 0;
        while (i < a.size() || j < b.size()) {
            if (j == b.size() || (i < a.size() && a[i] < b[j])) disappeared.add(a[i++], page);
            else if (i == a.size() || b[j] < a[i]) appeared.add(b[j++], page);
            else {
                byKind[a[i].kind].add(a[i], page);
                repeated.add(a[i], page);
                ++i;
                ++j;
            }
        }
    }
};

} // namespace coverage
