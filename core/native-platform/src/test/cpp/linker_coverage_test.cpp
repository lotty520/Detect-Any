#include "../../debug/cpp/linker_coverage.h"
#include <cassert>

using namespace coverage;

// Exhaust every pair of 6-page layouts against a page-by-page reference.
static Spans runs(unsigned mask) {
    Spans result;
    for (unsigned i = 0; i < 6; ++i) {
        if (mask & (1u << i)) result.push_back({i, i + 1, Load});
    }
    normalize(result);
    return result;
}

static void layouts() {
    for (unsigned a = 0; a < 64; ++a) {
        for (unsigned b = 0; b < 64; ++b) {
            const auto actual = subtract(runs(a), runs(b));
            const auto expected = runs(a & ~b);
            assert(actual.size() == expected.size());
            for (size_t i = 0; i < actual.size(); ++i) {
                assert(actual[i].lo == expected[i].lo && actual[i].hi == expected[i].hi);
            }
        }
    }
}

static void intervals(uint64_t p) {
    Spans loads;
    assert(addLoad(loads, 2 * p, 12, 3 * p, p));
    assert(addLoad(loads, p, 3 * p, 3 * p, p));
    assert(!addLoad(loads, UINT64_MAX, 1, 8, p));
    assert(!addLoad(loads, UINT32_MAX - 1, 0, 5, p, UINT32_MAX));
    assert(!addLoad(loads, UINT64_MAX - 5, 0, 1, p));
    assert(!addLoad(loads, p, p, p, 3));
    const Spans maps = {{p, 3*p, Apk}, {3*p, 4*p, Shared}, {5*p, 8*p, Apk}};
    Sample s;
    assert(!s.compare(loads, {}, p));
    assert(s.compare(loads, maps, p));
    assert(s.segments == 2 && loads.size() == 1);
    assert(s.forward.size() == 1 && s.forward[0].lo == 4*p && s.forward[0].hi == 5*p);
    assert(s.reverse.size() == 2 && s.apkPages == 5 && s.coveredApkPages == 3);
    assert(subtract(maps, {{p, 8*p, Load}}).empty());
    assert(subtract({{p, 8*p, File}}, {{2*p, 3*p, Load}, {4*p, 7*p, Load}}).size() == 3);
    Delta d;
    d.compare(s.reverse, {{p, 2*p, Apk}, {7*p, 8*p, Jit}, {9*p, 11*p, Anonymous}}, p);
    assert(d.repeated.fragments == 1 && d.byKind[Apk].pages == 1);
    assert(d.disappeared.fragments == 1 && d.appeared.fragments == 2 && d.appeared.pages == 3);
}

int main() {
    layouts();
    intervals(4096);
    intervals(16384);
    Spans maps;
    uint64_t previous = 0;
    auto row = [&](const char *s) { return readRow(s, strlen(s), 4096, previous, maps); };
    assert(!row(""));
    assert(!row("1000-2000 r-xp 0 00:00 0"));
    assert(!row("1000-2000 r-xp 0 00:00 \n"));
    assert(!row("1000-2000 r-xp\n"));
    assert(!row("1000-2001 r-xp 0 00:00 0\n"));
    assert(!row("1000-2000 r-qp 0 00:00 0\n"));
    assert(row("1000-2000 r--p 0 00:00 0\n") && maps.empty());
    assert(!row("1000-3000 r-xp 0 00:00 0\n"));
    assert(row("2000-3000 --xp 0 00:00 0\n") && maps.back().kind == Anonymous);
    assert(row("3000-4000 r-xs 0 00:00 1   /memfd:jit-cache (deleted)\n"));
    assert(maps.back().kind == Jit);
    assert(row("4000-5000 r-xp 123 ab:01 2 /a b/base.apk (deleted)\n"));
    assert(maps.back().kind == Apk);
    assert(classify("[vdso]") == Vdso && classify("/a.odex") == Art);
    assert(classify("/memfd:unknown.so") == Memfd && classify("/a.so") == Shared);
    assert(classify("/a/jit-cache") == File);
}
