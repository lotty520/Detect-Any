#include "linker_coverage.h"
#include <jni.h>
#include <link.h>
#include <unistd.h>
#include <cstdio>
#include <memory>
#include <sstream>

namespace {
using namespace coverage;

struct LoaderView {
    uint64_t page;
    Spans spans;
};

int visit(dl_phdr_info *info, size_t, void *data) {
    auto &view = *static_cast<LoaderView *>(data);
    if (!info->dlpi_phdr || !info->dlpi_phnum) return 1;
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        const auto &h = info->dlpi_phdr[i];
        if (h.p_type != PT_LOAD || !(h.p_flags & PF_X) || !h.p_memsz) continue;
        if (!addLoad(view.spans, info->dlpi_addr, h.p_vaddr, h.p_memsz, view.page)) return 1;
    }
    return 0;
}

bool snapshot(Sample &out, uint64_t page) {
    LoaderView view{page, {}};
    if (dl_iterate_phdr(visit, &view) != 0) return false;
    std::unique_ptr<FILE, decltype(&fclose)> file(fopen("/proc/self/maps", "re"), fclose);
    if (!file) return false;
    char line[8192];
    Spans maps;
    size_t bytes = 0, rows = 0;
    uint64_t previous = 0;
    while (fgets(line, sizeof(line), file.get())) {
        const size_t length = strlen(line);
        bytes += length;
        if (bytes > da_maps::kMaxBytes || ++rows > da_maps::kMaxRows ||
            !readRow(line, length, page, previous, maps)) return false;
    }
    return feof(file.get()) && !ferror(file.get()) && out.compare(view.spans, maps, page);
}

std::ostream &operator<<(std::ostream &out, const Tally &value) {
    return out << value.fragments << '/' << value.pages;
}

void describe(std::ostream &out, const char *label, const Spans &a, const Spans &b, uint64_t page) {
    Delta d;
    d.compare(a, b, page);
    out << ' ' << label << '=' << d.repeated << '+' << d.appeared << '-' << d.disappeared;
    for (size_t i = 0; i < Count; ++i) {
        if (d.byKind[i].fragments) out << ' ' << names[i] << '=' << d.byKind[i];
    }
}
} // namespace

// Only the opt-in instrumentation collector calls this debug-only entry point.
extern "C" JNIEXPORT jstring JNICALL
Java_com_detectany_core_nativeplatform_LinkerCoverageJni_sample(JNIEnv *env, jobject) {
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return nullptr;
    coverage::Sample a, b;
    if (!snapshot(a, page) || !snapshot(b, page)) return nullptr;
    std::ostringstream out;
    out << "page=" << page;
    for (auto s : {&a, &b}) {
        out << " segments=" << s->segments << " rows=" << s->executableRows
            << " apkPages=" << s->coveredApkPages << '/' << s->apkPages;
    }
    describe(out, "forward", a.forward, b.forward, page);
    describe(out, "reverse", a.reverse, b.reverse, page);
    return env->NewStringUTF(out.str().c_str());
}
