#include "../../main/cpp/maps_parser.h"
#include <cassert>
#include <string>

int main() {
    int64_t out[2 * da_maps::kFields] = {};
    const std::string first = "FFFF0000-ffff4000 r-xp 00000000 00:00 0 /data/lib.so (deleted)\n";
    const std::string last = "7000000000-7000001000   rw-s 0 00:00 0 [anon:example]\n";
    const auto input = first + last;
    assert(da_maps::parse(input.data(), input.size(), out, 2));
    assert(out[0] == 0xffff0000LL && out[1] == 0xffff4000LL);
    assert(input.substr(out[2], 4) == "r-xp" && input.substr(out[3], out[4]) == "/data/lib.so");
    assert(out[5] == 0x7000000000LL && out[6] == 0x7000001000LL);
    assert(input.substr(out[7], 4) == "rw-s" && out[9] == 0);
    const std::string unicode = "1-2 r--p 0 00:00 0 /data/\u76ee\u5f55.so\n";
    assert(da_maps::parse(unicode.data(), unicode.size(), out, 1));
    assert(out[2] == -1 && out[3] == 0 && out[4] == static_cast<int64_t>(unicode.size() - 1));
    assert(!da_maps::parse(input.data(), input.size(), out, 1));
    assert(!da_maps::parse(input.data(), input.size(), out, da_maps::kMaxRows + 1));
    assert(!da_maps::parse(input.data(), da_maps::kMaxBytes + 1, out, 1));
    for (size_t n = 0; n < first.size(); n++) assert(!da_maps::parse(first.data(), n, out, 1));
    for (const std::string bad : {"\n", "missing\n", "1-1 r-xp 0\n", "3-2 r-xp 0\n",
                                  "1-2 bad 0\n", "-1 r--p 0\n", "1-2 rw-p 0\t/x\n",
                                  "1-8000000000000000 r-xp 0\n", "1-2 r--p 0\r\n"}) {
        const auto mixed = first + bad;
        assert(!da_maps::parse(mixed.data(), mixed.size(), out, 2));
    }
}
