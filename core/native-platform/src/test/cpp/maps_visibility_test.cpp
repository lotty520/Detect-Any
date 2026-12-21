#include "../../main/cpp/maps_visibility.h"
#include <cassert>
#include <string>

static int visibility(const std::string &data, uintptr_t target = 0x2000) {
    FILE *maps = tmpfile();
    assert(maps);
    assert(fwrite(data.data(), 1, data.size(), maps) == data.size());
    rewind(maps);
    const int result = da_maps_visibility(maps, target);
    fclose(maps);
    return result;
}

int main() {
    const std::string row = "1000-2000 r-xp 00000000 00:00 0\n";
    assert(da_maps_visibility(nullptr, 0) == -1);
    assert(visibility("") == -1);
    assert(visibility(row, 0x1000) == 1);
    assert(visibility(row) == 0);
    assert(visibility(row + "2000-3000 rw-p 00000000 00:00 0 /test\n") == 1);
    assert(visibility(row + "broken\n") == -1);
    assert(visibility(row + "3000-4000 r-xp\n") == -1);
    assert(visibility(row + "4000-3000 r-xp 0 00:00 0\n") == -1);
    assert(visibility(row.substr(0, row.size() - 1)) == -1);
    assert(visibility(row + std::string(2048, 'f') + "\n") == -1);
    FILE *unreadable = fopen("/dev/null", "w");
    assert(unreadable && da_maps_visibility(unreadable, 0) == -1 && ferror(unreadable));
    fclose(unreadable);
}
