#pragma once

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// A negative observation requires a nonempty, well-formed stream through EOF.
inline int da_maps_visibility(FILE *maps, uintptr_t target) {
    if (!maps) return -1;
    bool seen = false;
    char line[1024];
    while (fgets(line, sizeof(line), maps)) {
        if (!strchr(line, '\n')) return -1;
        char *end = nullptr;
        errno = 0;
        const auto lo = strtoull(line, &end, 16);
        if (errno || end == line || *end != '-' || *line == '-') return -1;
        const char *next = end + 1;
        const auto hi = strtoull(next, &end, 16);
        if (errno || end == next || *end != ' ' || *next == '-' || hi > UINTPTR_MAX || hi <= lo) return -1;
        int fieldsEnd = 0;
        if (sscanf(end, " %*1[r-]%*1[w-]%*1[x-]%*1[sp] %*[0-9a-fA-F] %*[0-9a-fA-F]:%*[0-9a-fA-F] %*[0-9]%n",
                   &fieldsEnd) != 0 || fieldsEnd == 0 ||
            (end[fieldsEnd] != ' ' && end[fieldsEnd] != '\n')) return -1;
        seen = true;
        if (target >= lo && target < hi) return 1;
    }
    return seen && feof(maps) && !ferror(maps) ? 0 : -1;
}
