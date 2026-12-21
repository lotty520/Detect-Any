#pragma once

#include <cstddef>
#include <cstdint>

namespace da_maps {

// Only canonical Linux maps rows use the fast path. Return no partial result.
// Row layout shared with MapsParser: start, end, permissions offset, path offset, path length.
constexpr size_t kFields = 5;
constexpr size_t kMaxBytes = 8 * 1024 * 1024;
constexpr size_t kMaxRows = 65536;

inline bool read_hex(const char *&p, const char *end, int64_t &value) {
    const char *first = p;
    value = 0;
    while (p < end) {
        const char c = *p;
        int digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else break;
        if (value > (INT64_MAX - digit) / 16) return false;
        value = value * 16 + digit;
        ++p;
    }
    return p != first;
}

inline bool parse(const char *data, size_t length, int64_t *fields, size_t rows) {
    if (!data || !fields || !length || length > kMaxBytes || !rows || rows > kMaxRows) return false;
    const char *p = data;
    const char *end = data + length;
    for (size_t i = 0; i < rows; ++i) {
        const char *line = p;
        int64_t *row = fields + i * kFields;
        if (!read_hex(p, end, row[0]) || p == end || *p++ != '-' ||
            !read_hex(p, end, row[1]) || row[0] >= row[1] || p == end || *p++ != ' ') return false;
        while (p < end && *p == ' ') ++p;
        if (end - p < 5 || p[4] != ' ' ||
            (p[0] != 'r' && p[0] != '-') || (p[1] != 'w' && p[1] != '-') ||
            (p[2] != 'x' && p[2] != '-') || (p[3] != 's' && p[3] != 'p')) return false;
        row[2] = p - data;
        p += 4;
        row[3] = row[4] = 0;
        bool ascii = true;
        // Match the existing last slash-prefixed token, including " (deleted)" suffixes.
        while (p < end && *p != '\n') {
            if (*p == ' ') {
                ++p;
                continue;
            }
            const char *token = p;
            while (p < end && *p != ' ' && *p != '\n') {
                const auto byte = static_cast<unsigned char>(*p);
                if (byte < 32) return false;
                if (byte >= 128) ascii = false;
                ++p;
            }
            if (*token == '/') {
                row[3] = token - data;
                row[4] = p - token;
            }
        }
        if (p == end) return false;
        // Android regex whitespace rules are Unicode-aware. Let the reference
        // parser tokenize this line; the last two fields now span the full row.
        if (!ascii) {
            row[2] = -1;
            row[3] = line - data;
            row[4] = p - line;
        }
        ++p;
    }
    return p == end;
}

}  // namespace da_maps
