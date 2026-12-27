// Pilot only. Match the first maps row for each supplied start and the final dirty value.
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

enum { MAX_TARGETS = 1024, MAX_BYTES = 16 * 1024 * 1024, MAX_LINE = 8192, CHUNK = 8192 };
typedef struct {
    jlong starts[MAX_TARGETS];
    unsigned char dirty[MAX_TARGETS];
    int count, index, has_header, has_dirty;
} Scan;

static int process(Scan *scan, char *line) {
    static const char key[] = "Private_Dirty:";
    if (strncmp(line, key, sizeof(key) - 1) == 0) {
        if (!scan->has_header) return 0;
        const char *value = line + sizeof(key) - 1;
        while (*value == ' ' || *value == '\t') ++value;
        if (*value < '0' || *value > '9') return 0;
        char *end = NULL;
        errno = 0;
        long long kb = strtoll(value, &end, 10);
        if (errno || (*end && *end != ' ' && *end != '\t')) return 0;
        scan->has_dirty = 1;
        if (scan->index >= 0) scan->dirty[scan->index] = kb > 0;
        return 1;
    }
    // A dash in a path or another value is not a mapping header.
    size_t token = strcspn(line, " \t");
    const char *dash = memchr(line, '-', token);
    if (!dash) return 1;
    scan->index = -1;
    errno = 0;
    char *end = NULL;
    unsigned long long addr = strtoull(line, &end, 16);
    if (errno || end != dash || dash == line || addr > INT64_MAX) return 0;
    scan->has_header = 1;
    int lo = 0, hi = scan->count;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (scan->starts[mid] < (jlong)addr) lo = mid + 1;
        else hi = mid;
    }
    if (lo < scan->count && scan->starts[lo] == (jlong)addr) scan->index = lo;
    return 1;
}

JNIEXPORT jint JNICALL
Java_com_detectany_core_nativeplatform_ObservedSmaps_count(
        JNIEnv *env, jobject self, jlongArray targets, jbyteArray fixture) {
    (void)self;
    if (!targets) return -1;
    Scan scan = { .index = -1 };
    scan.count = (*env)->GetArrayLength(env, targets);
    if (scan.count > MAX_TARGETS) return -1;
    if (scan.count) (*env)->GetLongArrayRegion(env, targets, 0, scan.count, scan.starts);
    if ((*env)->ExceptionCheck(env)) return -1;
    for (int i = 0; i < scan.count; ++i)
        if (scan.starts[i] < 0 || (i && scan.starts[i-1] >= scan.starts[i])) return -1;

    size_t size = fixture ? (size_t)(*env)->GetArrayLength(env, fixture) : 0;
    if (size > MAX_BYTES) return -1;
    FILE *in = fixture ? NULL : fopen("/proc/self/smaps", "re");
    if (!fixture && !in) return -1;
    char bytes[CHUNK], line[MAX_LINE + 1];
    size_t used = 0, total = 0;
    int result = -1;
    for (;;) {
        size_t n;
        if (in) {
            n = fread(bytes, 1, sizeof(bytes), in);
            if (ferror(in)) goto done;
        } else {
            n = size - total;
            if (n > sizeof(bytes)) n = sizeof(bytes);
            if (n) (*env)->GetByteArrayRegion(env, fixture, total, n, (jbyte *)bytes);
            if ((*env)->ExceptionCheck(env)) goto done;
        }
        if (!n) break;
        total += n;
        if (total > MAX_BYTES || memchr(bytes, 0, n)) goto done;
        size_t offset = 0;
        while (offset < n) {
            const char *p = bytes + offset;
            const char *newline = memchr(p, '\n', n - offset);
            size_t len = newline ? (size_t)(newline - p) : n - offset;
            if (len > MAX_LINE - used) goto done;
            memcpy(line + used, p, len);
            used += len;
            offset += len;
            if (newline) {
                line[used] = 0;
                if (!process(&scan, line)) goto done;
                used = 0;
                ++offset;
            }
        }
    }
    if (!total) goto done;
    line[used] = 0;
    if (used && !process(&scan, line)) goto done;
    if (!scan.has_dirty) goto done;
    result = 0;
    for (int i = 0; i < scan.count; ++i) result += scan.dirty[i];
done:
    if (in) fclose(in);
    return result;
}
