#include "../../debug/cpp/smaps_count.c"
#include <assert.h>

typedef struct {
    const void *data;
    jsize size;
} Array;

static jsize length(JNIEnv *env, jarray a) {
    (void)env;
    return ((Array *)a)->size;
}

static void longs(JNIEnv *env, jlongArray a, jsize from, jsize n, jlong *out) {
    (void)env;
    const Array *array = (Array *)a;
    assert(from >= 0 && n > 0 && from + n <= array->size);
    memcpy(out, (const jlong *)array->data + from, n * sizeof(jlong));
}

static void bytes(JNIEnv *env, jbyteArray a, jsize from, jsize n, jbyte *out) {
    (void)env;
    const Array *array = (Array *)a;
    assert(from >= 0 && n > 0 && from + n <= array->size);
    memcpy(out, (const jbyte *)array->data + from, n);
}

static jboolean exception(JNIEnv *env) {
    (void)env;
    return JNI_FALSE;
}

static int count(jlong *keys, int n, const char *input, int len) {
    static const struct JNINativeInterface_ api = {
        .GetArrayLength = length, .GetLongArrayRegion = longs,
        .GetByteArrayRegion = bytes, .ExceptionCheck = exception,
    };
    JNIEnv env = &api;
    Array targets = { keys, n }, data = { input, len };
    return Java_com_detectany_core_nativeplatform_ObservedSmaps_count(
        &env, NULL, (jlongArray)&targets, (jbyteArray)&data);
}

int main(void) {
    jlong keys[] = {0x1000, 0x4000};
    const char rows[] = "\n1000-2000 r-xp\nPrivate_Dirty: 1 kB\n"
        "3000-4000 rw-p\nPrivate_Dirty: 1 kB\n"
        "4000-5000 r-xp\nPrivate_Dirty:\t77 kB\n"
        "1000-2000 r-xp\nPrivate_Dirty: 0 kB";
    char block[MAX_LINE + sizeof(rows) + 1];
    for (int pad = 0; pad <= MAX_LINE + 1; ++pad) {
        memset(block, 'a', pad);
        memcpy(block + pad, rows, sizeof(rows));
        assert(count(keys, 2, block, pad + sizeof(rows) - 1) == (pad > MAX_LINE ? -1 : 1));
    }
    assert(count(keys, 0, rows, sizeof(rows) - 1) == 0);
    assert(count(keys, 2, rows, sizeof(rows)) == -1);
    assert(count(keys, 2, rows, 0) == -1);
    assert(count(keys, 2, rows, MAX_BYTES + 1) == -1);
    assert(count(keys, MAX_TARGETS + 1, rows, sizeof(rows) - 1) == -1);
    keys[1] = keys[0];
    assert(count(keys, 2, rows, sizeof(rows) - 1) == -1);
    return 0;
}
