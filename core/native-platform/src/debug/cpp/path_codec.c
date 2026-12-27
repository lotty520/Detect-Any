// Test-only PathBatch v1 encoder. No allocation, callbacks or pointers retained across calls.
#include <jni.h>
#include <stdint.h>
#include <stddef.h>

enum { WIDTH = 10, MAX_ROWS = 64, MAX_BYTES = 4096 };

// Slots with zero indicate omitted kind/execute. Execute uses 1 for false and 2 for true.
static size_t encode(const jint *in, size_t count, uint8_t *out, size_t capacity) {
    if (!in || !out || !count || count > WIDTH * MAX_ROWS || count % WIDTH || capacity > MAX_BYTES) return 0;
    static const int maxima[WIDTH] = {64,64,9,9,9,3,2,7,7,9};
    size_t used = 0;
    for (size_t i = 0; i < count; i += WIDTH) {
        const jint *row = in + i;
        const int present = row[2] == 1;
        if ((row[5] != 0) != present || (row[6] != 0) != present) return 0;
        const size_t length = present ? 20 : 16;
        if (capacity - used < length + 2) return 0;
        out[used++] = 10;
        out[used++] = (uint8_t)length;
        for (int k = 0; k < WIDTH; k++) {
            if (!present && (k == 5 || k == 6)) continue;
            if (row[k] <= 0 || row[k] > maxima[k]) return 0;
            out[used++] = (uint8_t)((k + 1) << 3);
            out[used++] = (uint8_t)(row[k] - (k == 6));
        }
    }
    return used;
}

JNIEXPORT jbyteArray JNICALL
Java_com_detectany_core_nativeplatform_ObservedProperty_encodePaths(
    JNIEnv *env, jobject self, jintArray values, jint limit) {
    (void)self;
    if (!values || limit <= 0 || limit > MAX_BYTES) return NULL;
    jsize n = (*env)->GetArrayLength(env,values);
    if (n <= 0 || n > MAX_ROWS * WIDTH || n % WIDTH) return NULL;
    jint in[MAX_ROWS * WIDTH];
    uint8_t out[MAX_ROWS * 22];
    (*env)->GetIntArrayRegion(env,values,0,n,in);
    if ((*env)->ExceptionCheck(env)) return NULL;
    size_t capacity = (size_t)limit < sizeof(out) ? (size_t)limit : sizeof(out);
    size_t size = encode(in,(size_t)n,out,capacity);
    if (!size) return NULL;
    jbyteArray result = (*env)->NewByteArray(env,(jsize)size);
    if (result) (*env)->SetByteArrayRegion(env,result,0,(jsize)size,(const jbyte *)out);
    return result;
}
