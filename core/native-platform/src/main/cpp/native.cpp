#include <dlfcn.h>
#include <fcntl.h>
#include <jni.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <algorithm>
#include <memory>
#include <new>
#include <string>
#include <vector>

#include "maps_parser.h"

// Internal declarations for the native bridge.
long da_svc_fstatat(int dirfd, const char *path, struct stat *st, int flags);
long da_libc_fstatat(int dirfd, const char *path, struct stat *st, int flags);
long da_svc_faccessat(int dirfd, const char *path, int mode);
long da_libc_faccessat(int dirfd, const char *path, int mode);
bool da_svc_nr_allowed(long nr);
unsigned long da_elf_export_value(const char *path, const char *symbol);
unsigned long da_maps_base(const char *path);
int da_prop_list(std::vector<std::string> *out);
int da_prop_get(const char *key, char *buf, size_t buf_size, int *metadata);

// Shared syscall and ELF entry points.
long da_svc_statfs(const char *path, unsigned long *f_type, unsigned long *bsize, unsigned long *blocks);
int da_supercall_timing(long *out_truncate_ns, long *out_ftruncate_ns, long *out_getpid_ns, int iterations);
int da_fd_names(std::vector<std::string> *out);
int da_ksu_probe(long magic1, long magic2, long magic3, long arg4,
                 long *ret, int *err, std::vector<std::string> *new_fds);
int da_apatch_probe(const char *key, long ver_and_cmd, long *ret, int *err, long *elapsed_ns);
long da_selinux_label_probe(const char *label, int *out_errno);
long da_legacy_prctl_probe(long option, long arg2, long arg3, long arg4, long arg5);
int da_nativebridge_error();
long da_mem_read(unsigned long addr, void *buf, size_t len);
long da_text_read(unsigned long addr, void *buf, size_t len);
int da_solist(std::vector<std::string> *out);
int da_rwx_self_probe();
int da_read_self_file(const char *path, size_t max_len, std::vector<char> *out);
int da_thread_comms(std::vector<std::string> *out);
long da_elf_read_at_vaddr(const char *path, unsigned long vaddr, unsigned char *buf, size_t len);
int da_elf_relocations(const char *path, std::vector<std::string> *out);

#define DA_PKG(method) Java_com_detectany_core_nativeplatform_##method

extern "C" JNIEXPORT jint JNI_OnLoad(JavaVM * /*vm*/, void * /*reserved*/) {
    return JNI_VERSION_1_6;
}

// ---------- NativePlatform ----------

extern "C" JNIEXPORT jstring JNICALL DA_PKG(NativePlatform_nativeVersion)(JNIEnv *env, jobject) {
    return env->NewStringUTF("detectany-native/0.2.0");
}

// Encode the syscall result and error for Kotlin.

static jlongArray pack_stat(JNIEnv *env, long ret, int errnoValue, const struct stat &st) {
    jlong out[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    if (ret == 0) {
        out[0] = 0;
        out[2] = static_cast<jlong>(st.st_dev);
        out[3] = static_cast<jlong>(st.st_ino);
        out[4] = static_cast<jlong>(st.st_mode);
        out[5] = static_cast<jlong>(st.st_uid);
        out[6] = static_cast<jlong>(st.st_gid);
        out[7] = static_cast<jlong>(st.st_size);
        out[8] = static_cast<jlong>(st.st_mtime);
    } else {
        out[0] = 1;
        out[1] = errnoValue;
    }
    jlongArray arr = env->NewLongArray(9);
    env->SetLongArrayRegion(arr, 0, 9, out);
    return arr;
}

static jlongArray stat_common(JNIEnv *env, jstring jpath, long (*fn)(int, const char *, struct stat *, int), bool rawSvc) {
    const char *path = env->GetStringUTFChars(jpath, nullptr);
    struct stat st = {};
    errno = 0;
    const long ret = fn(AT_FDCWD, path, &st, 0);
    int e = errno;
    if (rawSvc && ret != 0 && ret >= -4095L) {
        e = static_cast<int>(-ret);  // Direct calls do not set libc errno.
    }
    env->ReleaseStringUTFChars(jpath, path);
    return pack_stat(env, ret, e, st);
}

extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(SyscallJni_statSvc)(JNIEnv *env, jobject, jstring jpath) {
    return stat_common(env, jpath, da_svc_fstatat, true);
}

extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(SyscallJni_statLibc)(JNIEnv *env, jobject, jstring jpath) {
    return stat_common(env, jpath, da_libc_fstatat, false);
}

static jlongArray access_common(JNIEnv *env, jstring jpath, jint mode, long (*fn)(int, const char *, int), bool rawSvc) {
    const char *path = env->GetStringUTFChars(jpath, nullptr);
    errno = 0;
    const long ret = fn(AT_FDCWD, path, static_cast<int>(mode));
    int e = errno;
    if (rawSvc && ret != 0 && ret >= -4095L) {
        e = static_cast<int>(-ret);
    }
    env->ReleaseStringUTFChars(jpath, path);
    jlong out[2] = {(ret == 0) ? 0LL : 1LL, e};
    jlongArray arr = env->NewLongArray(2);
    env->SetLongArrayRegion(arr, 0, 2, out);
    return arr;
}

extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(SyscallJni_accessSvc)(JNIEnv *env, jobject, jstring jpath, jint mode) {
    return access_common(env, jpath, mode, da_svc_faccessat, true);
}

extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(SyscallJni_accessLibc)(JNIEnv *env, jobject, jstring jpath, jint mode) {
    return access_common(env, jpath, mode, da_libc_faccessat, false);
}

extern "C" JNIEXPORT jboolean JNICALL DA_PKG(SyscallJni_svcNrAllowed)(JNIEnv *, jobject, jlong nr) {
    return da_svc_nr_allowed(nr) ? JNI_TRUE : JNI_FALSE;
}

// Read symbols from the ELF file.

extern "C" JNIEXPORT jlong JNICALL DA_PKG(ElfJni_exportValue)(JNIEnv *env, jobject, jstring jpath, jstring jsymbol) {
    const char *path = env->GetStringUTFChars(jpath, nullptr);
    const char *symbol = env->GetStringUTFChars(jsymbol, nullptr);
    const unsigned long value = da_elf_export_value(path, symbol);
    env->ReleaseStringUTFChars(jsymbol, symbol);
    env->ReleaseStringUTFChars(jpath, path);
    return static_cast<jlong>(value);
}

extern "C" JNIEXPORT jlong JNICALL DA_PKG(ElfJni_mappedBase)(JNIEnv *env, jobject, jstring jpath) {
    const char *path = env->GetStringUTFChars(jpath, nullptr);
    const unsigned long base = da_maps_base(path);
    env->ReleaseStringUTFChars(jpath, path);
    return static_cast<jlong>(base);
}

// Use dlsym only as an independent test reference.
extern "C" JNIEXPORT jlong JNICALL DA_PKG(ElfJni_dlsymAddress)(JNIEnv *env, jobject, jstring jsymbol) {
    const char *symbol = env->GetStringUTFChars(jsymbol, nullptr);
    void *addr = dlsym(RTLD_DEFAULT, symbol);
    env->ReleaseStringUTFChars(jsymbol, symbol);
    return reinterpret_cast<jlong>(addr);
}

// Native collector adapters.

extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(SyscallJni_statfsSvc)(JNIEnv *env, jobject, jstring jpath) {
    const char *path = env->GetStringUTFChars(jpath, nullptr);
    unsigned long f_type = 0, bsize = 0, blocks = 0;
    const long r = da_svc_statfs(path, &f_type, &bsize, &blocks);
    // Direct svc returns -errno without updating libc's thread-local errno.
    const int e = (r < 0 && r >= -4095L) ? static_cast<int>(-r) : 0;
    env->ReleaseStringUTFChars(jpath, path);
    jlong out[5] = {(r == 0) ? 0LL : 1LL, e, static_cast<jlong>(f_type), static_cast<jlong>(bsize), static_cast<jlong>(blocks)};
    jlongArray arr = env->NewLongArray(5);
    env->SetLongArrayRegion(arr, 0, 5, out);
    return arr;
}

static jobjectArray to_string_array(JNIEnv *env, const std::vector<std::string> &v) {
    const jclass stringCls = env->FindClass("java/lang/String");
    const jobjectArray arr = env->NewObjectArray(static_cast<jsize>(v.size()), stringCls, nullptr);
    for (size_t i = 0; i < v.size(); i++) {
        env->SetObjectArrayElement(arr, static_cast<jsize>(i), env->NewStringUTF(v[i].c_str()));
    }
    return arr;
}

extern "C" JNIEXPORT jobjectArray JNICALL DA_PKG(ProbeJni_fdNames)(JNIEnv *env, jobject) {
    std::vector<std::string> names;
    da_fd_names(&names);
    return to_string_array(env, names);
}

// The first string encodes status. Remaining entries identify new descriptors.
extern "C" JNIEXPORT jobjectArray JNICALL DA_PKG(ProbeJni_ksuProbe)(JNIEnv *env, jobject,
                                                                    jlong m1, jlong m2, jlong m3, jlong arg4) {
    long ret = 0;
    int err = 0;
    std::vector<std::string> new_fds;
    // Preserve -2 for a restricted operation. Zeroed return and error fields alone would falsely
    // indicate completion.
    const int pr = da_ksu_probe(m1, m2, m3, arg4, &ret, &err, &new_fds);
    std::vector<std::string> out;
    char head[96];
    if (pr == -2) {
        snprintf(head, sizeof(head), "undetermined=seccomp;ret=%ld;errno=%d", ret, err);
    } else {
        snprintf(head, sizeof(head), "ret=%ld;errno=%d;complete=%d", ret, err, pr == 0);
    }
    out.emplace_back(head);
    for (const auto &f : new_fds) out.push_back(f);
    return to_string_array(env, out);
}

extern "C" JNIEXPORT jstring JNICALL DA_PKG(ProbeJni_compiledAbi)(JNIEnv *env, jobject) {
#if defined(__aarch64__)
    return env->NewStringUTF("arm64-v8a");
#elif defined(__arm__)
    return env->NewStringUTF("armeabi-v7a");
#else
    return env->NewStringUTF("unknown");
#endif
}

extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(ProbeJni_apatchProbe)(JNIEnv *env, jobject,
                                                                     jstring jkey, jlong cmd) {
    const char *key = env->GetStringUTFChars(jkey, nullptr);
    long ret = 0, elapsed = 0;
    int err = 0;
    da_apatch_probe(key, cmd, &ret, &err, &elapsed);
    env->ReleaseStringUTFChars(jkey, key);
    jlong out[3] = {ret, err, elapsed};
    jlongArray arr = env->NewLongArray(3);
    env->SetLongArrayRegion(arr, 0, 3, out);
    return arr;
}

extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(ProbeJni_selinuxLabelProbe)(JNIEnv *env, jobject, jstring jlabel) {
    const char *label = env->GetStringUTFChars(jlabel, nullptr);
    int e = 0;
    const long r = da_selinux_label_probe(label, &e);
    env->ReleaseStringUTFChars(jlabel, label);
    jlong out[2] = {r, e};
    jlongArray arr = env->NewLongArray(2);
    env->SetLongArrayRegion(arr, 0, 2, out);
    return arr;
}

extern "C" JNIEXPORT jint JNICALL DA_PKG(ProbeJni_nativebridgeError)(JNIEnv *, jobject) {
    return da_nativebridge_error();
}

extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(ProbeJni_prctlProbe)(JNIEnv *env, jobject,
                                                                     jlong option, jlong a2, jlong a3, jlong a4, jlong a5) {
    errno = 0;
    const long r = da_legacy_prctl_probe(option, a2, a3, a4, a5);
    const int e = errno;
    jlong out[2] = {r, e};
    jlongArray arr = env->NewLongArray(2);
    env->SetLongArrayRegion(arr, 0, 2, out);
    return arr;
}

extern "C" JNIEXPORT jbyteArray JNICALL DA_PKG(ProbeJni_memRead)(JNIEnv *env, jobject, jlong addr, jint len) {
    if (len <= 0 || len > 65536) return nullptr;
    std::vector<unsigned char> buf(static_cast<size_t>(len));
    const long n = da_mem_read(static_cast<unsigned long>(addr), buf.data(), buf.size());
    if (n <= 0) return nullptr;
    const jbyteArray arr = env->NewByteArray(static_cast<jsize>(n));
    env->SetByteArrayRegion(arr, 0, static_cast<jsize>(n), reinterpret_cast<const jbyte *>(buf.data()));
    return arr;
}

extern "C" JNIEXPORT jbyteArray JNICALL DA_PKG(ProbeJni_textRead)(JNIEnv *env, jobject, jlong addr, jint len) {
    if (len <= 0 || len > 65536) return nullptr;
    std::vector<unsigned char> buf(static_cast<size_t>(len));
    const long n = da_text_read(static_cast<unsigned long>(addr), buf.data(), buf.size());
    if (n <= 0) return nullptr;
    const jbyteArray arr = env->NewByteArray(static_cast<jsize>(n));
    env->SetByteArrayRegion(arr, 0, static_cast<jsize>(n), reinterpret_cast<const jbyte *>(buf.data()));
    return arr;
}

extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(ProbeJni_supercallTiming)(JNIEnv *env, jobject, jint iterations) {
    long tr = 0, ftr = 0, pid = 0;
    da_supercall_timing(&tr, &ftr, &pid, iterations);
    jlong out[3] = {tr, ftr, pid};
    jlongArray arr = env->NewLongArray(3);
    env->SetLongArrayRegion(arr, 0, 3, out);
    return arr;
}

extern "C" JNIEXPORT jobjectArray JNICALL DA_PKG(ProbeJni_solist)(JNIEnv *env, jobject) {
    std::vector<std::string> list;
    da_solist(&list);
    return to_string_array(env, list);
}

extern "C" JNIEXPORT jint JNICALL DA_PKG(ProbeJni_rwxSelfProbe)(JNIEnv *, jobject) {
    return da_rwx_self_probe();
}

// One byte buffer in, one flat array out. No per-row JNI calls or modified UTF-8.
extern "C" JNIEXPORT jlongArray JNICALL DA_PKG(ProbeJni_parseMaps)(JNIEnv *env, jobject, jbyteArray input) {
    if (!input) return nullptr;
    const size_t length = env->GetArrayLength(input);
    if (!length || length > da_maps::kMaxBytes) return nullptr;
    jbyte *bytes = env->GetByteArrayElements(input, nullptr);
    if (!bytes) return nullptr;
    const size_t rows = std::count(bytes, bytes + length, '\n');
    const size_t count = rows * da_maps::kFields;
    std::unique_ptr<int64_t[]> fields;
    if (rows && rows <= da_maps::kMaxRows) fields.reset(new (std::nothrow) int64_t[count]);
    const bool valid = fields && da_maps::parse(reinterpret_cast<const char *>(bytes), length, fields.get(), rows);
    env->ReleaseByteArrayElements(input, bytes, JNI_ABORT);
    if (!valid) return nullptr;
    const auto result = env->NewLongArray(static_cast<jsize>(count));
    if (result) env->SetLongArrayRegion(result, 0, static_cast<jsize>(count), fields.get());
    return result;
}

// Read small process files and signal when the JVM reader is needed.
extern "C" JNIEXPORT jbyteArray JNICALL DA_PKG(ProbeJni_readSelfFile)(JNIEnv *env, jobject,
                                                                       jstring jpath, jint maxLen) {
    if (maxLen <= 0 || maxLen > 8 * 1024 * 1024) return nullptr;
    const char *path = env->GetStringUTFChars(jpath, nullptr);
    std::vector<char> buf;
    const int rc = da_read_self_file(path, static_cast<size_t>(maxLen), &buf);
    env->ReleaseStringUTFChars(jpath, path);
    if (rc != 0 || buf.empty()) return nullptr;
    const jbyteArray arr = env->NewByteArray(static_cast<jsize>(buf.size()));
    env->SetByteArrayRegion(arr, 0, static_cast<jsize>(buf.size()), reinterpret_cast<const jbyte *>(buf.data()));
    return arr;
}

// Enumerate thread names and signal when the JVM reader is needed.
extern "C" JNIEXPORT jobjectArray JNICALL DA_PKG(ProbeJni_threadComms)(JNIEnv *env, jobject) {
    std::vector<std::string> comms;
    if (da_thread_comms(&comms) != 0) return nullptr;
    return to_string_array(env, comms);
}

// ELF operations for code integrity.

extern "C" JNIEXPORT jbyteArray JNICALL DA_PKG(ElfJni_readAtVaddr)(JNIEnv *env, jobject,
                                                                   jstring jpath, jlong vaddr, jint len) {
    const char *path = env->GetStringUTFChars(jpath, nullptr);
    std::vector<unsigned char> buf(static_cast<size_t>(len));
    const long n = da_elf_read_at_vaddr(path, static_cast<unsigned long>(vaddr), buf.data(), buf.size());
    env->ReleaseStringUTFChars(jpath, path);
    if (n <= 0) return nullptr;
    const jbyteArray arr = env->NewByteArray(static_cast<jsize>(n));
    env->SetByteArrayRegion(arr, 0, static_cast<jsize>(n), reinterpret_cast<const jbyte *>(buf.data()));
    return arr;
}

extern "C" JNIEXPORT jobjectArray JNICALL DA_PKG(ElfJni_relocations)(JNIEnv *env, jobject, jstring jpath) {
    const char *path = env->GetStringUTFChars(jpath, nullptr);
    std::vector<std::string> relocs;
    da_elf_relocations(path, &relocs);
    env->ReleaseStringUTFChars(jpath, path);
    return to_string_array(env, relocs);
}

// Android property access.

extern "C" JNIEXPORT jobjectArray JNICALL DA_PKG(PropJni_propList)(JNIEnv *env, jobject) {
    std::vector<std::string> props;
    da_prop_list(&props);
    const jclass stringCls = env->FindClass("java/lang/String");
    const jobjectArray arr = env->NewObjectArray(static_cast<jsize>(props.size()), stringCls, nullptr);
    for (size_t i = 0; i < props.size(); i++) {
        env->SetObjectArrayElement(arr, static_cast<jsize>(i), env->NewStringUTF(props[i].c_str()));
    }
    return arr;
}

static jstring read_property(JNIEnv *env, jstring jkey, jintArray meta) {
    if (!jkey || (meta && env->GetArrayLength(meta) != 3)) return nullptr;
    const char *key = env->GetStringUTFChars(jkey, nullptr);
    if (!key) return nullptr;
    char value[PROP_VALUE_MAX];
    int info[3]{};
    const int rc = da_prop_get(key, value, sizeof(value), meta ? info : nullptr);
    env->ReleaseStringUTFChars(jkey, key);
    if (rc != 0) return nullptr;
    if (meta) {
        env->SetIntArrayRegion(meta, 0, 3, info);
        if (env->ExceptionCheck()) return nullptr;
    }
    return env->NewStringUTF(value);
}

extern "C" JNIEXPORT jstring JNICALL DA_PKG(PropJni_propGet)(JNIEnv *env, jobject, jstring key) {
    return read_property(env, key, nullptr);
}

#if defined(DA_PILOT) || defined(DA_ONLINE)
extern "C" JNIEXPORT jstring JNICALL DA_PKG(ObservedProperty_read)(JNIEnv *env, jobject, jstring key, jintArray meta) {
    return read_property(env, key, meta);
}

#endif

#ifdef DA_PILOT
int da_prop_fixture(size_t length, char *buf, size_t size, int *metadata);
extern "C" JNIEXPORT jintArray JNICALL DA_PKG(ObservedProperty_fixture)(JNIEnv *env, jobject, jint length) {
    int info[3]{};
    char buf[PROP_VALUE_MAX];
    if (da_prop_fixture(length, buf, sizeof(buf), info) != 0) return nullptr;
    jintArray result = env->NewIntArray(3);
    if (result) env->SetIntArrayRegion(result, 0, 3, info);
    return result;
}
#endif
