#include <dlfcn.h>
#include <jni.h>
#include <cstring>

// Debug only. No library load, mapping walk or address leaves this function.
extern "C" JNIEXPORT jstring JNICALL
Java_com_detectany_collectors_virtualenv_ModuleReader_location(JNIEnv* env, jobject) {
    Dl_info info{};
    const auto anchor = &Java_com_detectany_collectors_virtualenv_ModuleReader_location;
    if (!dladdr(reinterpret_cast<const void*>(anchor), &info) || !info.dli_fname) return nullptr;
    const size_t n = strnlen(info.dli_fname, 4097);
    if (n > 4096) return nullptr;
    for (size_t i = 0; i < n; i++) {
        const auto c = static_cast<unsigned char>(info.dli_fname[i]);
        if (c < 32 || c > 126) return nullptr;
    }
    return env->NewStringUTF(info.dli_fname);
}
