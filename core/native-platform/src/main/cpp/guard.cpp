#include <jni.h>
#include <memory>

// P0-FR-006. The other share is generated from the signing certificate and DEX
// inputs before packaging. The mask is an encoding, not a trust anchor.
extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_detectany_core_nativeplatform_GuardJni_decodeBaseline(JNIEnv *env, jobject, jbyteArray encoded) {
    constexpr jsize size = 36;
    if (!encoded || env->GetArrayLength(encoded) != size) return nullptr;
    jbyte bytes[size];
    env->GetByteArrayRegion(encoded, 0, size, bytes);
    for (jsize i = 0; i < size; ++i) bytes[i] ^= static_cast<jbyte>(0x5a + i * 73);
    jbyteArray result = env->NewByteArray(size);
    if (result) env->SetByteArrayRegion(result, 0, size, bytes);
    return result;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_detectany_core_nativeplatform_GuardJni_constantTimeEquals(JNIEnv *env, jobject,
                                                          jbyteArray ja, jbyteArray jb) {
    const jsize na = env->GetArrayLength(ja);
    const jsize nb = env->GetArrayLength(jb);
    if (na <= 0 || nb <= 0 || na != nb) return JNI_FALSE;
    std::unique_ptr<unsigned char[]> a(new unsigned char[na]);
    std::unique_ptr<unsigned char[]> b(new unsigned char[na]);
    env->GetByteArrayRegion(ja, 0, na, reinterpret_cast<jbyte *>(a.get()));
    env->GetByteArrayRegion(jb, 0, na, reinterpret_cast<jbyte *>(b.get()));
    unsigned char diff = 0;
    for (jsize i = 0; i < na; i++) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return diff == 0 ? JNI_TRUE : JNI_FALSE;
}
