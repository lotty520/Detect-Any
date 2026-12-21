#include <errno.h>
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <memory>

#include "svc_arch.h"

long da_raw_ptrace(long request, long pid, long addr, long data);

// P0-FR-006. The other share is generated from the signing certificate and DEX
// inputs before packaging. The mask is an encoding, not a trust anchor.
extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_detectany_selfguard_GuardJni_decodeBaseline(JNIEnv *env, jobject, jbyteArray encoded) {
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
Java_com_detectany_selfguard_GuardJni_constantTimeEquals(JNIEnv *env, jobject,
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

// ---- 调试器探针（任务 6.2）：fork 子进程 PTRACE_ATTACH 父进程 ----
// 父进程已被调试器附加时，子进程的 ATTACH 返回 -EPERM。
// 返回：0 = 无调试器；1 = 有调试器；-1 = 探针不可执行。
extern "C" JNIEXPORT jint JNICALL
Java_com_detectany_selfguard_GuardJni_debuggerProbe(JNIEnv *env, jobject) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    const pid_t parent = getppid();
    const pid_t child = fork();
    if (child < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (child == 0) {
        close(pipefd[0]);
        errno = 0;
        const long r = da_raw_ptrace(16 /*PTRACE_ATTACH*/, parent, 0, 0);
        int flag;
        if (r == 0) {
            int status = 0;
            waitpid(parent, &status, 0);
            da_raw_ptrace(17 /*PTRACE_DETACH*/, parent, 0, 0);
            flag = 0;
        } else if (errno == EPERM) {
            flag = 1;  // 已被调试器占用
        } else {
            flag = -1;
        }
        const uint32_t v = static_cast<uint32_t>(flag);
        if (write(pipefd[1], &v, sizeof(v)) != static_cast<ssize_t>(sizeof(v))) _exit(3);
        _exit(0);
    }
    close(pipefd[1]);
    uint32_t v = 0xFFFFFFFFu;
    const ssize_t n = read(pipefd[0], &v, sizeof(v));
    close(pipefd[0]);
    int status = 0;
    waitpid(child, &status, 0);
    if (n != static_cast<ssize_t>(sizeof(v))) return -1;
    return static_cast<jint>(v);
}
