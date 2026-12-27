#include <dlfcn.h>
#include <errno.h>
#include <string.h>
#include <sys/system_properties.h>

#include <string>
#include <vector>

// Use the property read interface appropriate to the API level. A serial number is not a pointer.

namespace {

constexpr size_t kValueBuf = 256;

// Match the callback signature declared by bionic.
typedef void (*prop_cb_t)(void *cookie, const char *name, const char *value, uint32_t serial);
typedef void (*read_cb_fn)(const prop_info *pi, prop_cb_t callback, void *cookie);

read_cb_fn resolve_read_callback() {
    static const auto cached = reinterpret_cast<read_cb_fn>(
            dlsym(RTLD_DEFAULT, "__system_property_read_callback"));
    return cached;
}

struct ReadResult {
    char value[kValueBuf]{};
    size_t len = 0;
    bool truncated = false;
};

void read_via_callback(void *cookie, const char *name, const char *value, uint32_t /*serial*/) {
    auto *out = static_cast<ReadResult *>(cookie);
    out->len = strnlen(value, kValueBuf);
    out->truncated = out->len >= kValueBuf;
    const size_t copy = out->len < kValueBuf - 1 ? out->len : kValueBuf - 1;
    memcpy(out->value, value, copy);
    out->value[copy] = '\0';
}

ReadResult read_prop(const prop_info *pi) {
    ReadResult r;
    if (read_cb_fn cb = resolve_read_callback(); cb != nullptr) {
        cb(pi, read_via_callback, &r);
        return r;
    }
    // API 24 and 25 use the legacy fixed buffer.
    char value[PROP_VALUE_MAX]{};
    __system_property_read(pi, nullptr, value);
    const size_t len = strnlen(value, PROP_VALUE_MAX);
    r.len = len;
    r.truncated = len >= PROP_VALUE_MAX - 1;
    const size_t copy = len < kValueBuf - 1 ? len : kValueBuf - 1;
    memcpy(r.value, value, copy);
    r.value[copy] = '\0';
    return r;
}

void list_via_callback(void *cookie, const char *name, const char *value, uint32_t /*serial*/) {
    auto *out = static_cast<std::vector<std::string> *>(cookie);
    out->emplace_back(std::string(name) + "=" + std::string(value));
}

void trampoline(const prop_info *pi, void *cookie) {
    auto *out = static_cast<std::vector<std::string> *>(cookie);
    if (read_cb_fn cb = resolve_read_callback(); cb != nullptr) {
        cb(pi, list_via_callback, out);
        return;
    }
    char name[PROP_NAME_MAX];
    char value[PROP_VALUE_MAX];
    __system_property_read(pi, name, value);
    out->emplace_back(std::string(name) + "=" + std::string(value));
}

}  // namespace

// Export key-value pairs and allow callers to detect possible truncation.
int da_prop_list(std::vector<std::string> *out) {
    out->clear();
    return __system_property_foreach(trampoline, out);
}

// Metadata is local only. The source length is saturated at the callback buffer size.
static int copy_result(const ReadResult &r, char *buf, size_t buf_size, int *metadata) {
    if (!buf || !buf_size) return -EINVAL;
    const size_t available = r.len < kValueBuf ? r.len : kValueBuf - 1;
    const size_t copy = available < buf_size ? available : buf_size - 1;
    memcpy(buf, r.value, copy);
    buf[copy] = '\0';
    if (metadata) {
        metadata[0] = static_cast<int>(r.len);
        metadata[1] = static_cast<int>(copy);
        metadata[2] = (r.len >= kValueBuf ? 1 : r.truncated ? 2 : 0) | (copy < available ? 4 : 0);
    }
    return 0;
}

int da_prop_get(const char *key, char *buf, size_t buf_size, int *metadata) {
    const prop_info *pi = __system_property_find(key);
    if (pi == nullptr) return -ENOENT;
    return copy_result(read_prop(pi), buf, buf_size, metadata);
}

#ifdef DA_PILOT
int da_prop_fixture(size_t length, char *buf, size_t size, int *metadata) {
    if (length > kValueBuf) return -EINVAL;
    char value[kValueBuf + 1]{};
    memset(value, 'x', length);
    ReadResult result;
    read_via_callback(&result, nullptr, value, 0);
    return copy_result(result, buf, size, metadata);
}
#endif
