#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <net/if.h>
#include <sys/socket.h>
#if defined(__APPLE__)
#include <netinet/in.h>
#endif

#include <openssl/sha.h>

int foxy_hawk_payload_digest(const uint8_t *body, size_t body_len, uint8_t *out, size_t out_len) {
    static const uint8_t prefix[] = "hawk.1.payload\napplication/json\n";
    static const uint8_t suffix = '\n';
    if (out == NULL || out_len != 32 || (body == NULL && body_len != 0)) {
        return 0;
    }
    SHA256_CTX ctx;
    if (SHA256_Init(&ctx) != 1) {
        return 0;
    }
    if (SHA256_Update(&ctx, prefix, sizeof(prefix) - 1) != 1) {
        return 0;
    }
    if (body_len != 0 && SHA256_Update(&ctx, body, body_len) != 1) {
        return 0;
    }
    if (SHA256_Update(&ctx, &suffix, 1) != 1) {
        return 0;
    }
    return SHA256_Final(out, &ctx) == 1 ? 1 : 0;
}

int32_t foxy_env_var(const uint8_t *name, size_t name_len, uint8_t *out, size_t out_len) {
    char key[128];
    if (name == NULL || out == NULL || name_len == 0 || name_len >= sizeof(key)) {
        return -1;
    }
    if (memchr(name, '\0', name_len) != NULL) {
        return -1;
    }
    memcpy(key, name, name_len);
    key[name_len] = '\0';
    const char *value = getenv(key);
    if (value == NULL) {
        return -1;
    }
    size_t len = strlen(value);
    if (len == 0 || len > out_len) {
        return -1;
    }
    memcpy(out, value, len);
    return (int32_t)len;
}

static int32_t foxy_interface_name(const uint8_t *name, size_t len, char *out) {
    if (name == NULL || len == 0 || len >= IFNAMSIZ || out == NULL) {
        return 1;
    }
    if (memchr(name, '\0', len) != NULL) {
        return 1;
    }
    memcpy(out, name, len);
    out[len] = '\0';
    return 0;
}

int32_t foxy_interface_check(const uint8_t *name, size_t len) {
    char ifname[IFNAMSIZ];
    if (foxy_interface_name(name, len, ifname) != 0) {
        return 1;
    }
    return if_nametoindex(ifname) == 0 ? 2 : 0;
}

int32_t foxy_bind_interface(int32_t fd, int32_t family, const uint8_t *name, size_t len) {
    char ifname[IFNAMSIZ];
    if (fd < 0) {
        return 3;
    }
    int32_t check = foxy_interface_name(name, len, ifname);
    if (check != 0) {
        return check;
    }
#if defined(__linux__)
    (void)family;
    return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)(len + 1)) == 0 ? 0 : 4;
#elif defined(__APPLE__)
    int32_t index = (int32_t)if_nametoindex(ifname);
    if (index == 0) {
        return 2;
    }
    if (family != 4 && family != 6) {
        return 5;
    }
    int level = family == 4 ? IPPROTO_IP : IPPROTO_IPV6;
    int option = family == 4 ? IP_BOUND_IF : IPV6_BOUND_IF;
    return setsockopt(fd, level, option, &index, (socklen_t)sizeof(index)) == 0 ? 0 : 4;
#else
    (void)fd;
    (void)family;
    (void)len;
    return 5;
#endif
}
