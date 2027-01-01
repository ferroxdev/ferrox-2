#include <stddef.h>
#include <stdint.h>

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
