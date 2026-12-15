#ifndef PK_HASH_H
#define PK_HASH_H

#include <stddef.h>
#include <stdint.h>

void pk_md5(const void *data, size_t len, uint8_t out[16]);
void pk_sha1(const void *data, size_t len, uint8_t out[20]);
void pk_sha256(const void *data, size_t len, uint8_t out[32]);
void pk_hex(const uint8_t *data, size_t len, char *out);

#endif /* PK_HASH_H */
