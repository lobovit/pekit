/*
 * Minimal unit tests for the pure helpers used by PeKit Native.
 *
 * The parser is exercised through smoke tests with real PE images in the
 * Makefile/CI gate; these tests cover deterministic primitives with known
 * vectors.
 */
#include "hash.h"
#include "pekit.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);                   \
            ++failures;                                                                            \
        }                                                                                          \
    } while (0)

static void check_hex(const uint8_t *digest, size_t len, const char *expected) {
    char hex[65];
    CHECK(len * 2u < sizeof(hex));
    pk_hex(digest, len, hex);
    CHECK(strcmp(hex, expected) == 0);
}

static void test_md5(void) {
    uint8_t digest[16];
    pk_md5("", 0u, digest);
    check_hex(digest, sizeof(digest), "d41d8cd98f00b204e9800998ecf8427e");
    pk_md5("abc", 3u, digest);
    check_hex(digest, sizeof(digest), "900150983cd24fb0d6963f7d28e17f72");
}

static void test_sha1(void) {
    uint8_t digest[20];
    pk_sha1("", 0u, digest);
    check_hex(digest, sizeof(digest), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    pk_sha1("abc", 3u, digest);
    check_hex(digest, sizeof(digest), "a9993e364706816aba3e25717850c26c9cd0d89d");
}

static void test_sha256(void) {
    uint8_t digest[32];
    pk_sha256("", 0u, digest);
    check_hex(digest, sizeof(digest),
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    pk_sha256("abc", 3u, digest);
    check_hex(digest, sizeof(digest),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

static void test_utf16(void) {
    static const uint8_t ascii[] = {'A', 0, 'B', 0, 0, 0};
    static const uint8_t latin1[] = {0xe9u, 0x00u, 0x00u, 0x00u};
    static const uint8_t emoji[] = {0x3du, 0xd8u, 0x00u, 0xdeu, 0x00u, 0x00u};
    static const uint8_t lone_high[] = {0x3du, 0xd8u, 0x00u, 0x00u};
    char out[32];

    CHECK(pk_utf16le_to_utf8(ascii, 2u, out, sizeof(out)) == 2u);
    CHECK(strcmp(out, "AB") == 0);

    CHECK(pk_utf16le_to_utf8(latin1, 1u, out, sizeof(out)) == 2u);
    CHECK(strcmp(out, "\xc3\xa9") == 0);

    CHECK(pk_utf16le_to_utf8(emoji, 2u, out, sizeof(out)) == 4u);
    CHECK(strcmp(out, "\xf0\x9f\x98\x80") == 0);

    CHECK(pk_utf16le_to_utf8(lone_high, 1u, out, sizeof(out)) == 3u);
    CHECK(strcmp(out, "\xef\xbf\xbd") == 0);
}

static void test_entropy(void) {
    uint8_t bytes[256];
    uint8_t zeros[1024];
    size_t i;

    for (i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t)i;
    memset(zeros, 0, sizeof(zeros));

    CHECK(pe_entropy(bytes, sizeof(bytes)) > 7.999);
    CHECK(pe_entropy(zeros, sizeof(zeros)) == 0.0);
    CHECK(pe_entropy(NULL, 0u) == 0.0);
}

int main(void) {
    test_md5();
    test_sha1();
    test_sha256();
    test_utf16();
    test_entropy();

    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
