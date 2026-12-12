/* Compile the firmware parser against mbedtls 2.28.
 *
 * rvf_parser.c calls the mbedtls 3 names (mbedtls_sha256, mbedtls_sha256_starts,
 * ...), which return int. Ubuntu's libmbedcrypto 2.28.8 implements those
 * operations as mbedtls_sha256_ret / mbedtls_sha256_*_ret. is224 == 0 selects
 * SHA-256 (mbedtls/sha256.h). The header is included before the renames so
 * its declarations stay intact; only the calls in rvf_parser.c are mapped.
 */
#include <mbedtls/sha256.h>

#define mbedtls_sha256_starts mbedtls_sha256_starts_ret
#define mbedtls_sha256_update mbedtls_sha256_update_ret
#define mbedtls_sha256_finish mbedtls_sha256_finish_ret
#define mbedtls_sha256        mbedtls_sha256_ret

#include "../../main/rvf_parser.c"
