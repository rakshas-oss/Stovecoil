#ifndef STOVECOIL_H
#define STOVECOIL_H

/*
 * Stovecoil native integration ABI — draft v1.
 *
 * This header is a contract proposal only; no exported ABI is implemented yet.
 * Keep the boundary versioned, length-delimited, and free of Rust-owned allocations.
 * The first Overhauled integration should exchange immutable assessment requests
 * and structured evidence records. It must not expose arbitrary command execution.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define STOVECOIL_ABI_VERSION 1u

typedef struct stovecoil_request_v1 {
    uint32_t abi_version;
    uint32_t struct_size;
    const uint8_t *request_bytes;
    size_t request_len;
} stovecoil_request_v1;

typedef struct stovecoil_result_v1 {
    uint32_t abi_version;
    uint32_t status_code;
    const uint8_t *evidence_bytes;
    size_t evidence_len;
} stovecoil_result_v1;

/* Planned API; declarations become active only when the implementation ships. */

#ifdef __cplusplus
}
#endif

#endif /* STOVECOIL_H */
