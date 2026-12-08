/*
 * hdrlen_fuzzer.c -- libFuzzer-style harness for the HLEN chain decoder.
 *
 * Contract used by every AFC-L target: export LLVMFuzzerTestOneInput, define no
 * main, take the whole input as one message.
 */
#include <stddef.h>
#include <stdint.h>

#include "hdrlen.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  (void)hdrlen_run(data, size);
  return 0;
}
