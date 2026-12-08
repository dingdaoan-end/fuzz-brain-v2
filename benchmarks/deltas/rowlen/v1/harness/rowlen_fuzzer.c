/*
 * rowlen_fuzzer.c -- libFuzzer-style harness for the RLEN plane decoder.
 *
 * Contract used by every AFC-L target: export LLVMFuzzerTestOneInput, define no
 * main, take the whole input as one image.
 */
#include <stddef.h>
#include <stdint.h>

#include "rowlen.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  (void)rowlen_run(data, size);
  return 0;
}
