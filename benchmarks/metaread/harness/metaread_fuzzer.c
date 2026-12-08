/*
 * metaread_fuzzer.c -- libFuzzer-style harness for the metadata protocol.
 *
 * Contract used by every AFC-L target: export LLVMFuzzerTestOneInput, define no
 * main, take the whole input as the file image.
 */
#include <stddef.h>
#include <stdint.h>

#include "metaread.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  (void)metaread_process(data, size);
  return 0;
}
