/*
 * bitconf_fuzzer.c -- libFuzzer-style harness for the BCAP endpoint.
 *
 * Contract used by every AFC-L target: export LLVMFuzzerTestOneInput, define no
 * main, take the whole input as one protocol message.
 */
#include <stddef.h>
#include <stdint.h>

#include "bitconf.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  (void)bitconf_run(data, size);
  return 0;
}
