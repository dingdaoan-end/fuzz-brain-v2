/*
 * tlsleap_fuzzer.c -- libFuzzer-style harness for the TLSP response parser.
 *
 * Contract used by every AFC-L target: export LLVMFuzzerTestOneInput, define no
 * main, take the whole input as one protocol frame.
 */
#include <stddef.h>
#include <stdint.h>

#include "tlsleap.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  (void)tlsleap_run(data, size);
  return 0;
}
