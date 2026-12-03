/*
 * Eva harness of src/pairing/bn254_pairing.c: zkvm_bn254_pairing on up to MaxPairs pairs of any bytes. The field
 * precompiles are calls with contracts (common/u256.h).
 */
#include "../../src/pairing/bn254_pairing.c"
#include "__fc_builtin.h"

enum
{
    MaxPairs = 3
};
static uint8_t Pairs[192 * MaxPairs];
static bool Verified;

void eva_bn254_pairing(void)
{
    for (unsigned i = 0; i < sizeof Pairs; i++)
        Pairs[i] = Frama_C_unsigned_char_interval(0, 255);
    size_t n = Frama_C_unsigned_int_interval(0, MaxPairs);
    /*@ split n; */
    zkvm_bn254_pairing(Pairs, n, &Verified);
}

/* The null pointers the entry point refuses: pairs, unless there are none, and the result. */
void eva_bn254_pairing_null(void)
{
    zkvm_bn254_pairing(Frama_C_nondet(0, 1) ? Pairs : 0, Frama_C_unsigned_int_interval(0, 1),
                       Frama_C_nondet(0, 1) ? &Verified : 0);
}
