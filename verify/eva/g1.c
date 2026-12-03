/*
 * Eva harness of src/bn254/g1.c: zkvm_bn254_g1_add and zkvm_bn254_g1_mul on any input bytes. The point precompiles
 * are calls with contracts (common/u256.h).
 */
#include "../../src/bn254/g1.c"
#include "__fc_builtin.h"

static uint8_t P1[64], P2[64], Scalar[32], Out[64];

static void any(uint8_t *b, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        b[i] = Frama_C_unsigned_char_interval(0, 255);
}

void eva_g1_add(void)
{
    any(P1, sizeof P1);
    any(P2, sizeof P2);
    zkvm_bn254_g1_add(P1, P2, Out);
}

void eva_g1_mul(void)
{
    any(P1, sizeof P1);
    any(Scalar, sizeof Scalar);
    zkvm_bn254_g1_mul(P1, Scalar, Out);
}

/* The null pointers the entry points refuse. */
void eva_g1_null(void)
{
    zkvm_bn254_g1_add(Frama_C_nondet(0, 1) ? P1 : 0, Frama_C_nondet(0, 1) ? P2 : 0, Frama_C_nondet(0, 1) ? Out : 0);
    zkvm_bn254_g1_mul(Frama_C_nondet(0, 1) ? P1 : 0, Frama_C_nondet(0, 1) ? Scalar : 0,
                      Frama_C_nondet(0, 1) ? Out : 0);
}
