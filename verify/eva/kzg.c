/*
 * Eva harness of src/pairing/bls12_381_kzg.c: zkvm_kzg_point_eval on any commitment, point, value and proof. The
 * field and point precompiles are calls with contracts (common/u256.h).
 */
#include "../../src/pairing/bls12_381_kzg.c"
#include "__fc_builtin.h"

static uint8_t Commitment[48], Z[32], Y[32], Proof[48];
static bool Verified;

static void any(uint8_t *b, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        b[i] = Frama_C_unsigned_char_interval(0, 255);
}

void eva_kzg_point_eval(void)
{
    any(Commitment, sizeof Commitment);
    any(Z, sizeof Z);
    any(Y, sizeof Y);
    any(Proof, sizeof Proof);
    zkvm_kzg_point_eval(Commitment, Z, Y, Proof, &Verified);
}

/* The null pointers the entry point refuses. */
void eva_kzg_null(void)
{
    zkvm_kzg_point_eval(Frama_C_nondet(0, 1) ? Commitment : 0, Frama_C_nondet(0, 1) ? Z : 0,
                        Frama_C_nondet(0, 1) ? Y : 0, Frama_C_nondet(0, 1) ? Proof : 0,
                        Frama_C_nondet(0, 1) ? &Verified : 0);
}
