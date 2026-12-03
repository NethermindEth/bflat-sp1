/*
 * Eva harness of src/secp256k1/ecrecover.c: zkvm_secp256k1_ecrecover on any message, signature and recovery id,
 * with any answers from the host's hooks, called any number of times in a row. The precompiles are calls with
 * contracts (secp256k1_ops.h); the host side of the hooks is modelled below: any status and any bytes, of any length.
 */
#include "../../src/secp256k1/ecrecover.c"
#include "__fc_builtin.h"

static uint8_t Msg[32], Sig[64], Out[64], Hint[40];

bool syscall_enter_unconstrained(void)
{
    return Frama_C_nondet(0, 1);
}
void syscall_exit_unconstrained(void)
{
}
void syscall_write(uint32_t fd, const uint8_t *buf, size_t len)
{
    (void)fd;
    for (size_t i = 0; i < len; i++)
        (void)buf[i];
}
/* The next entry of the hint stream: none, or any bytes, of any length up to the buffer's. */
sp1_read_vec_result read_vec_raw(void)
{
    sp1_read_vec_result r = {0, 0, 0};
    if (Frama_C_nondet(0, 1))
        return r;
    for (int i = 0; i < 40; i++)
        Hint[i] = Frama_C_unsigned_char_interval(0, 255);
    r.ptr = Hint;
    r.len = Frama_C_unsigned_int_interval(0, sizeof Hint);
    r.capacity = sizeof Hint;
    return r;
}

static void any(uint8_t *b, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        b[i] = Frama_C_unsigned_char_interval(0, 255);
}

void eva_ecrecover(void)
{
    do
    {
        any(Msg, sizeof Msg);
        any(Sig, sizeof Sig);
        zkvm_secp256k1_ecrecover(Msg, Sig, Frama_C_unsigned_char_interval(0, 255), Out);
    } while (Frama_C_nondet(0, 1));
}
