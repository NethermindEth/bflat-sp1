/* SPDX-FileCopyrightText: 2026 Demerzel Solutions Limited
 * SPDX-License-Identifier: MIT
 *
 * 256-bit little-endian limb arithmetic and the UINT256_MUL precompile, shared by
 * the accelerators that replace the zkEVM SDK's. A host build (SP1_HOST_TEST)
 * declares the precompile instead, for the tests to emulate. */

#ifndef SP1_U256_H
#define SP1_U256_H

#include <stddef.h>
#include <stdint.h>

/* The UINT256_MUL precompile's second operand: a multiplier and a modulus,
 * contiguous. */
typedef struct
{
    uint64_t y[4];
    uint64_t m[4];
} mulmod_operand;

/* An affine point as the SP1 curve precompiles take it: x then y, each four
 * little-endian limbs. */
typedef struct
{
    uint64_t x[4];
    uint64_t y[4];
} sp1_point;

/*@ predicate u256_nonzero(uint64_t *a) = a[0] != 0 || a[1] != 0 || a[2] != 0 || a[3] != 0;
    predicate u256_eq(uint64_t *a, uint64_t *b) = a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
    predicate u256_sep(uint64_t *r, uint64_t *a) = r == a || \separated(r + (0..3), a + (0..3));


    lemma u64_xor_zero: \forall uint64_t x, y; (x ^ y) == 0 <==> x == y;
*/

/* Frama-C (verify/) sees the precompiles as declarations, as the host build does: their contracts
 * state what the precompile reads and writes and what it accepts. */
#if defined(SP1_HOST_TEST) || defined(__FRAMAC__)

/* The operand is read before x is written, so x may be the operand's multiplier (modexp's
 * square). A zero modulus stands for 2^256 (SP1's uint256 AIR), so the contract does not exclude it,
 * though tests/common/sp1_emu.h rejects it. */
/*@ requires \valid(x + (0..3)) && \valid_read(operand);
    requires x == &operand->y[0] || \separated(x + (0..3), operand);
    terminates \true;
    assigns x[0..3] \from x[0..3], operand->y[0..3], operand->m[0..3];
    exits \false;
*/
void sp1_uint256_mulmod(uint64_t x[4], const mulmod_operand *operand);
#ifdef __FRAMAC__
/* Any other precompile, for Frama-C: x op= y on operands of n bytes, the size of what x points to (a field element,
 * an Fp2 element or a point), with no y for a doubling. What it accepts beyond its memory (distinct x coordinates for
 * an addition of points, canonical field elements) is not stated. */
/*@ requires \valid((char *)x + (0 .. n - 1));
    requires y == \null || \valid_read((char *)y + (0 .. n - 1));
    terminates \true;
    assigns ((char *)x)[0 .. n - 1] \from ((char *)x)[0 .. n - 1], id;
    ensures \initialized((char *)x + (0 .. n - 1));
    exits \false; */
void sp1_precompile(uint64_t id, void *x, const void *y, size_t n);
#define sp1_syscall(id, x, y) sp1_precompile((id), (x), (y), sizeof(*(x)))
#define sp1_ecall(id, x, y) sp1_precompile((id), (void *)(x), (y), sizeof(*(x)))
#else
void sp1_syscall(uint64_t id, void *x, const void *y);
#endif

#else

#define SP1_UINT256_MUL 0x0001011dULL

static inline void sp1_ecall(uint64_t id, const void *a, const void *b)
{
    register uint64_t t0 __asm__("t0") = id;
    register const void *a0 __asm__("a0") = a;
    register const void *a1 __asm__("a1") = b;
    __asm__ volatile("ecall" : "+r"(t0) : "r"(a0), "r"(a1) : "memory");
}

/* A precompile taking two pointers whose result overwrites the first: x op= y. */
static inline void sp1_syscall(uint64_t id, void *x, const void *y)
{
    sp1_ecall(id, x, y);
}

/* x = x * operand->y mod operand->m, for any x and y below 2^256 and m != 0. */
static inline void sp1_uint256_mulmod(uint64_t x[4], const mulmod_operand *operand)
{
    sp1_ecall(SP1_UINT256_MUL, x, operand);
}

#endif

/*@ requires \valid(r + (0..3)) && \valid_read(a + (0..3)) && u256_sep(r, (uint64_t *)a);
    terminates \true;
    assigns r[0..3] \from a[0..3];
    ensures u256_eq(r, \old((uint64_t *)a));
    ensures \forall integer i; 0 <= i < 4 ==> r[i] == \old(a[i]);
    exits \false;
*/
static inline void copy4(uint64_t r[4], const uint64_t a[4])
{
    r[0] = a[0];
    r[1] = a[1];
    r[2] = a[2];
    r[3] = a[3];
}

/*@ requires \valid(r + (0..3));
    terminates \true;
    assigns r[0..3] \from v;
    ensures r[0] == v && r[1] == 0 && r[2] == 0 && r[3] == 0;
    exits \false;
*/
static inline void set_small(uint64_t r[4], uint64_t v)
{
    r[0] = v;
    r[1] = r[2] = r[3] = 0;
}

/*@ requires \valid_read(a + (0..3));
    terminates \true;
    assigns \nothing;
    ensures \result != 0 <==> !u256_nonzero((uint64_t *)a);
    exits \false;
*/
static inline int is_zero(const uint64_t a[4])
{
    return (a[0] | a[1] | a[2] | a[3]) == 0;
}

/*@ requires \valid_read(a + (0..3)) && \valid_read(b + (0..3));
    terminates \true;
    assigns \nothing;
    ensures \result != 0 <==> u256_eq((uint64_t *)a, (uint64_t *)b);
    exits \false;
*/
static inline int equal(const uint64_t a[4], const uint64_t b[4])
{
    return ((a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3])) == 0;
}

/*@ requires \valid_read(a + (0..3)) && \valid_read(b + (0..3));
    terminates \true;
    assigns \nothing;
    ensures \result == 0 || \result == 1;
    exits \false;
*/
static inline int less_than(const uint64_t a[4], const uint64_t b[4])
{
    /*@ loop invariant -1 <= i <= 3;
        loop assigns i;
        loop variant i;
    */
    for (int i = 3; i >= 0; i--)
    {
        if (a[i] != b[i])
            return a[i] < b[i];
    }
    return 0;
}

/* r = a + b, returning the carry out. */
/*@ requires \valid(r + (0..3)) && \valid_read(a + (0..3)) && \valid_read(b + (0..3));
    requires u256_sep(r, (uint64_t *)a) && u256_sep(r, (uint64_t *)b);
    terminates \true;
    assigns r[0..3] \from a[0..3], b[0..3];
    ensures \result <= 1;
    exits \false;
*/
static inline uint64_t add_carry(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t carry = 0;
    /*@ loop invariant 0 <= i <= 4 && carry <= 1;
        loop assigns i, carry, r[0..3];
        loop variant 4 - i;
    */
    for (int i = 0; i < 4; i++)
    {
        uint64_t s = a[i] + carry;
        carry = s < carry;
        r[i] = s + b[i];
        carry += r[i] < s;
    }
    return carry;
}

/* r = a - b, returning the borrow out. */
/*@ requires \valid(r + (0..3)) && \valid_read(a + (0..3)) && \valid_read(b + (0..3));
    requires u256_sep(r, (uint64_t *)a) && u256_sep(r, (uint64_t *)b);
    terminates \true;
    assigns r[0..3] \from a[0..3], b[0..3];
    ensures \result <= 1;
    exits \false;
*/
static inline uint64_t sub_borrow(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t borrow = 0;
    /*@ loop invariant 0 <= i <= 4 && borrow <= 1;
        loop assigns i, borrow, r[0..3];
        loop variant 4 - i;
    */
    for (int i = 0; i < 4; i++)
    {
        uint64_t d = a[i] - b[i];
        uint64_t next = a[i] < b[i];
        r[i] = d - borrow;
        borrow = next | (d < borrow);
    }
    return borrow;
}

/* r = a + b mod m, for a, b < m. */
/*@ requires \valid(r + (0..3)) && \valid_read(a + (0..3)) && \valid_read(b + (0..3));
    requires \valid_read(m + (0..3));
    requires u256_sep(r, (uint64_t *)a) && u256_sep(r, (uint64_t *)b) && \separated(r + (0..3), m + (0..3));
    terminates \true;
    assigns r[0..3] \from a[0..3], b[0..3], m[0..3];
    exits \false;
*/
static inline void add_mod(uint64_t r[4], const uint64_t a[4], const uint64_t b[4], const uint64_t m[4])
{
    if (add_carry(r, a, b) || !less_than(r, m))
        sub_borrow(r, r, m);
}

/* r = a * b mod m, through the UINT256_MUL precompile. */
/*@ requires \valid(r + (0..3)) && \valid_read(a + (0..3)) && \valid_read(b + (0..3));
    requires \valid_read(m + (0..3));
    requires u256_sep(r, (uint64_t *)a) && \separated(r + (0..3), b + (0..3), m + (0..3));
    terminates \true;
    assigns r[0..3] \from a[0..3], b[0..3], m[0..3];
    exits \false;
*/
static inline void mul_mod(uint64_t r[4], const uint64_t a[4], const uint64_t b[4], const uint64_t m[4])
{
    mulmod_operand operand;
    copy4(operand.y, b);
    copy4(operand.m, m);
    copy4(r, a);
    sp1_uint256_mulmod(r, &operand);
}

/* r = the big-endian integer in b[0..len), len <= 32. */
/*@ requires len <= 32 && \valid(r + (0..3)) && \valid_read(b + (0 .. len - 1));
    requires \separated(r + (0..3), b + (0 .. len - 1));
    terminates \true;
    assigns r[0..3] \from b[0 .. len - 1], len;
    exits \false;
*/
static inline void load_be_n(uint64_t r[4], const uint8_t *b, size_t len)
{
    set_small(r, 0);
    /*@ loop invariant 0 <= i <= len;
        loop assigns i, r[0..3];
        loop variant len - i;
    */
    for (size_t i = 0; i < len; i++)
    {
        size_t bit = 8 * (len - 1 - i);
        //@ assert bit <= 248;
        r[bit >> 6] |= (uint64_t)b[i] << (bit & 63);
    }
}

/*@ requires \valid(r + (0..3)) && \valid_read(b + (0..31)) && \separated(r + (0..3), b + (0..31));
    terminates \true;
    assigns r[0..3] \from b[0..31];
    exits \false;
*/
static inline void load_be(uint64_t r[4], const uint8_t *b)
{
    /*@ loop invariant 0 <= i <= 4;
        loop assigns i, r[0..3];
        loop variant 4 - i;
    */
    for (int i = 0; i < 4; i++)
    {
        const uint8_t *w = b + 8 * (3 - i);
        r[i] = ((uint64_t)w[0] << 56) | ((uint64_t)w[1] << 48) | ((uint64_t)w[2] << 40) |
               ((uint64_t)w[3] << 32) | ((uint64_t)w[4] << 24) | ((uint64_t)w[5] << 16) |
               ((uint64_t)w[6] << 8) | (uint64_t)w[7];
    }
}

/* Writes the low len bytes of a, big-endian, to b[0..len), len <= 32. */
/*@ requires len <= 32 && \valid(b + (0 .. len - 1)) && \valid_read(a + (0..3));
    requires \separated(b + (0 .. len - 1), a + (0..3));
    terminates \true;
    assigns b[0 .. len - 1] \from a[0..3], len;
    exits \false;
*/
static inline void store_be_n(uint8_t *b, const uint64_t a[4], size_t len)
{
    /*@ loop invariant 0 <= i <= len;
        loop assigns i, b[0 .. len - 1];
        loop variant len - i;
    */
    for (size_t i = 0; i < len; i++)
    {
        size_t bit = 8 * (len - 1 - i);
        //@ assert bit <= 248;
        b[i] = (uint8_t)(a[bit >> 6] >> (bit & 63));
    }
}

/*@ requires \valid(b + (0..31)) && \valid_read(a + (0..3)) && \separated(b + (0..31), a + (0..3));
    terminates \true;
    assigns b[0..31] \from a[0..3];
    exits \false;
*/
static inline void store_be(uint8_t *b, const uint64_t a[4])
{
    /*@ loop invariant 0 <= i <= 4;
        loop assigns i, b[0..31];
        loop variant 4 - i;
    */
    for (int i = 0; i < 4; i++)
    {
        uint8_t *w = b + 8 * (3 - i);
        /*@ loop invariant 0 <= j <= 8;
            loop assigns j, w[0..7];
            loop variant 8 - j;
        */
        for (int j = 0; j < 8; j++)
            w[j] = (uint8_t)(a[i] >> (56 - 8 * j));
    }
}

/* RV64IM has no count-leading-zeros instruction, and the freestanding
 * archive has no libgcc to supply __clzdi2. */
/*@ requires \valid_read(a + (0..3));
    terminates \true;
    assigns \nothing;
    ensures 0 <= \result <= 256;
    exits \false;
*/
static inline int bit_length(const uint64_t a[4])
{
    /*@ loop invariant -1 <= i <= 3;
        loop assigns i;
        loop variant i;
    */
    for (int i = 3; i >= 0; i--)
    {
        uint64_t v = a[i];
        if (v == 0)
            continue;
        int bits = 64 * i + 1;
        /*@ loop invariant shift == 32 || shift == 16 || shift == 8 || shift == 4 || shift == 2 || shift == 1 || shift == 0;
            loop invariant 64 * i + 1 <= bits <= 64 * i + 1 + (shift == 0 ? 63 : 64 - 2 * shift);
            loop assigns shift, v, bits;
            loop variant shift;
        */
        for (int shift = 32; shift > 0; shift >>= 1)
        {
            if (v >> shift)
            {
                v >>= shift;
                bits += shift;
            }
        }
        return bits;
    }
    return 0;
}

/* Writes the width-w NAF of s into digits[stride * i] for i < len: odd digits
 * in (-2^(w-1), 2^(w-1)), at least w - 1 zeros between two of them. len must
 * exceed the bit length of s for the last carry to land inside it. */
/*@ requires 2 <= w <= 8 && (stride == 1 || stride == 2) && 0 <= len <= 257;
    requires \valid_read(s + (0..4)) && \valid(digits + (0 .. stride * (len - 1)));
    requires \separated(digits + (0 .. stride * (len - 1)), s + (0..4));
    terminates \true;
    assigns digits[0 .. stride * (len - 1)] \from s[0..4], w, len, stride;
    exits \false;
*/
static inline void wnaf(int8_t *digits, int stride, const uint64_t s[5], int w, int len)
{
    int bit = 0;
    uint32_t carry = 0;
    /*@ loop invariant 0 <= bit <= len && carry <= 1;
        loop assigns bit, carry, digits[0 .. stride * (len - 1)];
        loop variant len - bit;
    */
    while (bit < len)
    {
        if (((s[bit >> 6] >> (bit & 63)) & 1) == carry)
        {
            bit++;
            continue;
        }
        int now = len - bit < w ? len - bit : w;
        int limb = bit >> 6;
        int offset = bit & 63;
        uint64_t bits = s[limb] >> offset;
        /* The top limb's window never crosses it for a len of s's bit length and one more; the test says so. */
        if (offset + now > 64 && limb < 4)
            bits |= s[limb + 1] << (64 - offset);
        /* The window's low bit differs from the carry, so adding the carry only sets that bit: the window is odd. */
        int32_t word = (int32_t)((bits & ((1u << now) - 1)) >> 1) * 2 + 1;
        if (word >= 1 << (w - 1))
        {
            word -= 1 << w;
            carry = 1;
        }
        else
            carry = 0;
        digits[stride * bit] = (int8_t)word;
        bit += now;
    }
}

#endif
