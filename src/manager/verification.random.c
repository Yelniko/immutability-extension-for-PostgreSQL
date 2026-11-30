#include "postgres.h"
#include <manager/table.audit.h>

void imex_mt_seed(ImexMt19937 *state, uint32 seed)
{
    state->values[0] = seed;
    for (unsigned i = 1; i < 624; i++)
        state->values[i] = UINT32_C(1812433253) *
                          (state->values[i - 1] ^ (state->values[i - 1] >> 30)) + i;
    state->index = 624;
}

uint32 imex_mt_next(ImexMt19937 *state)
{
    if (state->index >= 624)
    {
        for (unsigned i = 0; i < 624; i++)
        {
            uint32 value = (state->values[i] & UINT32_C(0x80000000)) |
                           (state->values[(i + 1) % 624] & UINT32_C(0x7fffffff));
            state->values[i] = state->values[(i + 397) % 624] ^ (value >> 1) ^
                               ((value & 1) ? UINT32_C(0x9908b0df) : 0);
        }
        state->index = 0;
    }
    uint32 value = state->values[state->index++];
    value ^= value >> 11;
    value ^= (value << 7) & UINT32_C(0x9d2c5680);
    value ^= (value << 15) & UINT32_C(0xefc60000);
    value ^= value >> 18;
    return value;
}

uint64 imex_mt_bounded(ImexMt19937 *state, uint64 bound)
{
    Assert(bound > 0);
    uint64 threshold = -bound % bound;
    for (;;)
    {
        uint64 upper = imex_mt_next(state);
        uint64 lower = imex_mt_next(state);
        uint64 value = (upper << 32) | lower;
        if (value >= threshold)
            return value % bound;
    }
}
