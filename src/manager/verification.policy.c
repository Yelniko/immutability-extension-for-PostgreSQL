#include <manager/verification.policy.h>
#include <stdio.h>
#include <math.h>

bool imex_read_cpu_sample(ImexCpuSample *sample)
{
#ifdef __linux__
    FILE *file = fopen("/proc/stat", "r");
    if (!file)
        return false;
    unsigned long long values[8];
    int count = fscanf(file, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
                       &values[0], &values[1], &values[2], &values[3],
                       &values[4], &values[5], &values[6], &values[7]);
    fclose(file);
    if (count != 8)
        return false;
    for (int i = 0; i < 8; i++)
        sample->ticks[i] = values[i];
    return true;
#else
    return false;
#endif
}

bool imex_cpu_usage(const ImexCpuSample *previous, const ImexCpuSample *current, double *percent)
{
    double total = 0, idle = 0;
    for (int i = 0; i < 8; i++)
    {
        if (current->ticks[i] < previous->ticks[i])
            return false;
        double delta = (double) (current->ticks[i] - previous->ticks[i]);
        total += delta;
        if (i == 3 || i == 4)
            idle += delta;
    }
    if (total == 0)
        return false;
    *percent = 100.0 * (total - idle) / total;
    return true;
}

ImexVerificationDecision imex_verification_due(int64_t now, int64_t baseline,
                                              bool cpu_known, double cpu_percent)
{
    if (now < baseline)
        return IMEX_VERIFY_WAIT;
    uint64_t age = (uint64_t) now - (uint64_t) baseline;
    if (age >= UINT64_C(172800000000))
        return IMEX_VERIFY_DEADLINE;
    if (age >= UINT64_C(86400000000) && cpu_known && isfinite(cpu_percent) &&
        cpu_percent >= 0 && cpu_percent < 70.0)
        return IMEX_VERIFY_IDLE;
    return IMEX_VERIFY_WAIT;
}
