#ifndef IMEX_VERIFICATION_POLICY_H
#define IMEX_VERIFICATION_POLICY_H

#include <stdbool.h>
#include <stdint.h>

typedef struct { uint64_t ticks[8]; } ImexCpuSample;
typedef enum { IMEX_VERIFY_WAIT, IMEX_VERIFY_IDLE, IMEX_VERIFY_DEADLINE } ImexVerificationDecision;

bool imex_read_cpu_sample(ImexCpuSample *sample);
bool imex_cpu_usage(const ImexCpuSample *previous, const ImexCpuSample *current, double *percent);
ImexVerificationDecision imex_verification_due(int64_t now, int64_t baseline,
                                              bool cpu_known, double cpu_percent);

#endif
