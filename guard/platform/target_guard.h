/* SPDX-License-Identifier: MIT */
/* Target runtime types for the generated platform policy. */
#ifndef KAD_PLATFORM_TARGET_GUARD_H
#define KAD_PLATFORM_TARGET_GUARD_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {uint64_t id,midr;int valid;} KadTargetCpu;
typedef struct {
 const char *arch,*os,*version;
 int environment_valid,sets_valid,stable,hwcap_valid,hwcap2_valid;
 uint64_t hwcap,hwcap2;
 const uint64_t *online,*allowed;size_t online_count,allowed_count;
 const KadTargetCpu *cpus;size_t cpu_count;
} KadTargetFacts;
typedef struct {int state,rc;const char *reason;} KadTargetResult;
KadTargetResult kad_platform_target_evaluate(const KadTargetFacts*);
int kad_platform_os_parse(const char*,char*,size_t,char*,size_t);
void __kad_platform_guard(void);
#ifdef __cplusplus
}
#endif
#endif
