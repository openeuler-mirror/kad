/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_ABI_H
#define KAD_ABI_H
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32)
# if defined(KAD_CORE_BUILD)
#  define KAD_API __declspec(dllexport)
# else
#  define KAD_API __declspec(dllimport)
# endif
#else
# define KAD_API __attribute__((visibility("default")))
#endif
#ifdef __cplusplus
extern "C" {
#endif
#define KAD_ABI_VERSION 1u
#define KAD_MAX_ACTIONS 32u
#define KAD_MAX_CPUS 4096u
typedef uint32_t KadStatus;
enum { KAD_OK=0, KAD_E_ARGUMENT=1, KAD_E_ABI=2, KAD_E_PLATFORM=3,
 KAD_E_TARGET=4, KAD_E_TCID=5, KAD_E_COMPONENT=6, KAD_E_MODEL=7,
 KAD_E_PROFILE=8, KAD_E_DRIVER=9, KAD_E_CONFLICT=10, KAD_E_EARLY=11,
 KAD_E_TRANSFORM=12, KAD_E_GUARD=13, KAD_E_INTEGRITY=14,
 KAD_E_RESOURCE=15, KAD_E_STATE=16, KAD_NOT_IMPLEMENTED=17,
 KAD_E_PERMISSION=18, KAD_E_PIN_EXPIRED=19, KAD_E_REGISTRY=20,
 KAD_E_CONFIG=21, KAD_E_RECOVERY=22, KAD_E_BUILD_PIN=23 };
enum { KAD_MODE_OFF=0, KAD_MODE_AUTO=1, KAD_MODE_REQUIRED=2 };
enum { KAD_SCENE_AUTO=0, KAD_SCENE_GENERAL=1, KAD_SCENE_BUSINESS=2,
 KAD_SCENE_PERFORMANCE=3 };
enum { KAD_PLUGINS_AUTO=0, KAD_PLUGINS_NONE=1, KAD_PLUGINS_CCMP=2,
 KAD_PLUGINS_PREFETCH_STATIC=3, KAD_PLUGINS_ENCODER=4, KAD_PLUGINS_ALIGNMENT_MASK=5 };
enum { KAD_FAMILY_GNU=1, KAD_FAMILY_OE=2 };
enum { KAD_ROLE_NATIVE=1, KAD_ROLE_CROSS_AARCH64=2 };
enum { KAD_ARCH_AARCH64=1, KAD_ARCH_X86_64=2 };
enum { KAD_LANGUAGE_C=1, KAD_LANGUAGE_CXX=2 };
enum { KAD_STAGE_DRIVER=1, KAD_STAGE_FRONTEND=2, KAD_STAGE_WPA_INLINE=3,
 KAD_STAGE_GIMPLE=4, KAD_STAGE_IPA=5, KAD_STAGE_RTL=6,
 KAD_STAGE_LTO_STREAM=7, KAD_STAGE_PROFILE=8, KAD_STAGE_POST_LINK=9 };
enum { KAD_PLAN_ORDINARY=0, KAD_PLAN_CONTROLLED=1, KAD_PLAN_REJECTED=2 };
enum { KAD_PROTECTION_LEGACY_EFFECT=0, KAD_PROTECTION_MAIN_DECISION_V1=1 };
enum { KAD_MAIN_UNREPORTED=0, KAD_MAIN_INSERTED=1, KAD_MAIN_NOT_PRESENT=2 };
enum { KAD_RESULT_ORDINARY=0, KAD_RESULT_NO_MATCH=1,
 KAD_RESULT_OPTIMIZED=2, KAD_RESULT_REJECTED=3, KAD_RESULT_FAILED=4 };
enum { KAD_EFFECT_REQUESTED=1, KAD_EFFECT_CONFIGURED=2,
 KAD_EFFECT_APPLIED=3, KAD_EFFECT_TRANSFORMED=4 };
enum { KAD_RECOMMEND_ABSTAIN=0, KAD_RECOMMEND_KEEP_BASE=1,
 KAD_RECOMMEND_BUDGET=2 };
enum { KAD_REASON_NONE=0, KAD_REASON_OFF=1, KAD_REASON_NO_RECIPE=2,
 KAD_REASON_USER_DISABLED=3, KAD_REASON_OUT_OF_DOMAIN=4,
 KAD_REASON_USER_OPTIONS=5, KAD_REASON_MODEL_UNAVAILABLE=6 };
enum { KAD_CAP_LTO=0, KAD_CAP_INLINE_BUDGET=1, KAD_CAP_PGO_GENERATE=2,
 KAD_CAP_PGO_USE=3, KAD_CAP_CFGO_GENERATE=4, KAD_CAP_CFGO_USE=5,
 KAD_CAP_CSPROFILE_GENERATE=6, KAD_CAP_CSPROFILE_USE=7,
 KAD_CAP_BOLT_AUTO=8, KAD_CAP_BOLT_USE=9, KAD_CAP_STRUCT_REORG=10,
 KAD_CAP_LOOP_ELIM=11, KAD_CAP_OE_CCMP2=12, KAD_CAP_ARRAY_WIDEN=13,
 KAD_CAP_ALIGNMENT=14, KAD_CAP_LOCALIZE_ARRAY=15, KAD_CAP_ARRAY_DSE=16,
 KAD_CAP_PREFETCH=17, KAD_CAP_CCMP_REORDER=18,
 KAD_CAP_PREFETCH_STATIC=19, KAD_CAP_PLUGIN_ENCODER=20,
 /* OE performance-model inline capability. */
 KAD_CAP_OE_INLINE_ORIGINAL=21, KAD_CAP_ALIGNMENT_MASK=22, KAD_CAP_COUNT=23 };
#define KAD_CAP_BIT(c) (UINT64_C(1) << (c))

typedef struct KadAbiInfoV1 { uint32_t size, abi_version, core_abi,
 model_format, policy_format, authenticated_session_available; } KadAbiInfoV1;

/* Solver input uses compiler-decoded values. Compiler integrations use
 * kad_open_v1 and the session API for authenticated decisions. */
typedef struct KadPlanFactsV1 {
 uint32_t size, abi_version, mode, scene, plugins, family, role,
 language, stage, effective_opt, closed_build_graph, driver_session,
 target_supported, host_qualified, tcid_matches, abi_matches,
 components_intact, early_entry_supported, feedback_requested,
 feedback_complete, require_transform;
 uint64_t available_capabilities, explicitly_requested, user_disabled;
} KadPlanFactsV1;
typedef struct KadActionV1 { uint32_t size, abi_version, capability,
 provider, required, stage, conflict_group, budget; } KadActionV1;
typedef struct KadPlanV1 {
 uint32_t size, abi_version, decision, scene, reason, action_count,
 require_transform; uint64_t selected, requested, disabled;
 KadActionV1 actions[KAD_MAX_ACTIONS];
 /* Optional tail extension. requested and assertion_capabilities contain only
  * explicit --capability filters; a plugins=ccmp selector is not a filter. */
 uint64_t assertion_capabilities;
 uint8_t generation[32], tcid[32], plan_id[32];
 /* Optional scene projection /1: authenticated Session output, not authority.
  * Bit 0 business, bit 1 performance. scene remains the legacy single value. */
 uint32_t scene_contract, active_scenes;
 /* Zero preserves effect-based behavior. MAIN_DECISION_V1 uses the final
  * selected plan. Both values are read-only session output. */
 uint32_t protection_contract, protection_required;
} KadPlanV1;
typedef struct KadEffectV1 { uint32_t size, abi_version, capability,
 provider, state, scope_known; uint64_t count; } KadEffectV1;
typedef struct KadEffectAssertionV1 { uint32_t size, abi_version, result,
 guard_required; uint64_t transformed_count, applied_capabilities,
 transformed_capabilities; } KadEffectAssertionV1;

typedef struct KadBytesV1 { uint32_t size, abi_version;
 const uint8_t *data; uint64_t length; } KadBytesV1;
typedef struct KadModelV1 KadModelV1;
typedef struct KadPolicyV1 KadPolicyV1;
typedef struct KadHostProbeV1 KadHostProbeV1;
typedef struct KadIpaFeaturesV1 {
 uint32_t size, abi_version, family, role, language, stage, target_arch,
 effective_opt, lto, partition_one, summary_ready, valid_unsigned_shape,
 distinct_callees, direct_call_sites, explicit_budget, forbidden_attributes,
 caller_budget, callee_self_size;
 uint64_t caller_id, callee_id, caller_options_id;
 uint8_t tcid[32], action_projection[32], guard_contract[32];
} KadIpaFeaturesV1;
typedef struct KadRecommendationV1 { uint32_t size, abi_version, kind,
 budget, reason, research_only; } KadRecommendationV1;
typedef struct KadCpuObservationV1 { uint32_t size, abi_version, cpu_id,
 readable; uint64_t midr; } KadCpuObservationV1;
typedef struct KadHostObservationV1 {
 uint32_t size, abi_version, role, host_arch, target_arch, host_linux,
 target_linux, target_lp64, target_little_endian, online_count,
 allowed_count, domain_stable;
 const KadCpuObservationV1 *online_cpus;
 const uint32_t *allowed_cpu_ids;
 uint64_t hwcap, hwcap2;
} KadHostObservationV1;
typedef struct KadHostProbeArgsV1 { uint32_t size, abi_version, role,
 target_arch; } KadHostProbeArgsV1;

typedef struct KadSessionV1 KadSessionV1;
typedef struct KadSnapshotV1 KadSnapshotV1;
typedef struct KadOpenArgsV1 { uint32_t size, abi_version, role, mode;
 KadBytesV1 root_path, private_session_path;
 uint8_t generation[32], tcid[32];
 int32_t lease_fd; uint32_t reserved; uint64_t lease_device, lease_inode;
} KadOpenArgsV1;
typedef struct KadCandidateVerifyArgsV1 { uint32_t size, abi_version, role,
 reserved; KadBytesV1 root_path; uint8_t generation[32], tcid[32];
} KadCandidateVerifyArgsV1;
typedef struct KadCompileRequestV1 { uint32_t size, abi_version;
 KadPlanFactsV1 effective; uint8_t argv_digest[32], input_digest[32];
} KadCompileRequestV1;
typedef struct KadArtifactV1 { uint32_t size, abi_version, target_arch,
 guard_verified, closed_inputs_verified; uint8_t output_digest[32];
} KadArtifactV1;
typedef struct KadResultV1 { uint32_t size, abi_version, status,
 error; uint8_t output_digest[32], generation[32], tcid[32]; } KadResultV1;
typedef struct KadSnapshotInfoV1 {
 uint32_t size, abi_version, role, cryptographic_integrity_verified,
 product_authorized; int32_t inherited_lease_fd; uint64_t epoch;
 uint8_t generation[32], tcid[32], signing_key[32];
} KadSnapshotInfoV1;
/* Read-only session readiness for the current host, toolchain and adapter. */
typedef struct KadSessionInfoV1 {
 uint32_t size,abi_version,role,family,host_status,toolchain_qualified,
 adapter_ready,model_available;
 uint64_t available_capabilities;
 uint8_t generation[32],tcid[32],action_projection[32],guard_contract[32];
 uint32_t invocation_authenticated;
} KadSessionInfoV1;

KAD_API KadStatus kad_core_abi_v1(KadAbiInfoV1*);
KAD_API const char *kad_status_name_v1(KadStatus);
KAD_API const char *kad_capability_name_v1(uint32_t);
KAD_API KadStatus kad_evaluate_plan_v1(const KadPlanFactsV1*, KadPlanV1*);
/* Pure effect assertion: no verification/publication claim is made here. */
KAD_API KadStatus kad_assert_effects_v1(const KadPlanV1*,
 const KadEffectV1*, uint32_t effect_count, KadEffectAssertionV1*);
KAD_API KadStatus kad_model_read_v1(const KadBytesV1*, KadModelV1**);
KAD_API KadStatus kad_model_evaluate_v1(const KadModelV1*,
 const KadIpaFeaturesV1*, KadRecommendationV1*);
KAD_API void kad_model_release_v1(KadModelV1*);
KAD_API KadStatus kad_policy_read_v1(const KadBytesV1*, KadPolicyV1**);
/* Checks observations; not a trusted acquisition or authorization boundary. */
KAD_API KadStatus kad_policy_check_v1(const KadPolicyV1*,
 const KadHostObservationV1*);
KAD_API void kad_policy_release_v1(KadPolicyV1*);
/* Read Linux sysfs, auxv and affinity for the current host. target_arch selects
 * a little-endian LP64 contract. Unreadable or changing CPU domains reject. */
KAD_API KadStatus kad_host_probe_v1(const KadHostProbeArgsV1*, KadHostProbeV1**);
KAD_API KadStatus kad_host_probe_observation_v1(const KadHostProbeV1*, KadHostObservationV1*);
KAD_API void kad_host_probe_release_v1(KadHostProbeV1*);
/* Signature/hash/permissions and pin lifetime only; no compilation authority.
 * Keep this core-owned opaque snapshot alive while children inherit its lease.
 * Release closes descriptors and never issues LOCK_UN. */
KAD_API KadStatus kad_snapshot_verify_v1(const KadOpenArgsV1*, KadSnapshotV1**);
/* Linux euid=0 only. Supply two nonzero digests and zero reserved fields.
 * Success pins the candidate and returns epoch=0 and product_authorized=0.
 * Verification takes activation.lock shared. Call outside an exclusive lock.
 * Per-candidate journals leave ACTIVE visible. An unfinished global activation
 * requires recovery. Release closes the lease descriptor without unlocking. */
KAD_API KadStatus kad_snapshot_verify_candidate_v1(const KadCandidateVerifyArgsV1*, KadSnapshotV1**);
KAD_API KadStatus kad_snapshot_info_v1(const KadSnapshotV1*, KadSnapshotInfoV1*);
KAD_API void kad_snapshot_release_v1(KadSnapshotV1*);

/* Open a Linux session for the signed generation and observed host. Caller
 * authority flags are overwritten. Qualification applies to the toolchain.
 * Controlled use also requires compatible adapter and artifact interfaces.
 * Ordinary finalize records artifact metadata supplied by the caller. */
KAD_API KadStatus kad_open_v1(const KadOpenArgsV1*, KadSessionV1**);
KAD_API KadStatus kad_session_info_v1(KadSessionV1*, KadSessionInfoV1*);
KAD_API KadStatus kad_plan_v1(KadSessionV1*, const KadCompileRequestV1*, KadPlanV1**);
KAD_API KadStatus kad_recommend_ipa_v1(KadSessionV1*, const KadIpaFeaturesV1*, KadRecommendationV1*);
KAD_API KadStatus kad_record_effect_v1(KadSessionV1*, const KadEffectV1*);
KAD_API KadStatus kad_finalize_v1(KadSessionV1*, const KadArtifactV1*, KadResultV1**);
KAD_API void kad_release_plan_v1(KadPlanV1*);
KAD_API void kad_release_result_v1(KadResultV1*);
KAD_API void kad_close_v1(KadSessionV1*);
#ifdef __cplusplus
}
#endif
#endif
