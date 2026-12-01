/* SPDX-License-Identifier: GPL-3.0-or-later  */
#pragma once
#include <stdint.h>
/* Local executable compatibility metadata.  Live executable and component
   identity are still checked at attachment.  */
#define KAD14_FRONTEND_ABI_SECTION ".kad.compiler"
#define KAD14_FRONTEND_ABI_WORDS                                            \
  { 2, BUILDING_GCC_MAJOR, BUILDING_GCC_MINOR, BUILDING_GCC_PATCHLEVEL,       \
    KAD14_CONTROLLED_FORMAT_ABI }
/* Stable identifiers for the compiler interface and LTO record semantics. */
#define KAD14_OE_COMPAT_KEY \
  "5f8f4081b4366730e19b9af7513fd3cec763ff9605be6e595dbfb4f1e0e7a3b3"
#define KAD14_GNU_COMPAT_KEY \
  "614e847574b23b95747e2ff7eed7f557f513978552527816505761ed3f8c96ce"
#define KAD14_OE_LTO_COMPAT \
  "95f667f9e08d0439014068b8bc4ef901abb44760269054a01c6b44e9f16592b9"
#define KAD14_GNU_LTO_COMPAT \
  "5ab99f78dc0010053a40b6c45d9c749b112d52ab0d8549e4d58f8862be803924"
#define KAD14_LTO_SEMANTICS \
  "4f6d92219abdbcc3e0dbb01e2ca09549e5a44eb905f65d500aef93e86cc9191b"
#ifdef __cplusplus
extern "C"
{
#endif
/* Format version 2 requires the native consumer reference. */
#define KAD14_CONTROLLED_FORMAT_ABI 2
  enum
  {
    KAD14_COMPILER_OE = 0,
    KAD14_COMPILER_GNU = 1
  };
  enum
  {
    KAD14_COMPILER_DRIVER = 0,
    KAD14_COMPILER_FRONTEND = 1,
    KAD14_COMPILER_LTO = 2
  };
  typedef struct Kad14CompilerAttachV1
  {
    uint32_t size, abi_version, family, phase;
    uint32_t gcc_major, gcc_minor, gcc_patch, bridge_abi;
    uint32_t pointer_bytes, long_bytes, little_endian, reserved;
    /* GNU runtime ELF object sizes, in this order: global_options,
     * global_options_set, targetm, integer_types.  OE sets these to zero.  */
    uint64_t objects[4];
  } Kad14CompilerAttachV1;
  /* OE implements this exported, native compiler-side descriptor.  Core checks
   * the current executable mapping, never its whole-file digest.  */
  typedef const Kad14CompilerAttachV1 *(*Kad14OeCompilerAbiV1) (void);
  typedef int32_t (*Kad14CompilerAttachFnV1) (const Kad14CompilerAttachV1 *);
  int32_t kad14_compiler_attach_v1 (const Kad14CompilerAttachV1 *);
#ifdef __cplusplus
}
#endif
