/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14-gnu-paired-hosts.h"

namespace {

/* CMake reads this section without loading the plugin. Keep it in the
   signed plugin so the expected programs and the checked code travel together. */
__attribute__((used, retain, section(".kad_gnu_hosts")))
const char paired_gnu_hosts[] =
    "v1\0"
    "cc1=" KAD14_GNU_CC1_BUILD_ID "\0"
    "cc1plus=" KAD14_GNU_CC1PLUS_BUILD_ID "\0"
    "f951=" KAD14_GNU_F951_BUILD_ID "\0"
    "lto1=" KAD14_GNU_LTO1_BUILD_ID "\0"
    "lto-wrapper=" KAD14_GNU_LTO_WRAPPER_BUILD_ID;

bool paired_build_id(const unsigned char *bytes, size_t count)
{
  const char *const ids[] = {KAD14_GNU_CC1_BUILD_ID, KAD14_GNU_CC1PLUS_BUILD_ID,
                            KAD14_GNU_F951_BUILD_ID, KAD14_GNU_LTO1_BUILD_ID};
  if (count < 16 || count > 64)
    return false;
  char hex[129];
  const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < count; ++i) {
    hex[2 * i] = digits[bytes[i] >> 4];
    hex[2 * i + 1] = digits[bytes[i] & 15];
  }
  hex[2 * count] = '\0';
  for (const char *id : ids)
    if (std::strcmp(id, hex) == 0)
      return true;
  return false;
}

bool note_is_mapped(const dl_phdr_info &image, const ElfW(Phdr) &note)
{
  for (unsigned i = 0; i < image.dlpi_phnum; ++i) {
    const ElfW(Phdr) &load = image.dlpi_phdr[i];
    if (load.p_type != PT_LOAD || !(load.p_flags & PF_R) || note.p_vaddr < load.p_vaddr)
      continue;
    const auto offset = note.p_vaddr - load.p_vaddr;
    if (offset <= load.p_filesz && note.p_filesz <= load.p_filesz - offset)
      return true;
  }
  return false;
}

int check_gnu_host(struct dl_phdr_info *image, size_t, void *arg)
{
  // The dynamic linker reports the main executable with an empty name.
  if (!image->dlpi_name || image->dlpi_name[0] != '\0')
    return 0;
  bool matched = false;
  unsigned build_ids = 0;
  for (unsigned i = 0; i < image->dlpi_phnum; ++i) {
    const ElfW(Phdr) &segment = image->dlpi_phdr[i];
    if (segment.p_type != PT_NOTE || !note_is_mapped(*image, segment))
      continue;
    auto *note = reinterpret_cast<const unsigned char *>(image->dlpi_addr + segment.p_vaddr);
    size_t left = segment.p_filesz;
    const size_t alignment = segment.p_align == 8 ? 8 : 4;
    while (left >= sizeof(ElfW(Nhdr))) {
      ElfW(Nhdr) header;
      std::memcpy(&header, note, sizeof(header));
      const size_t desc = (sizeof(header) + header.n_namesz + alignment - 1) & ~(alignment - 1);
      const size_t end = (desc + header.n_descsz + alignment - 1) & ~(alignment - 1);
      if (end > left)
        break;
      if (header.n_type == NT_GNU_BUILD_ID && header.n_namesz == 4
          && std::memcmp(note + sizeof(header), "GNU", 4) == 0) {
        ++build_ids;
        matched = paired_build_id(note + desc, header.n_descsz);
      }
      note += end;
      left -= end;
    }
  }
  *static_cast<bool *>(arg) = build_ids == 1 && matched;
  return 1;
}

bool compatible_paired_gnu_host()
{
  bool matched = false;
  dl_iterate_phdr(check_gnu_host, &matched);
  return matched;
}

} // namespace
