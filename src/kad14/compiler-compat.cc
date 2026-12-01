/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "compiler-compat.h"
#include <cstring>
#include <dlfcn.h>
#include <link.h>
#include <fstream>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>
namespace {
unsigned attached_family=~0u,attached_phase=~0u;
pid_t attached_pid=0;
bool live_symbol(void *address,bool object,uint64_t size=0) {
 Dl_info info{};void *extra=nullptr;
 if(!address || !dladdr1(address,&info,&extra,RTLD_DL_SYMENT) || !extra) return false;
 const auto *symbol=static_cast<const ElfW(Sym)*>(extra);
 // The loader may retain a bare or relative argv[0] for the main executable.
 // Identify the loaded object itself, never re-resolve that name in cwd/PATH.
 void *owner=nullptr;
 if(!dladdr1(address,&info,&owner,RTLD_DL_LINKMAP) || !owner) return false;
 void *main_handle=dlopen(nullptr,RTLD_LAZY);
 if(!main_handle) return false;
 struct link_map *main_map=nullptr;
 const bool main_image=dlinfo(main_handle,RTLD_DI_LINKMAP,&main_map)==0
   && main_map && owner==main_map;
 dlclose(main_handle);
 if(!main_image) return false;
 return object ? ELF64_ST_TYPE(symbol->st_info)==STT_OBJECT && symbol->st_size==size
               : ELF64_ST_TYPE(symbol->st_info)==STT_FUNC;
}
bool descriptor(const Kad14CompilerAttachV1& r) {
 const uint16_t endian=1;
 if(r.size!=sizeof r || r.abi_version!=1 || r.family>1 || r.phase>2
    || r.gcc_major!=14 || r.gcc_minor!=3 || r.gcc_patch!=(r.family==0?1u:0u)
    || r.bridge_abi!=KAD14_CONTROLLED_FORMAT_ABI || r.pointer_bytes!=sizeof(void*) || r.long_bytes!=sizeof(long)
    || r.pointer_bytes!=8 || r.long_bytes!=8 || r.little_endian!=1
    || *reinterpret_cast<const uint8_t*>(&endian)!=1 || r.reserved) return false;
 return true;
}
}
extern "C" __attribute__((visibility("default"))) int32_t
kad14_compiler_attach_v1(const Kad14CompilerAttachV1 *r) {
 if(!r || !descriptor(*r))return 1;
 if(r->family==KAD14_COMPILER_OE) {
  auto abi=reinterpret_cast<Kad14OeCompilerAbiV1>(dlsym(RTLD_DEFAULT,"kad_oe_compiler_abi_v1"));
  if(!live_symbol(reinterpret_cast<void*>(abi),false))return 2;
  const auto *native=abi();
  if(!native || std::memcmp(native,r,sizeof *r))return 2;
 } else {
  if(r->phase==KAD14_COMPILER_DRIVER)return 2;
  const char *names[]={"global_options","global_options_set","targetm","integer_types"};
  for(unsigned i=0;i<4;++i)
   if(!r->objects[i] || !live_symbol(dlsym(RTLD_DEFAULT,names[i]),true,r->objects[i]))return 2;
 }
 attached_family=r->family;attached_phase=r->phase;attached_pid=getpid();return 0;
}
namespace kad14 {
bool compiler_attached(unsigned family,unsigned phase) noexcept {
 return attached_pid==getpid() && attached_family==family && attached_phase==phase;
}
bool attach_live_oe(unsigned phase) noexcept {
 auto abi=reinterpret_cast<Kad14OeCompilerAbiV1>(dlsym(RTLD_DEFAULT,"kad_oe_compiler_abi_v1"));
 if(!live_symbol(reinterpret_cast<void*>(abi),false))return false;
 const auto *r=abi();return r && r->family==0 && r->phase==phase && kad14_compiler_attach_v1(r)==0;
}
bool compatible_oe_driver(const std::string& path) noexcept {
 try {
  std::ifstream file(path,std::ios::binary|std::ios::ate);
  if(!file)return false;
  const auto length=file.tellg();
  if(length<static_cast<std::streamoff>(sizeof(Elf64_Ehdr)) || length>256*1024*1024)return false;
  std::vector<unsigned char> bytes(static_cast<size_t>(length));file.seekg(0);
  if(!file.read(reinterpret_cast<char*>(bytes.data()),length))return false;
  auto range=[&](uint64_t off,uint64_t n){return off<=bytes.size() && n<=bytes.size()-off;};
  Elf64_Ehdr header{};std::memcpy(&header,bytes.data(),sizeof header);
  if(std::memcmp(header.e_ident,ELFMAG,SELFMAG) || header.e_ident[EI_CLASS]!=ELFCLASS64
     || header.e_ident[EI_DATA]!=ELFDATA2LSB || header.e_shentsize!=sizeof(Elf64_Shdr)
     || !range(header.e_shoff,uint64_t(header.e_shnum)*sizeof(Elf64_Shdr)))return false;
#if defined(__aarch64__)
  if(header.e_machine!=EM_AARCH64)return false;
#elif defined(__x86_64__)
  if(header.e_machine!=EM_X86_64)return false;
#else
  return false;
#endif
  auto section=[&](unsigned index){Elf64_Shdr s{};std::memcpy(&s,bytes.data()+header.e_shoff+index*sizeof s,sizeof s);return s;};
  for(unsigned i=0;i<header.e_shnum;++i) {
   const auto symbols=section(i);
   if(symbols.sh_type!=SHT_DYNSYM || symbols.sh_entsize!=sizeof(Elf64_Sym) || symbols.sh_link>=header.e_shnum
      || !range(symbols.sh_offset,symbols.sh_size))continue;
   const auto strings=section(symbols.sh_link);if(!range(strings.sh_offset,strings.sh_size))continue;
   for(uint64_t off=0;off+sizeof(Elf64_Sym)<=symbols.sh_size;off+=sizeof(Elf64_Sym)) {
    Elf64_Sym symbol{};std::memcpy(&symbol,bytes.data()+symbols.sh_offset+off,sizeof symbol);
    if(symbol.st_name>=strings.sh_size || symbol.st_shndx>=header.e_shnum
       || ELF64_ST_TYPE(symbol.st_info)!=STT_OBJECT || symbol.st_size!=sizeof(Kad14CompilerAttachV1))continue;
    const char *name=reinterpret_cast<const char*>(bytes.data()+strings.sh_offset+symbol.st_name);
    if(!std::memchr(name,0,strings.sh_size-symbol.st_name) || std::strcmp(name,"kad_oe_compiler_abi_descriptor_v1"))continue;
    const auto data=section(symbol.st_shndx);
    if(symbol.st_value<data.sh_addr)continue;
    const auto at=data.sh_offset+symbol.st_value-data.sh_addr;
    if(!range(at,sizeof(Kad14CompilerAttachV1)))continue;
    Kad14CompilerAttachV1 native{};std::memcpy(&native,bytes.data()+at,sizeof native);
    return descriptor(native) && native.family==0 && native.phase==0;
   }
  }
 }catch(...) { return false; }
 return false;
}
}
