/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "context.h"
#include "compiler-compat.h"
#include "list-model.h"
#include "native-bolt.h"
#include "api-validation.h"
#include "../../adapters/oe/product-bridge-v12.h"
#include "kad14/decision.h"
#include "kad14-build-config.h"
#include "../../gcc-entry/sha256.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
namespace {
struct Invocation {
  uint32_t magic, version, size, owner;
  uint64_t start;
  char tcid[65], combination[65], recipe[65];
  uint32_t automatic_lto;
  KadOeDriverRequestV5 original;
};
static_assert(sizeof(Invocation) < 4096, "bounded invocation channel");
struct InvocationV8 {
  Invocation base;
  KadOeDriverRequestV8 native;
  uint32_t native_bolt_link;
};
static_assert(sizeof(InvocationV8) < 4096, "bounded native link channel");
struct InvocationV9 {
  InvocationV8 base;
  char march[128], mcpu[128];
};
static_assert(sizeof(InvocationV9) < 4096, "bounded target request channel");
bool valid_native(const KadOeDriverRequestV8& r) {
  if (r.size != sizeof r || r.abi_version != 8 || r.phase > KAD_LINK_V8
      || r.native_constraints > 1 || r.native_bolt_custom > 1 || r.optimization_explicit > 1
      || ((r.phase == KAD_LINK_V8) != !r.original.language_mask)) return false;
  for (const auto& f:r.options)
    if ((f.value != 0 && f.value != 1) || f.origin > 3 || f.allows > 1) return false;
  return true;
}
bool driver_image(const std::string& path) {
#ifdef KAD14_CUSTOMER_COMPATIBILITY
  return path=="/proc/self/exe" ? kad14::attach_live_oe(0) : kad14::compatible_oe_driver(path);
#else
  const auto digest = kad_reference_sha256_file(path.c_str());
  return !digest.empty() && (digest == KAD14_DRIVER_GCC_SHA
                            || digest == KAD14_DRIVER_GXX_SHA);
#endif
}
bool process(pid_t pid, pid_t& parent, uint64_t& start) {
  std::ifstream in("/proc/" + std::to_string(pid) + "/stat");
  std::string line; if (!std::getline(in,line)) return false;
  const auto end = line.rfind(')');
  if (end == std::string::npos) return false;
  std::istringstream fields(line.substr(end + 1));
  std::string field;
  for (unsigned index=3; index<=22; ++index) {
    if (!(fields >> field)) return false;
    if (index == 4) parent = static_cast<pid_t>(std::stoul(field));
    if (index == 22) start = std::stoull(field);
  }
  return parent >= 0 && start;
}
bool valid(const KadOeDriverRequestV5& r) {
  return r.size == sizeof r && r.abi_version == 5 && !(r.language_mask & ~15u)
    && r.optimization <= 255 && r.size_mode <= 1 && r.output_kind <= KAD_OUTPUT_UNKNOWN_V5
    && r.automatic_off <= 1 && r.native_lp64_le <= 1
    && !((r.prepare | r.generate | r.use) & ~63u)
    && r.standalone_arcs_or_values <= 1 && r.coverage <= 1 && r.unknown_profiling <= 1
    && r.plugin_supported <= 1 && r.no_use_linker_plugin <= 1
    && r.lto_intent >= -1 && r.lto_intent <= 1
    && r.fat_lto_intent >= -1 && r.fat_lto_intent <= 1
    && kad14::valid_partition(r.partition) && r.pic_mode <= 2 && r.pie_mode <= 2
    && !r.reserved;
}
bool select_lto(const KadOeDriverRequestV5& r, const char* march="", const char* mcpu="") {
#ifdef KAD14_DEVELOPMENT_DRIVER
  if (!kad14::performance_default_lto_auto) return false;
  kad14::Request q;
  // Mixed supported sources share the driver request, while each frontend
  // reports its actual language. Unknown bit4 is still rejected below.
  q.language=(r.language_mask & 3u) ? kad14::Language::c : kad14::Language::fortran;
  q.optimization=r.optimization; q.optimize_size=r.size_mode;
  std::strncpy(q.march,march,sizeof q.march-1);
  std::strncpy(q.mcpu,mcpu,sizeof q.mcpu-1);
  q.generate=r.generate; q.use=r.use; q.prepare=r.prepare;
  q.coverage=r.coverage; q.unknown_profiling=r.unknown_profiling;
  q.standalone_arcs_or_values=r.standalone_arcs_or_values;
  const auto scene = kad14::classify(q);
  // Ordinary PGO in one phase can use default performance LTO.
  const bool feedback_admitted = !(r.prepare | r.generate | r.use)
    || (!r.prepare && ((r.generate == kad14::pgo && !r.use)
                       || (!r.generate && r.use == kad14::pgo)));
  if (r.automatic_off || !r.native_lp64_le || !r.language_mask || (r.language_mask & 4)
      || !scene.performance || !feedback_admitted || scene.automatic_blocked
      || r.output_kind > KAD_OUTPUT_OBJECT_V5 || !r.plugin_supported
      || r.no_use_linker_plugin || r.lto_intent != -1
      || r.partition == KAD_PARTITION_OTHER_V5) return false;
  const auto platform = kad14::observe_platform();
  return kad14::invocation_applicable(platform, q);
#else
  (void)r; (void)march; (void)mcpu; return false;
#endif
}
}
namespace kad14 {
int read_invocation(int fd, InvocationFacts& out) noexcept {
  try {
    struct stat self{}, owner{};
    const int flags=fcntl(fd,F_GETFL), seals=fcntl(fd,F_GET_SEALS);
    constexpr int required=F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL;
    if (fd < 3 || flags < 0 || (flags & O_ACCMODE) != O_RDONLY
        || seals < 0 || (seals & required) != required || fstat(fd,&self)
        || !S_ISREG(self.st_mode) || (self.st_size != static_cast<off_t>(sizeof(Invocation))
            && self.st_size != static_cast<off_t>(sizeof(InvocationV8))
            && self.st_size != static_cast<off_t>(sizeof(InvocationV9)))) return 10;
    Invocation context{}; InvocationV8 extended{}; InvocationV9 targets{};
    // pread: parallel compiler children share the same file description offset.
    if (pread(fd,&context,sizeof context,0) != static_cast<ssize_t>(sizeof context)) return 11;
    if (context.version == 8 || context.version == 9) {
      const auto expected_size = context.version == 9 ? sizeof targets : sizeof extended;
      if (self.st_size != static_cast<off_t>(expected_size)
          || pread(fd,&extended,sizeof extended,0) != static_cast<ssize_t>(sizeof extended)
          || !valid_native(extended.native) || extended.native_bolt_link > 1
          || std::memcmp(&extended.native.original,&context.original,sizeof context.original)) return 12;
    } else if (self.st_size != static_cast<off_t>(sizeof context)) return 12;
    if (context.version == 9) {
      if (pread(fd,&targets,sizeof targets,0) != static_cast<ssize_t>(sizeof targets)
          || !std::memchr(targets.march,0,sizeof targets.march)
          || !std::memchr(targets.mcpu,0,sizeof targets.mcpu)) return 12;
    }
    if (context.magic != 0x3544414b || (context.version != 5 && context.version != 8 && context.version != 9)
        || context.size != (context.version == 5 ? sizeof context : context.version == 8 ? sizeof extended : sizeof targets)
        || !context.owner || !context.start || context.automatic_lto > 1
        || context.tcid[64] || context.combination[64] || context.recipe[64]
        || std::strcmp(context.tcid,KAD14_TCID_SHA)
        || std::strcmp(context.combination,KAD14_COMBINATION_SHA)
        || std::strcmp(context.recipe,KAD14_RECIPE_SHA) || !valid(context.original)) return 12;
    const auto root="/proc/"+std::to_string(context.owner);
    pid_t parent=0; uint64_t start=0;
    if (!process(context.owner,parent,start) || start != context.start
        || !driver_image(root+"/exe")
        || stat((root+"/fd/"+std::to_string(fd)).c_str(),&owner)
        || owner.st_dev != self.st_dev || owner.st_ino != self.st_ino
        || owner.st_uid != self.st_uid) return 13;
    bool ancestor=false; pid_t cursor=getpid();
    for (unsigned depth=0; depth<64 && cursor>1; ++depth) {
      if (uint32_t(cursor) == context.owner) { ancestor=true; break; }
      if (!process(cursor,parent,start) || parent == cursor) break;
      cursor=parent;
    }
    if (!ancestor) return 14;
    // An inherited record cannot grant qualification or turn an inadmissible
    // original invocation into an automatic LTO request.
    if (context.automatic_lto && !select_lto(context.original,targets.march,targets.mcpu)) return 15;
    out.original=context.original; out.automatic_lto=context.automatic_lto;
    out.version=context.version;
    std::memcpy(out.march,targets.march,sizeof out.march);
    std::memcpy(out.mcpu,targets.mcpu,sizeof out.mcpu);
    if (context.version == 8 || context.version == 9) {
      out.native=extended.native; out.phase=extended.native.phase;
      out.native_bolt_link=extended.native_bolt_link;
      if (out.native_bolt_link && !offer_native_bolt_link(out.native)) return 15;
    }
    return 0;
  } catch (...) { return 16; }
}
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_driver_v5(const KadOeDriverRequestV5* r, KadOeDriverResponseV5* out) {
  if (!r || !out || out->size != sizeof *out || out->abi_version != 5 || !valid(*r)) return 1;
  out->add_lto_auto=out->add_partition_one=out->context_size=out->reserved=0;
  out->context_bytes=nullptr;
  if (!KAD14_HAS_OE) return 2;
  try {
    if (!driver_image("/proc/self/exe")) return 2;
    if (r->automatic_off || !r->language_mask) return 0;
    static thread_local Invocation context;
    context={}; context.magic=0x3544414b; context.version=5;
    context.size=sizeof context; context.owner=getpid();
    pid_t parent=0;
    if (!process(getpid(),parent,context.start)) return 3;
    std::memcpy(context.tcid,KAD14_TCID_SHA,65);
    std::memcpy(context.combination,KAD14_COMBINATION_SHA,65);
    std::memcpy(context.recipe,KAD14_RECIPE_SHA,65);
    context.original=*r; context.automatic_lto=select_lto(*r);
    out->add_lto_auto=context.automatic_lto;
    out->add_partition_one=kad14::add_partition_one(context.automatic_lto, r->partition);
    out->context_bytes=&context; out->context_size=sizeof context;
    return 0;
  } catch (...) { return 4; }
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_context_check_v5(int32_t fd) {
  try {
    if (!KAD14_HAS_OE || !driver_image("/proc/self/exe")) return 2;
    kad14::InvocationFacts context;
    return kad14::read_invocation(fd,context);
  } catch (...) { return 4; }
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_driver_v8(const KadOeDriverRequestV8* r, KadOeDriverResponseV8* out) {
  if (!r || !out || out->size != sizeof *out || out->abi_version != 8
      || !valid_native(*r) || !valid(r->original)) return 1;
  *out={sizeof *out,8,{sizeof(KadOeDriverResponseV5),5,0,0,nullptr,0,0},0,0};
  if (!KAD14_HAS_OE) return 2;
  try {
    if (!driver_image("/proc/self/exe")) return 2;
    if (r->original.automatic_off) return 0;
    static thread_local InvocationV8 context;
    context={}; auto& base=context.base;
    base.magic=0x3544414b; base.version=8; base.size=sizeof context; base.owner=getpid();
    pid_t parent=0;
    if (!process(getpid(),parent,base.start)) return 3;
    std::memcpy(base.tcid,KAD14_TCID_SHA,65);
    std::memcpy(base.combination,KAD14_COMBINATION_SHA,65);
    std::memcpy(base.recipe,KAD14_RECIPE_SHA,65);
    base.original=r->original; base.automatic_lto=select_lto(r->original);
    context.native=*r; context.native_bolt_link=kad14::offer_native_bolt_link(*r);
    out->invocation.add_lto_auto=base.automatic_lto;
    out->invocation.add_partition_one=kad14::add_partition_one(base.automatic_lto, r->original.partition);
    out->invocation.context_bytes=&context; out->invocation.context_size=sizeof context;
    out->offer_native_link=context.native_bolt_link;
    return 0;
  } catch (...) { return 4; }
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_driver_v9(const KadOeDriverRequestV9* r, KadOeDriverResponseV9* out) {
  if (!r || !out || r->size != sizeof *r || r->abi_version != 9
      || out->size != sizeof *out || out->abi_version != 9
      || !std::memchr(r->march,0,sizeof r->march)
      || !std::memchr(r->mcpu,0,sizeof r->mcpu)) return 1;
  KadOeDriverResponseV8 legacy{}; legacy.size=sizeof legacy; legacy.abi_version=8;
  const int status=kad_oe_driver_v8(&r->original,&legacy);
  *out=legacy; out->abi_version=9;
  if (status || !legacy.invocation.context_size) return status;
  static thread_local InvocationV9 context;
  context={};
  std::memcpy(&context.base,legacy.invocation.context_bytes,sizeof context.base);
  std::memcpy(context.march,r->march,sizeof context.march);
  std::memcpy(context.mcpu,r->mcpu,sizeof context.mcpu);
  auto& base=context.base.base;
  base.version=9; base.size=sizeof context;
  base.automatic_lto=select_lto(base.original,context.march,context.mcpu);
  out->invocation.add_lto_auto=base.automatic_lto;
  out->invocation.add_partition_one=kad14::add_partition_one(base.automatic_lto, base.original.partition);
  out->invocation.context_bytes=&context; out->invocation.context_size=sizeof context;
  return 0;
}
extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_driver_v12(const KadOeDriverRequestV12* r, KadOeDriverResponseV12* out) {
  if (!out || out->size != sizeof *out || out->abi_version != 12) return 1;
  *out={sizeof *out,12,nullptr,0,0,{},0,0};
  if (!r || r->size != sizeof *r || r->abi_version != 12) return 1;
  KadOeDriverRequestV9 request{sizeof request,9,r->original,{},{}};
  std::memcpy(request.march,r->march,sizeof request.march);
  std::memcpy(request.mcpu,r->mcpu,sizeof request.mcpu);
  KadOeDriverResponseV9 result{};result.size=sizeof result;result.abi_version=9;
  const int status=kad_oe_driver_v9(&request,&result);
  if (status) return status;
  out->context_bytes=result.invocation.context_bytes;
  out->context_size=result.invocation.context_size;
  out->offer_native_link=result.offer_native_link;
  if (result.invocation.add_lto_auto) std::strcpy(out->lto_argument,"auto");
  if (result.invocation.add_partition_one) out->partition=KAD_PARTITION_ONE_V5;
  return 0;
}

extern "C" __attribute__((visibility("default"))) int32_t
kad_oe_driver_api_v1(const KadOeDriverRequestApiV1* r, KadOeDriverResponseV12* out) {
  if (!out || out->size!=sizeof *out || out->abi_version!=12) return 1;
  *out={sizeof *out,12,nullptr,0,0,{},0,0};
  try {
  if (!r || r->size!=sizeof *r || r->abi_version!=KAD_OE_API_V1 || r->reserved
      || !kad14::native_scalars_valid(r->scalars,r->scalar_count)) return 1;
  for (uint32_t i=0;i<r->scalar_count;++i)
    if (r->scalars[i].origin!=KAD_OE_EXPLICIT_V3
        || r->scalars[i].capabilities!=KAD_OE_READ_V1) return 1;
  // Driver requests expose decoded native intent.  The component may evolve
  // its invocation policy here while retaining this fixed external entry;
  // the current release keeps the established sealed invocation semantics.
  return kad_oe_driver_v12(&r->original,out);
  } catch (...) {
    *out={sizeof *out,12,nullptr,0,0,{},0,0};
    return 4;
  }
}
