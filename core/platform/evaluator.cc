/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "evaluator.h"
#include <openssl/evp.h>
#include <fstream>
#include <sstream>
#include <set>
#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <iomanip>
#include <cerrno>
#include <sys/utsname.h>
#include <sys/auxv.h>
#include <sched.h>
#include <unistd.h>
namespace kad::platform {
std::string read_file(const std::string& p, size_t limit) {
  std::ifstream in(p, std::ios::binary); if(!in) throw std::runtime_error("READ_FAILED");
  std::string bytes(limit+1, '\0');
  in.read(bytes.data(),static_cast<std::streamsize>(bytes.size()));
  auto n=static_cast<size_t>(in.gcount());
  if(in.bad()||n>limit)throw std::runtime_error("READ_LIMIT");
  bytes.resize(n);
  if(bytes.find('\0')!=std::string::npos)throw std::runtime_error("READ_NUL");
  return bytes;
}
std::string sha256(const std::string& s) {
  unsigned char out[32]; unsigned n=0;
  if(EVP_Digest(s.data(),s.size(),out,&n,EVP_sha256(),nullptr)!=1 || n!=32) throw std::runtime_error("HASH_FAILED");
  std::ostringstream o; for(auto c:out)o<<std::hex<<std::setw(2)<<std::setfill('0')<<unsigned(c); return o.str();
}
static void require(bool x,const char* e) {if(!x)throw std::runtime_error(e);}
static uint64_t number(const json& j) { require(j.is_number_unsigned(),"FIELD_TYPE"); return j.get<uint64_t>(); }
static unsigned cpu_id(const json& j) {auto n=number(j);require(n<65536,"FACT_CPU_ID_RANGE");return static_cast<unsigned>(n);}
static std::vector<unsigned> cpu_ids(const json& j) {
  require(j.is_array()&&j.size()<=65536,"FACT_CPU_LIMIT");std::vector<unsigned> ids;
  for(const auto& v:j)ids.push_back(cpu_id(v));
  return ids;
}
static std::string string(const json& j) {require(j.is_string(),"FIELD_TYPE"); auto s=j.get<std::string>(); require(!s.empty()&&s.size()<192&&s.find('\0')==std::string::npos,"FIELD_STRING"); return s;}
PlatformPolicyV1 policy_from_bytes(const std::string& b,const std::string& expected) {
  PlatformPolicyV1 p; p.sha=sha256(b); require(p.sha==expected,"POLICY_INTEGRITY");
  p.rules=json::parse(b); auto& j=p.rules;
  require(string(j.at("schema"))=="PlatformPolicyV1","POLICY_SCHEMA");
  require(number(j.at("version"))==1,"POLICY_VERSION"); p.id=string(j.at("policy_id"));
  require(p.id.size()<96,"POLICY_ID");
  string(j.at("os")); string(j.at("os_version")); number(j.at("required_hwcap")); number(j.at("required_hwcap2"));
  auto& r=j.at("roles"); require(r.at("native")=="aarch64"&&(!r.contains("cross-aarch64")||r.at("cross-aarch64")=="x86_64"),"POLICY_ROLE");
  auto& t=j.at("target"); require(t.at("arch")=="aarch64"&&t.at("abi")=="lp64"&&t.at("os")=="linux"&&t.at("endian")=="little","POLICY_TARGET");
  require(t.at("profiles").is_array()&&!t.at("profiles").empty(),"POLICY_PROFILE");
  for(auto& profile:t.at("profiles"))string(profile);
  std::set<std::pair<unsigned,unsigned>> seen;
  auto& entries=j.at("entries"); require(entries.is_array()&&!entries.empty()&&entries.size()<=256,"POLICY_ENTRIES");
  for(auto& e:entries) {
    auto i=number(e.at("implementer")),part=number(e.at("part"));
    require(i<=255&&part<=4095,"POLICY_CPU_RANGE");
    require(seen.emplace(i,part).second,"POLICY_CONFLICT");
    require(e.at("state")=="SUPPORTED"||e.at("state")=="CANDIDATE"||e.at("state")=="DENIED","POLICY_STATE");
    if(j.value("environment_contract","")!="linux-native-abi-v2") {
      string(e.at("evidence")); string(e.at("identity_source"));
      if (e.at("state") == "SUPPORTED") {
        // Older policy files use one fixed qualification label.
        static constexpr char legacy_scope_sha256[] =
          "b54ae5b67d2e254b4e4bd56a2b7dcfba6e1070e18dc5edbd975a51d70d68e1d3";
        const auto& scope = e.at("qualification_scope");
        require(scope.is_string()
                && sha256(scope.get_ref<const std::string&>()) == legacy_scope_sha256,
                "POLICY_SCOPE");
      }
    }
    for(const char* k:{"variant_min","variant_max","revision_min","revision_max"})require(number(e.at(k))<=15,"POLICY_CPU_RANGE");
    require(number(e.at("variant_min"))<=number(e.at("variant_max"))&&number(e.at("revision_min"))<=number(e.at("revision_max")),"POLICY_CPU_RANGE");
  }
  return p;
}
PlatformFactsV1 facts_from_json(const json& j) {
  PlatformFactsV1 f;
  require(j.at("schema")=="PlatformFactsV1","FACT_SCHEMA");
  f.source=string(j.at("source")); require(f.source=="REAL_LINUX"||f.source=="SYNTHETIC_FIXTURE","FACT_SOURCE");
  f.arch=string(j.at("arch")); f.os=string(j.at("os")); f.os_version=string(j.at("os_version")); f.role=string(j.at("role"));
  f.environment_valid=j.at("environment_valid").get<bool>(); f.sets_valid=j.at("sets_valid").get<bool>(); f.stable=j.at("snapshot_stable").get<bool>();
  f.online=cpu_ids(j.at("online")); f.allowed=cpu_ids(j.at("allowed"));
  require(f.online.size()<=65536&&f.allowed.size()<=65536,"FACT_CPU_LIMIT");
  require(j.at("cpus").is_array()&&j.at("cpus").size()<=65536,"FACT_CPU_LIMIT");
  for(auto& c:j.at("cpus")) {auto midr=number(c.at("midr"));require(midr<=UINT32_MAX,"FACT_MIDR_RANGE");f.cpus.push_back({cpu_id(c.at("id")),midr,c.at("valid").get<bool>(),string(c.at("source"))});}
  require(f.cpus.size()<=65536,"FACT_CPU_LIMIT");
  f.hwcap=number(j.at("hwcap")); f.hwcap2=number(j.at("hwcap2")); f.hwcap_valid=j.at("hwcap_valid").get<bool>(); f.hwcap2_valid=j.at("hwcap2_valid").get<bool>();
  auto& t=j.at("target"); f.triple=string(t.at("triple"));f.abi=string(t.at("abi"));f.endian=string(t.at("endian"));f.isa=string(t.at("isa"));f.profile=string(t.at("profile"));f.profile_source=string(t.at("profile_source"));f.target_valid=t.at("valid").get<bool>();
  auto& tc=j.at("toolchain"); f.toolchain_valid=tc.at("valid").get<bool>();f.toolchain_family=string(tc.at("family"));f.toolchain_identity=string(tc.at("identity"));f.toolchain_host=string(tc.at("host"));f.toolchain_target=string(tc.at("target"));
  return f;
}
static KadPlatformResultV1 outcome(const PlatformPolicyV1& p,unsigned state,const char* reason,const std::string& evidence="policy") {
  KadPlatformResultV1 r{};r.size=sizeof(r);r.abi_version=1;r.status=state;
  std::snprintf(r.reason,sizeof(r.reason),"%s",reason);std::snprintf(r.policy_id,sizeof(r.policy_id),"%s",p.id.c_str());
  std::snprintf(r.policy_sha256,sizeof(r.policy_sha256),"%s",p.sha.c_str());std::snprintf(r.evidence,sizeof(r.evidence),"%s",evidence.c_str());return r;
}
KadPlatformResultV1 evaluate(const PlatformFactsV1& f,const PlatformPolicyV1& p,uint32_t stage) {
  require(stage<=KAD_RUN_TARGET,"STAGE_INVALID");
  auto unknown=[&](const char* s){return outcome(p,KAD_PLATFORM_UNKNOWN,s);};auto denied=[&](const char* s){return outcome(p,KAD_PLATFORM_DENIED,s);};
  bool cross=stage==KAD_INSTALL_CROSS||stage==KAD_COMPILE_CROSS;
  bool compile=stage==KAD_COMPILE_NATIVE||stage==KAD_COMPILE_CROSS;
  // KAD_RUN_TARGET evaluates the executing target.
  if(stage!=KAD_RUN_TARGET&&f.role!=(cross?"cross-aarch64":"native"))return denied("ROLE_MISMATCH");
  if(f.arch!=(cross?"x86_64":"aarch64"))return denied("HOST_ARCH");
  if(!f.environment_valid)return unknown("OS_UNAVAILABLE");
  if(p.rules.value("environment_contract","")=="linux-native-abi-v2" ? f.os!="linux" : (f.os!=p.rules.at("os")||f.os_version!=p.rules.at("os_version")))return denied("OS_UNSUPPORTED");
  if(cross||compile) {
    if(!f.target_valid)return unknown("TARGET_INCOMPLETE");
    if(f.triple!="aarch64-openEuler-linux"&&f.triple!="aarch64-openEuler-linux-gnu"&&f.triple!="aarch64-linux-gnu"&&f.triple!="aarch64-unknown-linux-gnu")return denied("TARGET_TRIPLE");
    if(f.abi!="lp64")return denied("TARGET_ABI");
    if(f.endian!="little"||f.isa!="aarch64")return denied("TARGET_ISA_ENDIAN");
    const auto& profiles=p.rules.at("target").at("profiles");
    if(std::find(profiles.begin(),profiles.end(),f.profile)==profiles.end())return denied("TARGET_PROFILE");
    if(f.profile_source!="FROZEN_POLICY_PROFILE")return unknown("TARGET_PROFILE_UNTRUSTED");
  }
  if(compile) {
    if(!f.toolchain_valid||f.toolchain_identity=="UNVERIFIED")return unknown("TOOLCHAIN_UNVERIFIED");
    if(f.toolchain_family!="GNU"&&f.toolchain_family!="GCC4OE")return denied("TOOLCHAIN_FAMILY");
    if(f.toolchain_host!=f.arch||f.toolchain_target!=f.triple)return denied("TOOLCHAIN_TARGET");
  }
  if(cross)return outcome(p,KAD_PLATFORM_QUALIFIED,"CROSS_ROLE_ONLY","target-runtime-not-certified");
  if(!f.sets_valid||!f.stable||f.online.empty()||f.allowed.empty())return unknown("CPU_SET_UNCONFIRMED");
  std::set<unsigned> online(f.online.begin(),f.online.end()),allowed(f.allowed.begin(),f.allowed.end()),ids;
  if(online.size()!=f.online.size()||allowed.size()!=f.allowed.size()||!std::includes(online.begin(),online.end(),allowed.begin(),allowed.end()))return unknown("CPU_SET_INCONSISTENT");
  bool missing=false; std::set<std::pair<unsigned,unsigned>> domain;
  for(auto id:f.online) {
    const CpuIdentityV1* cpu=nullptr;
    for(auto& c:f.cpus)if(c.id==id){if(cpu)return unknown("CPU_DUPLICATE");cpu=&c;}
    if(!cpu||!cpu->valid){missing=true;continue;}
    auto impl=(cpu->midr>>24)&255,part=(cpu->midr>>4)&4095,variant=(cpu->midr>>20)&15,rev=cpu->midr&15;
    domain.emplace(impl,part); bool found=false;
    for(auto& e:p.rules.at("entries"))if(e.at("implementer")==impl&&e.at("part")==part) {
      found=true; if(e.at("state")=="DENIED")return denied("CPU_KNOWN_DENIED");
      if(e.at("state")!="SUPPORTED"||variant<number(e.at("variant_min"))||variant>number(e.at("variant_max"))||rev<number(e.at("revision_min"))||rev>number(e.at("revision_max")))missing=true;
    }
    if(!found)missing=true;
  }
  if(missing)return unknown("CPU_UNKNOWN_OR_MISSING");
  if(domain.size()!=1)return unknown("HETEROGENEOUS_DOMAIN");
  if(!f.hwcap_valid||!f.hwcap2_valid)return unknown("HWCAP_UNAVAILABLE");
  auto h=number(p.rules.at("required_hwcap")),h2=number(p.rules.at("required_hwcap2"));
  if((f.hwcap&h)!=h||(f.hwcap2&h2)!=h2)return denied("HWCAP_INSUFFICIENT");
  return outcome(p,KAD_PLATFORM_QUALIFIED,"NATIVE_DOMAIN_MATCH","component-only;no-product-grant");
}
static bool space(char c) {return c==' '||c=='\t'||c=='\n'||c=='\r'||c=='\f'||c=='\v';}
std::vector<unsigned> parse_cpu_set(const std::string& s) {
  std::vector<unsigned> out;size_t at=0;
  auto integer=[&]() {
    require(at<s.size()&&s[at]>='0'&&s[at]<='9',"CPU_SET_PARSE");unsigned v=0;
    do {v=v*10+static_cast<unsigned>(s[at++]-'0');require(v<65536,"CPU_SET_PARSE");}
    while(at<s.size()&&s[at]>='0'&&s[at]<='9');
    return v;
  };
  require(!s.empty()&&s.size()<=65535,"CPU_SET_PARSE");
  while(true) {
    auto a=integer(),b=a;
    if(at<s.size()&&s[at]=='-'){++at;b=integer();}
    require(a<=b&&b-a+1<=65536-out.size(),"CPU_SET_PARSE");
    for(auto c=a;c<=b;++c)out.push_back(c);
    if(at<s.size()&&s[at]==','){++at;continue;}
    while(at<s.size()&&space(s[at]))++at;
    require(at==s.size(),"CPU_SET_PARSE");break;
  }
  return out;
}
uint64_t parse_midr(const std::string& raw) {
  size_t begin=0,end=raw.size();
  while(begin<end&&space(raw[begin]))++begin;
  while(end>begin&&space(raw[end-1]))--end;
  require(end-begin>=3&&end-begin<=18&&raw[begin]=='0'&&(raw[begin+1]=='x'||raw[begin+1]=='X'),"MIDR_PARSE");
  uint64_t value=0;
  for(size_t i=begin+2;i<end;++i) {
    char c=raw[i];unsigned digit=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:16;
    require(digit<16&&value<=(UINT32_MAX-digit)/16,"MIDR_PARSE");value=value*16+digit;
  }
  return value;
}
json parse_os_release(const std::string& raw) {
  if(raw.size()>8191||raw.find('\0')!=std::string::npos)return {{"os","UNAVAILABLE"},{"os_version","UNAVAILABLE"},{"environment_valid",false}};
  std::stringstream ss(raw);std::string line;std::map<std::string,std::string> values;
  while(std::getline(ss,line)) {
    if(!line.empty()&&line.back()=='\r')line.pop_back();
    if(line.size()>=512)return {{"os","UNAVAILABLE"},{"os_version","UNAVAILABLE"},{"environment_valid",false}};
    auto eq=line.find('=');if(eq==std::string::npos)continue;
    auto k=line.substr(0,eq),v=line.substr(eq+1);
    if(k!="ID"&&k!="VERSION_ID"&&k!="PRETTY_NAME")continue;
    if(values.count(k))return {{"os","UNAVAILABLE"},{"os_version","UNAVAILABLE"},{"environment_valid",false}};
    if(v.size()>=2&&((v.front()=='"'&&v.back()=='"')||(v.front()=='\''&&v.back()=='\'')))v=v.substr(1,v.size()-2);
    if(v.size()>=(k=="PRETTY_NAME"?256u:128u))return {{"os","UNAVAILABLE"},{"os_version","UNAVAILABLE"},{"environment_valid",false}};
    values[k]=v;
  }
  json r={{"os",values.count("ID")&&!values["ID"].empty()?values["ID"]:"UNAVAILABLE"},{"os_version","UNAVAILABLE"},{"environment_valid",false}};
  if(!values.count("VERSION_ID")||!values.count("PRETTY_NAME")||!values.count("ID"))return r;
  if(values["ID"].empty())return r;
  const auto& version=values["VERSION_ID"];const auto& pretty=values["PRETTY_NAME"];
  // Exact version/SP pairing, never infer 24.03 merely from an SP substring.
  for(const auto& sp:{"SP1","SP3"})if(!version.empty()&&pretty=="openEuler "+version+" (LTS-"+sp+")") {
    r["os_version"]=version+"-"+sp;r["environment_valid"]=true;
  }
  return r;
}
json collect_linux(const std::string& role) {
  json j={{"schema","PlatformFactsV1"},{"source","REAL_LINUX"},{"role",role},{"arch","UNAVAILABLE"},{"os","UNAVAILABLE"},{"os_version","UNAVAILABLE"},
   {"environment_valid",false},{"sets_valid",false},{"snapshot_stable",false},{"online",json::array()},{"allowed",json::array()},{"cpus",json::array()},
   {"hwcap",uint64_t(0)},{"hwcap2",uint64_t(0)},{"hwcap_valid",false},{"hwcap2_valid",false},
   {"target",{{"triple","aarch64-openEuler-linux"},{"abi","lp64"},{"isa","aarch64"},{"endian","little"},{"profile","aarch64-linux-lp64-base-v1"},{"profile_source","FROZEN_POLICY_PROFILE"},{"valid",true}}},
   {"toolchain",{{"family","GNU"},{"identity","UNVERIFIED"},{"host","UNVERIFIED"},{"target","aarch64-openEuler-linux"},{"valid",false}}},
   {"collection_errors",json::array()},{"collection_sources",{{"arch","uname"},{"os","/etc/os-release"},{"sets","sysfs-online+sched_getaffinity"},{"hwcap","getauxval"}}}};
  utsname u{};const bool linux_environment=uname(&u)==0 && std::string(u.sysname)=="Linux";if(linux_environment)j["arch"]=u.machine;
  try {auto os=parse_os_release(read_file("/etc/os-release",8191));for(const auto& k:{"os","os_version","environment_valid"})j[k]=os[k];
  }catch(...){j["collection_errors"].push_back("OS_READ");}
  // Record the Linux ABI capabilities for this observation.
  j["os"]="linux";j["os_version"]="native-abi";j["environment_valid"]=linux_environment;
  try {
    auto first=read_file("/sys/devices/system/cpu/online");auto online=parse_cpu_set(first);
    // Dynamic affinity mask avoids truncating a CPU set above CPU_SETSIZE.
    size_t count=65536,bytes=CPU_ALLOC_SIZE(count);cpu_set_t* mask=CPU_ALLOC(count);require(mask!=nullptr,"AFFINITY_ALLOC");
    CPU_ZERO_S(bytes,mask);int rc=sched_getaffinity(0,bytes,mask);std::vector<unsigned> allowed;
    if(rc==0)for(unsigned i=0;i<count;i++)if(CPU_ISSET_S(i,bytes,mask))allowed.push_back(i);
    CPU_FREE(mask);require(rc==0,"AFFINITY_READ");j["online"]=online;j["allowed"]=allowed;j["sets_valid"]=true;
    for(auto id:online) {
      std::string path="/sys/devices/system/cpu/cpu"+std::to_string(id)+"/regs/identification/midr_el1";
      uint64_t midr=0;bool valid=false;try{midr=parse_midr(read_file(path,63));valid=true;}catch(...){j["collection_errors"].push_back("MIDR_READ_CPU_"+std::to_string(id));}
      j["cpus"].push_back({{"id",id},{"midr",midr},{"valid",valid},{"source",path}});
    }
    bool same=first==read_file("/sys/devices/system/cpu/online");
    // Re-read identities and affinity at end of snapshot. No MRS, no affinity mutation.
    for(auto& c:j["cpus"])if(c["valid"].get<bool>())try{same=same&&(parse_midr(read_file(c["source"],63))==c["midr"].get<uint64_t>());}catch(...){same=false;}
    mask=CPU_ALLOC(count);require(mask!=nullptr,"AFFINITY_ALLOC");CPU_ZERO_S(bytes,mask);rc=sched_getaffinity(0,bytes,mask);std::vector<unsigned> after;
    if(rc==0) {
      for(unsigned i=0;i<count;i++)if(CPU_ISSET_S(i,bytes,mask))after.push_back(i);
    }
    CPU_FREE(mask);
    j["snapshot_stable"]=same&&rc==0&&allowed==after;
  }catch(const std::exception& e){j["collection_errors"].push_back(e.what());}
#if defined(__aarch64__)
  errno=0;auto h=getauxval(AT_HWCAP);j["hwcap"]=uint64_t(h);j["hwcap_valid"]=errno==0;
  errno=0;auto h2=getauxval(AT_HWCAP2);j["hwcap2"]=uint64_t(h2);j["hwcap2_valid"]=errno==0;
#endif
  return j;
}
json result_json(int rc,const KadPlatformResultV1& r){return {{"abi_rc",rc},{"status",r.status==KAD_PLATFORM_QUALIFIED?"QUALIFIED":r.status==KAD_PLATFORM_DENIED?"DENIED":"UNKNOWN"},{"error",r.error},{"reason",r.reason},{"policy_id",r.policy_id},{"policy_sha256",r.policy_sha256},{"evidence",r.evidence}};}
}
extern "C" KadStatus kad_platform_evaluate_v1(const char* f,size_t fn,const char* p,size_t pn,const char* digest,uint32_t stage,KadPlatformResultV1* r) {
  if(!r||r->size<sizeof(KadPlatformResultV1)||r->abi_version!=1)return KAD_E_ABI;
  *r=KadPlatformResultV1{};r->size=sizeof(*r);r->abi_version=1;r->status=KAD_PLATFORM_UNKNOWN;
  try {
    if(!f||!p||!digest||!fn||!pn||fn>1048576||pn>1048576||std::strlen(digest)!=64)throw std::runtime_error("ABI_INPUT");
    auto policy=kad::platform::policy_from_bytes(std::string(p,pn),digest); auto facts=kad::platform::facts_from_json(kad::platform::json::parse(f,f+fn));
    *r=kad::platform::evaluate(facts,policy,stage);return 0;
  }catch(const std::exception& e){r->error=KAD_E_INTEGRITY;std::snprintf(r->reason,sizeof(r->reason),"%s",e.what());return KAD_E_INTEGRITY;}
  catch(...){r->error=KAD_E_INTEGRITY;std::snprintf(r->reason,sizeof(r->reason),"INTERNAL_ERROR");return KAD_E_INTEGRITY;}
}

struct KadPlatformFactsV1 {std::string bytes;};
extern "C" KadStatus kad_platform_collect_v1(uint32_t role,KadPlatformFactsV1**out) {
 if(!out)return KAD_E_ARGUMENT;
 *out=nullptr;
 if(role!=KAD_ROLE_NATIVE&&role!=KAD_ROLE_CROSS_AARCH64)return KAD_E_ARGUMENT;
 try {
  auto result=new KadPlatformFactsV1;
  try {result->bytes=kad::platform::collect_linux(role==KAD_ROLE_NATIVE?"native":"cross-aarch64").dump();}
  catch(...){delete result;throw;}
  *out=result;return KAD_OK;
 }catch(const std::bad_alloc&){return KAD_E_RESOURCE;}
 catch(...){return KAD_E_INTEGRITY;}
}
extern "C" KadStatus kad_platform_facts_bytes_v1(const KadPlatformFactsV1*handle,KadBytesV1*out) {
 if(!handle)return KAD_E_ARGUMENT;
 if(!out||out->size<sizeof(*out)||out->abi_version!=1)return KAD_E_ABI;
 out->data=reinterpret_cast<const uint8_t*>(handle->bytes.data());out->length=handle->bytes.size();
 return KAD_OK;
}
extern "C" void kad_platform_facts_release_v1(KadPlatformFactsV1*handle){delete handle;}
