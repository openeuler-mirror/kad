#include "kad14/compatibility.h"
#include "../../tools/install/sdk-paths.h"
#include "../../tools/generation/bounded-lock.h"
/* SPDX-License-Identifier: GPL-3.0-or-later
 * Verify the files and signatures of an installed native component.
 */
#include "kad/abi.h"
#include "kad14/component.h"
#include "kad14/install.h"
#ifndef KAD_NATIVE14_INSTALL_LOADER
#include "native14-private.h"
#endif
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <vector>
#ifdef KAD_NATIVE14_INSTALL_LOADER
#include "kad14/oe-provider.h"
#include <linux/memfd.h>
#include <sys/syscall.h>
extern "C" {
// GCC plugin declarations use this symbol to indicate compatibility.
__attribute__((visibility("default"))) int plugin_is_GPL_compatible = 1;
}
#endif
namespace {
using Json=nlohmann::json;
struct Error {KadStatus status;};
struct Fd {
 int n=-1; explicit Fd(int f=-1):n(f){} ~Fd(){if(n>=0)close(n);}
 Fd(const Fd&)=delete;Fd&operator=(const Fd&)=delete;
 Fd(Fd&&o)noexcept:n(o.n){o.n=-1;}
 int release(){const int old=n;n=-1;return old;}
};
void fail(KadStatus s){throw Error{s};}
void check_owner(int fd,bool directory) {
 struct stat st{};
 if(fstat(fd,&st) || st.st_uid!=0 || (st.st_mode&(S_IWGRP|S_IWOTH)) ||
   (directory?!S_ISDIR(st.st_mode):!S_ISREG(st.st_mode))) fail(KAD_E_PERMISSION);
}
bool hex(const std::string&s) {
 return s.size()==64 && s.find_first_not_of("0123456789abcdef")==std::string::npos;
}
std::string hex_bytes(const uint8_t *p,size_t n) {
 static constexpr char digits[]="0123456789abcdef";
 std::string out;out.reserve(n*2);
 for(size_t i=0;i<n;++i){out+=digits[p[i]>>4];out+=digits[p[i]&15];}return out;
}
void unhex(const std::string&s,uint8_t*out) {
 if(!hex(s)) fail(KAD_E_INTEGRITY);
 auto d=[](char c){return c<='9'?c-'0':c-'a'+10;};
 for(size_t i=0;i<32;++i)out[i]=uint8_t((d(s[2*i])<<4)|d(s[2*i+1]));
}
std::string sha(const uint8_t *bytes,size_t n) {
 uint8_t out[32]{};unsigned length=0;
 if(EVP_Digest(bytes,n,out,&length,EVP_sha256(),nullptr)!=1 || length!=32)fail(KAD_E_RESOURCE);
 return hex_bytes(out,32);
}
std::vector<std::string> split(const std::string&path,bool absolute) {
 if(path.empty()||path.size()>4096 || path.find('\0')!=std::string::npos ||
   (absolute?(path[0]!='/'):(path[0]=='/'))) fail(KAD_E_ARGUMENT);
 std::vector<std::string> pieces;size_t pos=absolute?1:0;
 while(pos<path.size()) {
  auto end=path.find('/',pos);if(end==std::string::npos)end=path.size();
  auto piece=path.substr(pos,end-pos);
  if(piece.empty()||piece=="."||piece=="..")fail(KAD_E_INTEGRITY);
  pieces.push_back(piece);pos=end+1;
 }
 if(pieces.empty() || path.back()=='/')fail(KAD_E_ARGUMENT);
 return pieces;
}
Fd secure_root(const std::string&path) {
 auto parts=split(path,true);Fd dir(open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC));
 if(dir.n<0)fail(KAD_E_PERMISSION);
 check_owner(dir.n,true);
 for(const auto &part:parts) {
  Fd next(openat(dir.n,part.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
  if(next.n<0)fail(KAD_E_PERMISSION);
  check_owner(next.n,true);const int old=dir.n;dir.n=next.release();close(old);
 }
 return dir;
}
Fd relative_file(int parent,const std::string&path,size_t max_bytes,bool inheritable=false) {
 auto parts=split(path,false);Fd dir(dup(parent));if(dir.n<0)fail(KAD_E_RESOURCE);
 for(size_t i=0;i+1<parts.size();++i) {
  Fd next(openat(dir.n,parts[i].c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
  if(next.n<0)fail(KAD_E_INTEGRITY);
  check_owner(next.n,true);const int old=dir.n;dir.n=next.release();close(old);
 }
 Fd file(openat(dir.n,parts.back().c_str(),O_RDONLY|O_NOFOLLOW|(inheritable?0:O_CLOEXEC)));
 if(file.n<0)fail(errno==ENOENT?KAD_E_COMPONENT:KAD_E_PERMISSION);
 check_owner(file.n,false);struct stat st{};
 if(fstat(file.n,&st) || st.st_size<0 || uint64_t(st.st_size)>max_bytes)fail(KAD_E_INTEGRITY);
 return file;
}
std::vector<uint8_t> read_bytes(int fd,size_t bound) {
 struct stat before{},after{};if(fstat(fd,&before) || before.st_size<0 ||
   uint64_t(before.st_size)>bound)fail(KAD_E_INTEGRITY);
 std::vector<uint8_t> out(static_cast<size_t>(before.st_size));size_t pos=0;
 while(pos<out.size()) {
  const auto n=pread(fd,out.data()+pos,out.size()-pos,static_cast<off_t>(pos));
  if(n<0&&errno==EINTR)continue;
  if(n<=0)fail(KAD_E_INTEGRITY);
  pos+=static_cast<size_t>(n);
 }
 if(fstat(fd,&after) || before.st_size!=after.st_size || before.st_ino!=after.st_ino ||
   before.st_mtim.tv_sec!=after.st_mtim.tv_sec || before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec ||
   before.st_ctim.tv_sec!=after.st_ctim.tv_sec || before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec)
  fail(KAD_E_INTEGRITY);
 return out;
}
Json json(const std::vector<uint8_t>&bytes) {
 bool invalid=false;std::vector<std::set<std::string>> objects;
 auto callback=[&](int depth,Json::parse_event_t event,Json&v) {
  if(depth>32)fail(KAD_E_INTEGRITY);
  if(event==Json::parse_event_t::object_start)objects.emplace_back();
  if(event==Json::parse_event_t::key && (objects.empty()||!objects.back().insert(v.get<std::string>()).second))invalid=true;
  if(event==Json::parse_event_t::object_end&&!objects.empty())objects.pop_back();
  return true;
 };
 auto out=Json::parse(bytes.begin(),bytes.end(),callback);
 if(invalid||!out.is_object())fail(KAD_E_INTEGRITY);
 return out;
}
void exact(const Json&j,std::initializer_list<const char*>keys) {
 if(!j.is_object()||j.size()!=keys.size())fail(KAD_E_INTEGRITY);
 for(auto key:keys)if(!j.contains(key))fail(KAD_E_INTEGRITY);
}
std::string str(const Json&j,const char*key) {
 if(!j.contains(key)||!j.at(key).is_string())fail(KAD_E_INTEGRITY);
 return j.at(key).get<std::string>();
}
std::vector<uint8_t> blob(int dir,const Json&descriptor,std::set<std::string>&paths,bool component=false,
 size_t bound=4*1024*1024) {
 if(component)exact(descriptor,{"id","type","path","sha256"});
 else exact(descriptor,{"path","sha256"});
 const auto path=str(descriptor,"path"),digest=str(descriptor,"sha256");
 if(!hex(digest)||!paths.insert(path).second)fail(KAD_E_INTEGRITY);
 Fd fd=relative_file(dir,path,bound);
 auto b=read_bytes(fd.n,bound);
 if(sha(b.data(),b.size())!=digest)fail(KAD_E_INTEGRITY);
 return b;
}
void signature(const std::vector<uint8_t>&message,const std::vector<uint8_t>&sig,
 const std::vector<uint8_t>&pem,const std::string&keyid) {
 if(sig.size()!=64 || pem.size()>16384)fail(KAD_E_INTEGRITY);
 using Bio=std::unique_ptr<BIO,decltype(&BIO_free)>;
 using Key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
 using Ctx=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
 Bio bio(BIO_new_mem_buf(pem.data(),static_cast<int>(pem.size())),BIO_free);
 if(!bio)fail(KAD_E_RESOURCE);
 Key key(PEM_read_bio_PUBKEY(bio.get(),nullptr,nullptr,nullptr),EVP_PKEY_free);
 if(!key||EVP_PKEY_base_id(key.get())!=EVP_PKEY_ED25519)fail(KAD_E_INTEGRITY);
 const int der_size=i2d_PUBKEY(key.get(),nullptr);if(der_size<=0||der_size>16384)fail(KAD_E_INTEGRITY);
 std::vector<uint8_t> der(static_cast<size_t>(der_size));auto *ptr=der.data();
 if(i2d_PUBKEY(key.get(),&ptr)!=der_size || sha(der.data(),der.size())!=keyid)fail(KAD_E_INTEGRITY);
 Ctx ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);if(!ctx)fail(KAD_E_RESOURCE);
 if(EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,key.get())!=1 ||
   EVP_DigestVerify(ctx.get(),sig.data(),sig.size(),message.data(),message.size())!=1)
  fail(KAD_E_INTEGRITY);
}

template<typename Bytes> std::string path_arg(const Bytes& b) {
 if(b.size!=sizeof b || b.abi_version!=1 || !b.data || !b.length || b.length>4096)
  fail(KAD_E_ARGUMENT);
 return {reinterpret_cast<const char*>(b.data),static_cast<size_t>(b.length)};
}
bool nonzero(const uint8_t* bytes) {
 for(unsigned i=0;i<32;++i)if(bytes[i])return true;
 return false;
}
struct Image {
 Fd file;
 void* handle=nullptr;
 explicit Image(int fd):file(fcntl(fd,F_DUPFD_CLOEXEC,3)) {
  if(file.n<0)fail(KAD_E_RESOURCE);
  const auto path="/proc/self/fd/"+std::to_string(file.n);
  handle=dlopen(path.c_str(),RTLD_NOW|RTLD_LOCAL);
  if(!handle)fail(KAD_E_COMPONENT);
 }
 ~Image(){if(handle)dlclose(handle);}
 Image(const Image&)=delete;
 Image&operator=(const Image&)=delete;
};
bool symbol_from_file(int fd, const void* query, bool executable=true) {
 struct stat file{};
 if(!query||fstat(fd,&file)||!S_ISREG(file.st_mode)||file.st_size<=0)return false;
 // Overlayfs may expose an overlay st_dev/st_ino through fstat while its
 // mmap operation installs the underlying file in the VMA. Compare identities
 // from the same kernel view: a reference mapping of the verified, still-open
 // descriptor and the executable mapping containing the resolved symbol.
 // This needs neither pathname trust nor privileged /proc/self/map_files.
 struct Reference {
  void* address;
  explicit Reference(int file):address(mmap(nullptr,1,PROT_READ,MAP_PRIVATE,file,0)){}
  ~Reference(){if(address!=MAP_FAILED)munmap(address,1);}
 } reference(fd);
 if(reference.address==MAP_FAILED)fail(KAD_E_RESOURCE);
 Fd maps(open("/proc/self/maps",O_RDONLY|O_CLOEXEC));
 if(maps.n<0)fail(KAD_E_RESOURCE);
 std::string data;char buffer[4096];
 for(;;) {
  const auto count=read(maps.n,buffer,sizeof buffer);
  if(count<0&&errno==EINTR)continue;
  if(count<0||data.size()+size_t(count)>1024*1024)fail(KAD_E_RESOURCE);
  if(!count)break;
  data.append(buffer,size_t(count));
 }
 const auto address=reinterpret_cast<uintptr_t>(query);
 const auto reference_address=reinterpret_cast<uintptr_t>(reference.address);
 struct Backing {
  unsigned device_major=0,device_minor=0;
  unsigned long long inode=0;
  bool found=false;
 } expected,actual;
 std::istringstream lines(data);std::string line;
 while(std::getline(lines,line)) {
  unsigned long long first=0,last=0,offset=0,inode=0;
  unsigned device_major=0,device_minor=0;char permissions[5]{};
  if(std::sscanf(line.c_str(),"%llx-%llx %4s %llx %x:%x %llu",
      &first,&last,permissions,&offset,&device_major,&device_minor,&inode)!=7)
   fail(KAD_E_INTEGRITY);
  if(first>=last)fail(KAD_E_INTEGRITY);
  if(first<=reference_address&&reference_address<last) {
   if(expected.found||permissions[0]!='r'||first!=reference_address||offset!=0||!inode)
    return false;
   expected={device_major,device_minor,inode,true};
  }
  if(first<=address&&address<last) {
   if(actual.found||(executable?permissions[2]!='x':permissions[0]!='r')||!inode)return false;
   actual={device_major,device_minor,inode,true};
  }
 }
 return expected.found&&actual.found&&expected.inode==actual.inode
   &&expected.device_major==actual.device_major&&expected.device_minor==actual.device_minor;
}
std::string bounded(const char* value,size_t capacity) {
 const auto length=strnlen(value,capacity);
 if(length==capacity)fail(KAD_E_ABI);
 return {value,length};
}
void compiler_file(const Json& descriptor,const std::string& prefix,
                   const std::string& core_bound) {
 exact(descriptor,{"path","sha256"});
 const auto path=str(descriptor,"path"), digest=str(descriptor,"sha256");
 if(!hex(digest) || path.compare(0,prefix.size()+1,prefix+"/")!=0
    || (!core_bound.empty() && core_bound!=digest))fail(KAD_E_TCID);
 const auto pieces=split(path,true);(void)pieces;
 Fd root(open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC));
 if(root.n<0)fail(KAD_E_RESOURCE);
 check_owner(root.n,true);
 auto file=relative_file(root.n,path.substr(1),1024u*1024u*1024u);
 const auto content=read_bytes(file.n,1024u*1024u*1024u);
 if(sha(content.data(),content.size())!=digest)fail(KAD_E_TCID);
}
void toolchain_identity(int gen,const Json&entry,const std::string&tcid,const std::map<std::string,Json>&components){
 const auto&descriptor=entry.at("identity");exact(descriptor,{"path","sha256"});
 const auto family=str(entry,"family"),architecture=str(entry,"architecture"),version=str(entry,"compiler_version");
 const std::string path=family=="OE"?"identity/oe.json":"identity/gnu.json",id=family=="OE"?"oe-toolchain-identity":"gnu-toolchain-identity";
 if(str(descriptor,"path")!=path||str(descriptor,"sha256")!=tcid||!components.count(id))fail(KAD_E_TCID);
 const auto&part=components.at(id);
 if(str(part,"type")!="tool"||str(part,"path")!=path||str(part,"sha256")!=tcid)fail(KAD_E_TCID);
 auto file=relative_file(gen,path,4u*1024u*1024u);const auto raw=read_bytes(file.n,4u*1024u*1024u);
 if(sha(raw.data(),raw.size())!=tcid)fail(KAD_E_TCID);
 const auto identity=json(raw);
 exact(identity,{"schema","family","architecture","compiler_version","source","configure","compilers","plugin_abi","plugin_headers","sdk_files","sdk_links"});
 if(str(identity,"schema")!="kad14.toolchain-identity/1"||str(identity,"family")!=family||str(identity,"architecture")!=architecture||str(identity,"compiler_version")!=version||str(identity,"plugin_abi")!="gcc-plugin/"+version)fail(KAD_E_TCID);
 const auto&source=identity.at("source");exact(source,{"kind","revision","baseline","archive_sha256","patch_sha256"});
 auto commit=[](const std::string&v){return v.size()==40&&v.find_first_not_of("0123456789abcdef")==std::string::npos;};
 if(family=="OE"){
  if(str(source,"kind")!="git"||!commit(str(source,"revision"))||!commit(str(source,"baseline"))||!hex(str(source,"patch_sha256"))||!str(source,"archive_sha256").empty())fail(KAD_E_TCID);
 }else if(str(source,"kind")!="archive"||!hex(str(source,"archive_sha256"))||!str(source,"revision").empty()||!str(source,"baseline").empty()||!str(source,"patch_sha256").empty())fail(KAD_E_TCID);
 const auto&configure=identity.at("configure");exact(configure,{"host","target","arguments"});
 for(const auto*field:{"host","target","arguments"})if(str(configure,field).empty())fail(KAD_E_TCID);
 const auto&files=identity.at("sdk_files"),&links=identity.at("sdk_links"),&headers=identity.at("plugin_headers"),&compilers=identity.at("compilers");
 if(!files.is_object()||files.empty()||!links.is_object()||!headers.is_object()||headers.empty())fail(KAD_E_TCID);
 std::set<std::string> sdk_paths;std::map<std::string,std::string> sdk_links;
 for(auto i=files.begin();i!=files.end();++i){(void)split(i.key(),false);if(!i.value().is_string()||!hex(i.value().get<std::string>()))fail(KAD_E_TCID);sdk_paths.insert(i.key());}
 for(auto i=links.begin();i!=links.end();++i){
  (void)split(i.key(),false);if(!sdk_paths.insert(i.key()).second||!i.value().is_string())fail(KAD_E_TCID);
  sdk_links.emplace(i.key(),i.value().get<std::string>());
 }
 if(!kad::sdk_paths::valid_layout(sdk_paths,sdk_links))fail(KAD_E_TCID);
 bool version_header=false;
 for(auto i=headers.begin();i!=headers.end();++i){(void)split(i.key(),false);if(!i.value().is_string()||!hex(i.value().get<std::string>())||!files.contains(i.key())||files.at(i.key())!=i.value())fail(KAD_E_TCID);const std::string suffix="/plugin-version.h";version_header|=i.key()=="plugin-version.h"||(i.key().size()>suffix.size()&&i.key().compare(i.key().size()-suffix.size(),suffix.size(),suffix)==0);}
 if(!version_header)fail(KAD_E_TCID);
 exact(compilers,{"gcc","g++","cc1","cc1plus","collect2","lto1","lto-wrapper"});
 for(auto i=compilers.begin();i!=compilers.end();++i){exact(i.value(),{"path","sha256"});const auto relative=str(i.value(),"path"),digest=str(i.value(),"sha256");(void)split(relative,false);
  if(!hex(digest)||!files.contains(relative)||files.at(relative)!=digest)fail(KAD_E_TCID);
  if(i.key()!="collect2"){const auto&registered=entry.at("compilers").at(i.key());if(str(registered,"path")!=str(entry,"prefix")+"/"+relative||str(registered,"sha256")!=digest)fail(KAD_E_TCID);}
 }
}
std::unique_ptr<Image> component_identity(int gen,const Json& entry,const std::string& tcid,
                        const std::map<std::string,Json>& components, Kad14ComponentIdentityV1 &info,bool require_identity=false,bool customer=false) {
 if(customer)exact(entry,{"family","architecture","compiler_version","core","adapter","component_version","combination","recipe","policy"});
 else if(entry.contains("identity"))exact(entry,{"family","architecture","compiler_version","prefix","compilers","core","adapter","component_version","combination","recipe","policy","identity"});
 else exact(entry,{"family","architecture","compiler_version","prefix","compilers",
              "core","adapter","component_version","combination","recipe","policy"});
 const auto family=str(entry,"family"), architecture=str(entry,"architecture");
 if((family!="OE"&&family!="GNU") ||
    str(entry,"compiler_version")!=(family=="OE"?"14.3.1":"14.3.0"))fail(KAD_E_TCID);
#if defined(__aarch64__)
 if(architecture!="aarch64")fail(KAD_E_TARGET);
#elif defined(__x86_64__)
 if(architecture!="x86_64")fail(KAD_E_TARGET);
#else
 fail(KAD_E_TARGET);
#endif
 if(!customer&&require_identity&&!entry.contains("identity"))fail(KAD_E_TCID);
 if(!customer&&entry.contains("identity"))toolchain_identity(gen,entry,tcid,components);
 const auto core_id=str(entry,"core");
 const auto selected=components.find(core_id);
 if(selected==components.end() || str(selected->second,"type")!="core")fail(KAD_E_COMPONENT);
 if(family=="GNU") {
  const auto adapter=components.find(str(entry,"adapter"));
  if(adapter==components.end()||str(adapter->second,"type")!="adapter")fail(KAD_E_COMPONENT);
 } else if(!entry.at("adapter").is_null())fail(KAD_E_COMPONENT);
 auto core=relative_file(gen,str(selected->second,"path"),256u*1024u*1024u);
 // Recheck the same open inode immediately before loading the already signed
 // component. No unverified candidate code is used as its own verifier.
 const auto bytes=read_bytes(core.n,256u*1024u*1024u);
 if(sha(bytes.data(),bytes.size())!=str(selected->second,"sha256"))fail(KAD_E_INTEGRITY);
 auto image=std::make_unique<Image>(core.n);
 // A dependency cannot lend this declaration to an undeclared Core. Check
 // before invoking its interface; do not read the symbol as a function/value.
 dlerror();
 const auto declaration=dlsym(image->handle,"plugin_is_GPL_compatible");
 if(dlerror()||!declaration||!symbol_from_file(core.n,declaration,false))fail(KAD_E_COMPONENT);
 dlerror();
 using QueryV2=int32_t (*)(const char*,Kad14ComponentIdentityV1*);
 auto query2=reinterpret_cast<QueryV2>(dlsym(image->handle,"kad14_component_identity_v2"));
 const bool have_query2=dlerror()==nullptr;
 // A present v2 is authoritative, including failure. Neither a dependency's
 // symbol nor a failed query may fall through to the legacy single-family ABI.
 Kad14ComponentIdentityFnV1 query=nullptr;
 if(have_query2){
  if(!query2||!symbol_from_file(core.n,reinterpret_cast<const void*>(query2)))fail(KAD_E_ABI);
 }else{
  dlerror();query=reinterpret_cast<Kad14ComponentIdentityFnV1>(dlsym(image->handle,"kad14_component_identity_v1"));
  if(dlerror()||!query||!symbol_from_file(core.n,reinterpret_cast<const void*>(query)))fail(KAD_E_ABI);
 }
 info={};info.size=sizeof info;info.abi_version=1;
 if((have_query2?query2(tcid.c_str(),&info):query(&info))||info.size!=sizeof info||info.abi_version!=1||info.reserved
    ||info.development>1 ||info.family!=(family=="OE"?0u:1u)
    ||info.architecture!=(architecture=="aarch64"?0u:1u))fail(KAD_E_ABI);
 if(bounded(info.tcid,sizeof info.tcid)!=tcid
    ||bounded(info.component_version,sizeof info.component_version)!=str(entry,"component_version")
    ||bounded(info.combination,sizeof info.combination)!=str(entry,"combination")
    ||bounded(info.recipe,sizeof info.recipe)!=str(entry,"recipe")
    ||bounded(info.policy,sizeof info.policy)!=str(entry,"policy"))fail(KAD_E_TCID);
 for(const char* field:{"combination","recipe","policy"})
  if(!hex(str(entry,field)))fail(KAD_E_INTEGRITY);
 if(customer) {
  if(tcid!=(family=="OE"?KAD14_OE_COMPAT_KEY:KAD14_GNU_COMPAT_KEY))fail(KAD_E_TCID);
  for(unsigned i=0;i<6;++i)if(!bounded(info.compiler_sha256[i],65).empty())fail(KAD_E_TCID);
  return image;
 }
 const auto prefix=str(entry,"prefix");(void)split(prefix,true);
 const auto& compilers=entry.at("compilers");
 exact(compilers,{"gcc","g++","cc1","cc1plus","lto1","lto-wrapper"});
 const char* names[]={"gcc","g++","cc1","cc1plus","lto1","lto-wrapper"};
 for(unsigned i=0;i<6;++i)
  compiler_file(compilers.at(names[i]),prefix,bounded(info.compiler_sha256[i],65));
 return image;
}
struct RootRead { Fd root,activation; };
RootRead read_root(const std::string &path,bool manager_locked) {
  auto root=secure_root(path);
  auto marker_file=relative_file(root.n,"native14-state.json",1024);
  const auto marker=json(read_bytes(marker_file.n,1024));
  exact(marker,{"schema"});
  if(str(marker,"schema")!="kad14.manager/1")fail(KAD_E_ABI);
  auto activation=relative_file(root.n,"activation.lock",0);
  if(!manager_locked){
   auto error=kad::generation::bounded_flock(activation.n,LOCK_SH);
   if(error)fail(error==EBUSY?KAD_E_CONFLICT:KAD_E_RESOURCE);
  }
  if(!manager_locked) {
   struct stat st{};
   if(!fstatat(root.n,"transaction.json",&st,AT_SYMLINK_NOFOLLOW))fail(KAD_E_RECOVERY);
   if(errno!=ENOENT)fail(KAD_E_RECOVERY);
  }
  return {std::move(root),std::move(activation)};
}
struct CompilerExtension {
 const char *id;
 const char *path;
 const char *entry;
};
constexpr CompilerExtension oe_extensions[] = {
 {"oe-driver", "lib/oe-driver.so", "kad14_oe_driver_extension_v1"},
 {"oe-frontend", "lib/oe-frontend.so", "kad14_oe_frontend_extension_v1"}
};
struct Verified {
 std::unique_ptr<Image> image;
 Kad14ComponentIdentityV1 identity{};
 std::string core_relative, signing_key;
 std::string family, cc, cxx, adapter_relative, adapter_sha256;
 std::string extension_digests[2];
 bool signed_self_layout=false;
 bool contains_gnu=false;
 bool customer_mode=false;
};
Verified verify_generation(int root,int gen,const std::string &selected,const std::string &tcid,
                           const std::string &root_path) {
  auto manifest_file=relative_file(gen,"generation.json",4*1024*1024);
  Verified result;
  const auto bytes=read_bytes(manifest_file.n,4*1024*1024);
  if(sha(bytes.data(),bytes.size())!=selected)fail(KAD_E_INTEGRITY);
  const auto manifest=json(bytes);
  exact(manifest,{"schema","role","component_abi","signing_key","components","registry","config","toolchains"});
  if(str(manifest,"schema")!="kad14.generation/1"||manifest.at("component_abi")!=1)fail(KAD_E_ABI);
  if(str(manifest,"role")!="native")fail(KAD_E_PLATFORM);
  const auto keyid=str(manifest,"signing_key");if(!hex(keyid))fail(KAD_E_INTEGRITY);
  auto publickey=relative_file(root,"trusted/"+keyid+".pem",16384);
  auto sig=relative_file(gen,"generation.sig",64);
  signature(bytes,read_bytes(sig.n,64),read_bytes(publickey.n,16384),keyid);
  std::set<std::string> tcids,paths={"generation.json","generation.sig",".lease"};
  const auto& listed=manifest.at("toolchains");
  if(!listed.is_array()||listed.empty()||listed.size()>16)fail(KAD_E_TCID);
  for(const auto& id:listed)
   if(!id.is_string()||!hex(id.get<std::string>())||!tcids.insert(id.get<std::string>()).second)fail(KAD_E_TCID);
  if(!tcids.count(tcid))fail(KAD_E_TCID);
  std::map<std::string,Json> components;
  const auto& list=manifest.at("components");
  if(!list.is_array()||list.empty()||list.size()>64)fail(KAD_E_COMPONENT);
  for(const auto& component:list) {
   const auto id=str(component,"id"),type=str(component,"type");
   if(id.empty()||id.size()>128||!components.emplace(id,component).second
      ||(type!="core"&&type!="adapter"&&type!="algorithm"&&type!="guard-resource"&&type!="tool"))fail(KAD_E_COMPONENT);
   (void)blob(gen,component,paths,true,256u*1024u*1024u);
  }
  const auto registry=json(blob(gen,manifest.at("registry"),paths));
  exact(registry,{"schema","toolchains"});
  const bool customer=str(registry,"schema")=="kad14.customer-registry/1";
  if((!customer && str(registry,"schema")!="kad14.registry/1")||!registry.at("toolchains").is_object()
     ||registry.at("toolchains").size()!=tcids.size())fail(KAD_E_REGISTRY);
  const auto config=json(blob(gen,manifest.at("config"),paths));
  exact(config,{"schema","toolchains"});
  if(str(config,"schema")!="kad14.config/1"||config.at("toolchains")!=listed)fail(KAD_E_CONFIG);
  std::set<std::string> families,core_ids;
  for(const auto&id:tcids){if(!registry.at("toolchains").contains(id))fail(KAD_E_REGISTRY);const auto&e=registry.at("toolchains").at(id);families.insert(str(e,"family"));core_ids.insert(str(e,"core"));}
  const bool shared_both=tcids.size()==2&&families==std::set<std::string>{"OE","GNU"}&&core_ids.size()==1;
  for(const auto& id:tcids) {
   if(!registry.at("toolchains").contains(id))fail(KAD_E_REGISTRY);
   Kad14ComponentIdentityV1 info{};
   auto image=component_identity(gen,registry.at("toolchains").at(id),id,components,info,shared_both,customer);
   result.contains_gnu |= str(registry.at("toolchains").at(id),"family")=="GNU";
   if(id==tcid) {
    result.image=std::move(image); result.identity=info;
    const auto &entry=registry.at("toolchains").at(id);
    result.core_relative=str(components.at(str(entry,"core")),"path");
    result.family=str(entry,"family");
    if(customer && result.family=="OE") {
      for(unsigned i=0;i<2;++i) {
        const auto &role=oe_extensions[i];
        const auto item=components.find(role.id);
        if(item==components.end())continue; // Older packages omit external host adapters.
        if(str(item->second,"type")!="adapter" || str(item->second,"path")!=role.path)
          fail(KAD_E_COMPONENT);
        result.extension_digests[i]=str(item->second,"sha256");
      }
      if(result.extension_digests[0].empty()!=result.extension_digests[1].empty())
        fail(KAD_E_COMPONENT);
    }
    result.customer_mode=customer;
    if(!customer) { result.cc=str(entry.at("compilers").at("gcc"),"path");
      result.cxx=str(entry.at("compilers").at("g++"),"path"); }
    if(result.family=="GNU") {
      result.adapter_relative=str(components.at(str(entry,"adapter")),"path");
      result.adapter_sha256=str(components.at(str(entry,"adapter")),"sha256");
      // Only a signed, co-located bootstrap can provide the installed SELF entry.
      if(result.adapter_relative=="lib/kad.so" && components.count("gnu-config")
         && components.count("install-bootstrap")) {
        const auto &cfg=components.at("gnu-config"), &loader=components.at("install-bootstrap");
        if(str(cfg,"type")=="tool" && str(cfg,"path")=="lib/install.conf"
           && str(loader,"type")=="tool" && str(loader,"path")=="lib/libkad14-install.so.1") {
          auto file=relative_file(gen,"lib/install.conf",8192);
          const auto content=read_bytes(file.n,8192);
          const std::string expected="schema=kad14.gnu-install/1\nstate-root="+root_path+
            "\ntcid="+tcid+"\ngeneration=SELF\n";
          result.signed_self_layout=std::string(content.begin(),content.end())==expected;
        }
      }
    }
   }
  }
  result.signing_key=keyid;return result;
}
} // namespace

#ifndef KAD_NATIVE14_INSTALL_LOADER
struct KadSnapshotV1 {
 int lease=-1;
 uint8_t generation[32]{},tcid[32]{},key[32]{};
 KadNative14ProjectPaths project;
 ~KadSnapshotV1(){if(lease>=0)close(lease);}
};
static KadStatus verify_native(const KadCandidateVerifyArgsV1* args,
                               KadSnapshotV1** out,bool manager_locked) {
 if(!out)return KAD_E_ARGUMENT;
 *out=nullptr;
 if(!args||args->size!=sizeof *args||args->abi_version!=1)return KAD_E_ABI;
 if(geteuid()!=0)return KAD_E_PERMISSION;
 if(args->role!=KAD_ROLE_NATIVE||args->reserved||!nonzero(args->generation))return KAD_E_ARGUMENT;
 if(!nonzero(args->tcid))return KAD_E_TCID;
 try {
  const auto path=path_arg(args->root_path);
  auto view=read_root(path,manager_locked);
  auto &root=view.root;
  const auto selected=hex_bytes(args->generation,32),tcid=hex_bytes(args->tcid,32);
  auto gen=secure_root(path+"/generations/"+selected);
  auto lease=relative_file(gen.n,".lease",0);
  auto lease_error=kad::generation::bounded_flock(lease.n,LOCK_SH);
  if(lease_error)fail(lease_error==EBUSY?KAD_E_CONFLICT:KAD_E_RESOURCE);
  auto verified=verify_generation(root.n,gen.n,selected,tcid,path);
  auto snapshot=std::make_unique<KadSnapshotV1>();
  snapshot->lease=fcntl(lease.n,F_DUPFD,3);
  if(snapshot->lease<0)fail(KAD_E_RESOURCE);
  unhex(selected,snapshot->generation);unhex(tcid,snapshot->tcid);unhex(verified.signing_key,snapshot->key);
  snapshot->project={verified.family,verified.cc,verified.cxx,
    verified.adapter_relative.empty()?std::string{}:
      path+"/generations/"+selected+"/"+verified.adapter_relative,
    verified.signed_self_layout,verified.contains_gnu,verified.customer_mode};
  *out=snapshot.release();return KAD_OK;
 }catch(const Error& e){return e.status;}
  catch(const std::bad_alloc&){return KAD_E_RESOURCE;}
  catch(...){return KAD_E_INTEGRITY;}
}

extern "C" KadStatus kad_snapshot_verify_candidate_v1(const KadCandidateVerifyArgsV1* a,KadSnapshotV1** out) {
 return verify_native(a,out,false);
}
extern "C" __attribute__((visibility("hidden"))) KadStatus
kad_management_verify_locked_v1(const KadCandidateVerifyArgsV1* a,KadSnapshotV1** out) {
 return verify_native(a,out,true);
}
extern "C" KadStatus kad_snapshot_info_v1(const KadSnapshotV1* s,KadSnapshotInfoV1* out) {
 if(!s)return KAD_E_ARGUMENT;
 if(!out||out->size!=sizeof *out||out->abi_version!=1)return KAD_E_ABI;
 *out={};out->size=sizeof *out;out->abi_version=1;
 out->role=KAD_ROLE_NATIVE;out->cryptographic_integrity_verified=1;
 out->inherited_lease_fd=s->lease;
 std::memcpy(out->generation,s->generation,32);std::memcpy(out->tcid,s->tcid,32);std::memcpy(out->signing_key,s->key,32);
 // Product authorization and epoch intentionally remain zero.
 return KAD_OK;
}
extern "C" void kad_snapshot_release_v1(KadSnapshotV1* s){delete s;}

KadStatus kad_native14_project_paths(const KadSnapshotV1* snapshot,
                                    KadNative14ProjectPaths &out) {
 out={};if(!snapshot)return KAD_E_ARGUMENT;
 if(geteuid()!=0)return KAD_E_PERMISSION;
 try{out=snapshot->project;return KAD_OK;}
 catch(const std::bad_alloc&){return KAD_E_RESOURCE;}
 catch(...){return KAD_E_INTEGRITY;}
}

#endif // KAD_NATIVE14_INSTALL_LOADER

struct Kad14InstallV1 {
 Fd lease;
 Fd extension_directory;
 std::unique_ptr<Image> extensions[2];
 Verified verified;
 Kad14InstallInfoV1 info{};
};
extern "C" KadStatus kad14_install_resolve_v1(const Kad14InstallRequestV1* args,Kad14InstallV1** out) {
 if(!out)return KAD_E_ARGUMENT;
 *out=nullptr;
 if(!args||args->size!=sizeof *args||args->abi_version!=1)return KAD_E_ABI;
 if((args->flags&~(KAD14_INSTALL_PIN_ONLY|KAD14_INSTALL_CUSTOMER_OE|KAD14_INSTALL_CUSTOMER_GNU))||args->reserved2||args->mode>KAD14_INSTALL_INHERITED)return KAD_E_ARGUMENT;
 auto effective=*args;
 const unsigned customer_flags=args->flags&(KAD14_INSTALL_CUSTOMER_OE|KAD14_INSTALL_CUSTOMER_GNU);
 if(customer_flags) {
  if(customer_flags==(KAD14_INSTALL_CUSTOMER_OE|KAD14_INSTALL_CUSTOMER_GNU) || args->mode==KAD14_INSTALL_INHERITED || nonzero(args->tcid))return KAD_E_ARGUMENT;
  unhex(customer_flags==KAD14_INSTALL_CUSTOMER_OE?KAD14_OE_COMPAT_KEY:KAD14_GNU_COMPAT_KEY,effective.tcid);
  args=&effective;
 }
 if(!nonzero(args->tcid))return KAD_E_TCID;
 if(args->mode==KAD14_INSTALL_CURRENT) {
  if(nonzero(args->generation))return KAD_E_ARGUMENT;
 } else if(!nonzero(args->generation))return KAD_E_ARGUMENT;
 if(args->mode!=KAD14_INSTALL_INHERITED) {
  if(args->lease_fd!=-1||args->lease_device||args->lease_inode)return KAD_E_ARGUMENT;
 } else if(args->lease_fd<3||!args->lease_device||!args->lease_inode)return KAD_E_ARGUMENT;
 try {
  const auto path=path_arg(args->root_path);
  auto view=read_root(path,false);
  std::string selected;
  if(args->mode==KAD14_INSTALL_CURRENT) {
   struct stat st{};
   if(fstatat(view.root.n,"active.json",&st,AT_SYMLINK_NOFOLLOW)) {
    if(errno==ENOENT)return KAD_E_STATE;
    fail(KAD_E_PERMISSION);
   }
   auto active_file=relative_file(view.root.n,"active.json",65536);
   const auto active=json(read_bytes(active_file.n,65536));
   exact(active,{"schema","epoch","generation","previous","activation_id"});
   if(str(active,"schema")!="kad.active/1"||!active.at("epoch").is_number_unsigned()
      ||!active.at("epoch").get<uint64_t>())fail(KAD_E_INTEGRITY);
   const auto activation_id=str(active,"activation_id");
   if(activation_id.empty()||activation_id.size()>128||activation_id.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyz-_")!=std::string::npos)fail(KAD_E_INTEGRITY);
   if(!active.at("previous").is_null()&&(!active.at("previous").is_string()||!hex(active.at("previous").get<std::string>())))fail(KAD_E_INTEGRITY);
   selected=str(active,"generation");if(!hex(selected))fail(KAD_E_INTEGRITY);
  } else selected=hex_bytes(args->generation,32);
  auto gen=secure_root(path+"/generations/"+selected);
  auto named_lease=relative_file(gen.n,".lease",0);
  Fd lease;
  if(args->mode==KAD14_INSTALL_INHERITED) {
   lease.n=fcntl(args->lease_fd,F_DUPFD,3);
   if(lease.n<0)fail(KAD_E_BUILD_PIN);
   struct stat actual{},named{};const int flags=fcntl(lease.n,F_GETFL);
   if(flags<0||(flags&O_ACCMODE)!=O_RDONLY||fstat(lease.n,&actual)||fstat(named_lease.n,&named)
      ||!S_ISREG(actual.st_mode)||actual.st_uid!=0||(actual.st_mode&0022)||actual.st_size!=0
      ||uint64_t(actual.st_dev)!=args->lease_device||uint64_t(actual.st_ino)!=args->lease_inode
      ||actual.st_dev!=named.st_dev||actual.st_ino!=named.st_ino)fail(KAD_E_BUILD_PIN);
  } else {
   lease.n=fcntl(named_lease.n,F_DUPFD,3);if(lease.n<0)fail(KAD_E_RESOURCE);
  }
  auto lease_error=kad::generation::bounded_flock(lease.n,LOCK_SH);
  if(lease_error)fail(lease_error==EBUSY?KAD_E_CONFLICT:KAD_E_RESOURCE);
  const auto tcid=hex_bytes(args->tcid,32);
  auto result=std::make_unique<Kad14InstallV1>();
  auto &info=result->info;info.size=sizeof info;info.abi_version=1;
  info.flags=args->flags;
  unhex(selected,info.generation);std::memcpy(info.tcid,args->tcid,32);
  if(!(args->flags&KAD14_INSTALL_PIN_ONLY)) {
   result->verified=verify_generation(view.root.n,gen.n,selected,tcid,path);
   if(!result->verified.extension_digests[0].empty()) {
     result->extension_directory.n=fcntl(gen.n,F_DUPFD_CLOEXEC,3);
     if(result->extension_directory.n<0)fail(KAD_E_RESOURCE);
   }
   const auto &identity=result->verified.identity;
   std::memcpy(info.component_version,identity.component_version,sizeof info.component_version);
   std::memcpy(info.combination,identity.combination,sizeof info.combination);
   std::memcpy(info.recipe,identity.recipe,sizeof info.recipe);std::memcpy(info.policy,identity.policy,sizeof info.policy);
   const auto core_path=path+"/generations/"+selected+"/"+result->verified.core_relative;
   if(core_path.size()>=sizeof info.core_path)fail(KAD_E_ARGUMENT);
   std::memcpy(info.core_path,core_path.c_str(),core_path.size()+1);
  }
  struct stat st{};if(fstat(lease.n,&st))fail(KAD_E_RESOURCE);
  result->lease.n=lease.release();info.inherited_lease_fd=result->lease.n;
  info.lease_device=uint64_t(st.st_dev);info.lease_inode=uint64_t(st.st_ino);
  *out=result.release();return KAD_OK;
 }catch(const Error&e){return e.status;}
  catch(const std::bad_alloc&){return KAD_E_RESOURCE;}
  catch(...){return KAD_E_INTEGRITY;}
}
extern "C" KadStatus kad14_install_info_v1(const Kad14InstallV1* handle,Kad14InstallInfoV1* out) {
 if(!handle||!out)return KAD_E_ARGUMENT;
 if(out->size!=sizeof *out||out->abi_version!=1)return KAD_E_ABI;
 struct stat st{};
 if(fstat(handle->lease.n,&st)||uint64_t(st.st_dev)!=handle->info.lease_device||uint64_t(st.st_ino)!=handle->info.lease_inode)return KAD_E_BUILD_PIN;
 *out=handle->info;return KAD_OK;
}
static KadStatus lookup_core_symbol(const Kad14InstallV1* handle,Kad14InstallBytesV1 name,
                                    void** out,KadStatus missing_status) {
 if(!out)return KAD_E_ARGUMENT;
 *out=nullptr;
 if(!handle)return KAD_E_ARGUMENT;
 if(handle->info.flags&KAD14_INSTALL_PIN_ONLY)return KAD_E_STATE;
 if(name.size!=sizeof name||name.abi_version!=1||!name.data||!name.length||name.length>128)return KAD_E_ARGUMENT;
 try {
  std::string symbol(reinterpret_cast<const char*>(name.data),size_t(name.length));
  if(symbol.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")!=std::string::npos)return KAD_E_ARGUMENT;
  dlerror();auto address=dlsym(handle->verified.image->handle,symbol.c_str());
  if(dlerror())return missing_status;
  if(!address||!symbol_from_file(handle->verified.image->file.n,address))return KAD_E_ABI;
  *out=address;return KAD_OK;
 }catch(const Error&e){return e.status;}
  catch(const std::bad_alloc&){return KAD_E_RESOURCE;}
  catch(...){return KAD_E_INTEGRITY;}
}
extern "C" KadStatus kad14_install_symbol_v1(const Kad14InstallV1* handle,Kad14InstallBytesV1 name,void** out) {
 return lookup_core_symbol(handle,name,out,KAD_E_ABI);
}
extern "C" KadStatus kad14_install_check_adapter_v1(const Kad14InstallV1* handle,
                                                    int32_t adapter_fd) {
 if(!handle||adapter_fd<0)return KAD_E_ARGUMENT;
 if(handle->info.flags&KAD14_INSTALL_PIN_ONLY)return KAD_E_STATE;
 if(handle->verified.family!="GNU"||handle->verified.adapter_sha256.empty())
   return KAD_E_COMPONENT;
 try {
  const int flags=fcntl(adapter_fd,F_GETFL);
  if(flags<0 || (flags&O_ACCMODE)!=O_RDONLY || (flags&O_PATH))return KAD_E_PERMISSION;
  check_owner(adapter_fd,false);
  const auto content=read_bytes(adapter_fd,256u*1024u*1024u);
  return sha(content.data(),content.size())==handle->verified.adapter_sha256
    ?KAD_OK:KAD_E_INTEGRITY;
 }catch(const Error&e){return e.status;}
  catch(const std::bad_alloc&){return KAD_E_RESOURCE;}
  catch(...){return KAD_E_INTEGRITY;}
}
extern "C" void kad14_install_release_v1(Kad14InstallV1* handle){delete handle;}

extern "C" KadStatus
kad14_install_oe_extension_v1(Kad14InstallV1 *handle, uint32_t role, void **entry) {
 if(!entry)return KAD_E_ARGUMENT;
 *entry=nullptr;
 if(!handle || role<1 || role>2)return KAD_E_ARGUMENT;
 if(handle->info.flags&KAD14_INSTALL_PIN_ONLY)return KAD_E_STATE;
 if(handle->verified.family!="OE")return KAD_E_COMPONENT;
 const unsigned index=role-1;
 const auto &expected=handle->verified.extension_digests[index];
 if(expected.empty())return KAD_NOT_IMPLEMENTED;
 try {
   const auto &extension=oe_extensions[index];
   auto &image=handle->extensions[index];
   if(!image) {
     const size_t bound=256u*1024u*1024u;
     auto file=relative_file(handle->extension_directory.n,extension.path,bound);
     const auto bytes=read_bytes(file.n,bound);
     if(sha(bytes.data(),bytes.size())!=expected)return KAD_E_INTEGRITY;
     auto mapped=std::make_unique<Image>(file.n);
     dlerror();
     const auto license=dlsym(mapped->handle,"plugin_is_GPL_compatible");
     if(dlerror() || !symbol_from_file(file.n,license,false))return KAD_E_COMPONENT;
     image=std::move(mapped);
   }
   dlerror();
   const auto symbol=dlsym(image->handle,extension.entry);
   if(dlerror() || !symbol_from_file(image->file.n,symbol))return KAD_E_ABI;
   *entry=symbol;
   return KAD_OK;
 }catch(const Error&e){return e.status;}
  catch(const std::bad_alloc&){return KAD_E_RESOURCE;}
  catch(...){return KAD_E_INTEGRITY;}
}

#ifdef KAD_NATIVE14_INSTALL_LOADER
#include "oe-provider.inc"
#endif
