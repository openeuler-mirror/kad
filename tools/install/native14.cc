/* SPDX-License-Identifier: GPL-3.0-or-later
 * Install native compiler components and verify the signed package metadata.
 */
#include "native14.h"
#include "install.h"
#include "sdk-paths.h"
#include "../generation/generation.h"
#include "../generation/bounded-lock.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <poll.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
namespace kad::install {
namespace {
using J=nlohmann::json;
struct Failure {KadStatus status;std::string operation;};
[[noreturn]] void fail(KadStatus s,const std::string&w){throw Failure{s,w};}
void need(bool v,const std::string&w){if(!v)fail(KAD_E_INTEGRITY,w);}
struct Fd {int n=-1;explicit Fd(int v=-1):n(v){}~Fd(){if(n>=0)close(n);}Fd(const Fd&)=delete;Fd&operator=(const Fd&)=delete;Fd(Fd&&x)noexcept:n(x.n){x.n=-1;}};
void owned(int fd,bool dir){struct stat s{};if(fstat(fd,&s)||s.st_uid||(s.st_mode&0022)||(dir?!S_ISDIR(s.st_mode):!S_ISREG(s.st_mode)))fail(KAD_E_PERMISSION,"protected file");}
std::vector<std::string> pieces(const std::string&p,bool abs){
 if(p.empty()||p.size()>4096||p.find('\0')!=std::string::npos||(p.front()=='/')!=abs||p.back()=='/')fail(KAD_E_ARGUMENT,"path");
 std::vector<std::string> out;size_t at=abs?1:0;while(at<p.size()){auto end=p.find('/',at);if(end==std::string::npos)end=p.size();auto v=p.substr(at,end-at);if(v.empty()||v=="."||v=="..")fail(KAD_E_ARGUMENT,"path traversal");out.push_back(v);at=end+1;}return out;
}
Fd dir_at(int parent,const std::string&name,bool create=false,mode_t mode=0755){if(create&&mkdirat(parent,name.c_str(),mode)&&errno!=EEXIST)fail(KAD_E_RESOURCE,"mkdir");Fd f(openat(parent,name.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));if(f.n<0)fail(KAD_E_PERMISSION,"directory");owned(f.n,true);return f;}
Fd root_at(const std::string&p){Fd f(open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC));owned(f.n,true);for(const auto&v:pieces(p,true)){auto next=dir_at(f.n,v);close(f.n);f.n=next.n;next.n=-1;}return f;}
Fd file_at(int parent,const std::string&p,size_t bound){auto parts=pieces(p,false);Fd d(dup(parent));for(size_t i=0;i+1<parts.size();++i){auto next=dir_at(d.n,parts[i]);close(d.n);d.n=next.n;next.n=-1;}Fd f(openat(d.n,parts.back().c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));if(f.n<0)fail(KAD_E_COMPONENT,"file "+p);owned(f.n,false);struct stat s{};if(fstat(f.n,&s)||s.st_size<0||uint64_t(s.st_size)>bound)fail(KAD_E_INTEGRITY,"file size");return f;}
std::string read_fd(int fd,size_t max){struct stat s{};if(fstat(fd,&s)||s.st_size<0||uint64_t(s.st_size)>max)fail(KAD_E_RESOURCE,"read bound");std::string out(size_t(s.st_size),'\0');size_t at=0;while(at<out.size()){auto n=pread(fd,out.data()+at,out.size()-at,off_t(at));if(n<0&&errno==EINTR)continue;if(n<=0)fail(KAD_E_INTEGRITY,"read");at+=size_t(n);}return out;}
std::string fd_sha(int fd){EVP_MD_CTX*raw=EVP_MD_CTX_new();if(!raw)fail(KAD_E_RESOURCE,"digest");std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(raw,EVP_MD_CTX_free);if(EVP_DigestInit_ex(ctx.get(),EVP_sha256(),nullptr)!=1)fail(KAD_E_RESOURCE,"digest");char b[65536];off_t at=0;for(;;){auto n=pread(fd,b,sizeof b,at);if(n<0&&errno==EINTR)continue;if(n<0)fail(KAD_E_INTEGRITY,"hash read");if(!n)break;if(EVP_DigestUpdate(ctx.get(),b,size_t(n))!=1)fail(KAD_E_RESOURCE,"digest");at+=n;}unsigned char bytes[32];unsigned n=0;if(EVP_DigestFinal_ex(ctx.get(),bytes,&n)!=1||n!=32)fail(KAD_E_RESOURCE,"digest");static const char h[]="0123456789abcdef";std::string s;for(auto v:bytes){s+=h[v>>4];s+=h[v&15];}return s;}
J json(const std::string&data){bool bad=false;std::vector<std::set<std::string>> keys;auto cb=[&](int d,J::parse_event_t e,J&v){if(d>32)fail(KAD_E_INTEGRITY,"JSON depth");if(e==J::parse_event_t::object_start)keys.emplace_back();if(e==J::parse_event_t::key&&(keys.empty()||!keys.back().insert(v.get<std::string>()).second))bad=true;if(e==J::parse_event_t::object_end&&!keys.empty())keys.pop_back();return true;};auto j=J::parse(data,cb);need(!bad&&j.is_object(),"JSON object/duplicate");return j;}
void exact(const J&j,std::initializer_list<const char*> fields){need(j.is_object()&&j.size()==fields.size(),"schema fields");for(auto k:fields)need(j.contains(k),"schema key");}
std::string text(const J&j,const char*k){need(j.contains(k)&&j.at(k).is_string(),"string field");return j.at(k).get<std::string>();}
bool hex(const std::string&s){return s.size()==64&&s.find_first_not_of("0123456789abcdef")==std::string::npos;}
std::string transaction_id(){unsigned char bytes[16];if(RAND_bytes(bytes,sizeof bytes)!=1)fail(KAD_E_RESOURCE,"transaction identity");static const char h[]="0123456789abcdef";std::string value;for(auto b:bytes){value+=h[b>>4];value+=h[b&15];}return value;}
bool transaction_id_valid(const std::string&s){return s.size()==32&&s.find_first_not_of("0123456789abcdef")==std::string::npos;}
void save(int dir,const std::string&name,const J&j){const auto data=j.dump()+"\n";const std::string temp=name+".tmp";Fd f(openat(dir,temp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));if(f.n<0)fail(KAD_E_RECOVERY,"intent temporary exists");size_t at=0;while(at<data.size()){auto n=write(f.n,data.data()+at,data.size()-at);if(n<0&&errno==EINTR)continue;if(n<=0)fail(KAD_E_RESOURCE,"intent write");at+=size_t(n);}if(fsync(f.n)||renameat(dir,temp.c_str(),dir,name.c_str())||fsync(dir))fail(KAD_E_RESOURCE,"intent durable");}
void verify(const std::string&message,const std::string&sig,const std::string&pem,const std::string&keyid){
 std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new_mem_buf(pem.data(),int(pem.size())),BIO_free);if(!bio)fail(KAD_E_RESOURCE,"key");std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(PEM_read_bio_PUBKEY(bio.get(),nullptr,nullptr,nullptr),EVP_PKEY_free);need(key&&EVP_PKEY_base_id(key.get())==EVP_PKEY_ED25519,"Ed25519 key");int n=i2d_PUBKEY(key.get(),nullptr);need(n>0&&n<16384,"DER size");std::string der(size_t(n),'\0');auto ptr=reinterpret_cast<unsigned char*>(der.data());need(i2d_PUBKEY(key.get(),&ptr)==n&&sha256(der)==keyid,"external trust pin");std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);need(ctx&&sig.size()==64&&EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1&&EVP_DigestVerify(ctx.get(),reinterpret_cast<const unsigned char*>(sig.data()),sig.size(),reinterpret_cast<const unsigned char*>(message.data()),message.size())==1,"bundle signature");
}
struct Result{int code;std::string out;};
struct Context {
 J result={{"success",false},{"product_authorized",false},{"rpm_lifecycle_complete",false},{"commands",J::array()}};
 std::string tmp;
 int install_lock_fd=-1;
 Result run(std::vector<std::string> a,const std::vector<int>&fds={}){
  int pair[2];
  if(pipe2(pair,O_CLOEXEC))fail(KAD_E_RESOURCE,"stdout pipe");
  Fd out_read(pair[0]),out_write(pair[1]);
  if(pipe2(pair,O_CLOEXEC))fail(KAD_E_RESOURCE,"stderr pipe");
  Fd err_read(pair[0]),err_write(pair[1]);
  auto pid=fork();if(pid<0)fail(KAD_E_RESOURCE,"fork");
  if(!pid){
   if(dup2(out_write.n,STDOUT_FILENO)<0||dup2(err_write.n,STDERR_FILENO)<0)_exit(126);
   auto held=fds;if(install_lock_fd>=0)held.push_back(install_lock_fd);
   for(int fd:held){int v=fcntl(fd,F_GETFD);if(v<0||fcntl(fd,F_SETFD,v&~FD_CLOEXEC))_exit(126);}
   std::vector<char*> args;for(auto&s:a)args.push_back(s.data());args.push_back(nullptr);
   std::string t="TMPDIR="+tmp;char path[]="PATH=/usr/bin:/bin",lang[]="LC_ALL=C",home[]="HOME=/nonexistent";char*env[]={path,lang,home,t.data(),nullptr};execve(a[0].c_str(),args.data(),env);_exit(127);
  }
  close(out_write.n);out_write.n=-1;close(err_write.n);err_write.n=-1;
  pollfd streams[]={{out_read.n,POLLIN,0},{err_read.n,POLLIN,0}};
  std::string captured[2];bool overflow=false;char bytes[8192];
  while(streams[0].fd>=0||streams[1].fd>=0){
   if(poll(streams,2,-1)<0){if(errno==EINTR)continue;fail(KAD_E_RESOURCE,"command poll");}
   for(unsigned i=0;i<2;++i){
    if(!streams[i].revents)continue;
    auto n=read(streams[i].fd,bytes,sizeof bytes);
    if(n<0){if(errno==EINTR)continue;fail(KAD_E_RESOURCE,"command read");}
    if(!n){streams[i].fd=-1;continue;}
    if(captured[i].size()+size_t(n)<=4*1024*1024)captured[i].append(bytes,size_t(n));else overflow=true;
   }
  }
  int state=0;while(waitpid(pid,&state,0)<0)if(errno!=EINTR)fail(KAD_E_RESOURCE,"wait");
  int code=WIFEXITED(state)?WEXITSTATUS(state):128+WTERMSIG(state);
  result["commands"].push_back({{"argv",a},{"exit",code},{"output",captured[0]},{"stderr",captured[1]}});
  if(overflow)fail(KAD_E_RESOURCE,"command output bound");
  return {code,std::move(captured[0])};
 }
 Result must(std::vector<std::string>a,const std::vector<int>&fds={}){auto r=run(std::move(a),fds);if(r.code)fail(KAD_E_STATE,"command failed");return r;}
};
struct Package {J record;Fd file;std::string name,component;Package(J r,Fd f):record(std::move(r)),file(std::move(f)),name(text(record,"name")),component(text(record,"component")){};};
std::string handle_path(int fd){return "/proc/self/fd/"+std::to_string(fd);}
std::vector<std::string> rpm_base(const Native14Options&o){return {"/usr/bin/rpm","--dbpath",o.rpm_db};}
void append(std::vector<std::string>&a,std::initializer_list<std::string>b){a.insert(a.end(),b.begin(),b.end());}
}

namespace {
void copy_fd(int source,int directory,const std::string&name,mode_t mode=0600){Fd f(openat(directory,name.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,mode));if(f.n<0)fail(KAD_E_RECOVERY,"cache already exists");char b[65536];off_t at=0;for(;;){auto n=pread(source,b,sizeof b,at);if(n<0&&errno==EINTR)continue;if(n<0)fail(KAD_E_RESOURCE,"cache read");if(!n)break;size_t pos=0;while(pos<size_t(n)){auto w=write(f.n,b+pos,size_t(n)-pos);if(w<0&&errno==EINTR)continue;if(w<=0)fail(KAD_E_RESOURCE,"cache write");pos+=size_t(w);}at+=n;}if(fsync(f.n)||fsync(directory))fail(KAD_E_RESOURCE,"cache fsync");}
// Only an unpublished cache can be repaired from the original signed input.
void cache_file(int source,int dir,const std::string&name,size_t bound,mode_t mode,bool published){
 struct stat st{};
 if(fstatat(dir,name.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0){
  auto existing=file_at(dir,name,bound);
  if(fd_sha(existing.n)==fd_sha(source))return;
  need(!published,"published cache changed");
  if(unlinkat(dir,name.c_str(),0))fail(KAD_E_RESOURCE,"repair cached file");
 }else if(errno!=ENOENT)fail(KAD_E_PERMISSION,"cached file presence");
 else if(published)fail(KAD_E_RECOVERY,"published cache incomplete");
 copy_fd(source,dir,name,mode);
 auto verified=file_at(dir,name,bound);
 need(fd_sha(verified.n)==fd_sha(source),"cached file digest");
}
void cache_relative(int source,int target,const std::string&path,size_t bound,bool published){
 auto parts=pieces(path,false);Fd d(dup(target));
 for(size_t i=0;i+1<parts.size();++i){auto next=dir_at(d.n,parts[i],!published);close(d.n);d.n=next.n;next.n=-1;}
 auto f=file_at(source,path,bound);cache_file(f.n,d.n,parts.back(),bound,0644,published);
}
void publish_original(int source,int directory,const std::string&name,size_t bound,mode_t mode){
 const auto pending=name+".pending";
 struct stat st{};
 if(fstatat(directory,name.c_str(),&st,AT_SYMLINK_NOFOLLOW)!=0){
  if(errno!=ENOENT)fail(KAD_E_PERMISSION,"original destination");
  cache_file(source,directory,pending,bound,mode,false);
  if(linkat(directory,pending.c_str(),directory,name.c_str(),0)!=0&&errno!=EEXIST)
   fail(KAD_E_RESOURCE,"publish original");
 }
 auto original=file_at(directory,name,bound);
 need(fd_sha(original.n)==fd_sha(source),"published original identity");
 if(unlinkat(directory,pending.c_str(),0)!=0&&errno!=ENOENT)fail(KAD_E_RESOURCE,"remove pending original");
 if(fsync(directory)!=0)fail(KAD_E_RESOURCE,"original directory durable");
}
std::vector<int> descriptors(const std::vector<Package>&p){std::vector<int> f;for(const auto&v:p)f.push_back(v.file.n);return f;}
void payload_verify(Context&c,const Native14Options&o,const std::vector<Package>&p,const std::string&only={}){for(const auto&v:p){if(!only.empty()&&v.component!=only)continue;auto a=rpm_base(o);append(a,{"-q","--qf","%{NAME}\n%{EPOCHNUM}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n",v.name});auto lines=split_lines(c.must(a).out);need(lines==std::vector<std::string>{v.name,text(v.record,"epoch"),text(v.record,"version"),text(v.record,"release"),text(v.record,"arch")},"installed exact identity");a=rpm_base(o);append(a,{"-V","--nodeps","--noscripts","--nomtime",v.name});c.must(a);}}
// A shared SDK has one exact RPM owner. This gate deliberately rejects unknown
// packages and same-name multi-EVR installs instead of erasing by an ambiguous name.
bool database_exact(Context&c,const Native14Options&o,const std::vector<Package>&p){
 auto a=rpm_base(o);append(a,{"-qa","--qf","%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n"});
 auto actual=split_lines(c.must(a).out);std::vector<std::string> expected;
 for(const auto&v:p)expected.push_back(v.name+"\t"+text(v.record,"epoch")+"\t"+text(v.record,"version")+"\t"+text(v.record,"release")+"\t"+text(v.record,"arch"));
 std::sort(actual.begin(),actual.end());std::sort(expected.begin(),expected.end());return actual==expected;
}
bool sdk_role(const std::string&role){return role=="toolchain"||role=="toolchain-oe"||role=="toolchain-gnu";}
bool same_package(J a,J b){a.erase("path");b.erase("path");return a==b;}
bool overlaps(const std::string&a,const std::string&b){return a==b||a.rfind(b+"/",0)==0||b.rfind(a+"/",0)==0;}
struct BundleShape {bool both=false;std::string tcid;J bindings=J::array();};
BundleShape bundle_shape(const J&m){
 exact(m,{"schema","signing_key","prefix","state_root","rpm_db","packages","generation"});
 BundleShape shape;const auto schema=text(m,"schema");const auto&g=m.at("generation");
 if(schema=="kad14.install-bundle/1") {exact(g,{"path","generation","tcid"});shape.tcid=text(g,"tcid");}
 else {
  need(schema=="kad14.install-bundle/2","bundle schema");shape.both=true;exact(g,{"path","generation","toolchains"});
  const auto&bindings=g.at("toolchains");need(bindings.is_array()&&bindings.size()==2,"both exact toolchain pair");
  std::set<std::string> families,ids,prefixes;J ordered=J::array();
  for(const auto&b:bindings){exact(b,{"family","tcid","prefix","compiler_version"});const auto family=text(b,"family"),id=text(b,"tcid"),prefix=text(b,"prefix");pieces(prefix,true);
   need((family=="OE"||family=="GNU")&&families.insert(family).second&&hex(id)&&ids.insert(id).second&&prefixes.insert(prefix).second&&text(b,"compiler_version")== (family=="OE"?"14.3.1":"14.3.0"),"both toolchain identity");
   if(family=="OE")shape.tcid=id;
  }
  need(!overlaps(*prefixes.begin(),*prefixes.rbegin()),"both SDK prefixes distinct");
  for(const auto*family:{"OE","GNU"})for(const auto&b:bindings)if(text(b,"family")==family)ordered.push_back(b);
  shape.bindings=std::move(ordered);
 }
 pieces(text(g,"path"),false);need(hex(shape.tcid)&&hex(text(g,"generation")),"bundle generation identity");return shape;
}
void both_registry(const J&generation,const J&registry,const J&bindings,const std::string&arch,const std::string&prefix){
 const auto&entries=registry.at("toolchains");const auto&ids=generation.at("toolchains");need(entries.is_object()&&entries.size()==2&&ids.is_array()&&ids.size()==2,"both complete registry");
 std::set<std::string> expected,actual;std::string core;
 for(const auto&b:bindings){const auto id=text(b,"tcid");expected.insert(id);need(entries.contains(id),"both registered TCID");const auto&e=entries.at(id);const auto sdk=text(b,"prefix");
  need(sdk.rfind(prefix+"/toolchains/",0)==0&&text(e,"prefix")==sdk&&text(e,"family")==text(b,"family")&&text(e,"compiler_version")==text(b,"compiler_version")&&text(e,"architecture")==arch,"both registry binding");
  if(core.empty())core=text(e,"core");else need(core==text(e,"core"),"both one shared Core id");
  if(text(b,"family")=="OE")need(e.at("adapter").is_null(),"OE has no GNU adapter");else need(text(e,"adapter")=="gnu-plugin","GNU adapter binding");
  need(e.contains("identity"),"both full toolchain identity required");const auto&identity=e.at("identity");exact(identity,{"path","sha256"});const bool oe=text(b,"family")=="OE";const std::string ipath=oe?"identity/oe.json":"identity/gnu.json",iid=oe?"oe-toolchain-identity":"gnu-toolchain-identity";
  need(text(identity,"path")==ipath&&text(identity,"sha256")==id,"both identity descriptor binding");unsigned found=0;
  for(const auto&part:generation.at("components"))if(text(part,"id")==iid){++found;need(text(part,"type")=="tool"&&text(part,"path")==ipath&&text(part,"sha256")==id,"both signed full identity");}
  need(found==1,"both one signed identity per toolchain");
 }
 for(const auto&id:ids)need(id.is_string()&&actual.insert(id.get<std::string>()).second,"both generation TCIDs");
 need(actual==expected,"both exact generation TCIDs");
 need(core=="core"&&generation.at("components").is_array(),"both common Core descriptor");unsigned cores=0;
 for(const auto&part:generation.at("components"))if(text(part,"type")=="core"){++cores;need(text(part,"id")==core&&text(part,"path")=="lib/libkad-core.so"&&hex(text(part,"sha256")),"both shared Core bytes");}
 need(cores==1,"both one Core binary");
}
struct BundleMaterial {J manifest;std::string raw,signature;Fd data_file,signature_file;};
BundleMaterial signed_bundle(int directory,const Native14Options&o,const std::string&prefix,const std::string&pem,const std::string&keyid,const std::string&tcid,const J*bindings=nullptr){
 auto data=file_at(directory,"bundle.json",4*1024*1024),sig=file_at(directory,"bundle.json.sig",64);
 const auto raw=read_fd(data.n,4*1024*1024),signature=read_fd(sig.n,64);auto m=json(raw);
 const auto shape=bundle_shape(m);need(text(m,"signing_key")==keyid,"installed bundle trust/schema");verify(raw,signature,pem,keyid);
 need(shape.both==bool(bindings)&&(!bindings||shape.bindings==*bindings),"installed toolchain set unchanged");
 need(text(m,"prefix")==prefix&&text(m,"state_root")==o.state_root&&text(m,"rpm_db")==o.rpm_db,"installed bundle root/database");
 need(shape.tcid==tcid,"installed bundle identity");
 return {std::move(m),raw,signature,std::move(data),std::move(sig)};
}
std::vector<std::string> cache_entries(int directory){
 // dup would share the directory cursor and make a later inventory scan empty.
 Fd copy(openat(directory,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));if(copy.n<0)fail(KAD_E_RESOURCE,"cache directory open");
 DIR*stream=fdopendir(copy.n);if(!stream)fail(KAD_E_RESOURCE,"cache directory stream");copy.n=-1;
 std::vector<std::string> result;int error=0;
 for(;;){errno=0;auto item=readdir(stream);if(!item){error=errno;break;}const std::string name=item->d_name;if(name=="."||name=="..")continue;result.push_back(name);if(result.size()>1024){error=EOVERFLOW;break;}}
 closedir(stream);if(error)fail(KAD_E_RESOURCE,"cache directory bound/read");std::sort(result.begin(),result.end());return result;
}
void require_settled_receipts(int caches,const std::string&resuming={}){
 // An interrupted group finalization can leave one member terminal while
 // another still needs recovery. No entry point may restart that member alone.
 for(const auto&id:cache_entries(caches)){
  need(hex(id),"installation cache name");if(id==resuming)continue;auto member=dir_at(caches,id);struct stat st{};
  if(fstatat(member.n,"receipt.json",&st,AT_SYMLINK_NOFOLLOW)){if(errno==ENOENT)continue;fail(KAD_E_PERMISSION,"installed receipt presence");}
  auto f=file_at(member.n,"receipt.json",4*1024*1024);auto record=json(read_fd(f.n,4*1024*1024));
  need(text(record,"schema")=="kad14.rpm-install-intent/1"&&text(record,"bundle_sha256")==id,"installed receipt namespace");
  const auto phase=text(record,"state");
  if(phase!="INSTALLED"&&phase!="UNINSTALLED_TOOLCHAIN_RETAINED"&&phase!="ROLLED_BACK")fail(KAD_E_RECOVERY,"unresolved installed member transaction");
 }
}
void check_bundle_cache(int directory,const BundleMaterial&material){
 const std::vector<std::pair<std::string,int>> files={{"bundle.json",material.data_file.n},{"bundle.json.sig",material.signature_file.n}};
 for(const auto&entry:files){struct stat st{};if(fstatat(directory,entry.first.c_str(),&st,AT_SYMLINK_NOFOLLOW)){if(errno!=ENOENT)fail(KAD_E_PERMISSION,"cached bundle presence");}
  else{auto f=file_at(directory,entry.first,4*1024*1024);need(read_fd(f.n,4*1024*1024)==read_fd(entry.second,4*1024*1024),"cached original bundle bytes");}}
}
void retain_bundle_bytes(int directory,const BundleMaterial&material){
 check_bundle_cache(directory,material);
 for(const auto&entry:std::vector<std::pair<std::string,int>>{{"bundle.json",material.data_file.n},{"bundle.json.sig",material.signature_file.n}})
  publish_original(entry.second,directory,entry.first,4*1024*1024,0600);
}
// Authenticated inventory is shared by update and explicit whole-install removal.
// The original signature, complete source closure and exact RPMDB union remain
// mandatory; receipts only identify the transaction state.
struct InstalledMember {std::string bundle_id,generation;Fd directory;J receipt;};
struct RemovalScope {std::string anchor,id;J members;std::map<std::string,std::pair<std::string,std::string>> original;};
RemovalScope removal_scope(const J&receipt,const std::string&anchor){
 RemovalScope scope;scope.anchor=text(receipt,"removal_anchor");scope.id=text(receipt,"removal_id");scope.members=receipt.at("removal_members");
 need(scope.anchor==anchor&&transaction_id_valid(scope.id)&&scope.members.is_array()&&!scope.members.empty()&&scope.members.size()<=64,"removal recovery scope");
 std::set<std::string> generations;
 for(const auto&member:scope.members){exact(member,{"bundle_sha256","generation","receipt_sha256"});const auto b=text(member,"bundle_sha256"),g=text(member,"generation"),h=text(member,"receipt_sha256");need(hex(b)&&hex(g)&&hex(h)&&generations.insert(g).second&&scope.original.emplace(b,std::make_pair(g,h)).second,"removal recovery members");}
 need(scope.original.count(anchor),"removal recovery anchor member");return scope;
}
bool pending_removal(const std::string&s){return s=="REMOVE_INTENT"||s=="PAYLOAD_REMOVED"||s=="RECOVERY_REQUIRED";}
bool absent_at(int root,const std::string&path,bool reject_link=false);
std::set<std::string> recoverable_packages(Context&c,const Native14Options&o,const std::vector<Package>&packages,int prefix_fd,const std::string&prefix){
 auto query=rpm_base(o);append(query,{"-qa","--qf","%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n"});
 std::map<std::string,std::string> expected;std::set<std::string> sdks;
 for(const auto&p:packages){expected.emplace(p.name,p.name+"\t"+text(p.record,"epoch")+"\t"+text(p.record,"version")+"\t"+text(p.record,"release")+"\t"+text(p.record,"arch"));if(sdk_role(p.component))sdks.insert(p.name);}
 std::set<std::string> present;
 for(const auto&row:split_lines(c.must(query).out)){const auto name=row.substr(0,row.find('\t'));need(expected.count(name)&&expected.at(name)==row&&present.insert(name).second,"recovery database must be exact declared subset");}
 need(!sdks.empty()&&std::all_of(sdks.begin(),sdks.end(),[&](const std::string&name){return present.count(name);}),"recovery must retain exact SDK owners");
 for(const auto&p:packages){
  if(sdk_role(p.component)){payload_verify(c,o,packages,p.component);continue;}
  const auto paths=split_lines(c.must({"/usr/bin/rpm","-qpl",handle_path(p.file.n)},{p.file.n}).out);
  if(!present.count(p.name)){for(const auto&path:paths)need(path.rfind(prefix+"/",0)==0&&absent_at(prefix_fd,path.substr(prefix.size()+1)),"removed owner has remaining payload");continue;}
  query=rpm_base(o);append(query,{"-V","--nodeps","--noscripts","--nomtime",p.name});const auto result=c.run(query);
  if(!result.code){need(result.out.empty(),"recovery package verification output");continue;}
  const auto rows=split_lines(result.out);need(result.code==1&&!rows.empty(),"recovery package verification failure");
  // Interrupted erasure may leave a declared owner with missing files. Changed
  // bytes, modes, ownership or undeclared paths are not removal progress.
  for(const auto&row:rows){need(row.rfind("missing",0)==0,"recovery package changed beyond missing files");const auto at=row.find_first_not_of(' ',7);need(at!=std::string::npos&&std::find(paths.begin(),paths.end(),row.substr(at))!=paths.end(),"recovery missing file must be owned");}
 }
 return present;
}
void preserve_receipt_temporary(Context&c,int member,const std::string&id){
 struct stat st{};if(fstatat(member,"receipt.json.tmp",&st,AT_SYMLINK_NOFOLLOW)){if(errno==ENOENT)return;fail(KAD_E_PERMISSION,"receipt temporary presence");}
 auto temp=file_at(member,"receipt.json.tmp",4*1024*1024);const auto digest=fd_sha(temp.n),name="interrupted-receipt-"+digest+".tmp";
 // Publish a second name for the durable original inode atomically. A copy to
 // the final archive name could itself be interrupted and poison every retry.
 if(fsync(temp.n))fail(KAD_E_RESOURCE,"receipt temporary durable");
 if(linkat(member,"receipt.json.tmp",member,name.c_str(),0)&&errno!=EEXIST)fail(KAD_E_RESOURCE,"receipt temporary archive link");
 auto archived=file_at(member,name,4*1024*1024);need(fd_sha(archived.n)==digest,"receipt temporary archive");
 if(fsync(member))fail(KAD_E_RESOURCE,"receipt archive durable");
 if(unlinkat(member,"receipt.json.tmp",0)||fsync(member))fail(KAD_E_RESOURCE,"receipt temporary recovery");
 c.result["preserved_receipt_temporaries"].push_back({{"bundle_sha256",id},{"sha256",digest},{"file",name}});
}
struct InstalledInventory {std::vector<Package> packages;std::vector<InstalledMember> members;std::set<std::string> names,generations,present_names;};
std::set<std::string> installation_progress(Context&c,const Native14Options&o,
 const std::vector<Package>&previous,const std::vector<Package>&incoming){
 std::map<std::string,std::string> allowed;
 for(const auto*list:{&previous,&incoming})for(const auto&p:*list){
  const auto row=p.name+"\t"+text(p.record,"epoch")+"\t"+text(p.record,"version")+"\t"+text(p.record,"release")+"\t"+text(p.record,"arch");
  auto added=allowed.emplace(p.name,row);need(added.first->second==row,"conflicting package identities");
 }
 auto query=rpm_base(o);append(query,{"-qa","--qf","%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n"});
 std::set<std::string> present;
 for(const auto&row:split_lines(c.must(query).out)){
  const auto name=row.substr(0,row.find('\t'));
  need(allowed.count(name)&&allowed.at(name)==row&&present.insert(name).second,"unexpected private database owner");
 }
 for(const auto&p:previous)need(present.count(p.name),"missing predecessor package");
 payload_verify(c,o,previous);
 for(const auto&p:incoming)if(present.count(p.name))payload_verify(c,o,incoming,p.component);
 return present;
}
InstalledInventory installed_inventory(Context&c,const Native14Options&o,int caches,
 const std::string&prefix,const std::string&pem,const std::string&keyid,const std::string&tcid,
 const std::string&host_arch,const Package&sdk,const std::string&excluded_bundle,
 const std::string&excluded_generation,std::map<std::string,BundleMaterial>&originals,
 const std::set<std::string>&explicit_materials,const std::string&integration="adapter",
 const RemovalScope*recovery=nullptr,int prefix_fd=-1,const Package*discovery=nullptr,const Package*sdk_gnu=nullptr,const J*bindings=nullptr,const std::vector<Package>*incoming=nullptr){
 // OE alone shares the exact SDK-local discovery owner. Manager/Core remain
 // per-combination owners; GNU continues to share only its SDK.
 need(!discovery||(integration=="discovery"&&discovery->component=="discovery"),"OE shared discovery role");
 const bool both=bindings!=nullptr;need(!both||sdk_gnu,"both shared GNU SDK");
 InstalledInventory inventory;std::set<std::string> matched_inputs,shared_paths;std::map<std::string,std::set<std::string>> member_paths;
 for(const auto&id:cache_entries(caches)){
  need(hex(id),"installation cache name");if(id==excluded_bundle)continue;auto member=dir_at(caches,id);struct stat st{};
  if(fstatat(member.n,"receipt.json",&st,AT_SYMLINK_NOFOLLOW)){if(errno==ENOENT)continue;fail(KAD_E_PERMISSION,"installed receipt presence");}
  auto rf=file_at(member.n,"receipt.json",4*1024*1024);const auto receipt_bytes=read_fd(rf.n,4*1024*1024);const auto pr=json(receipt_bytes);
  need(text(pr,"schema")=="kad14.rpm-install-intent/1"&&text(pr,"bundle_sha256")==id,"installed receipt namespace");const auto member_state=text(pr,"state");
  if(recovery&&recovery->original.count(id)){
   if(pr.contains("removal_id")){
    need(text(pr,"removal_id")==recovery->id&&text(pr,"removal_anchor")==recovery->anchor&&pr.at("removal_members")==recovery->members,"different removal transaction");
    need(pending_removal(member_state)||member_state=="UNINSTALLED_TOOLCHAIN_RETAINED","removal member state");
   }else{
    // Legacy receipts without an installation instance cannot prove that an
    // unmarked member was not reinstalled by an older manager after the crash.
    need(member_state=="INSTALLED"&&pr.contains("install_id")&&transaction_id_valid(text(pr,"install_id"))&&sha256(receipt_bytes)==recovery->original.at(id).second,"unmarked removal member installation changed");
   }
   need(text(pr,"generation")==recovery->original.at(id).first,"removal member generation");
  }else{
   if(member_state=="UNINSTALLED_TOOLCHAIN_RETAINED"||member_state=="ROLLED_BACK")continue;
   if(member_state!="INSTALLED")fail(KAD_E_RECOVERY,"unresolved installed member transaction");
   need(!recovery,"unrelated installed member during removal recovery");
  }
  need(inventory.members.size()<64,"installed member bound");
  if(!originals.count(id)){auto material=signed_bundle(member.n,o,prefix,pem,keyid,tcid,bindings);need(sha256(material.raw)==id,"cached signed bundle identity");originals.emplace(id,std::move(material));}
  const auto&material=originals.at(id);const auto&manifest=material.manifest;const auto member_gid=text(manifest.at("generation"),"generation");
  check_bundle_cache(member.n,material);
  need(member_gid!=excluded_generation&&inventory.generations.insert(member_gid).second&&text(pr,"generation")==member_gid&&text(pr,"tcid")==tcid&&pr.at("packages")==manifest.at("packages"),"installed signed bundle/receipt binding");
  need(manifest.at("packages").is_array()&&manifest.at("packages").size()==(both?6u:4u),"installed exact package roles");
  if(both)need(pr.contains("toolchains")&&pr.at("toolchains")==*bindings,"installed receipt toolchain set");
  auto member_source=dir_at(member.n,"source"),member_rpms=dir_at(member.n,"rpms");
  auto gmf=file_at(member_source.n,"generation.json",4*1024*1024),gsf=file_at(member_source.n,"generation.sig",64);const auto signed_generation=read_fd(gmf.n,4*1024*1024);
  need(sha256(signed_generation)==member_gid,"installed generation binding");verify(signed_generation,read_fd(gsf.n,64),pem,keyid);const auto gj=json(signed_generation);
  exact(gj,{"schema","role","component_abi","signing_key","components","registry","config","toolchains"});
  need(text(gj,"schema")=="kad14.generation/1"&&text(gj,"role")=="native"&&text(gj,"signing_key")==keyid&&gj.at("component_abi")==1&&gj.at("toolchains").is_array()&&std::find(gj.at("toolchains").begin(),gj.at("toolchains").end(),J(tcid))!=gj.at("toolchains").end(),"installed signed generation schema/toolchain");
  need(gj.at("components").is_array()&&!gj.at("components").empty()&&gj.at("components").size()<=64,"installed source closure bound");std::vector<J> closure;std::set<std::string> closure_ids,closure_paths={"generation.json","generation.sig"};
  for(const auto&entry:gj.at("components")){exact(entry,{"id","type","path","sha256"});need(closure_ids.insert(text(entry,"id")).second,"installed source component ids");closure.push_back(entry);}
  for(const auto*kind:{"registry","config"}){exact(gj.at(kind),{"path","sha256"});closure.push_back(gj.at(kind));}
  for(const auto&entry:closure){const auto path=text(entry,"path"),digest=text(entry,"sha256");need(hex(digest)&&closure_paths.insert(path).second,"installed source closure paths");auto f=file_at(member_source.n,path,256ull*1024*1024);need(fd_sha(f.n)==digest,"installed source closure hash");}
  if(both){const auto&rd=gj.at("registry");auto rf=file_at(member_source.n,text(rd,"path"),4*1024*1024);both_registry(gj,json(read_fd(rf.n,4*1024*1024)),*bindings,host_arch,prefix);}
  std::set<std::string> member_roles,member_names;auto&owned_paths=member_paths[id];
  for(const auto&v:manifest.at("packages")){
   exact(v,{"component","path","sha256","name","epoch","version","release","arch"});const auto role=text(v,"component"),name=text(v,"name");pieces(text(v,"path"),false);
   need((role=="manager"||role=="core"||(both?(role=="toolchain-oe"||role=="toolchain-gnu"||role=="discovery"||role=="adapter"):(role=="toolchain"||role==integration)))&&member_roles.insert(role).second&&member_names.insert(name).second&&text(v,"arch")==host_arch&&hex(text(v,"sha256")),"installed member role/architecture");
   need(name.rfind("kad14-",0)==0&&name.size()<256&&name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-")==std::string::npos,"installed package name");
   auto f=file_at(member_rpms.n,role+".rpm",2ull*1024*1024*1024);need(fd_sha(f.n)==text(v,"sha256"),"installed cached RPM");const auto proc=handle_path(f.n);
   need(split_lines(c.must({"/usr/bin/rpm","-qp","--qf","%{NAME}\n%{EPOCHNUM}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n",proc},{f.n}).out)==std::vector<std::string>{name,text(v,"epoch"),text(v,"version"),text(v,"release"),text(v,"arch")},"installed cached RPM NEVRA");
   if(sdk_role(role)){const auto*owner=role=="toolchain-gnu"?sdk_gnu:&sdk;need(owner&&same_package(owner->record,v),"update must reuse exact SDK RPM owner");}
   else {
    if(role=="discovery")need(discovery&&same_package(discovery->record,v),"OE update must reuse exact discovery RPM owner");
    std::set<std::string> local_paths;
    for(const auto&path:split_lines(c.must({"/usr/bin/rpm","-qpl",proc},{f.n}).out)){
     pieces(path,true);const auto section=role=="manager"?"management":role=="discovery"?"toolchains":"candidates";
     need(path.rfind(prefix+"/"+section+"/",0)==0&&local_paths.insert(path).second,"installed payload owner/boundary");
     if(role=="discovery")shared_paths.insert(path);else need(owned_paths.insert(path).second,"installed private owner overlap");
    }
   }
   if(!inventory.names.insert(name).second){
    const auto previous=std::find_if(inventory.packages.begin(),inventory.packages.end(),[&](const Package&p){return p.name==name;});
    need(previous!=inventory.packages.end()&&same_package(previous->record,v)&&((sdk_role(role)&&(name==sdk.name||(sdk_gnu&&name==sdk_gnu->name)))||(role=="discovery"&&discovery&&name==discovery->name)),"installed component owners must be unique");continue;
   }
   inventory.packages.emplace_back(v,std::move(f));
  }
  matched_inputs.insert(id);inventory.members.push_back({id,member_gid,std::move(member),pr});
 }
 need(std::all_of(explicit_materials.begin(),explicit_materials.end(),[&](const std::string&id){return matched_inputs.count(id);}),"installed bundle inputs must name installed members");
 for(auto a=member_paths.begin();a!=member_paths.end();++a)for(auto b=std::next(a);b!=member_paths.end();++b)for(const auto&x:a->second)for(const auto&y:b->second)need(!overlaps(x,y),"installed generations must not overlap");
 for(const auto&member:member_paths)for(const auto&path:member.second)for(const auto&shared:shared_paths)need(!overlaps(path,shared),"private payload must not overlap shared discovery");
 if(recovery){
  need(matched_inputs.size()==recovery->original.size(),"complete removal scope required");
  need(std::any_of(inventory.members.begin(),inventory.members.end(),[](const InstalledMember&m){return pending_removal(text(m.receipt,"state"));}),"no interrupted removal to finish");
  inventory.present_names=recoverable_packages(c,o,inventory.packages,prefix_fd,prefix);
 }else if(incoming){inventory.present_names=installation_progress(c,o,inventory.packages,*incoming);}
 else{need(database_exact(c,o,inventory.packages),"private DB must contain exact installed member union");payload_verify(c,o,inventory.packages);}
 return inventory;
}
std::vector<std::string> install_argv(const Native14Options&o,const std::vector<Package>&p,
 bool test,bool retained,bool retained_discovery,const std::set<std::string>&present){
 auto a=rpm_base(o);append(a,{"-ivh","--nodeps","--noscripts","--notriggers"});if(test)a.push_back("--test");
 const auto initial=a.size();
 for(const auto&v:p)if(!present.count(v.name)&&(!retained||!sdk_role(v.component))&&(!retained_discovery||v.component!="discovery"))a.push_back(handle_path(v.file.n));
 if(initial==a.size())a.clear();
 return a;
}
bool absent_at(int root,const std::string&path,bool reject_link){
 auto parts=pieces(path,false);Fd d(dup(root));
 for(size_t i=0;i+1<parts.size();++i){
  Fd next(openat(d.n,parts[i].c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
  if(next.n<0){if(errno==ENOENT)return true;fail(KAD_E_PERMISSION,"retained payload parent");}
  owned(next.n,true);close(d.n);d.n=next.n;next.n=-1;
 }
 struct stat st{};
 if(!fstatat(d.n,parts.back().c_str(),&st,AT_SYMLINK_NOFOLLOW)){
  need(!reject_link||!S_ISLNK(st.st_mode),"undeclared SDK link in target");
  return false;
 }
 if(errno!=ENOENT)fail(KAD_E_PERMISSION,"retained payload absence");
 return true;
}
void retained_verify(Context&c,const Native14Options&o,const std::vector<Package>&packages,int prefix_fd,const std::string&prefix){
 std::vector<std::string> sdks;for(const auto&p:packages)if(sdk_role(p.component))sdks.push_back(p.name);need(!sdks.empty(),"retained SDK owners");
 auto query=rpm_base(o);append(query,{"-qa","--qf","%{NAME}\n"});auto actual=split_lines(c.must(query).out);std::sort(actual.begin(),actual.end());std::sort(sdks.begin(),sdks.end());need(actual==sdks,"retained private DB exact SDK set only");for(const auto&p:packages)if(sdk_role(p.component))payload_verify(c,o,packages,p.component);
 for(const auto&v:packages)if(!sdk_role(v.component)){
  query=rpm_base(o);append(query,{"-q",v.name});need(c.run(query).code==1,"retained other package absent");
  for(const auto&path:split_lines(c.must({"/usr/bin/rpm","-qpl",handle_path(v.file.n)},{v.file.n}).out)){need(path.rfind(prefix+"/",0)==0&&absent_at(prefix_fd,path.substr(prefix.size()+1)),"retained package payload must be absent");}
 }
}
}
nlohmann::json execute_native14(const Native14Options&o){
 Context c;c.result["operation"]=o.command;bool mutation_started=false,terminal=false;
 try{
  if(geteuid()!=0)fail(KAD_E_PERMISSION,"root required");
  const bool recovering=o.command=="recover-uninstall";
  const bool resuming=o.command=="recover-install";
  const bool installing=o.command=="install"||resuming;
  if(!installing&&o.command!="uninstall"&&!recovering)fail(KAD_E_ARGUMENT,"install command");
  if(o.all_combinations&&o.command!="uninstall")fail(KAD_E_ARGUMENT,"all-combinations is uninstall-only");
  if(!o.from_bundle.empty()&&!installing)fail(KAD_E_ARGUMENT,"from-bundle is install-only");
  if(!o.installed_bundles.empty()&&(!installing||o.from_bundle.empty()))fail(KAD_E_ARGUMENT,"installed-bundle requires update");
  if(o.installed_bundles.size()>64)fail(KAD_E_ARGUMENT,"installed bundle input bound");
  auto bundle=root_at(o.bundle);auto trust_parts=pieces(o.trust,true);(void)trust_parts;
  if(o.trust==o.bundle||o.trust.rfind(o.bundle+"/",0)==0)fail(KAD_E_PERMISSION,"trust must be external");
  Fd slash(open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC));owned(slash.n,true);
  auto pub=file_at(slash.n,o.trust.substr(1),16384);
  auto mf=file_at(bundle.n,"bundle.json",4*1024*1024),sf=file_at(bundle.n,"bundle.json.sig",64);
  const auto raw=read_fd(mf.n,4*1024*1024),pem=read_fd(pub.n,16384);const auto m=json(raw);
  const auto shape=bundle_shape(m);const bool is_both=shape.both;const auto keyid=text(m,"signing_key");need(hex(keyid),"key id");verify(raw,read_fd(sf.n,64),pem,keyid);
  const auto prefix=text(m,"prefix");const auto prefix_parts=pieces(prefix,true);
#ifndef KAD_SDK_BUNDLE_PREFIX
#define KAD_SDK_BUNDLE_PREFIX ""
#endif
  const std::string configured_prefix=KAD_SDK_BUNDLE_PREFIX;
  if(configured_prefix.empty()){
   need(prefix_parts.size()==3&&prefix_parts[0]=="opt"&&prefix_parts[1]=="kad-bundles","SDK bundle prefix");
  }else{
   (void)pieces(configured_prefix,true);
   need(prefix==configured_prefix,"SDK bundle prefix differs from configured root");
  }
  auto prefix_fd=root_at(prefix);
  need(o.state_root==prefix+"/state"&&text(m,"state_root")==o.state_root&&o.rpm_db==prefix+"/rpmdb"&&text(m,"rpm_db")==o.rpm_db,"exact state/database binding");
  c.tmp=prefix+"/installer-tmp";auto temp=dir_at(prefix_fd.n,"installer-tmp",true,0700);(void)temp;
  const auto machine=c.must({"/usr/bin/uname","-m"}).out;need(machine=="x86_64\n"||machine=="aarch64\n","supported native host");const auto host_arch=machine.substr(0,machine.size()-1);
  const auto &g=m.at("generation");const auto gid=text(g,"generation"),tcid=shape.tcid;need(hex(gid)&&hex(tcid),"generation identity");const auto source_path=text(g,"path");pieces(source_path,false);auto source=root_at(o.bundle+"/"+source_path);
  auto gm=file_at(source.n,"generation.json",4*1024*1024),gs=file_at(source.n,"generation.sig",64);const auto generation_bytes=read_fd(gm.n,4*1024*1024);need(sha256(generation_bytes)==gid,"generation digest");verify(generation_bytes,read_fd(gs.n,64),pem,keyid);auto generation_json=json(generation_bytes);exact(generation_json,{"schema","role","component_abi","signing_key","components","registry","config","toolchains"});need(text(generation_json,"schema")=="kad14.generation/1"&&text(generation_json,"role")=="native"&&generation_json.at("component_abi")==1&&text(generation_json,"signing_key")==keyid,"generation trust/schema");
  const auto&registry_desc=generation_json.at("registry");exact(registry_desc,{"path","sha256"});auto registry_file=file_at(source.n,text(registry_desc,"path"),4*1024*1024);need(fd_sha(registry_file.n)==text(registry_desc,"sha256"),"signed registry hash");const auto registry=json(read_fd(registry_file.n,4*1024*1024));exact(registry,{"schema","toolchains"});need(text(registry,"schema")=="kad14.registry/1"&&registry.at("toolchains").is_object()&&registry.at("toolchains").contains(tcid),"signed registry selection");
  const auto&selected=registry.at("toolchains").at(tcid);const auto family=text(selected,"family"),compiler_version=family=="GNU"?std::string("14.3.0"):std::string("14.3.1"),sdk_prefix=text(selected,"prefix");need(family=="GNU"||family=="OE","signed compiler family");pieces(sdk_prefix,true);need(sdk_prefix.rfind(prefix+"/toolchains/",0)==0,"signed SDK layout");
  const auto&ids=generation_json.at("toolchains");need(ids.is_array()&&!ids.empty()&&ids.size()<=64&&ids.size()==registry.at("toolchains").size(),"complete signed registry");std::set<std::string> registry_ids;
  if(is_both)both_registry(generation_json,registry,shape.bindings,host_arch,prefix);
  for(const auto&id:ids){need(id.is_string()&&hex(id.get<std::string>())&&registry_ids.insert(id.get<std::string>()).second&&registry.at("toolchains").contains(id.get<std::string>()),"registry toolchain ids");const auto&entry=registry.at("toolchains").at(id.get<std::string>());if(!is_both)need(text(entry,"family")==family&&text(entry,"architecture")==host_arch&&text(entry,"compiler_version")==compiler_version&&text(entry,"prefix")==sdk_prefix,"registry family/architecture/SDK");}
  const bool is_gnu=family=="GNU";const std::string integration=is_gnu?"adapter":"discovery",family_name=is_gnu?"gnu14":"oe14";c.result["family"]=is_both?"BOTH":family;if(is_both)c.result["toolchains"]=shape.bindings;
  need(m.at("packages").is_array()&&m.at("packages").size()==(is_both?6u:4u),"exact package set");std::vector<Package> packages;std::set<std::string> roles,names,paths;
  std::map<std::string,std::string> payload_links;
  std::set<std::string> payload_names;
  for(const auto&r:m.at("packages")){
   exact(r,{"component","path","sha256","name","epoch","version","release","arch"});const auto component=text(r,"component"),name=text(r,"name");need((component=="manager"||component=="core"||(is_both?(component=="toolchain-oe"||component=="toolchain-gnu"||component=="discovery"||component=="adapter"):(component=="toolchain"||component==integration)))&&roles.insert(component).second&&names.insert(name).second,"unique component/name");
   const std::map<std::string,std::string> name_prefix=is_both?std::map<std::string,std::string>{{"manager","kad14-manager-"},{"toolchain-oe","kad14-toolchain-oe14-"},{"toolchain-gnu","kad14-toolchain-gnu14-"},{"discovery","kad14-oe14-discovery-"},{"adapter","kad14-gnu14-adapter-"},{"core","kad14-both-components-"}}:std::map<std::string,std::string>{{"manager","kad14-manager-"},{"toolchain","kad14-toolchain-"+family_name+"-"},{integration,"kad14-"+family_name+"-"+integration+"-"},{"core","kad14-"+family_name+"-components-"}};
   need(name.rfind(name_prefix.at(component),0)==0&&name.size()<256&&name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-")==std::string::npos,"package name");need(text(r,"arch")==host_arch&&hex(text(r,"sha256")),"package architecture/hash");
   const bool gnu_sdk=component=="toolchain-gnu";const auto owner_sdk=gnu_sdk?text(shape.bindings.at(1),"prefix"):sdk_prefix;
   if(sdk_role(component))need(text(r,"version")== (gnu_sdk?std::string("14.3.0"):compiler_version),"SDK package/compiler version");
   auto file=file_at(bundle.n,text(r,"path"),2ull*1024*1024*1024);need(fd_sha(file.n)==text(r,"sha256"),"RPM bytes");
   const auto proc=handle_path(file.n);auto header=split_lines(c.must({"/usr/bin/rpm","-qp","--qf","%{NAME}\n%{EPOCHNUM}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n",proc},{file.n}).out);
   need(header==std::vector<std::string>{name,text(r,"epoch"),text(r,"version"),text(r,"release"),text(r,"arch")},"RPM NEVRA");need(c.must({"/usr/bin/rpm","-qp","--scripts",proc},{file.n}).out.empty()&&c.must({"/usr/bin/rpm","-qp","--triggers",proc},{file.n}).out.empty(),"script-free RPM");
   for(const auto&path:split_lines(c.must({"/usr/bin/rpm","-qpl",proc},{file.n}).out)){
    pieces(path,true);std::string section=component=="manager"?"management":(component=="core"||((is_gnu||is_both)&&component=="adapter"))?"candidates":"toolchains";
    need(path.rfind(prefix+"/"+section+"/",0)==0&&paths.insert(path).second,"payload owner/boundary");
    const auto relative=path.substr(prefix.size()+1);
    payload_names.insert(relative);
    (void)absent_at(prefix_fd.n,relative);
    if(sdk_role(component)||(!is_gnu&&component=="discovery"))need(path==owner_sdk||path.rfind(owner_sdk+"/",0)==0,"signed SDK package owner");
   }
   for(const auto&row:split_lines(c.must({"/usr/bin/rpm","-qp","--qf","[%{FILENAMES}\t%{FILEMODES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t%{FILELINKTOS}\n]",proc},{file.n}).out)){
    std::vector<std::string> fields;size_t at=0;for(;;){auto end=row.find('\t',at);if(end==std::string::npos){fields.push_back(row.substr(at));break;}fields.push_back(row.substr(at,end-at));at=end+1;}
    need(fields.size()==5&&fields[2]=="root"&&fields[3]=="root","RPM payload owner");const auto mode=std::stoul(fields[1]);const auto type=mode&S_IFMT;
    need(type==S_IFREG||type==S_IFDIR||type==S_IFLNK,"RPM file type");if(type!=S_IFLNK)need(!(mode&07022),"RPM file permission");
    if(type==S_IFLNK){
     need(paths.count(fields[0])&&fields[0].rfind(prefix+"/",0)==0,"RPM link owner");
     need(payload_links.emplace(fields[0].substr(prefix.size()+1),fields[4]).second,"duplicate RPM link");
    }
   }
   packages.emplace_back(r,std::move(file));
  }
  std::set<std::string> target_components;
  need(sdk_paths::valid_layout(payload_names,payload_links,&target_components),"SDK link layout");
  for(const auto&component:target_components)(void)absent_at(prefix_fd.n,component,true);
  if(is_gnu||is_both){
   const auto&gnu_selected=is_both?registry.at("toolchains").at(text(shape.bindings.at(1),"tcid")):selected;const auto gnu_tcid=is_both?text(shape.bindings.at(1),"tcid"):tcid;const std::string core_id=is_both?"core":"gnu-core";
   std::map<std::string,std::pair<std::string,std::string>> expected={{core_id,{"core","lib/libkad-core.so"}},{"gnu-plugin",{"adapter","lib/kad.so"}},{"gnu-config",{"tool","lib/install.conf"}},{"install-bootstrap",{"tool","lib/libkad14-install.so.1"}}};
   if(is_both){expected.emplace("oe-toolchain-identity",std::make_pair("tool","identity/oe.json"));expected.emplace("gnu-toolchain-identity",std::make_pair("tool","identity/gnu.json"));}
   need(text(gnu_selected,"core")==core_id&&text(gnu_selected,"adapter")=="gnu-plugin"&&generation_json.at("components").is_array()&&generation_json.at("components").size()==expected.size(),"GNU signed component layout");std::map<std::string,std::string> digests;std::set<std::string> component_ids;
   for(const auto&part:generation_json.at("components")){exact(part,{"id","type","path","sha256"});const auto id=text(part,"id");need(expected.count(id)&&component_ids.insert(id).second&&text(part,"type")==expected.at(id).first&&text(part,"path")==expected.at(id).second&&hex(text(part,"sha256")),"GNU component role/path");digests.emplace(text(part,"path"),text(part,"sha256"));}
   std::map<std::string,std::pair<std::string,std::string>> payload;std::string candidate_prefix;
   for(const auto&v:packages)if(v.component=="core"||v.component=="adapter")for(const auto&row:split_lines(c.must({"/usr/bin/rpm","-qp","--qf","[%{FILENAMES}\t%{FILEDIGESTS}\n]",handle_path(v.file.n)},{v.file.n}).out)){
    const auto tab=row.find('\t');need(tab!=std::string::npos,"GNU RPM digest row");const auto path=row.substr(0,tab);payload.emplace(path,std::make_pair(v.component,row.substr(tab+1)));const std::string suffix="/lib/libkad-core.so";
    if(v.component=="core"&&path.size()>suffix.size()&&path.compare(path.size()-suffix.size(),suffix.size(),suffix)==0){need(candidate_prefix.empty(),"one GNU component slot");candidate_prefix=path.substr(0,path.size()-suffix.size());}
   }
   need(!candidate_prefix.empty(),"GNU RPM Core slot");
   for(const auto&part:expected){const auto path=candidate_prefix+"/"+part.second.second,owner=(part.first==core_id||part.first=="oe-toolchain-identity"||part.first=="gnu-toolchain-identity")?std::string("core"):std::string("adapter");need(payload.count(path)&&payload.at(path).first==owner&&payload.at(path).second==digests.at(part.second.second),"GNU signed source/RPM owner bytes");}
   auto conf=file_at(source.n,"lib/install.conf",8192);need(read_fd(conf.n,8192)=="schema=kad14.gnu-install/1\nstate-root="+o.state_root+"\ntcid="+gnu_tcid+"\ngeneration=SELF\n","GNU signed SELF configuration");
  }
  if(!is_gnu){
   // The fixed resolver is owned once by discovery, not by each Core or its
   // manager. Its configuration must resolve this signed SDK/state namespace.
   const auto cc1=text(selected.at("compilers").at("cc1"),"path");
   need(cc1.rfind(sdk_prefix+"/",0)==0&&cc1.size()>4&&cc1.compare(cc1.size()-4,4,"/cc1")==0,"OE discovery compiler path");
   const auto directory=cc1.substr(0,cc1.size()-4)+"/kad";
   const std::map<std::string,std::string> expected={{directory,""},{directory+"/install.conf",sha256("schema=kad14.install/1\nstate-root="+o.state_root+"\ntcid="+tcid+"\n")},{directory+"/libkad14-install.so.1","loader"}};
   const auto discovery=std::find_if(packages.begin(),packages.end(),[](const Package&p){return p.component=="discovery";});
   need(discovery!=packages.end(),"OE discovery owner");std::set<std::string> found;
   for(const auto&row:split_lines(c.must({"/usr/bin/rpm","-qp","--qf","[%{FILENAMES}\t%{FILEMODES}\t%{FILEDIGESTS}\n]",handle_path(discovery->file.n)},{discovery->file.n}).out)){
    const auto first=row.find('\t'),last=row.rfind('\t');need(first!=std::string::npos&&last>first,"OE discovery payload row");
    const auto path=row.substr(0,first),digest=row.substr(last+1);const auto mode=std::stoul(row.substr(first+1,last-first-1));
    need(expected.count(path)&&found.insert(path).second&&mode==(path==directory?(S_IFDIR|0755u):(S_IFREG|0644u)),"OE discovery fixed regular layout");
    need(expected.at(path)=="loader"?hex(digest):digest==expected.at(path),"OE discovery configuration bytes");
   }
   need(found.size()==expected.size(),"complete OE discovery payload");
  }
  for(const auto&v:packages){const auto requirements=split_lines(c.must({"/usr/bin/rpm","-qp","--requires",handle_path(v.file.n)},{v.file.n}).out);
   if(!is_both&&is_gnu&&(v.component=="adapter"||v.component=="core"))for(const auto&other:packages)if(other.component=="manager"||other.component=="toolchain"||(v.component=="adapter"&&other.component=="core")){const auto exact_requirement=other.name+" = "+text(other.record,"version")+"-"+text(other.record,"release");need(std::find(requirements.begin(),requirements.end(),exact_requirement)!=requirements.end(),"GNU exact internal owner dependency");}
   if(!is_both&&!is_gnu&&!o.from_bundle.empty()&&(v.component=="discovery"||v.component=="core")){
    std::set<std::string> internal;
    for(const auto&other:packages)if(other.component=="toolchain"||(v.component=="core"&&(other.component=="manager"||other.component=="discovery"))){
     const auto requirement=other.name+" = "+text(other.record,"version")+"-"+text(other.record,"release");internal.insert(requirement);
     need(std::find(requirements.begin(),requirements.end(),requirement)!=requirements.end(),"OE exact shared/new owner dependency");
    }
    for(const auto&requirement:requirements)if(requirement.rfind("kad14-",0)==0)need(internal.count(requirement),"OE discovery must be independent of per-generation manager/Core");
   }
   if(is_both){
    std::set<std::string> required_roles;
    if(v.component=="core")required_roles={"manager","toolchain-oe","toolchain-gnu","discovery"};
    else if(v.component=="adapter")required_roles={"manager","toolchain-gnu","core"};
    else if(v.component=="discovery")required_roles={"toolchain-oe"};
    std::set<std::string> required;
    for(const auto&other:packages)if(required_roles.count(other.component)){const auto req=other.name+" = "+text(other.record,"version")+"-"+text(other.record,"release");required.insert(req);need(std::find(requirements.begin(),requirements.end(),req)!=requirements.end(),"both exact internal dependency");}
    for(const auto&req:requirements)if(req.rfind("kad14-",0)==0)need(required.count(req),"both undeclared internal dependency");
   }
   for(const auto&req:requirements){
    const auto at=req.find(" = ");
    if(at==std::string::npos)continue;
    for(const auto&other:packages)if(req.substr(0,at)==other.name)
     need(req.substr(at+3)==text(other.record,"version")+"-"+text(other.record,"release"),"internal EVR");
   }
  }
  if(installing){
   // Let RPM evaluate versioned and rich requirements against the installed
   // system and all incoming headers in one read-only test transaction.
   std::vector<std::string> check={"/usr/bin/rpm","-U","--test","--replacepkgs","--noscripts","--notriggers"};
   for(const auto&pkg:packages)check.push_back(handle_path(pkg.file.n));
   c.must(check,descriptors(packages));
  }
  std::unique_ptr<generation::Manager> manager;auto status=generation::Manager::open(o.state_root,manager);if(status)fail(status,"manager open");auto state=root_at(o.state_root);auto setup=dir_at(state.n,"setup",true,0700);
  Fd lock(openat(setup.n,"install.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600));if(lock.n<0)fail(KAD_E_RESOURCE,"install lock");owned(lock.n,false);
  const auto wait=(recovering||resuming)?std::chrono::seconds(0):std::chrono::seconds(3);
  const int lock_error=generation::bounded_flock(lock.n,LOCK_EX,wait);
  if(lock_error)fail(lock_error==EBUSY?KAD_E_STATE:KAD_E_RESOURCE,"installation writer lock");
  c.install_lock_fd=lock.n;
  auto caches=dir_at(setup.n,"native14",true,0700);const auto bundleid=sha256(raw);auto cache=dir_at(caches.n,bundleid,true,0700);auto rpm_cache=dir_at(cache.n,"rpms",true,0700);const auto receipt_path="receipt.json";
  struct stat present{};const bool have_receipt=fstatat(cache.n,receipt_path,&present,AT_SYMLINK_NOFOLLOW)==0;
  J receipt;if(have_receipt){try{auto f=file_at(cache.n,receipt_path,4*1024*1024);receipt=json(read_fd(f.n,4*1024*1024));need(text(receipt,"schema")=="kad14.rpm-install-intent/1"&&text(receipt,"bundle_sha256")==bundleid&&receipt.at("packages")==m.at("packages")&&text(receipt,"generation")==gid&&text(receipt,"tcid")==tcid&&(!is_both||(receipt.contains("toolchains")&&receipt.at("toolchains")==shape.bindings)),"receipt binding");}catch(...){fail(KAD_E_RECOVERY,"invalid installation receipt");}}
  if(!recovering)require_settled_receipts(caches.n,resuming?bundleid:std::string{});
  if(installing){
   const bool upgrading=!o.from_bundle.empty();
   const auto phase=have_receipt?text(receipt,"state"):std::string{};
   if(resuming){
    need(have_receipt&&!receipt.contains("removal_id")&&
       (phase=="INSTALL_INTENT"||phase=="RECOVERY_REQUIRED"||phase=="INSTALLED")&&
       transaction_id_valid(text(receipt,"install_id")),"no recoverable installation intent");
    need(receipt.contains("from_bundle_sha256")==upgrading,"installation predecessor required");
    preserve_receipt_temporary(c,cache.n,bundleid);
    status=manager->recover();if(status)fail(status,"recover activation before resuming installation");
   }else if(!have_receipt||phase=="ROLLED_BACK"||phase=="UNINSTALLED_TOOLCHAIN_RETAINED"){
    preserve_receipt_temporary(c,cache.n,bundleid);
   }
   const bool reinstall=phase=="UNINSTALLED_TOOLCHAIN_RETAINED"||(resuming&&receipt.value("retained_sdk",false));
   if(have_receipt&&!reinstall&&!resuming&&phase!="ROLLED_BACK")fail(KAD_E_RECOVERY,"existing installation receipt; explicit recovery required");
   if(upgrading&&reinstall)fail(KAD_E_STATE,"update is not retained reinstall");
   c.result["reinstall"]=reinstall;c.result["upgrade"]=upgrading;
   std::vector<Package> previous_packages;generation::Candidate previous_candidate;
   std::string previous_gid,previous_bundleid,expected_active=sha256("");
   generation::Active active;const auto active_status=manager->active(active);
   const bool already_active=resuming&&active_status==KAD_OK&&active.generation==generation::parse_digest(gid);
   if(resuming&&phase=="INSTALLED")need(already_active,"completed installation is no longer current");
   std::set<std::string> present_packages;
   if(upgrading){
    if(active_status!=KAD_OK)fail(active_status,"update requires a valid current combination");
    auto from=root_at(o.from_bundle);auto initial=signed_bundle(from.n,o,prefix,pem,keyid,tcid,is_both?&shape.bindings:nullptr);const auto prior=initial.manifest;
    const auto&pg=prior.at("generation");const auto prior_shape=bundle_shape(prior);
    previous_gid=text(pg,"generation");previous_bundleid=sha256(initial.raw);
    need(hex(previous_gid)&&previous_gid!=gid&&previous_bundleid!=bundleid&&prior_shape.tcid==tcid,"update predecessor identity");
    need(already_active||active.generation==generation::parse_digest(previous_gid),"update current must match predecessor");
    auto af=file_at(state.n,"active.json",65536);const auto active_raw=read_fd(af.n,65536);const auto aj=json(active_raw);
    need(text(aj,"generation")==(already_active?gid:previous_gid)&&aj.at("epoch")==active.epoch,"update current changed during validation");expected_active=sha256(active_raw);
    if(resuming){
     need(text(receipt,"from_bundle_sha256")==previous_bundleid&&text(receipt,"from_generation")==previous_gid,"different installation predecessor");
     need(already_active||text(receipt,"expected_active_sha256")==expected_active,"predecessor changed since installation intent");
    }
    const auto sdk=std::find_if(packages.begin(),packages.end(),[&](const Package&v){return v.component==(is_both?"toolchain-oe":"toolchain");});
    need(sdk!=packages.end(),"update SDK owner");
    std::map<std::string,BundleMaterial> originals;originals.emplace(previous_bundleid,std::move(initial));
    std::set<std::string> explicit_materials={previous_bundleid};
    for(const auto&path:o.installed_bundles){auto d=root_at(path);auto material=signed_bundle(d.n,o,prefix,pem,keyid,tcid,is_both?&shape.bindings:nullptr);const auto id=sha256(material.raw);need(id!=bundleid&&explicit_materials.insert(id).second,"duplicate/new installed bundle input");originals.emplace(id,std::move(material));}
    const auto discovery=std::find_if(packages.begin(),packages.end(),[](const Package&p){return p.component=="discovery";});
    const auto gnu_sdk=std::find_if(packages.begin(),packages.end(),[](const Package&p){return p.component=="toolchain-gnu";});need(!is_both||gnu_sdk!=packages.end(),"both GNU SDK owner");
    need(is_gnu||discovery!=packages.end(),"OE discovery owner");
    auto inventory=installed_inventory(c,o,caches.n,prefix,pem,keyid,tcid,host_arch,*sdk,bundleid,gid,originals,explicit_materials,integration,nullptr,-1,is_gnu?nullptr:&*discovery,is_both?&*gnu_sdk:nullptr,is_both?&shape.bindings:nullptr,resuming?&packages:nullptr);
    present_packages=inventory.present_names;
    previous_packages=std::move(inventory.packages);
    for(const auto&v:packages)if(!sdk_role(v.component)&&(is_gnu||v.component!="discovery")){
     need(!inventory.names.count(v.name),"update requires distinct component package names");
     if(!present_packages.count(v.name))for(const auto&path:split_lines(c.must({"/usr/bin/rpm","-qpl",handle_path(v.file.n)},{v.file.n}).out))need(absent_at(prefix_fd.n,path.substr(prefix.size()+1)),"update component path must be absent");
    }
    for(const auto&v:previous_packages)if(!sdk_role(v.component)&&(is_gnu||v.component!="discovery"))for(const auto&old_path:split_lines(c.must({"/usr/bin/rpm","-qpl",handle_path(v.file.n)},{v.file.n}).out))for(const auto&new_path:paths)need(!overlaps(old_path,new_path),"update must not overlap predecessor payload");
    auto trusted=dir_at(state.n,"trusted");auto existing=file_at(trusted.n,keyid+".pem",16384);need(read_fd(existing.n,16384)==pem,"update trust unchanged");
    status=manager->prepare_rollback(generation::parse_digest(previous_gid),generation::parse_digest(tcid),KAD_ROLE_NATIVE,previous_candidate);if(status)fail(status,"retain predecessor during update");
    bool applicable=false;status=manager->verify_compile(previous_candidate,applicable);if(status||!applicable)fail(status?status:KadStatus(KAD_E_STATE),"verify predecessor remains usable");
    // Persist original signed bytes only after every installed member was
    // authenticated. A protected derived receipt is not a replacement signature.
    for(const auto&entry:inventory.members)retain_bundle_bytes(entry.directory.n,originals.at(entry.bundle_id));
    // These authenticated members precede this update; they are not the post-install inventory.
    c.result["previous_installed_generations"]=inventory.generations;c.result["previous_installed_package_count"]=previous_packages.size();
    c.result["previous_generation"]=previous_gid;
   }else if(!already_active){
    if(active_status==KAD_OK)fail(KAD_E_STATE,"fresh install only");
    if(active_status!=KAD_E_STATE)fail(active_status,"pending or invalid manager state");
   }
   auto db=dir_at(prefix_fd.n,"rpmdb",!reinstall&&!upgrading,0700);(void)db;
   if(resuming&&!upgrading){
    present_packages=installation_progress(c,o,{},packages);
    if(reinstall)for(const auto&p:packages)if(sdk_role(p.component))need(present_packages.count(p.name),"missing retained SDK owner");
   }else if(reinstall){
    retained_verify(c,o,packages,prefix_fd.n,prefix);auto trusted=dir_at(state.n,"trusted");auto existing=file_at(trusted.n,keyid+".pem",16384);need(read_fd(existing.n,16384)==pem,"retained trust unchanged");
   }else if(!upgrading){auto init=rpm_base(o);append(init,{"--initdb"});c.must(init);auto query=rpm_base(o);append(query,{"-qa"});need(c.must(query).out.empty(),"fresh private DB only");}
   std::vector<J> entries;need(generation_json.at("components").is_array()&&generation_json.at("components").size()<=64,"component bound");for(const auto&v:generation_json.at("components"))entries.push_back(v);entries.push_back(generation_json.at("registry"));entries.push_back(generation_json.at("config"));
   std::set<std::string> source_files={"generation.json","generation.sig"};
   for(const auto&v:entries){const auto path=text(v,"path"),digest=text(v,"sha256");need(hex(digest)&&source_files.insert(path).second,"generation closure paths");auto blob=file_at(source.n,path,256ull*1024*1024);need(fd_sha(blob.n)==digest,"generation closure hash");}
   auto dry_run=install_argv(o,packages,true,reinstall||upgrading,upgrading&&!is_gnu,present_packages);
   if(already_active)need(dry_run.empty(),"active installation has missing packages");
   if(!dry_run.empty())c.must(dry_run,descriptors(packages));
   auto signed_cache=dir_at(cache.n,"source",!have_receipt);
   for(auto&v:packages){
    const auto name=v.component+".rpm";
    cache_file(v.file.n,rpm_cache.n,name,2ull*1024*1024*1024,0600,have_receipt);
    auto cached=file_at(rpm_cache.n,name,2ull*1024*1024*1024);
    need(fd_sha(cached.n)==text(v.record,"sha256"),"cached RPM");
    close(v.file.n);v.file.n=cached.n;cached.n=-1;
   }
   cache_file(gm.n,signed_cache.n,"generation.json",4*1024*1024,0644,have_receipt);
   cache_file(gs.n,signed_cache.n,"generation.sig",64,0644,have_receipt);
   for(const auto&v:entries){
    const auto path=text(v,"path");cache_relative(source.n,signed_cache.n,path,256ull*1024*1024,have_receipt);
    auto copied=file_at(signed_cache.n,path,256ull*1024*1024);need(fd_sha(copied.n)==text(v,"sha256"),"cached generation hash");
   }
   if(have_receipt){
    // Older receipts can predate retention of the original signed bundle.
    BundleMaterial original{m,raw,read_fd(sf.n,64),Fd(dup(mf.n)),Fd(dup(sf.n))};
    retain_bundle_bytes(cache.n,original);
   }else{
    cache_file(mf.n,cache.n,"bundle.json",4*1024*1024,0600,false);
    cache_file(sf.n,cache.n,"bundle.json.sig",64,0600,false);
   }
   if(reinstall&&!resuming){
    // A deliberate nonzero probe exits the existing locked gate before disable/GC.
    bool empty_checked=false;generation::GcResult gate;const auto checked=manager->uninstall_with_payload(gate,[&]()->KadStatus{try{struct stat st{};if(!fstatat(state.n,"active.json",&st,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT)return KAD_E_RECOVERY;empty_checked=true;return KAD_E_STATE;}catch(...){return KAD_E_RECOVERY;}});
    c.result["busy"]=gate.busy;c.result["retained"]=gate.retained;
    if(checked!=KAD_E_STATE||!empty_checked)fail(checked==KAD_OK?KadStatus(KAD_E_STATE):checked,"retained manager must be empty and unreferenced");
   }
   if(!resuming){
    receipt={{"schema","kad14.rpm-install-intent/1"},{"bundle_sha256",bundleid},{"install_id",transaction_id()},{"state","INSTALL_INTENT"},{"generation",gid},{"tcid",tcid},{"packages",m.at("packages")},{"retained_sdk",reinstall}};
    if(is_both)receipt["toolchains"]=shape.bindings;
    if(upgrading){receipt["from_bundle_sha256"]=previous_bundleid;receipt["from_generation"]=previous_gid;receipt["expected_active_sha256"]=expected_active;}
    save(cache.n,receipt_path,receipt);
   }
   auto command=install_argv(o,packages,false,reinstall||upgrading,upgrading&&!is_gnu,present_packages);
   mutation_started=true;auto installed=command.empty()?Result{0,{}}:c.run(command,descriptors(packages));
   if(resuming&&installed.code)fail(KAD_E_RECOVERY,"installation remains incomplete");
   auto rollback=[&](){generation::GcResult gc;const auto restored=manager->uninstall_with_payload(gc,[&]()->KadStatus{
    try{struct stat st{};if(!fstatat(state.n,"active.json",&st,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT)return KAD_E_RECOVERY;
     auto erase=rpm_base(o);append(erase,{"-e","--nodeps","--noscripts","--notriggers"});for(const auto&v:packages)if(!reinstall||!sdk_role(v.component))erase.push_back(v.name);if(c.run(erase).code)return KAD_E_RECOVERY;
     for(const auto&v:packages)if(!reinstall||!sdk_role(v.component)){auto q=rpm_base(o);append(q,{"-q",v.name});if(c.run(q).code==0)return KAD_E_RECOVERY;}
     if(reinstall)retained_verify(c,o,packages,prefix_fd.n,prefix);
     return KAD_OK;
    }catch(...){return KAD_E_RECOVERY;}});return restored==KAD_OK;};
   if(installed.code&&upgrading){receipt["state"]="RECOVERY_REQUIRED";save(cache.n,receipt_path,receipt);fail(KAD_E_RECOVERY,"update RPM failure; predecessor preserved, staging retained");}
   if(installed.code){const bool restored=rollback();receipt["state"]=restored?(reinstall?"UNINSTALLED_TOOLCHAIN_RETAINED":"ROLLED_BACK"):"RECOVERY_REQUIRED";save(cache.n,receipt_path,receipt);terminal=restored;fail(restored?KAD_E_STATE:KAD_E_RECOVERY,"RPM install failure");}
   bool incompatible_candidate=false;
   try{
    payload_verify(c,o,packages);auto trusted=dir_at(state.n,"trusted");
    publish_original(pub.n,trusted.n,keyid+".pem",16384,0644);
    if(!already_active){
     generation::Candidate candidate;
     auto incompatible=[](KadStatus reason){return reason==KAD_E_ABI||reason==KAD_E_COMPONENT||reason==KAD_E_TCID||
       reason==KAD_E_INTEGRITY||reason==KAD_E_REGISTRY||reason==KAD_E_CONFIG;};
     status=manager->prepare(o.state_root+"/setup/native14/"+bundleid+"/source",generation::parse_digest(gid),generation::parse_digest(tcid),KAD_ROLE_NATIVE,candidate);
     if(status){incompatible_candidate=incompatible(status);fail(status,"prepare installed components");}
     bool applicable=false;status=manager->verify_compile(candidate,applicable);
     if(status||!applicable){incompatible_candidate=!status||incompatible(status);fail(status?status:KadStatus(KAD_E_STATE),"verify installed components");}
     status=manager->expect_active(candidate,generation::parse_digest(expected_active),upgrading?sha256(receipt.dump()+"\n"):std::string{});if(status)fail(KAD_E_RECOVERY,"expected current binding");
     status=manager->activate(candidate);if(status)fail(KAD_E_RECOVERY,"activation failed; recover Manager before payload changes");
    }
   }catch(const Failure&e){
    if(upgrading||(resuming&&!incompatible_candidate)||e.status==KAD_E_RECOVERY){receipt["state"]="RECOVERY_REQUIRED";save(cache.n,receipt_path,receipt);throw;}
    const bool restored=rollback();receipt["state"]=restored?(reinstall?"UNINSTALLED_TOOLCHAIN_RETAINED":"ROLLED_BACK"):"RECOVERY_REQUIRED";
    save(cache.n,receipt_path,receipt);terminal=restored;c.result["receipt_state"]=receipt.at("state");
    if(!restored)fail(KAD_E_RECOVERY,"rollback incomplete");
    throw;
   }
   receipt["state"]="INSTALLED";save(cache.n,receipt_path,receipt);terminal=true;c.result["status"]=upgrading?"COMPONENTS_ADDED_ACTIVE_PREDECESSOR_RETAINED":"COMPONENTS_INSTALLED_ACTIVE";
  }else{
   if(!have_receipt)fail(KAD_E_RECOVERY,"installed receipt required");
   if(recovering){
    if(!receipt.contains("removal_id")||!receipt.contains("removal_anchor")||!receipt.contains("removal_members")||(!pending_removal(text(receipt,"state"))&&text(receipt,"state")!="UNINSTALLED_TOOLCHAIN_RETAINED"))fail(KAD_E_RECOVERY,"committed removal intent required");
   }else if(text(receipt,"state")!="INSTALLED")fail(KAD_E_RECOVERY,"installed receipt required");
   RemovalScope recovery_scope;if(recovering)recovery_scope=removal_scope(receipt,bundleid);
   std::vector<InstalledMember> removals;
   std::set<std::string> removal_generations,present_names;
   if(o.all_combinations||recovering){
    const auto sdk=std::find_if(packages.begin(),packages.end(),[&](const Package&v){return v.component==(is_both?"toolchain-oe":"toolchain");});
    need(sdk!=packages.end(),"removal SDK owner");
    std::map<std::string,BundleMaterial> originals;
    originals.emplace(bundleid,BundleMaterial{m,raw,read_fd(sf.n,64),Fd(dup(mf.n)),Fd(dup(sf.n))});
    const auto discovery=std::find_if(packages.begin(),packages.end(),[](const Package&p){return p.component=="discovery";});
    const auto gnu_sdk=std::find_if(packages.begin(),packages.end(),[](const Package&p){return p.component=="toolchain-gnu";});need(!is_both||gnu_sdk!=packages.end(),"both GNU SDK owner");
    need(is_gnu||discovery!=packages.end(),"OE discovery owner");
    auto inventory=installed_inventory(c,o,caches.n,prefix,pem,keyid,tcid,host_arch,*sdk,"","",originals,{bundleid},integration,recovering?&recovery_scope:nullptr,prefix_fd.n,is_gnu?nullptr:&*discovery,is_both?&*gnu_sdk:nullptr,is_both?&shape.bindings:nullptr);
    packages=std::move(inventory.packages);removals=std::move(inventory.members);
    removal_generations=std::move(inventory.generations);present_names=std::move(inventory.present_names);
    // Anchor first: its durable intent records the entire removal scope before
    // another member receipt or any RPM can be changed.
    auto anchor=std::find_if(removals.begin(),removals.end(),[&](const InstalledMember&v){return v.bundle_id==bundleid;});
    need(anchor!=removals.end(),"removal anchor must be installed");
    std::vector<InstalledMember> ordered;ordered.push_back(std::move(*anchor));
    for(auto it=removals.begin();it!=removals.end();++it)if(it!=anchor)ordered.push_back(std::move(*it));
    removals=std::move(ordered);
   }else{
    if(!database_exact(c,o,packages))fail(KAD_E_STATE,"uninstall requires coordinated removal of all installed combinations");
    payload_verify(c,o,packages);
    for(auto&v:packages){auto cached=file_at(rpm_cache.n,v.component+".rpm",2ull*1024*1024*1024);need(fd_sha(cached.n)==text(v.record,"sha256"),"uninstall recovery cache");close(v.file.n);v.file.n=cached.n;cached.n=-1;}
    removals.push_back({bundleid,gid,Fd(dup(cache.n)),receipt});removal_generations.insert(gid);
   }
   c.result["all_combinations"]=o.all_combinations||(recovering&&removals.size()>1);c.result["installed_generations"]=removal_generations;
   c.result["installed_package_count"]=recovering?present_names.size():packages.size();c.result["expected_package_count"]=packages.size();
   c.result["recovery"]=recovering;
   J member_ids=recovering?recovery_scope.members:J::array();const auto removal_id=recovering?recovery_scope.id:transaction_id();
   if(!recovering)for(const auto&v:removals){auto original=file_at(v.directory.n,receipt_path,4*1024*1024);member_ids.push_back({{"bundle_sha256",v.bundle_id},{"generation",v.generation},{"receipt_sha256",fd_sha(original.n)}});}
   c.result["removal_id"]=removal_id;
   auto save_removals=[&](const std::string&phase,bool restore_original=false){
    auto save_member=[&](const InstalledMember&v){auto next=v.receipt;
     if(!restore_original){next["state"]=phase;next["removal_id"]=removal_id;next["removal_anchor"]=bundleid;next["removal_members"]=member_ids;}
     save(v.directory.n,receipt_path,next);
    };
    // Keep the anchor intent until every member has reached its terminal state.
    const bool anchor_last=restore_original||phase=="UNINSTALLED_TOOLCHAIN_RETAINED";
    if(!anchor_last)save_member(removals.front());
    for(size_t i=1;i<removals.size();++i)save_member(removals[i]);
    if(anchor_last)save_member(removals.front());
   };
   auto erase=rpm_base(o);append(erase,{"-e","--noscripts","--notriggers"});bool has_erase=false;
   for(const auto&v:packages)if(!sdk_role(v.component)&&(!recovering||present_names.count(v.name))){erase.push_back(v.name);has_erase=true;}
   if(has_erase){auto test=erase;test.push_back("--test");c.must(test);}
   generation::GcResult gc;
   status=manager->uninstall_with_payload(gc,[&]()->KadStatus{
    try{
     struct stat st{};
     if(!fstatat(state.n,"active.json",&st,AT_SYMLINK_NOFOLLOW)){auto f=file_at(state.n,"active.json",65536);if(!removal_generations.count(text(json(read_fd(f.n,65536)),"generation")))return KAD_E_STATE;}
     else if(errno!=ENOENT)return KAD_E_RECOVERY;
     if(o.all_combinations||recovering){auto gens=dir_at(state.n,"generations");for(const auto&name:cache_entries(gens.n))need(removal_generations.count(name),"untracked Manager generation during removal");}
     // install.lock protects the authenticated inventory; Manager now also holds
     // the activation lock and all generation leases. No reference is bypassed.
     mutation_started=true;
     if(recovering)for(const auto&v:removals)preserve_receipt_temporary(c,v.directory.n,v.bundle_id);
     save_removals("REMOVE_INTENT");
     const auto removed=has_erase?c.run(erase):Result{0,{}};
     if(!removed.code){
      retained_verify(c,o,packages,prefix_fd.n,prefix);
      save_removals("PAYLOAD_REMOVED");return KAD_OK;
     }
     if(recovering)return KAD_E_RECOVERY;
     // Restore only removed components, never reinstall the retained SDK.
     auto restore=rpm_base(o);append(restore,{"-Uvh","--replacepkgs","--nodeps","--noscripts","--notriggers"});
     for(const auto&v:packages)if(!sdk_role(v.component))restore.push_back(handle_path(v.file.n));
     if(c.run(restore,descriptors(packages)).code)return KAD_E_RECOVERY;
     need(database_exact(c,o,packages),"restored exact installed member union");payload_verify(c,o,packages);
     save_removals("INSTALLED",true);terminal=true;return KAD_E_STATE;
    }catch(...){return KAD_E_RECOVERY;}
   });
   c.result["busy"]=gc.busy;c.result["retained"]=gc.retained;c.result["removed"]=gc.removed;
   if(status){
    if(mutation_started&&!terminal){try{save_removals("RECOVERY_REQUIRED");}catch(...){/* Keep the durable anchor intent for explicit recovery. */}fail(KAD_E_RECOVERY,"removal incomplete; scope and cached inputs retained");}
    fail(status,"uninstall transaction");
   }
   save_removals("UNINSTALLED_TOOLCHAIN_RETAINED");terminal=true;c.result["status"]=recovering?"REMOVAL_RECOVERED_TOOLCHAIN_RETAINED":"COMPONENTS_REMOVED_TOOLCHAIN_RETAINED";
  }
  c.result["success"]=true;c.result["error_code"]=KAD_OK;c.result["generation"]=gid;c.result["tcid"]=tcid;return c.result;
 }catch(const Failure&e){c.result["status"]=(e.status==KAD_E_RECOVERY||(mutation_started&&!terminal))?"RECOVERY_REQUIRED":"REJECTED";c.result["error_code"]=(mutation_started&&!terminal)?KadStatus(KAD_E_RECOVERY):e.status;c.result["operation"]=e.operation;}
  catch(const std::exception&e){c.result["status"]=(mutation_started&&!terminal)?"RECOVERY_REQUIRED":"REJECTED";c.result["error_code"]=(mutation_started&&!terminal)?KadStatus(KAD_E_RECOVERY):KadStatus(KAD_E_INTEGRITY);c.result["operation"]=e.what();}
  catch(...){c.result["status"]=(mutation_started&&!terminal)?"RECOVERY_REQUIRED":"REJECTED";c.result["error_code"]=(mutation_started&&!terminal)?KadStatus(KAD_E_RECOVERY):KadStatus(KAD_E_INTEGRITY);c.result["operation"]="unexpected installer failure";}
 return c.result;
}
}
