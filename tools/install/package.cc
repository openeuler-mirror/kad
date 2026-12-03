/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "package.h"
#include "../generation/generation.h"
#include "../generation/bounded-lock.h"
#include "install.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <algorithm>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <set>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
namespace kad::install {
namespace {
using J=nlohmann::json;
struct Failure { KadStatus status; std::string operation; };
void need(bool test,const char *why,KadStatus status=KAD_E_INTEGRITY) {
  if(!test)throw Failure{status,why};
}
void checked(KadStatus status,const char *why) {
  if(status!=KAD_OK)throw Failure{status,why};
}
struct Fd {
  int n; explicit Fd(int value=-1):n(value){} ~Fd(){if(n>=0)close(n);}
  Fd(const Fd&)=delete; Fd&operator=(const Fd&)=delete;
  Fd(Fd&&other) noexcept:n(other.n){other.n=-1;}
};
bool digest(const std::string&s) {
  return s.size()==64 && s.find_first_not_of("0123456789abcdef")==std::string::npos;
}
void owned(int fd,bool directory) {
  struct stat st{};
  need(fd>=0 && !fstat(fd,&st) && st.st_uid==0 && !(st.st_mode&0022)
       && (directory?S_ISDIR(st.st_mode):S_ISREG(st.st_mode)),"protected package path",KAD_E_PERMISSION);
}
std::vector<std::string> parts(const std::string&path) {
  need(!path.empty() && path.front()=='/' && path.back()!='/' && path.size()<=4096
       && path.find('\0')==std::string::npos,"absolute package path",KAD_E_ARGUMENT);
  std::vector<std::string> result;
  for(size_t at=1;at<path.size();) {
    auto end=path.find('/',at);if(end==std::string::npos)end=path.size();
    auto piece=path.substr(at,end-at);
    need(!piece.empty() && piece!="." && piece!="..","canonical package path",KAD_E_ARGUMENT);
    result.push_back(piece);at=end+1;
  }
  return result;
}
Fd directory(const std::string&path,bool allow_missing=false) {
  const auto components=parts(path);
  int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);owned(fd,true);
  for(const auto&piece:components) {
    int next=openat(fd,piece.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    const int error=errno;
    close(fd);fd=next;
    if(fd<0&&allow_missing&&error==ENOENT)return Fd();
    if(fd<0)throw Failure{KAD_E_PERMISSION,"open protected package directory"};
    try{owned(fd,true);}catch(...){close(fd);throw;}
  }
  return Fd(fd);
}
std::string read_fd(int fd,size_t limit) {
  owned(fd,false);struct stat st{};need(!fstat(fd,&st) && st.st_size>=0
    && uint64_t(st.st_size)<=limit,"bounded package file");
  std::string out;char buf[8192];
  for(;;){auto n=read(fd,buf,sizeof buf);if(n<0&&errno==EINTR)continue;
    need(n>=0,"read package file",KAD_E_RESOURCE);if(!n)break;
    need(out.size()+size_t(n)<=limit,"bounded package read");out.append(buf,size_t(n));}
  return out;
}
std::string read(const std::string&path,size_t limit) {
  auto components=parts(path);auto slash=path.rfind('/');
  auto parent=directory(path.substr(0,slash));
  Fd fd(openat(parent.n,components.back().c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
  return read_fd(fd.n,limit);
}
std::vector<std::string> entries(int fd) {
  int copy=dup(fd);need(copy>=0,"list package directory",KAD_E_RESOURCE);
  DIR*dir=fdopendir(copy);if(!dir){close(copy);throw Failure{KAD_E_RESOURCE,"list package directory"};}
  std::vector<std::string> result;errno=0;
  while(auto*item=readdir(dir)){std::string name=item->d_name;if(name!="."&&name!="..")result.push_back(name);}
  int error=errno;closedir(dir);need(!error,"list package entries",KAD_E_RESOURCE);
  std::sort(result.begin(),result.end());return result;
}
std::string key_id(const std::string&pem,std::string*public_only=nullptr) {
  using Bio=std::unique_ptr<BIO,decltype(&BIO_free)>;
  using Key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
  Bio bio(BIO_new_mem_buf(pem.data(),int(pem.size())),BIO_free);
  need(bool(bio),"public key allocation",KAD_E_RESOURCE);
  Key key(PEM_read_bio_PUBKEY(bio.get(),nullptr,nullptr,nullptr),EVP_PKEY_free);
  need(bool(key)&&EVP_PKEY_base_id(key.get())==EVP_PKEY_ED25519,"supported public signing key");
  int size=i2d_PUBKEY(key.get(),nullptr);need(size>0&&size<16384,"public signing key DER");
  std::string der(size,'\0');auto*cursor=reinterpret_cast<unsigned char*>(der.data());
  need(i2d_PUBKEY(key.get(),&cursor)==size,"public signing key DER");
  if(public_only) {
    Bio output(BIO_new(BIO_s_mem()),BIO_free);
    need(bool(output)&&PEM_write_bio_PUBKEY(output.get(),key.get())==1,"encode public signing key");
    char*data=nullptr;const long length=BIO_get_mem_data(output.get(),&data);
    need(length>0&&length<16384,"encoded public signing key size");
    public_only->assign(data,size_t(length));
  }
  return sha256(der);
}
// The candidate cannot provision trust. Only the separately RPM/admin-owned
// trust directory is read; retained old keys are never replaced by the new key.
std::set<std::string> import_trust(const PackageOptions&o) {
  auto trust=directory(o.trust_directory),cache=directory(o.state_root+"/trusted");
  std::set<std::string> accepted;
  for(const auto&name:entries(trust.n)) {
    if(name.size()<5 || name.substr(name.size()-4)!=".pem")continue;
    need(accepted.size()<64,"signing key count");
    Fd src(openat(trust.n,name.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));
    auto bytes=read_fd(src.n,16384);std::string public_only;
    auto id=key_id(bytes,&public_only);bytes=std::move(public_only);accepted.insert(id);
    const auto filename=id+".pem";
    Fd existing(openat(cache.n,filename.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));
    if(existing.n>=0){need(key_id(read_fd(existing.n,16384))==id,"retained public signing key");continue;}
    need(errno==ENOENT,"inspect retained public signing key",KAD_E_PERMISSION);
    Fd dest(openat(cache.n,filename.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0644));
    need(dest.n>=0,"cache authorized public signing key",KAD_E_RESOURCE);
    size_t at=0;while(at<bytes.size()){auto n=write(dest.n,bytes.data()+at,bytes.size()-at);
      if(n<0&&errno==EINTR)continue;
      need(n>0,"write signing key",KAD_E_RESOURCE);at+=size_t(n);}
    need(!fsync(dest.n),"sync signing key",KAD_E_RESOURCE);
  }
  need(!fsync(cache.n),"sync signing key directory",KAD_E_RESOURCE);
  return accepted;
}
struct Source {
  std::string generation,signer;
  std::vector<std::string> compatible;
  J components;
};
std::string installed_entry_source(int root,const std::string&name) {
  char target[4096];
  const auto size=readlinkat(root,name.c_str(),target,sizeof target);
  if(size<0&&errno==ENOENT)return {};
  need(size>0&&size<ssize_t(sizeof target),"read versioned KAD RPM entry",KAD_E_COMPONENT);
  const std::string path(target,size);
  const auto components=parts("/"+path);
  need(components.size()==5 && components[0]=="releases" &&
       components[2]=="generation" && components[3]=="lib" && components[4]==name,
       "invalid versioned KAD RPM entry; reinstall the complete KAD RPM",KAD_E_COMPONENT);
  return "releases/"+components[1]+"/generation";
}
// The installed links follow the RPM payload even if its activation hook
// failed and CURRENT still contains the old generation.
std::string installed_source(const PackageOptions&o) {
  const auto payload=directory(o.payload_root,true);
  if(payload.n<0)return {};
  const auto adapter=installed_entry_source(payload.n,"kad.so");
  const auto loader=installed_entry_source(payload.n,"libkad14-install.so.1");
  need(adapter==loader,"KAD RPM entries select different or missing releases; reinstall the complete KAD RPM",KAD_E_COMPONENT);
  return adapter.empty()?std::string{}:o.payload_root+"/"+adapter;
}
void installed_entries(const std::string&path,const Source&source) {
  // The release path selected by installed_source must have real, protected
  // files. GCC4OE opens its versioned loader directly without following links.
  for(const auto*relative:{"lib/kad.so","lib/libkad14-install.so.1"}) {
    unsigned found=0;
    for(const auto&part:source.components)if(part.at("path")==relative) {
      ++found;
      need(sha256(read(path+"/"+relative,256u*1024u*1024u))==part.at("sha256"),
        "installed KAD adapter/loader differs; install the complete matching RPM payload",KAD_E_COMPONENT);
    }
    need(found==1,"one signed installed KAD entry",KAD_E_COMPONENT);
  }
}
bool registration_ready(const PackageOptions&o,const std::string&path,J&out) {
  // Read the files GCC4OE actually uses. A retained older configuration must
  // not activate the new payload even if RPM reports the transaction succeeded.
  auto file=o.config_root+"/gcc-optimization-provider.conf";
  try {
    const auto loader=path+"/lib/libkad14-install.so.1";
    need(std::none_of(loader.begin(),loader.end(),[](unsigned char c){return c<=' '||c==127;})
         && read(file,4095)=="version=1\nprovider="+loader+"\n",
         "GCC4OE provider registration differs from the installed loader",KAD_E_CONFIG);
    file=o.config_root+"/kad/install.conf";
    need(o.state_root.size()<4096
         && read(file,8192)=="schema=kad14.install/2\nstate-root="+o.state_root
                              +"\nloader="+o.payload_root+"/libkad14-install.so.1\n",
         "KAD bootstrap configuration differs from the installed package",KAD_E_CONFIG);
    out["oe_registration"]="READY";
    return true;
  } catch(const Failure&e) {
    out.update({{"status","PACKAGE_REGISTRATION_REQUIRED"},{"error_code",e.status},
                {"oe_registration","UNAVAILABLE"},{"registration_file",file},
                {"operation","restore the matching RPM registration (check for .rpmnew), then reinstall the complete trusted KAD RPM"}});
    return false;
  }
}
Source source_info(const std::string&path) {
  const auto bytes=read(path+"/generation.json",4u*1024u*1024u);auto m=J::parse(bytes);
  need(m.at("schema")=="kad14.generation/1" && m.at("role")=="native"
       && m.at("component_abi")==1,"customer generation manifest",KAD_E_ABI);
  Source result;result.generation=sha256(bytes);result.signer=m.at("signing_key").get<std::string>();
  need(digest(result.signer),"generation signer");
  const auto&ids=m.at("toolchains");need(ids.is_array()&&!ids.empty()&&ids.size()<=2,"customer compiler interfaces",KAD_E_ABI);
  for(const auto&id:ids){const auto s=id.get<std::string>();need(digest(s),"compiler compatibility identity",KAD_E_ABI);result.compatible.push_back(s);}
  need(std::set<std::string>(result.compatible.begin(),result.compatible.end()).size()==result.compatible.size(),"unique compiler interfaces");
  const auto&registry=m.at("registry");const auto relative=registry.at("path").get<std::string>();
  need(!relative.empty() && relative.front()!='/' && relative.find("..") == std::string::npos,"relative customer registry");
  const auto registry_bytes=read(path+"/"+relative,4u*1024u*1024u);
  need(sha256(registry_bytes)==registry.at("sha256"),"customer registry digest");
  need(J::parse(registry_bytes).at("schema")=="kad14.customer-registry/1","customer package registry required",KAD_E_ABI);
  result.components=std::move(m.at("components"));
  return result;
}
void verify(kad::generation::Manager&m,const std::string&path,const Source&info,
            kad::generation::Candidate&selected) {
  for(const auto&id:info.compatible) {
    kad::generation::Candidate candidate;bool applicable=false;
    checked(m.prepare(path,kad::generation::parse_digest(info.generation),kad::generation::parse_digest(id),KAD_ROLE_NATIVE,candidate),"verify signed package generation");
    checked(m.verify_compile(candidate,applicable),"verify package components");
    need(applicable,"compatible KAD components",KAD_E_ABI);
    if(!selected)selected=std::move(candidate);
  }
}
J retained(const PackageOptions&o) {
  auto root=directory(o.state_root+"/generations");
  J result=J::array();for(const auto&name:entries(root.n)) {
    need(digest(name),"retained generation name");
    result.push_back({{"generation",name},{"verification_required_for_reuse",true},
      {"reason","KAD state cache retained for live consumers, optional pins and recovery; normal signature checks still apply"}});
  }
  return result;
}
void inspect_current(const PackageOptions&o,J&out) {
  kad::generation::Active active;
  const auto state=directory(o.state_root,true);
  const auto status=state.n<0?KadStatus(KAD_E_STATE)
    :kad::generation::Manager::inspect_active(o.state_root,active);
  need(status==KAD_OK||status==KAD_E_STATE,
       "read KAD activation state; ask an administrator to inspect or recover the package",status);
  const auto active_generation=status==KAD_OK
    ?kad::generation::format_digest(active.generation):std::string{};
  out["active_generation"]=active_generation.empty()?J(nullptr):J(active_generation);
  const auto path=installed_source(o);
  if(path.empty()) {
    out["installed_generation"]=nullptr;
    need(active_generation.empty(),
         "active KAD state has no installed RPM payload; reinstall the complete KAD RPM",KAD_E_STATE);
    out["status"]="NO_CURRENT";
  } else {
    const auto installed=source_info(path);
    out["installed_generation"]=installed.generation;
    installed_entries(path,installed);
    need(installed_source(o)==path,"KAD RPM payload changed while checking status; retry after the package operation",KAD_E_STATE);
    if(!registration_ready(o,path,out))return;
    if(installed.generation!=active_generation) {
      out.update({{"status","PACKAGE_ACTIVATION_REQUIRED"},{"error_code",KAD_E_STATE},
        {"operation","resolve the KAD RPM activation error, then reinstall the complete trusted KAD RPM"}});
      return;
    }
    out.update({{"status","PACKAGE_ACTIVE"},{"generation",active_generation}});
  }
  out["success"]=true;
}
}
nlohmann::json execute_package(const PackageOptions&o) {
  J out={{"command","package "+o.command},{"success",false}};
  try {
    if(o.command=="current") {
      inspect_current(o,out);
      return out;
    }
    need(geteuid()==0,"package management requires root",KAD_E_PERMISSION);
    (void)parts(o.state_root);
    need(o.command=="install"||o.command=="erase"||o.command=="rollback"
      ||o.command=="recover","package operation",KAD_E_ARGUMENT);
    need(o.command!="rollback","Use the package manager to downgrade the complete kad RPM; switching only CURRENT cannot roll back its installed GNU adapter",KAD_NOT_IMPLEMENTED);
    std::unique_ptr<kad::generation::Manager> manager;
    checked(kad::generation::Manager::open(o.state_root,manager),"open KAD package state");
    // Serialize RPM hooks/optional package rollback around the existing
    // Manager's own activation/lease locks. This lock does not replace them.
    auto state=directory(o.state_root);
    Fd lock(openat(state.n,"package.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600));
    owned(lock.n,false);
    const int lock_error=kad::generation::bounded_flock(lock.n,LOCK_EX);
    need(!lock_error,lock_error==EBUSY?"another package operation is busy":"package operation lock",
         lock_error==EBUSY?KAD_E_CONFLICT:KAD_E_RESOURCE);
    auto recovery_status=manager->recover();
    checked(recovery_status,recovery_status==KAD_E_CONFLICT?"KAD state is busy; retry the package operation":"recover KAD activation");
    kad::generation::Active active;
    const auto active_status=manager->active(active);
    need(active_status==KAD_OK||active_status==KAD_E_STATE,"read KAD active state",active_status);
    if(o.command=="install") {
      need(installed_source(o)==o.source,
           "activation source differs from installed KAD RPM entries",KAD_E_COMPONENT);
      auto next=source_info(o.source);
      out["installed_generation"]=next.generation;
      out["active_generation"]=active_status==KAD_OK
        ?J(kad::generation::format_digest(active.generation)):J(nullptr);
      if(!registration_ready(o,o.source,out))return out;
      auto authorized=import_trust(o);
      need(authorized.count(next.signer),"package signer is not authorized by installed trust",KAD_E_INTEGRITY);
      // Each prior generation verifies against its own cached authorized key;
      // a legitimate B signer never becomes the verifier for A's material.
      kad::generation::Candidate old;
      if(active_status==KAD_OK) {
        auto path=o.state_root+"/generations/"+kad::generation::format_digest(active.generation);
        auto prior=source_info(path);
        need(prior.generation==kad::generation::format_digest(active.generation),"retained active generation digest");
        verify(*manager,path,prior,old);
      }
      kad::generation::Candidate candidate;verify(*manager,o.source,next,candidate);
      installed_entries(o.source,next);
      need(installed_source(o)==o.source,
           "KAD RPM payload changed while activating; retry after the package operation",KAD_E_STATE);
      checked(manager->activate(candidate),"activate KAD package generation");
      out.update({{"status","PACKAGE_ACTIVE"},{"generation",next.generation},
                  {"active_generation",next.generation},
                  {"previous_retained",active_status==KAD_OK},{"integrity_verified",true}});
    } else if(o.command=="erase") {
      kad::generation::GcResult gate;
      const auto status=manager->disable_if_idle(gate);
      if(status==KAD_E_STATE) {
        out.update({{"status","PACKAGE_BUSY"},{"error_code",status},{"busy",gate.busy},
          {"pinned",gate.retained},{"operation","finish live compilations and release optional project pins before RPM erase"}});
        return out;
      }
      checked(status,"disable idle KAD package discovery");
      out.update({{"status","PACKAGE_DISCOVERY_DISABLED"},{"retained",retained(o)},
        {"payload_owner","RPM"},{"compilers_modified",false},
        {"cache_removed",false},{"reason","RPM removes owned payload; immutable state remains for existing consumers and recovery"}});
    } else out["status"]="PACKAGE_RECOVERED";
    out["success"]=true;
  } catch(const Failure&e){out.update({{"status","REJECTED"},{"error_code",e.status},{"operation",e.operation}});}
    catch(const std::exception&){out.update({{"status","REJECTED"},{"error_code",KAD_E_INTEGRITY},{"operation","package metadata or filesystem integrity"}});}
  return out;
}
}
