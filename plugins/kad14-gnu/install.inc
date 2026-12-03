/* SPDX-License-Identifier: GPL-3.0-or-later
   Fixed-generation installed Core; a lease lasts only this compiler process.
   Uses the canonical public ABI directly. */
#include "kad14/install.h"
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
namespace {
int installed_state;
bool installed_tried;
Kad14InstallV1 *installed_selection;
decltype(&kad14_install_symbol_v1) installed_lookup;
void *installed_bootstrap;
int installed_bootstrap_fd=-1;
int installed_adapter_fd=-1;
bool installed_owner(int fd,bool directory) {
  struct stat st{};
  return !fstat(fd,&st) && st.st_uid==0 && !(st.st_mode&0022)
    && (directory?S_ISDIR(st.st_mode):S_ISREG(st.st_mode));
}
int installed_file(const std::string &path) {
  if(path.empty() || path[0]!='/' || path.size()>=4096) return -1;
  int dir=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
  if(dir<0 || !installed_owner(dir,true)) {if(dir>=0)close(dir);return -1;}
  size_t pos=1;
  while(pos<path.size()) {
    size_t end=path.find('/',pos);bool directory=end!=std::string::npos;
    std::string part=path.substr(pos,directory?end-pos:std::string::npos);
    if(part.empty())break;
    int fd=openat(dir,part.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|(directory?O_DIRECTORY:0));
    if(fd<0 || !installed_owner(fd,directory)) {if(fd>=0)close(fd);break;}
    close(dir);dir=fd;
    if(!directory)return dir;
    pos=end+1;
  }
  close(dir);return -1;
}
bool installed_digest(const std::string &s,uint8_t *out) {
  if(s.size()!=64 || s.find_first_not_of("0123456789abcdef")!=std::string::npos)return false;
  auto digit=[](char c){return c<='9'?c-'0':c-'a'+10;};
  for(unsigned i=0;i<32;++i)out[i]=(digit(s[2*i])<<4)|digit(s[2*i+1]);
  return true;
}
bool installed_image(int fd,void *address,bool executable=true) {
  struct stat st{};
  if(!address || fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size<=0)return false;
  // Compare the verified fd's reference VMA with the executable VMA, using
  // the kernel's mmap view also on overlayfs. The caller keeps the fd and
  // loaded image alive throughout this non-atomic maps walk.
  struct Mapping {
    void *base;
    explicit Mapping(int file):base(mmap(nullptr,1,PROT_READ,MAP_PRIVATE,file,0)){}
    ~Mapping(){if(base!=MAP_FAILED)munmap(base,1);}
  } reference(fd);
  if(reference.base==MAP_FAILED)return false;
  FILE *file=fopen("/proc/self/maps","r");if(!file)return false;
  struct Backing {
    unsigned major_dev,minor_dev;
    unsigned long long inode;
    bool found;
  } expected={},actual={};
  const uintptr_t reference_address=uintptr_t(reference.base);
  char line[8192],permissions[5];unsigned total=0;bool valid=true;
  while(fgets(line,sizeof line,file)) {
    total+=strlen(line);if(total>1024*1024){valid=false;break;}
    unsigned long long first,last,offset,inode;unsigned major_dev,minor_dev;
    if(sscanf(line,"%llx-%llx %4s %llx %x:%x %llu",&first,&last,permissions,&offset,&major_dev,&minor_dev,&inode)!=7
       || first>=last){valid=false;break;}
    if(first<=reference_address && reference_address<last) {
      if(expected.found || permissions[0]!='r' || first!=reference_address || offset || !inode){valid=false;break;}
      expected=Backing{major_dev,minor_dev,inode,true};
    }
    if(first<=uintptr_t(address) && uintptr_t(address)<last) {
      if(actual.found || (executable?permissions[2]!='x':permissions[0]!='r') || !inode){valid=false;break;}
      actual=Backing{major_dev,minor_dev,inode,true};
    }
  }
  valid=valid && !ferror(file) && feof(file);
  fclose(file);
  return valid && expected.found && actual.found
    && expected.major_dev==actual.major_dev && expected.minor_dev==actual.minor_dev
    && expected.inode==actual.inode;
}
void *installed_api(const char *name,bool executable=true) {
  dlerror();void *p=dlsym(installed_bootstrap,name);
  return !dlerror() && installed_image(installed_bootstrap_fd,p,executable)?p:nullptr;
}
int installed_open() {
  if(installed_tried)return installed_state;
  installed_tried=true;
  const std::string config=component_directory+"/install.conf";
  struct stat st{};
  if(lstat(config.c_str(),&st)) {
    if(errno==ENOENT) {
#if defined(KAD14_INSTALLED_ADAPTER) && KAD14_INSTALLED_ADAPTER
      return installed_state=-1;
#else
      return 0;
#endif
    }
    return installed_state=-1;
  }
  installed_state=-1;
  int fd=installed_file(config);if(fd<0)return -1;
  char bytes[8193];ssize_t n=-1;
  if(!fstat(fd,&st) && st.st_size>0 && st.st_size<=8192)n=pread(fd,bytes,st.st_size,0);
  close(fd);if(n<=0 || n!=st.st_size || memchr(bytes,0,n))return -1;
  bytes[n]=0;
  std::string text(bytes,n),customer_loader;
  const bool customer=text.compare(0,strlen("schema=kad14.gnu-install/2\n"),"schema=kad14.gnu-install/2\n")==0;
  if(customer) {
    const std::string head="schema=kad14.gnu-install/2\nstate-root=";
    if(text.compare(0,head.size(),head))return -1;
    const size_t split=text.find('\n',head.size());
    if(split==std::string::npos || text.compare(split+1,7,"loader="))return -1;
    const std::string state=text.substr(head.size(),split-head.size());
    customer_loader=text.substr(split+8);
    if(customer_loader.empty() || customer_loader.back()!='\n')return -1;
    customer_loader.pop_back();
    if(customer_loader.find('\n')!=std::string::npos || state.empty() || state[0]!='/' || customer_loader.empty() || customer_loader[0]!='/')return -1;
    text="schema=kad14.gnu-install/1\nstate-root="+state+"\ntcid="+KAD14_GNU_COMPAT_KEY+"\ngeneration="+std::string(64,'0')+"\n";
  }
  std::string prefix="schema=kad14.gnu-install/1\nstate-root=";
  if(text.compare(0,prefix.size(),prefix))return -1;
  size_t end=text.find('\n',prefix.size());if(end==std::string::npos)return -1;
  const std::string root=text.substr(prefix.size(),end-prefix.size());
  const std::string tail=text.substr(end+1);
  const std::string generation_prefix="generation=";
  if(root.empty() || root[0]!='/' || (tail.size()!=146 && tail.size()!=86) || tail.compare(0,5,"tcid=")
     || tail[69]!='\n' || tail.compare(70,generation_prefix.size(),generation_prefix)
     || tail.back()!='\n')return -1;
  std::string generation=tail.substr(81,tail.size()-82);
  if(generation=="SELF") {
    // A fixed signed file cannot embed the digest of its own manifest.
    // Derive it only from the exact protected immutable generation layout;
    // installed_file above has checked every directory without following links.
    const std::string parent=root+"/generations/";
    if(component_directory.size()!=parent.size()+64+4
       || component_directory.compare(0,parent.size(),parent)
       || component_directory.compare(component_directory.size()-4,4,"/lib"))return -1;
    generation=component_directory.substr(parent.size(),64);
  }
  Kad14InstallRequestV1 request={};request.size=sizeof request;request.abi_version=1;
  request.mode=KAD14_INSTALL_EXPLICIT;request.lease_fd=-1;
  request.root_path={sizeof(Kad14InstallBytesV1),1,reinterpret_cast<const uint8_t*>(root.data()),root.size()};
  if(!installed_digest(tail.substr(5,64),request.tcid)
     || !installed_digest(generation,request.generation))return -1;
  if(customer) {request.mode=KAD14_INSTALL_CURRENT;request.flags=KAD14_INSTALL_CUSTOMER_GNU;memset(request.tcid,0,32);memset(request.generation,0,32);}
  if(customer) {
    char *resolved=realpath(customer_loader.c_str(),nullptr);
    if(!resolved)return -1;
    customer_loader=resolved;free(resolved);
  }
  installed_bootstrap_fd=installed_file(customer?customer_loader:component_directory+"/libkad14-install.so.1");
  if(installed_bootstrap_fd<0)return -1;
  char path[64];snprintf(path,sizeof path,"/proc/self/fd/%d",installed_bootstrap_fd);
  installed_bootstrap=dlopen(path,RTLD_NOW|RTLD_LOCAL);if(!installed_bootstrap)return -1;
  // Compatibility declaration only, owned by this verified loader image.
  if(!installed_api("plugin_is_GPL_compatible",false))return -1;
  auto resolve=reinterpret_cast<decltype(&kad14_install_resolve_v1)>(installed_api("kad14_install_resolve_v1"));
  auto check_adapter=reinterpret_cast<decltype(&kad14_install_check_adapter_v1)>(installed_api("kad14_install_check_adapter_v1"));
  installed_lookup=reinterpret_cast<decltype(installed_lookup)>(installed_api("kad14_install_symbol_v1"));
  if(!resolve || !check_adapter || !installed_lookup || resolve(&request,&installed_selection))return -1;
  installed_adapter_fd=installed_file(component_directory+"/kad.so");
  if(installed_adapter_fd<0
     // GNU loads plugins RTLD_GLOBAL; plugin_init can bind another plugin.
     // This TU-local function is an execution anchor in this adapter image.
     || !installed_image(installed_adapter_fd,reinterpret_cast<void*>(&installed_open))
     || check_adapter(installed_selection,installed_adapter_fd))return -1;
  return installed_state=1;
}
void *installed_symbol(const char *name) {
  void *address=nullptr;
  Kad14InstallBytesV1 bytes={sizeof bytes,1,reinterpret_cast<const uint8_t*>(name),strlen(name)};
  if(installed_lookup(installed_selection,bytes,&address))return nullptr;
  return address;
}
}
