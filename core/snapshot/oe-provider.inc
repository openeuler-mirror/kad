/* SPDX-License-Identifier: GPL-3.0-or-later
   GCC4OE bootstrap adapter for the KAD package's signed generation resolver. */
namespace {
struct InstallReference {
  char magic[8];
  uint32_t version, size;
  int32_t lease;
  uint32_t reserved;
  uint64_t device, inode;
  uint8_t tcid[32], generation[32];
  char root[4096];
};
constexpr int reference_seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;

struct ProviderSession {
  std::unique_ptr<Kad14InstallV1> selection;
  Fd reference;
};

std::string configured_state_root() {
  auto directory=secure_root("/etc/kad");
  auto file=relative_file(directory.n,"install.conf",8192);
  const auto bytes=read_bytes(file.n,8192);
  const std::string config(bytes.begin(),bytes.end());
  const std::string prefix="schema=kad14.install/2\nstate-root=";
  const auto end=config.find('\n',prefix.size());
  if(config.compare(0,prefix.size(),prefix)!=0 || end==std::string::npos
     || config.compare(end,9,"\nloader=/")!=0 || config.back()!='\n'
     || config.find('\n',end+1)!=config.size()-1
     || config.find('\0')!=std::string::npos)
    fail(KAD_E_CONFIG);
  const auto root=config.substr(prefix.size(),end-prefix.size());
  if(root.size()>=sizeof(InstallReference::root))fail(KAD_E_CONFIG);
  (void)split(root,true);
  return root;
}

InstallReference read_install_reference(int fd) {
  const int flags=fcntl(fd,F_GETFL), seals=fcntl(fd,F_GET_SEALS);
  struct stat st{};
  if(fd<3 || flags<0 || (flags&O_ACCMODE)!=O_RDONLY || seals<0
     || (seals&reference_seals)!=reference_seals || fstat(fd,&st)
     || !S_ISREG(st.st_mode) || st.st_size!=sizeof(InstallReference))
    fail(KAD_E_BUILD_PIN);
  const auto bytes=read_bytes(fd,sizeof(InstallReference));
  if(bytes.size()!=sizeof(InstallReference))fail(KAD_E_BUILD_PIN);
  InstallReference ref;
  std::memcpy(&ref,bytes.data(),sizeof ref);
  if(std::memcmp(ref.magic,"KADI14\0",8) || ref.version!=1 || ref.size!=sizeof ref
     || ref.reserved || ref.lease<3 || !ref.device || !ref.inode
     || !std::memchr(ref.root,0,sizeof ref.root))
    fail(KAD_E_BUILD_PIN);
  return ref;
}

int make_install_reference(const InstallReference &ref) {
  Fd writer(syscall(SYS_memfd_create,"",MFD_CLOEXEC|MFD_ALLOW_SEALING));
  if(writer.n<0)fail(KAD_E_RESOURCE);
  const auto *bytes=reinterpret_cast<const unsigned char*>(&ref);
  for(size_t done=0;done<sizeof ref;) {
    auto count=write(writer.n,bytes+done,sizeof(ref)-done);
    if(count<0 && errno==EINTR)continue;
    if(count<=0)fail(KAD_E_RESOURCE);
    done+=static_cast<size_t>(count);
  }
  if(fcntl(writer.n,F_ADD_SEALS,reference_seals))fail(KAD_E_BUILD_PIN);
  const auto path="/proc/self/fd/"+std::to_string(writer.n);
  Fd reader(open(path.c_str(),O_RDONLY|O_CLOEXEC));
  if(reader.n<0)fail(KAD_E_BUILD_PIN);
  int fd=fcntl(reader.n,F_DUPFD_CLOEXEC,3);
  if(fd<0)fail(KAD_E_RESOURCE);
  return fd;
}

uint32_t provider_open(const void *compiler,const char *generation,int inherited,
                       uint32_t flags,void **session) {
  if(!session)return KAD_E_ARGUMENT;
  *session=nullptr;
  if(inherited < -1 || (flags&~(OE_PROVIDER_PIN|OE_PROVIDER_CONTEXT|OE_PROVIDER_REQUIRED)))
    return KAD_E_ARGUMENT;
  try {
    auto result=std::make_unique<ProviderSession>();
    auto root=configured_state_root();
    InstallReference ref{};
    if(inherited>=0) {
      ref=read_install_reference(inherited);
      if(root!=ref.root)fail(KAD_E_BUILD_PIN);
    }else {
      std::memcpy(ref.root,root.c_str(),root.size()+1);
    }
    if(generation) {
      if(strnlen(generation,65)!=64)fail(KAD_E_ARGUMENT);
      uint8_t requested[32];
      unhex(generation,requested);
      if(inherited>=0 && std::memcmp(requested,ref.generation,32))fail(KAD_E_BUILD_PIN);
      std::memcpy(ref.generation,requested,32);
    }
    Kad14InstallRequestV1 request{};
    request.size=sizeof request;
    request.abi_version=1;
    request.flags=(flags&OE_PROVIDER_PIN ? KAD14_INSTALL_PIN_ONLY : 0)
                  | (inherited<0 ? KAD14_INSTALL_CUSTOMER_OE : 0);
    request.mode=inherited>=0 ? KAD14_INSTALL_INHERITED
                             : generation ? KAD14_INSTALL_EXPLICIT : KAD14_INSTALL_CURRENT;
    request.root_path={sizeof request.root_path,1,reinterpret_cast<const uint8_t*>(root.data()),root.size()};
    std::memcpy(request.tcid,ref.tcid,32);
    std::memcpy(request.generation,ref.generation,32);
    request.lease_fd=inherited>=0 ? ref.lease : -1;
    request.lease_device=ref.device;
    request.lease_inode=ref.inode;
    Kad14InstallV1 *resolved=nullptr;
    auto status=kad14_install_resolve_v1(&request,&resolved);
    if(status)return status;
    result->selection.reset(resolved);
    auto &info=resolved->info;
    if(fcntl(info.inherited_lease_fd,F_SETFD,FD_CLOEXEC)<0)fail(KAD_E_BUILD_PIN);
    if(inherited>=0 && (fcntl(inherited,F_SETFD,FD_CLOEXEC)<0
                        || fcntl(ref.lease,F_SETFD,FD_CLOEXEC)<0))
      fail(KAD_E_BUILD_PIN);
    if(!(flags&OE_PROVIDER_PIN)) {
      if(!compiler)fail(KAD_E_ABI);
      const char name[]="kad14_compiler_attach_v1";
      Kad14InstallBytesV1 key={sizeof key,1,reinterpret_cast<const uint8_t*>(name),sizeof name-1};
      void *symbol=nullptr;
      status=kad14_install_symbol_v1(resolved,key,&symbol);
      if(status)return status;
      auto attach=reinterpret_cast<Kad14CompilerAttachFnV1>(symbol);
      int outcome=attach(static_cast<const Kad14CompilerAttachV1*>(compiler));
      if(outcome==1 && !generation && inherited<0 && !(flags&(OE_PROVIDER_REQUIRED|OE_PROVIDER_CONTEXT)))
        return OE_PROVIDER_UNAVAILABLE;
      if(outcome)fail(KAD_E_ABI);
    }
    std::memcpy(ref.magic,"KADI14\0",8);
    ref.version=1;
    ref.size=sizeof ref;
    ref.lease=info.inherited_lease_fd;
    ref.device=info.lease_device;
    ref.inode=info.lease_inode;
    std::memcpy(ref.generation,info.generation,32);
    std::memcpy(ref.tcid,info.tcid,32);
    result->reference.n=make_install_reference(ref);
    *session=result.release();
    return KAD_OK;
  }catch(const Error&e){return e.status;}
   catch(const std::bad_alloc&){return KAD_E_RESOURCE;}
   catch(...){return KAD_E_INTEGRITY;}
}

uint32_t provider_describe(void *session,int *reference,int *lease) {
  if(!session || !reference || !lease)return KAD_E_ARGUMENT;
  auto &selected=*static_cast<ProviderSession*>(session);
  *reference=selected.reference.n;
  *lease=selected.selection->info.inherited_lease_fd;
  return KAD_OK;
}

uint32_t provider_extension(void *session,uint32_t role,void **entry) {
  if(!session)return KAD_E_ARGUMENT;
  return kad14_install_oe_extension_v1(static_cast<ProviderSession*>(session)->selection.get(),role,entry);
}

uint32_t provider_lookup(void *session,const char *name,void **entry) {
  if(!session || !name)return KAD_E_ARGUMENT;
  Kad14InstallBytesV1 key={sizeof key,1,reinterpret_cast<const uint8_t*>(name),strnlen(name,129)};
  return lookup_core_symbol(static_cast<ProviderSession*>(session)->selection.get(),
                            key,entry,OE_PROVIDER_UNAVAILABLE);
}

void provider_release(void *session) { delete static_cast<ProviderSession*>(session); }
const oe_provider_api_v1 provider_api={sizeof provider_api,1,"kad",provider_open,provider_describe,
                                       provider_extension,provider_lookup,provider_release};
}

extern "C" __attribute__((visibility("default")))
const oe_provider_api_v1 *gcc_optimization_provider_v1() { return &provider_api; }
