// SPDX-License-Identifier: GPL-3.0-or-later
#include "kad14/install.h"
#include "kad14/component.h"
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <unistd.h>
static void digest(const char*text,uint8_t*out){std::string s(text);if(s.size()!=64||s.find_first_not_of("0123456789abcdef")!=std::string::npos)throw std::runtime_error("digest");for(unsigned i=0;i<32;++i)out[i]=uint8_t(std::stoul(s.substr(i*2,2),nullptr,16));}
int main(int argc,char**argv){try{
 if(argc!=3&&argc!=4)throw std::runtime_error("probe ROOT TCID [GID]");
 Kad14InstallRequestV1 r{};r.size=sizeof r;r.abi_version=1;r.lease_fd=-1;
 const std::string root(argv[1]);r.root_path={sizeof(Kad14InstallBytesV1),1,reinterpret_cast<const uint8_t*>(root.data()),root.size()};digest(argv[2],r.tcid);
 if(argc==4){r.mode=KAD14_INSTALL_EXPLICIT;digest(argv[3],r.generation);}
 Kad14InstallV1*handle=nullptr;auto status=kad14_install_resolve_v1(&r,&handle);
 std::cout<<"resolve_status="<<status<<" uid="<<getuid()<<'\n';if(status)return 1;
 Kad14InstallInfoV1 info{};info.size=sizeof info;info.abi_version=1;
 status=kad14_install_info_v1(handle,&info);if(status){kad14_install_release_v1(handle);return 2;}
 const char name2[]="kad14_component_identity_v2";void*symbol=nullptr;
 status=kad14_install_symbol_v1(handle,{sizeof(Kad14InstallBytesV1),1,reinterpret_cast<const uint8_t*>(name2),sizeof(name2)-1},&symbol);
 Kad14ComponentIdentityV1 identity{};identity.size=sizeof identity;identity.abi_version=1;
 int identity_status=0;
 if(!status){using Query=int32_t(*)(const char*,Kad14ComponentIdentityV1*);identity_status=reinterpret_cast<Query>(symbol)(argv[2],&identity);}
 else {
  const char name1[]="kad14_component_identity_v1";
  status=kad14_install_symbol_v1(handle,{sizeof(Kad14InstallBytesV1),1,reinterpret_cast<const uint8_t*>(name1),sizeof(name1)-1},&symbol);
  if(status){kad14_install_release_v1(handle);return 3;}
  identity_status=reinterpret_cast<Kad14ComponentIdentityFnV1>(symbol)(&identity);
 }
 if(identity_status||identity.size!=sizeof identity||identity.abi_version!=1||std::strcmp(identity.tcid,argv[2])||std::strcmp(identity.component_version,info.component_version)||std::strcmp(identity.combination,info.combination)){kad14_install_release_v1(handle);return 4;}
 std::cout<<"version="<<info.component_version<<" combination="<<info.combination<<" core="<<info.core_path<<" lease="<<info.inherited_lease_fd<<" device="<<info.lease_device<<" inode="<<info.lease_inode<<'\n';
 kad14_install_release_v1(handle);return 0;
 }catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 5;}}
