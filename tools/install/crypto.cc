/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "install.h"
#include <openssl/evp.h>
#include <stdexcept>
#include <memory>
#include <cctype>
#include <sstream>
#include <iomanip>
namespace kad::install {
static std::string digest(const std::string &s,const EVP_MD *md) {
  unsigned char out[EVP_MAX_MD_SIZE]; unsigned n=0;
  if(EVP_Digest(s.data(),s.size(),out,&n,md,nullptr)!=1)
    throw std::runtime_error("E-CRYPTO: digest failure");
  std::ostringstream h;
  for(unsigned i=0;i<n;++i)h<<std::hex<<std::setfill('0')<<std::setw(2)<<unsigned(out[i]);
  return h.str();
}
std::string sha256(const std::string &s){return digest(s,EVP_sha256());}
std::vector<std::string> split_lines(const std::string &s) {
  std::vector<std::string> v; std::istringstream in(s);std::string l;
  while(std::getline(in,l)){if(!l.empty()&&l.back()=='\r')l.pop_back(); if(!l.empty())v.push_back(l);}
  return v;
}
/* Key SHA is checked before parsing. This v4 parser extracts the primary key's
 * full RFC4880 fingerprint, rather than trusting the short RPM signature ID. */
std::string openpgp_primary_fingerprint(const std::string &armor) {
  bool start=false,end=false;std::string b64;
  for(const auto &l:split_lines(armor)) {
    if(l=="-----BEGIN PGP PUBLIC KEY BLOCK-----"){if(start)throw std::runtime_error("E-KEY: duplicate armor");start=true;continue;}
    if(l=="-----END PGP PUBLIC KEY BLOCK-----"){end=true;break;}
    if(!start||l.find(':')!=std::string::npos||l[0]=='=')continue;
    for(char c:l)if(!std::isalnum(static_cast<unsigned char>(c))&&c!='+'&&c!='/'&&c!='=')
      throw std::runtime_error("E-KEY: malformed armor");
    b64+=l;
  }
  if(!start||!end||b64.empty()||b64.size()>131072||b64.size()%4)
    throw std::runtime_error("E-KEY: unsupported armor");
  std::string bytes(b64.size()/4*3,'\0');
  int n=EVP_DecodeBlock(reinterpret_cast<unsigned char*>(bytes.data()),
    reinterpret_cast<const unsigned char*>(b64.data()),static_cast<int>(b64.size()));
  if(n<0)throw std::runtime_error("E-KEY: base64");
  if(b64.back()=='=')--n;
  if(b64.size()>1&&b64[b64.size()-2]=='=')--n;
  bytes.resize(static_cast<size_t>(n)); size_t p=0;unsigned keys=0;std::string fpr;
  auto take=[&](){if(p>=bytes.size())throw std::runtime_error("E-KEY: truncated packet");return static_cast<unsigned char>(bytes[p++]);};
  while(p<bytes.size()) {
    unsigned h=take(),tag=0;size_t len=0;
    if(!(h&128))throw std::runtime_error("E-KEY: bad packet");
    if(h&64){tag=h&63;unsigned z=take();
      if(z<192)len=z;else if(z<224)len=(z-192)*256+take()+192;
      else if(z==255){for(unsigned j=0;j<4;++j)len=(len<<8)|take();}
      else throw std::runtime_error("E-KEY: partial packet unsupported");
    }else{tag=(h>>2)&15;unsigned z=h&3;if(z==3)throw std::runtime_error("E-KEY: indefinite packet");
      for(unsigned j=0;j<(1u<<z);++j)len=(len<<8)|take();}
    if(len>bytes.size()-p)throw std::runtime_error("E-KEY: truncated payload");
    if(tag==6) {
      if(++keys!=1||len<6||len>65535||static_cast<unsigned char>(bytes[p])!=4)
        throw std::runtime_error("E-KEY: only one v4 primary key supported");
      std::string prefix;prefix.push_back(static_cast<char>(0x99));
      prefix.push_back(static_cast<char>(len>>8));prefix.push_back(static_cast<char>(len));
      fpr=digest(prefix+bytes.substr(p,len),EVP_sha1());
    }
    p+=len;
  }
  if(keys!=1)throw std::runtime_error("E-KEY: no primary key");
  return fpr;
}
}
