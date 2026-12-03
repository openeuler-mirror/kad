/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "sha256.h"
#include <openssl/evp.h>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
namespace {
struct File {
  int fd;
  explicit File(const char *path):fd(open(path,O_RDONLY|O_CLOEXEC)){}
  ~File(){if(fd>=0)close(fd);}
};
struct Digest {
  EVP_MD_CTX *context=EVP_MD_CTX_new();
  ~Digest(){EVP_MD_CTX_free(context);}
};
bool unchanged(const struct stat &a,const struct stat &b) {
  return a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_size==b.st_size &&
    a.st_mtim.tv_sec==b.st_mtim.tv_sec && a.st_mtim.tv_nsec==b.st_mtim.tv_nsec &&
    a.st_ctim.tv_sec==b.st_ctim.tv_sec && a.st_ctim.tv_nsec==b.st_ctim.tv_nsec;
}
}
std::string kad_reference_sha256_file(const char *path) {
  if(!path||!*path)return {};
  // /proc/self/exe and declared compiler input symlinks are legitimate here.
  // Hash a single held regular-file FD; reject mutation of its bytes or size.
  File file(path);struct stat before{},after{};
  if(file.fd<0||fstat(file.fd,&before)||!S_ISREG(before.st_mode)||before.st_size<0||
     uint64_t(before.st_size)>UINT64_C(1073741824))return {};
  Digest digest;
  if(!digest.context||EVP_DigestInit_ex(digest.context,EVP_sha256(),nullptr)!=1)return {};
  unsigned char buffer[65536];off_t offset=0;
  while(offset<before.st_size){
    auto n=pread(file.fd,buffer,sizeof buffer,offset);
    if(n<0&&errno==EINTR)continue;
    if(n<=0||n>before.st_size-offset||EVP_DigestUpdate(digest.context,buffer,size_t(n))!=1)return {};
    offset+=n;
  }
  if(fstat(file.fd,&after)||!unchanged(before,after))return {};
  unsigned char bytes[32];unsigned length=0;
  if(EVP_DigestFinal_ex(digest.context,bytes,&length)!=1||length!=32)return {};
  static const char alphabet[]="0123456789abcdef";std::string result;result.reserve(64);
  for(auto byte:bytes){result+=alphabet[byte>>4];result+=alphabet[byte&15];}
  return result;
}
