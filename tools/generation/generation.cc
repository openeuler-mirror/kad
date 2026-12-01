/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "generation.h"
#include "bounded-lock.h"
#include "../../core/snapshot/native14-private.h"
#include "verify_namespace.h"
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <limits>
#include <mutex>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <set>
#include <sstream>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

extern "C" KadStatus
kad_management_verify_locked_v1(const KadCandidateVerifyArgsV1 *,
                                KadSnapshotV1 **);

namespace kad::generation {
namespace {
using Json = nlohmann::json;
struct Failure {
  KadStatus status;
};
[[noreturn]] void fail(KadStatus s) { throw Failure{s}; }
template <class F> KadStatus boundary(F &&f) noexcept {
  try {
    return f();
  } catch (const Failure &e) {
    return e.status;
  } catch (const std::bad_alloc &) {
    return KAD_E_RESOURCE;
  } catch (...) {
    return KAD_E_INTEGRITY;
  }
}
struct Fd {
  int n = -1;
  explicit Fd(int x = -1) : n(x) {}
  ~Fd() {
    if (n >= 0)
      close(n);
  }
  Fd(const Fd &) = delete;
  Fd &operator=(const Fd &) = delete;
  Fd(Fd &&o) noexcept : n(o.n) { o.n = -1; }
  Fd &operator=(Fd &&o) noexcept {
    if (this != &o) {
      if (n >= 0)
        close(n);
      n = o.n;
      o.n = -1;
    }
    return *this;
  }
};
bool hex(const std::string &s, size_t length = 64) {
  return s.size() == length &&
         s.find_first_not_of("0123456789abcdef") == std::string::npos;
}
bool nonzero(const Digest &d) {
  return std::any_of(d.begin(), d.end(), [](uint8_t b) { return b != 0; });
}
std::string hash(const std::string &b) {
  Digest out{};
  unsigned n = 0;
  if (EVP_Digest(b.data(), b.size(), out.data(), &n, EVP_sha256(), nullptr) !=
          1 ||
      n != 32)
    fail(KAD_E_RESOURCE);
  return format_digest(out);
}
std::string nonce() {
  uint8_t bytes[16];
  if (RAND_bytes(bytes, sizeof bytes) != 1)
    fail(KAD_E_RESOURCE);
  static constexpr char chars[] = "0123456789abcdef";
  std::string out;
  for (uint8_t b : bytes) {
    out += chars[b >> 4];
    out += chars[b & 15];
  }
  return out;
}
void owner(int fd, bool directory) {
  struct stat st {};
  if (fstat(fd, &st) || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) ||
      (directory ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)))
    fail(KAD_E_PERMISSION);
}
std::vector<std::string> parts(const std::string &p, bool absolute) {
  if (p.empty() || p.size() > 4096 || p.find('\0') != std::string::npos ||
      (absolute ? (p.front() != '/') : (p.front() == '/')) || p.back() == '/')
    fail(KAD_E_ARGUMENT);
  std::vector<std::string> out;
  size_t at = absolute ? 1 : 0;
  while (at < p.size()) {
    auto end = p.find('/', at);
    if (end == std::string::npos)
      end = p.size();
    auto item = p.substr(at, end - at);
    if (item.empty() || item == "." || item == "..")
      fail(KAD_E_INTEGRITY);
    out.push_back(item);
    at = end + 1;
  }
  if (out.empty())
    fail(KAD_E_ARGUMENT);
  return out;
}
Fd directory_at(int parent, const std::string &name, bool create = false) {
  bool created = false;
  if (create) {
    if (mkdirat(parent, name.c_str(), 0755)) {
      if (errno != EEXIST)
        fail(KAD_E_RESOURCE);
    } else
      created = true;
  }
  Fd fd(openat(parent, name.c_str(),
               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (fd.n < 0)
    fail(KAD_E_COMPONENT);
  owner(fd.n, true);
  if (created && (fchmod(fd.n, 0755) || fsync(fd.n) || fsync(parent)))
    fail(KAD_E_RESOURCE);
  return fd;
}
Fd root_at(const std::string &path, bool create = false) {
  auto p = parts(path, true);
  Fd fd(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (fd.n < 0)
    fail(KAD_E_RESOURCE);
  owner(fd.n, true);
  for (size_t i = 0; i < p.size(); ++i)
    fd = directory_at(fd.n, p[i], create && i + 1 == p.size());
  return fd;
}
void durable(int fd) {
  if (fsync(fd))
    fail(KAD_E_RESOURCE);
}
Fd file_at(int root, const std::string &path, size_t bound) {
  auto p = parts(path, false);
  Fd dir(dup(root));
  if (dir.n < 0)
    fail(KAD_E_RESOURCE);
  for (size_t i = 0; i + 1 < p.size(); ++i)
    dir = directory_at(dir.n, p[i]);
  Fd fd(openat(dir.n, p.back().c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
  if (fd.n < 0)
    fail(errno == ENOENT ? KAD_E_COMPONENT : KAD_E_PERMISSION);
  owner(fd.n, false);
  struct stat st {};
  if (fstat(fd.n, &st) || st.st_size < 0 || uint64_t(st.st_size) > bound)
    fail(KAD_E_INTEGRITY);
  return fd;
}
std::string read_fd(int fd, size_t bound) {
  struct stat before {
  }, after{};
  if (fstat(fd, &before) || before.st_size < 0 ||
      uint64_t(before.st_size) > bound)
    fail(KAD_E_INTEGRITY);
  std::string out(static_cast<size_t>(before.st_size), '\0');
  size_t at = 0;
  while (at < out.size()) {
    auto n =
        pread(fd, out.data() + at, out.size() - at, static_cast<off_t>(at));
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      fail(KAD_E_INTEGRITY);
    at += static_cast<size_t>(n);
  }
  if (fstat(fd, &after) || before.st_ino != after.st_ino ||
      before.st_size != after.st_size ||
      before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
      before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
      before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
      before.st_ctim.tv_nsec != after.st_ctim.tv_nsec)
    fail(KAD_E_INTEGRITY);
  return out;
}
std::string read_at(int root, const std::string &path, size_t bound) {
  auto fd = file_at(root, path, bound);
  return read_fd(fd.n, bound);
}
bool exists(int dir, const std::string &name) {
  struct stat st {};
  if (fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0)
    return true;
  if (errno != ENOENT)
    fail(KAD_E_RESOURCE);
  return false;
}
Json json(const std::string &bytes) {
  bool duplicate = false;
  std::vector<std::set<std::string>> keys;
  auto cb = [&](int depth, Json::parse_event_t event, Json &value) {
    if (depth > 32)
      fail(KAD_E_INTEGRITY);
    if (event == Json::parse_event_t::object_start)
      keys.emplace_back();
    if (event == Json::parse_event_t::key &&
        (keys.empty() || !keys.back().insert(value.get<std::string>()).second))
      duplicate = true;
    if (event == Json::parse_event_t::object_end)
      keys.pop_back();
    return true;
  };
  auto out = Json::parse(bytes, cb);
  if (duplicate || !out.is_object())
    fail(KAD_E_INTEGRITY);
  return out;
}
std::string string(const Json &j, const char *key) {
  if (!j.contains(key) || !j.at(key).is_string())
    fail(KAD_E_INTEGRITY);
  return j.at(key).get<std::string>();
}
std::string encode(const Json &j) { return j.dump() + "\n"; }
void write_all(int fd, const std::string &bytes) {
  size_t at = 0;
  while (at < bytes.size()) {
    auto n = write(fd, bytes.data() + at, bytes.size() - at);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      fail(KAD_E_RESOURCE);
    at += static_cast<size_t>(n);
  }
  durable(fd);
}
void write_new(int dir, const std::string &name, const std::string &bytes,
               mode_t mode = 0644) {
  Fd fd(openat(dir, name.c_str(),
               O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode));
  if (fd.n < 0)
    fail(KAD_E_RESOURCE);
  owner(fd.n, false);
  if (fchmod(fd.n, mode))
    fail(KAD_E_RESOURCE);
  write_all(fd.n, bytes);
}
void atomic_write(int dir, const std::string &name, const std::string &bytes) {
  if (exists(dir, name)) {
    auto old = file_at(dir, name, 4 * 1024 * 1024);
    (void)old;
  }
  const auto temporary = name + ".tmp." + nonce();
  write_new(dir, temporary, bytes);
  if (renameat(dir, temporary.c_str(), dir, name.c_str()))
    fail(KAD_E_RESOURCE);
  durable(dir);
}
struct Lock {
  Fd fd;
  Lock(int root, int kind) : fd(file_at(root, "activation.lock", 0)) {
    const int error=bounded_flock(fd.n,kind);
    if(error)fail(error==EBUSY?KAD_E_CONFLICT:KAD_E_RESOURCE);
  }
};
std::vector<std::string> list(int dir) {
  // A fresh open-file description avoids sharing and exhausting dir's offset.
  Fd copy(openat(dir, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (copy.n < 0)
    fail(KAD_E_RESOURCE);
  DIR *stream = fdopendir(copy.n);
  if (!stream)
    fail(KAD_E_RESOURCE);
  copy.n = -1;
  struct DirCloser {
    void operator()(DIR *p) const { closedir(p); }
  };
  std::unique_ptr<DIR, DirCloser> guard(stream);
  std::vector<std::string> out;
  errno = 0;
  while (auto item = readdir(stream)) {
    std::string name = item->d_name;
    if (name == "." || name == "..")
      continue;
    if (out.size() >= 16384)
      fail(KAD_E_RESOURCE);
    out.push_back(name);
    errno = 0;
  }
  if (errno)
    fail(KAD_E_RESOURCE);
  std::sort(out.begin(), out.end());
  return out;
}
void remove_tree(int dir, const std::string &name, unsigned depth = 0) {
  if (depth > 32)
    fail(KAD_E_RESOURCE);
  auto child = directory_at(dir, name);
  for (const auto &item : list(child.n)) {
    struct stat st {};
    if (fstatat(child.n, item.c_str(), &st, AT_SYMLINK_NOFOLLOW) ||
        st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
      fail(KAD_E_PERMISSION);
    if (S_ISDIR(st.st_mode))
      remove_tree(child.n, item, depth + 1);
    else if (S_ISREG(st.st_mode)) {
      if (unlinkat(child.n, item.c_str(), 0))
        fail(KAD_E_RESOURCE);
    } else
      fail(KAD_E_PERMISSION);
  }
  if (unlinkat(dir, name.c_str(), AT_REMOVEDIR))
    fail(KAD_E_RESOURCE);
}
// Called only after the original GC has moved this exact generation into
// trash, under activation.lock and its exclusive lease. The trash entry keeps
// recovery retryable until both the owner and generation have been removed.
// No executable, metadata field or Core symlink is followed for permission.
[[maybe_unused]] void reclaim_management_owner(int root, int generations, const std::string &gid) {
  if (!hex(gid))
    fail(KAD_E_RECOVERY);
  // A legitimate prepare can reimport the same GID after TrashRenamed. The
  // old trash is still reclaimable, but never select the current owner's
  // pathname merely because that older object had the same content digest.
  if (exists(generations, gid))
    return;
  if (!exists(root, "management-owners"))
    return;
  auto owners = directory_at(root, "management-owners");
  if (!exists(owners.n, gid))
    return;
  auto directory = directory_at(owners.n, gid);
  auto layout = [](int fd, const std::set<std::string> &allowed) {
    for (const auto &name : list(fd))
      if (!allowed.count(name))
        fail(KAD_E_PERMISSION);
  };
  layout(directory.n, {"owner.json", "bin", "lib"});
  const bool metadata = exists(directory.n, "owner.json");
  if (!metadata && !list(directory.n).empty())
    fail(KAD_E_RECOVERY);
  std::string core_link;
  if (metadata) {
    const auto record = json(read_at(directory.n, "owner.json", 65536));
    if (string(record, "schema") != "kad.management-owner/1" ||
        string(record, "generation") != gid ||
        !record.at("product_authorized").is_boolean() ||
        record.at("product_authorized").get<bool>())
      fail(KAD_E_PERMISSION);
    core_link = string(record, "core_link");
    const auto prefix = "../../../generations/" + gid + "/";
    if (core_link.rfind(prefix, 0) != 0)
      fail(KAD_E_PERMISSION);
    (void)parts(core_link.substr(prefix.size()), false);
  }
  Fd bin, lib;
  if (exists(directory.n, "bin")) {
    bin = directory_at(directory.n, "bin");
    layout(bin.n, {"kadctl", "kad-install"});
    for (const auto &name : list(bin.n))
      (void)file_at(bin.n, name, 256 * 1024 * 1024);
  }
  if (exists(directory.n, "lib")) {
    lib = directory_at(directory.n, "lib");
    layout(lib.n, {"libkad_core.so.1"});
    if (exists(lib.n, "libkad_core.so.1")) {
      struct stat st {};
      std::array<char, 4097> target{};
      const auto count = readlinkat(lib.n, "libkad_core.so.1", target.data(), target.size());
      if (!metadata || fstatat(lib.n, "libkad_core.so.1", &st, AT_SYMLINK_NOFOLLOW) ||
          !S_ISLNK(st.st_mode) || st.st_uid != 0 || st.st_gid != 0 || count <= 0 ||
          size_t(count) >= target.size() || std::string(target.data(), size_t(count)) != core_link)
        fail(KAD_E_PERMISSION);
    }
  }
  if (lib.n >= 0) {
    if (exists(lib.n, "libkad_core.so.1") && unlinkat(lib.n, "libkad_core.so.1", 0))
      fail(KAD_E_RESOURCE);
    durable(lib.n);
    if (unlinkat(directory.n, "lib", AT_REMOVEDIR)) fail(KAD_E_RESOURCE);
  }
  if (bin.n >= 0) {
    for (const auto &name : list(bin.n))
      if (unlinkat(bin.n, name.c_str(), 0)) fail(KAD_E_RESOURCE);
    durable(bin.n);
    if (unlinkat(directory.n, "bin", AT_REMOVEDIR)) fail(KAD_E_RESOURCE);
  }
  durable(directory.n);
  if (metadata && unlinkat(directory.n, "owner.json", 0)) fail(KAD_E_RESOURCE);
  durable(directory.n);
  if (unlinkat(owners.n, gid.c_str(), AT_REMOVEDIR)) fail(KAD_E_RESOURCE);
  durable(owners.n);
}
std::string optional_active(int root) {
  if (!exists(root, "active.json"))
    return {};
  return read_at(root, "active.json", 65536);
}
Active decode_active(const std::string &bytes) {
  auto j = json(bytes);
  if (j.size() != 5 || string(j, "schema") != "kad.active/1" ||
      !j.at("epoch").is_number_unsigned() || !j.contains("previous"))
    fail(KAD_E_INTEGRITY);
  Active a;
  a.epoch = j.at("epoch").get<uint64_t>();
  if (!a.epoch)
    fail(KAD_E_INTEGRITY);
  a.generation = parse_digest(string(j, "generation"));
  a.activation_id = string(j, "activation_id");
  if (a.activation_id.empty() || a.activation_id.size() > 128 ||
      a.activation_id.find_first_not_of(
          "0123456789abcdefghijklmnopqrstuvwxyz-_") != std::string::npos)
    fail(KAD_E_INTEGRITY);
  if (!j.at("previous").is_null()) {
    if (!j.at("previous").is_string())
      fail(KAD_E_INTEGRITY);
    a.previous = parse_digest(j.at("previous").get<std::string>());
    a.has_previous = true;
  }
  return a;
}
KadStatus active_at(int root, Active &out) {
  Lock lock(root, LOCK_SH);
  if (exists(root, "transaction.json"))
    return KAD_E_RECOVERY;
  const auto data = optional_active(root);
  if (data.empty())
    return KAD_E_STATE;
  out = decode_active(data);
  return KAD_OK;
}
constexpr auto native_state_marker = "{\"schema\":\"kad14.manager/1\"}\n";
uint64_t disabled_epoch(int root) {
  if (!exists(root, "disabled.json")) return 0;
  const auto j=json(read_at(root,"disabled.json",65536));
  if(j.size()!=4||string(j,"schema")!="kad.disabled/1"||
     !j.at("epoch").is_number_unsigned()||!j.at("epoch").get<uint64_t>()||
     !hex(string(j,"generation"))||!hex(string(j,"transaction_id"),32))
    fail(KAD_E_INTEGRITY);
  return j.at("epoch").get<uint64_t>();
}
[[maybe_unused]] bool fixture_root(const std::string &p) {
  const std::string prefix = "/run/kad-generation-test-";
  return p.compare(0, prefix.size(), prefix) == 0 && p.size() > prefix.size() &&
         p.find('/', prefix.size()) == std::string::npos;
}
bool project_name(const std::string &name) {
  return !name.empty() && name.size()<=128 && name!="." && name!=".." &&
    name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")==std::string::npos;
}
Json projects(int root) {
  if(!exists(root,"projects.json"))return Json::object();
  const auto doc=json(read_at(root,"projects.json",4*1024*1024));
  if(doc.size()!=2 || string(doc,"schema")!="kad14.projects/1" || !doc.at("projects").is_object())fail(KAD_E_INTEGRITY);
  const auto &entries=doc.at("projects");
  if(entries.size()>4096)fail(KAD_E_RESOURCE);
  for(auto i=entries.begin();i!=entries.end();++i) {
    const auto &v=i.value();
    if(!project_name(i.key()) || v.size()!=5 || !v.at("owner").is_number_unsigned() ||
       v.at("owner").get<uint64_t>()>UINT32_MAX || !hex(string(v,"generation")) || !hex(string(v,"tcid")) ||
       string(v,"project")!=i.key())fail(KAD_E_INTEGRITY);
    (void)parts(string(v,"configuration"),true);
  }
  return entries;
}
void save_projects(int root,const Json &entries) {
  atomic_write(root,"projects.json",encode(Json{{"schema","kad14.projects/1"},{"projects",entries}}));
}
Json gnu_retention(int root) {
  if(!exists(root,"gnu-retention.json"))return Json::object();
  const auto doc=json(read_at(root,"gnu-retention.json",4*1024*1024));
  if(doc.size()!=2 || string(doc,"schema")!="kad14.gnu-retention/1" ||
     !doc.at("generations").is_object())fail(KAD_E_INTEGRITY);
  const auto &entries=doc.at("generations");
  if(entries.size()>4096)fail(KAD_E_RESOURCE);
  for(auto i=entries.begin();i!=entries.end();++i)
    if(!hex(i.key()) || !i.value().is_string() || !hex(i.value().get<std::string>()))fail(KAD_E_INTEGRITY);
  return entries;
}
void save_gnu_retention(int root,const Json &entries) {
  atomic_write(root,"gnu-retention.json",encode(Json{{"schema","kad14.gnu-retention/1"},{"generations",entries}}));
}
void retain_gnu(int root,const std::string &gid,const std::string &tcid,
                const KadNative14ProjectPaths &paths) {
  // Retain the whole immutable generation, including a mixed OE/GNU registry
  // which was installed through its OE entry. A later fixed GNU path must not
  // become collectible merely because the selected installation TCID was OE.
  if(!paths.contains_gnu)return;
  auto entries=gnu_retention(root);
  if(entries.contains(gid))return;
  entries[gid]=tcid;save_gnu_retention(root,entries);
}
std::string project_shell(const ProjectPin &pin,
                          const KadNative14ProjectPaths &paths) {
  // A customer generation does not own or select the customer's compiler.
  // Its optional reference may be retained as metadata; never fabricate an
  // empty or factory-bound CC/CXX shell configuration for that mode.
  if(paths.cc.empty() || paths.cxx.empty())fail(KAD_NOT_IMPLEMENTED);
  // Compiler/flag words also have to work with ordinary Make/configure. Refuse
  // shell metacharacters and whitespace instead of generating ambiguous words.
  auto word=[](const std::string &s) {
    if(s.empty() || s.front()!='/' ||
       s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:+-")!=std::string::npos)
      fail(KAD_E_CONFIG);
    return s;
  };
  const auto cc=word(paths.cc),cxx=word(paths.cxx);
  std::string flag;
  if(paths.family=="OE")flag="-fkad-generation="+format_digest(pin.generation);
  else if(paths.family=="GNU") {
    if(!paths.signed_self_layout)fail(KAD_NOT_IMPLEMENTED);
    flag="-fplugin="+word(paths.plugin);
  }
  else fail(KAD_E_TCID);
  std::string result="# KAD14 project "+pin.project+"; source this file in a POSIX shell.\n"
    "# Rebuild affected objects and profiles when changing the fixed combination.\n"
    "export CC='"+cc+"'\nexport CXX='"+cxx+"'\n";
  for(const char *name:{"CFLAGS","CXXFLAGS","LDFLAGS"}) {
    const auto existing="${"+std::string(name)+"-}";
    // GCC requires -fplugin before that plugin's -fplugin-arg options.
    // Keep existing GNU flags in order, including explicit mode/on/off.
    const auto flags=paths.family=="GNU" ? flag+" "+existing
                                       : existing+" "+flag;
    result+="export "+std::string(name)+"=\""+flags+"\"\n";
  }
  return result;
}
struct ProjectOutput {
  Fd directory,temporary;
  std::string name;
  bool existing=false;
};
ProjectOutput prepare_project_output(const ProjectPin &pin,const std::string &content) {
  const auto path=parts(pin.configuration,true);
  ProjectOutput out;out.directory=Fd(open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC));
  if(out.directory.n<0)fail(KAD_E_RESOURCE);
  auto check=[&](int fd,bool directory) {
    struct stat st{};
    if(fstat(fd,&st) || (st.st_uid!=0 && st.st_uid!=pin.owner) || (st.st_mode&0022) ||
       (directory?!S_ISDIR(st.st_mode):(!S_ISREG(st.st_mode)||st.st_nlink!=1)))
      fail(KAD_E_PERMISSION);
  };
  check(out.directory.n,true);
  for(size_t i=0;i+1<path.size();++i) {
    Fd next(openat(out.directory.n,path[i].c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
    if(next.n<0)fail(KAD_E_PERMISSION);
    check(next.n,true);out.directory=std::move(next);
  }
  out.name=path.back();
  Fd existing(openat(out.directory.n,out.name.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
  if(existing.n>=0) {
    check(existing.n,false);
    if(read_fd(existing.n,65536)!=content)fail(KAD_E_STATE);
    out.existing=true;return out;
  }
  if(errno!=ENOENT)fail(KAD_E_PERMISSION);
  // An unnamed inode cannot be replaced through a user-writable parent while
  // root writes it. linkat publishes without overwriting any customer file.
  out.temporary=Fd(openat(out.directory.n,".",O_TMPFILE|O_WRONLY|O_CLOEXEC,0600));
  if(out.temporary.n<0)fail(KAD_E_RESOURCE);
  write_all(out.temporary.n,content);
  if(fchown(out.temporary.n,pin.owner,static_cast<gid_t>(-1)) ||
     fchmod(out.temporary.n,0644))fail(KAD_E_RESOURCE);
  durable(out.temporary.n);return out;
}
void publish_project_output(ProjectOutput &out) {
  if(out.existing)return;
  if(linkat(out.temporary.n,"",out.directory.n,out.name.c_str(),AT_EMPTY_PATH))
    fail(errno==EEXIST?KAD_E_STATE:KAD_E_RESOURCE);
  durable(out.directory.n);
}
void observe(const Observer &o, Point p) {
  if (o)
    o(p);
}
KadBytesV1 bytes(const std::string &s) {
  return {sizeof(KadBytesV1), 1, reinterpret_cast<const uint8_t *>(s.data()),
          s.size()};
}
void verify_tree_locked(const std::string &root_path, int root,
                        const std::string &selected) {
  auto gens = directory_at(root, "generations");
  auto gen = directory_at(gens.n, selected);
  const auto manifest =
      json(read_at(gen.n, "generation.json", 4 * 1024 * 1024));
  KadCandidateVerifyArgsV1 args{};
  args.size = sizeof args;
  args.abi_version = 1;
  const auto role = string(manifest, "role");
  if (role != "native" && role != "cross-aarch64")
    fail(KAD_E_PLATFORM);
  args.role = role == "native" ? KAD_ROLE_NATIVE : KAD_ROLE_CROSS_AARCH64;
  args.root_path = bytes(root_path);
  const auto generation = parse_digest(selected);
  if (!manifest.at("toolchains").is_array() ||
      manifest.at("toolchains").empty() ||
      !manifest.at("toolchains").front().is_string())
    fail(KAD_E_TCID);
  const auto tcid =
      parse_digest(manifest.at("toolchains").front().get<std::string>());
  std::copy(generation.begin(), generation.end(), args.generation);
  std::copy(tcid.begin(), tcid.end(), args.tcid);
  KadSnapshotV1 *checked = nullptr;
  const auto status = kad_management_verify_locked_v1(&args, &checked);
  std::unique_ptr<KadSnapshotV1, decltype(&kad_snapshot_release_v1)> pin(
      checked, kad_snapshot_release_v1);
  if (status != KAD_OK)
    fail(status);
}
} // namespace
Digest parse_digest(const std::string &s) {
  if (!hex(s))
    throw std::invalid_argument("digest must contain 64 lowercase hex digits");
  Digest d{};
  auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  for (size_t i = 0; i < 32; ++i)
    d[i] = uint8_t((digit(s[2 * i]) << 4) | digit(s[2 * i + 1]));
  return d;
}
std::string format_digest(const Digest &d) {
  static constexpr char h[] = "0123456789abcdef";
  std::string s;
  for (auto b : d) {
    s += h[b >> 4];
    s += h[b & 15];
  }
  return s;
}
struct Candidate::Impl {
  std::string root, tx;
  Digest generation{}, tcid{};
  uint32_t role = 0;
  std::atomic<Level> level{Level::IntegrityVerified};
  KadSnapshotV1 *snapshot = nullptr;
  int lease = -1;
  std::mutex mutex;
  std::shared_ptr<ProductProof> proof;
  std::string expected_active_sha256;
  std::string installation_intent_sha256;
  ~Impl() { kad_snapshot_release_v1(snapshot); }
};
Candidate::Candidate() = default;
Candidate::Candidate(std::shared_ptr<Impl> p) : p_(std::move(p)) {}
Candidate::~Candidate() = default;
Candidate::Candidate(const Candidate &) = default;
Candidate &Candidate::operator=(const Candidate &) = default;
Candidate::operator bool() const noexcept { return bool(p_); }
const Digest &Candidate::generation() const {
  if (!p_)
    throw std::logic_error("empty candidate");
  return p_->generation;
}
const Digest &Candidate::tcid() const {
  if (!p_)
    throw std::logic_error("empty candidate");
  return p_->tcid;
}
const std::string &Candidate::root() const {
  if (!p_)
    throw std::logic_error("empty candidate");
  return p_->root;
}
const std::string &Candidate::transaction() const {
  if (!p_)
    throw std::logic_error("empty candidate");
  return p_->tx;
}
uint32_t Candidate::role() const {
  if (!p_)
    throw std::logic_error("empty candidate");
  return p_->role;
}
Level Candidate::level() const {
  if (!p_)
    throw std::logic_error("empty candidate");
  return p_->level.load();
}
int Candidate::lease_fd() const {
  if (!p_)
    throw std::logic_error("empty candidate");
  return p_->lease;
}
ProductProof::ProductProof(const Candidate &c, bool fixture)
    : generation_(c.generation()), tcid_(c.tcid()), root_(c.root()),
      fixture_(fixture) {}
ProductProof::~ProductProof() = default;
KadStatus
LiveProductValidator::verify(const Candidate &candidate,
                             std::unique_ptr<ProductProof> &out) const {
  out.reset();
  if(geteuid()!=0)return KAD_E_PERMISSION;
  if(!candidate)return KAD_E_ARGUMENT;
  return KAD_NOT_IMPLEMENTED;
}
struct Manager::Impl {
  std::string path;
  Fd root;
  Impl(std::string p, Fd f) : path(std::move(p)), root(std::move(f)) {}
  Json journal(const std::string &tx) {
    auto dir = directory_at(root.n, "journal");
    return json(read_at(dir.n, tx + ".json", 65536));
  }
  void journal(const std::string &tx, const Json &j) {
    auto dir = directory_at(root.n, "journal");
    atomic_write(dir.n, tx + ".json", encode(j));
  }
  KadStatus gc_locked(GcResult &out,const Observer &observer) {
    recovered(observer);
    std::set<std::string> retained;
    for(const auto &pin:projects(root.n))retained.insert(string(pin,"generation"));
    const auto persistent=gnu_retention(root.n);
    for(auto i=persistent.begin();i!=persistent.end();++i)retained.insert(i.key());
    const auto active_data = optional_active(root.n);
    if (!active_data.empty()) {
      const auto a = decode_active(active_data);
      retained.insert(format_digest(a.generation));
      if (a.has_previous)
        retained.insert(format_digest(a.previous));
    }
    auto journals = directory_at(root.n, "journal");
    for (const auto &name : list(journals.n)) {
      if (name.size() != 37 || name.substr(32) != ".json" ||
          !hex(name.substr(0, 32), 32))
        fail(KAD_E_RECOVERY);
      const auto j = json(read_at(journals.n, name, 65536));
      if (string(j, "schema") != "kad.manager-journal/1" ||
          string(j, "transaction_id") != name.substr(0, 32) ||
          !hex(string(j, "generation")) || !hex(string(j, "tcid")) ||
          !j.at("retained").is_boolean() ||
          !j.at("product_authorized").is_boolean() ||
          (j.at("role") != KAD_ROLE_NATIVE &&
           j.at("role") != KAD_ROLE_CROSS_AARCH64))
        fail(KAD_E_RECOVERY);
      if (j.at("retained").get<bool>()) {
        const auto generation = string(j, "generation");
        if (!hex(generation))
          fail(KAD_E_RECOVERY);
        retained.insert(generation);
      }
    }
    auto gens = directory_at(root.n, "generations");
    auto trash = directory_at(root.n, "trash");
    for (const auto &name : list(trash.n)) {
      if (name.size() != 97 || name[64] != '.' || !hex(name.substr(0, 64)) ||
          !hex(name.substr(65), 32))
        fail(KAD_E_RECOVERY);
      remove_tree(trash.n, name);
      durable(trash.n);
    }
    auto staging = directory_at(root.n, "staging");
    for (const auto &name : list(staging.n)) {
      if (!hex(name, 32))
        fail(KAD_E_RECOVERY);
      remove_tree(staging.n, name);
      durable(staging.n);
    }
    for (const auto &name : list(gens.n)) {
      if (!hex(name))
        fail(KAD_E_RECOVERY);
      if (retained.count(name)) {
        out.retained.push_back(name);
        continue;
      }
      auto gen = directory_at(gens.n, name);
      auto lease = file_at(gen.n, ".lease", 0);
      if (flock(lease.n, LOCK_EX | LOCK_NB)) {
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
          out.busy.push_back(name);
          continue;
        }
        fail(KAD_E_RESOURCE);
      }
      const auto discarded = name + "." + nonce();
      if (renameat(gens.n, name.c_str(), trash.n, discarded.c_str()))
        fail(KAD_E_RESOURCE);
      observe(observer, Point::TrashRenamed);
      durable(gens.n);
      durable(trash.n);
      remove_tree(trash.n, discarded);
      durable(trash.n);
      out.removed.push_back(name);
    }
    return KAD_OK;
  }
  KadStatus disable_locked(const Observer &observer) {
    const auto old=optional_active(root.n);
    if(old.empty()){(void)disabled_epoch(root.n);return KAD_OK;}
    const auto active=decode_active(old);
    if(active.epoch==std::numeric_limits<uint64_t>::max())return KAD_E_RESOURCE;
    const auto original=journal(active.activation_id);
    if(string(original,"schema")!="kad.manager-journal/1"||
       string(original,"transaction_id")!=active.activation_id||
       string(original,"generation")!=format_digest(active.generation)||
       !hex(string(original,"tcid"))||
       (original.at("role")!=KAD_ROLE_NATIVE&&original.at("role")!=KAD_ROLE_CROSS_AARCH64))return KAD_E_RECOVERY;
    const auto tx=nonce();
    Json record={{"schema","kad.manager-journal/1"},{"transaction_id",tx},
      {"generation",format_digest(active.generation)},{"tcid",string(original,"tcid")},
      {"role",original.at("role")},{"state","DISABLE_INTENT"},{"retained",false},
      {"product_authorized",false}};
    journal(tx,record);
    const Json intent={{"schema","kad.transaction/1"},{"operation","DISABLE"},
      {"state","COMMIT_INTENT"},{"transaction_id",tx},{"generation",format_digest(active.generation)},
      {"epoch",active.epoch+1},{"old_active_bytes",old},{"new_active_bytes",""},
      {"old_active_sha256",hash(old)},{"new_active_sha256",hash("")}};
    atomic_write(root.n,"transaction.json",encode(intent));observe(observer,Point::IntentDurable);
    recovered(observer);return KAD_OK;
  }
  void cleanup_temporary() {
    for (const auto &name : list(root.n)) {
      bool temporary = name.size() == 43 &&
                       name.substr(0, 11) == "active.new." &&
                       hex(name.substr(11), 32);
    for (const char *base : {"transaction.json.tmp.", "active.json.tmp.", "disabled.json.tmp.", "projects.json.tmp."}) {
        const std::string prefix(base);
        temporary |= name.size() == prefix.size() + 32 &&
                     name.compare(0, prefix.size(), prefix) == 0 &&
                     hex(name.substr(prefix.size()), 32);
      }
      if (temporary) {
        auto checked = file_at(root.n, name, 262144);
        if (unlinkat(root.n, name.c_str(), 0))
          fail(KAD_E_RESOURCE);
      }
    }
    auto journals = directory_at(root.n, "journal");
    for (const auto &name : list(journals.n)) {
      if (name.size() == 74 && hex(name.substr(0, 32), 32) &&
          name.substr(32, 10) == ".json.tmp." && hex(name.substr(42), 32)) {
        auto checked = file_at(journals.n, name, 65536);
        if (unlinkat(journals.n, name.c_str(), 0))
          fail(KAD_E_RESOURCE);
      }
    }
    durable(root.n);
    durable(journals.n);
  }
  void recovered(const Observer &observer) {
    if (!exists(root.n, "transaction.json")) {
      cleanup_temporary();
      return;
    }
    try {
      auto j = json(read_at(root.n, "transaction.json", 262144));
      if (string(j, "schema") != "kad.transaction/1")
        fail(KAD_E_RECOVERY);
      auto state = string(j, "state");
      if (state != "COMMIT_INTENT" && state != "COMMITTED")
        fail(KAD_E_RECOVERY);
      const auto old = string(j, "old_active_bytes"),
                 next = string(j, "new_active_bytes"),
                 tx = string(j, "transaction_id");
      if (!hex(tx, 32) || hash(old) != string(j, "old_active_sha256") ||
          hash(next) != string(j, "new_active_sha256"))
        fail(KAD_E_RECOVERY);
      Active old_pointer;
      if (!old.empty())
        old_pointer = decode_active(old);
      if(j.value("operation",std::string())=="DISABLE") {
        if(old.empty()||!next.empty()||!j.at("epoch").is_number_unsigned()||
           old_pointer.epoch==std::numeric_limits<uint64_t>::max()||
           j.at("epoch").get<uint64_t>()!=old_pointer.epoch+1||
           string(j,"generation")!=format_digest(old_pointer.generation))fail(KAD_E_RECOVERY);
        const auto actual=optional_active(root.n);
        if(!actual.empty()&&actual!=old)fail(KAD_E_RECOVERY);
        auto record=journal(tx);
        if(string(record,"schema")!="kad.manager-journal/1"||
           string(record,"transaction_id")!=tx||string(record,"generation")!=string(j,"generation"))fail(KAD_E_RECOVERY);
        const Json tombstone={{"schema","kad.disabled/1"},{"epoch",old_pointer.epoch+1},
          {"generation",format_digest(old_pointer.generation)},{"transaction_id",tx}};
        const auto highwater=disabled_epoch(root.n);
        if(highwater>old_pointer.epoch+1)fail(KAD_E_RECOVERY);
        if(highwater==old_pointer.epoch+1&&read_at(root.n,"disabled.json",65536)!=encode(tombstone))fail(KAD_E_RECOVERY);
        atomic_write(root.n,"disabled.json",encode(tombstone));
        if(!actual.empty()&&unlinkat(root.n,"active.json",0))fail(KAD_E_RESOURCE);
        observe(observer,Point::DisabledRenamed);durable(root.n);
        observe(observer,Point::ActiveParentDurable);
        record["state"]="DISABLED";record["retained"]=false;record["product_authorized"]=false;
        journal(tx,record);
        if(unlinkat(root.n,"transaction.json",0))fail(KAD_E_RESOURCE);
        durable(root.n);cleanup_temporary();return;
      }
      if(j.contains("operation"))fail(KAD_E_RECOVERY);
      if(old.empty())old_pointer.epoch=disabled_epoch(root.n);
      const auto new_pointer = decode_active(next);
      if (format_digest(new_pointer.generation) != string(j, "generation") ||
          !j.at("epoch").is_number_unsigned() ||
          j.at("epoch").get<uint64_t>() != new_pointer.epoch ||
          new_pointer.activation_id != tx ||
          new_pointer.epoch != old_pointer.epoch + 1 ||
          new_pointer.has_previous != !old.empty() ||
          (!old.empty() && new_pointer.previous != old_pointer.generation))
        fail(KAD_E_RECOVERY);
      const auto actual = optional_active(root.n);
      if (actual != old && actual != next)
        fail(KAD_E_RECOVERY);
      verify_tree_locked(path, root.n, format_digest(new_pointer.generation));
      if (!old.empty())
        verify_tree_locked(path, root.n, format_digest(old_pointer.generation));
      if (old_pointer.has_previous)
        verify_tree_locked(path, root.n, format_digest(old_pointer.previous));
      auto gens = directory_at(root.n, "generations");
      auto gen = directory_at(gens.n, format_digest(new_pointer.generation));
      const auto manifest =
          json(read_at(gen.n, "generation.json", 4 * 1024 * 1024));
      if (string(j, "registry_sha256") !=
              string(manifest.at("registry"), "sha256") ||
          string(j, "config_sha256") != string(manifest.at("config"), "sha256"))
        fail(KAD_E_RECOVERY);
      auto record = journal(tx);
      if (string(record, "schema") != "kad.manager-journal/1" ||
          string(record, "transaction_id") != tx ||
          string(record, "generation") != string(j, "generation"))
        fail(KAD_E_RECOVERY);
      if (actual == old) {
        record["state"] = "ABORTED";
        record["retained"] = false;
        record["product_authorized"] = false;
      } else if (actual == next) {
        durable(root.n);
        observe(observer, Point::ActiveParentDurable);
        record["state"] = "ACTIVE";
        record["retained"] = false;
        record["old_active_bytes"]=old;record["new_active_bytes"]=next;
        if(j.contains("installation_intent_sha256")){
          const auto installation=string(j,"installation_intent_sha256");if(!hex(installation))fail(KAD_E_RECOVERY);
          record["installation_intent_sha256"]=installation;
        }
      } else
        fail(KAD_E_RECOVERY);
      journal(tx, record);
      if (unlinkat(root.n, "transaction.json", 0))
        fail(KAD_E_RESOURCE);
      durable(root.n);
      cleanup_temporary();
    } catch (const Failure &e) {
      if (e.status == KAD_E_RESOURCE)
        throw;
      fail(KAD_E_RECOVERY);
    } catch (const std::bad_alloc &) {
      throw;
    } catch (...) {
      fail(KAD_E_RECOVERY);
    }
  }
};
Manager::Manager(std::unique_ptr<Impl> p) : p_(std::move(p)) {}
Manager::~Manager() = default;
const std::string &Manager::root() const { return p_->path; }
KadStatus Manager::open(const std::string &path,
                        std::unique_ptr<Manager> &out) {
  out.reset();
  if (geteuid() != 0)
    return KAD_E_PERMISSION;
  return boundary([&]() -> KadStatus {
    auto root = root_at(path, true);
    if(exists(root.n,"native14-state.json")) {
      if(read_at(root.n,"native14-state.json",4096)!=native_state_marker)fail(KAD_E_INTEGRITY);
    } else {
      // Never rebrand a pre-existing legacy or unknown management/trust root.
      // Initialize the empty namespace first, then provision its new trust key.
      if(!list(root.n).empty())fail(KAD_E_ABI);
      write_new(root.n,"native14-state.json",native_state_marker);
    }
    for (const char *name :
         {"generations", "staging", "journal", "trash", "trusted", "store"}) {
      auto dir = directory_at(root.n, name, true);
      durable(dir.n);
    }
    if (!exists(root.n, "activation.lock"))
      write_new(root.n, "activation.lock", "");
    auto lock = file_at(root.n, "activation.lock", 0);
    (void)lock;
    durable(root.n);
    out = std::unique_ptr<Manager>(
        new Manager(std::make_unique<Impl>(path, std::move(root))));
    return KAD_OK;
  });
}
KadStatus Manager::prepare(const std::string &source, const Digest &generation,
                           const Digest &tcid, uint32_t role, Candidate &out) {
  out = Candidate{};
  if (geteuid() != 0)
    return KAD_E_PERMISSION;
  if(role != KAD_ROLE_NATIVE) return KAD_E_ARGUMENT;
  if (!nonzero(generation) || !nonzero(tcid) || role < KAD_ROLE_NATIVE ||
      role > KAD_ROLE_CROSS_AARCH64)
    return KAD_E_ARGUMENT;
  return boundary([&]() -> KadStatus {
    const auto selected = format_digest(generation), tx = nonce();
    auto src = root_at(source);
    auto manifest_bytes = read_at(src.n, "generation.json", 4 * 1024 * 1024);
    if (hash(manifest_bytes) != selected)
      fail(KAD_E_INTEGRITY);
    auto manifest = json(manifest_bytes);
    auto signature = read_at(src.n, "generation.sig", 64);
    if (signature.size() != 64)
      fail(KAD_E_INTEGRITY);
    Json record = {{"schema", "kad.manager-journal/1"},
                   {"transaction_id", tx},
                   {"state", "CANDIDATE"},
                   {"generation", selected},
                   {"tcid", format_digest(tcid)},
                   {"role", role},
                   {"retained", true},
                   {"product_authorized", false}};
    {
      Lock lock(p_->root.n, LOCK_EX);
      p_->recovered({});
      auto gens = directory_at(p_->root.n, "generations");
      if (!exists(gens.n, selected)) {
        auto staging = directory_at(p_->root.n, "staging");
        auto stage = directory_at(staging.n, tx, true);
        write_new(stage.n, "generation.json", manifest_bytes);
        write_new(stage.n, "generation.sig", signature);
        write_new(stage.n, ".lease", "");
        std::set<std::string> paths = {"generation.json", "generation.sig",
                                       ".lease"};
        auto copy = [&](const Json &descriptor, size_t bound) {
          const auto path = string(descriptor, "path"),
                     expected = string(descriptor, "sha256");
          if (!hex(expected) || !paths.insert(path).second)
            fail(KAD_E_INTEGRITY);
          auto data = read_at(src.n, path, bound);
          if (hash(data) != expected)
            fail(KAD_E_INTEGRITY);
          auto path_parts = parts(path, false);
          Fd dir(dup(stage.n));
          if (dir.n < 0)
            fail(KAD_E_RESOURCE);
          for (size_t i = 0; i + 1 < path_parts.size(); ++i)
            dir = directory_at(dir.n, path_parts[i], true);
          // Immutable ELF consumers/tools retain executable permissions. Data
          // resources remain read-only to non-root users.
          const bool elf =
              data.size() >= 4 && data.compare(0, 4, "\177ELF") == 0;
            write_new(dir.n, path_parts.back(), data, elf ? 0755 : 0644);
          durable(dir.n);
        };
        if (!manifest.at("components").is_array() ||
            manifest.at("components").size() > 1024)
          fail(KAD_E_COMPONENT);
        for (const auto &component : manifest.at("components"))
          copy(component, 256 * 1024 * 1024);
        for (const char *name : {"registry", "config"})
          copy(manifest.at(name), 4 * 1024 * 1024);
        durable(stage.n);
        if (renameat(staging.n, tx.c_str(), gens.n, selected.c_str()))
          fail(KAD_E_RESOURCE);
        durable(staging.n);
        durable(gens.n);
      }
      p_->journal(tx, record);
    }
    auto handle = std::make_shared<Candidate::Impl>();
    handle->root = p_->path;
    handle->tx = tx;
    handle->generation = generation;
    handle->tcid = tcid;
    handle->role = role;
    KadCandidateVerifyArgsV1 args{};
    args.size = sizeof args;
    args.abi_version = 1;
    args.role = role;
    args.root_path = bytes(p_->path);
    std::copy(generation.begin(), generation.end(), args.generation);
    std::copy(tcid.begin(), tcid.end(), args.tcid);
    const auto status =
        kad_snapshot_verify_candidate_v1(&args, &handle->snapshot);
    if (status != KAD_OK) {
      Lock lock(p_->root.n, LOCK_EX);
      record["state"] = "REJECTED";
      record["retained"] = false;
      p_->journal(tx, record);
      fail(status);
    }
    KadSnapshotInfoV1 info{};
    info.size = sizeof info;
    info.abi_version = 1;
    if (kad_snapshot_info_v1(handle->snapshot, &info) != KAD_OK || info.epoch ||
        info.product_authorized || !info.cryptographic_integrity_verified)
      fail(KAD_E_INTEGRITY);
    handle->lease = info.inherited_lease_fd;
    {
      Lock lock(p_->root.n, LOCK_EX);
      record["state"] = "INTEGRITY_VERIFIED";
      p_->journal(tx, record);
    }
    out = Candidate(std::move(handle));
    return KAD_OK;
  });
}
KadStatus Manager::verify_product(Candidate &candidate,
                                  const ProductValidator &validator) {
  (void)candidate; (void)validator;
  return KAD_NOT_IMPLEMENTED;
}
KadStatus Manager::verify_compile(Candidate &candidate,bool&applicable) {
 applicable=false;if(geteuid()!=0)return KAD_E_PERMISSION;
 if(!candidate||candidate.root()!=p_->path)return KAD_E_ARGUMENT;
 return boundary([&]()->KadStatus{
  KadCandidateVerifyArgsV1 a{};a.size=sizeof a;a.abi_version=1;a.role=candidate.role();a.root_path=bytes(p_->path);
  std::copy(candidate.generation().begin(),candidate.generation().end(),a.generation);
  std::copy(candidate.tcid().begin(),candidate.tcid().end(),a.tcid);
  KadStatus status=KAD_OK;
  Lock lock(p_->root.n,LOCK_EX);p_->recovered({});
  KadSnapshotV1*checked=nullptr;status=kad_management_verify_locked_v1(&a,&checked);
  std::unique_ptr<KadSnapshotV1,decltype(&kad_snapshot_release_v1)> pin(checked,kad_snapshot_release_v1);
  if(status!=KAD_OK)return status;
  auto record=p_->journal(candidate.transaction());
  if(string(record,"state")!="INTEGRITY_VERIFIED"||!record.at("retained").get<bool>())return KAD_E_STATE;
  KadNative14ProjectPaths paths;
  status=kad_native14_project_paths(checked,paths);if(status!=KAD_OK)return status;
  retain_gnu(p_->root.n,format_digest(candidate.generation()),format_digest(candidate.tcid()),paths);
  record["state"]="NATIVE_COMPONENTS_VERIFIED";
  record["product_authorized"]=false;
  p_->journal(candidate.transaction(),record);
  std::lock_guard<std::mutex> guard(candidate.p_->mutex);
  candidate.p_->proof.reset();
  candidate.p_->level.store(Level::NativeComponentsVerified);
  applicable=true;
  return KAD_OK;
 });
}
KadStatus Manager::expect_active(Candidate &candidate,const Digest &expected,const std::string&installation) {
  if(geteuid()!=0)return KAD_E_PERMISSION;
  if(!candidate||candidate.root()!=p_->path)return KAD_E_ARGUMENT;
  if(!installation.empty()&&!hex(installation))return KAD_E_ARGUMENT;
  const auto digest=format_digest(expected);std::lock_guard<std::mutex>guard(candidate.p_->mutex);
  if(!candidate.p_->expected_active_sha256.empty()&&(candidate.p_->expected_active_sha256!=digest||candidate.p_->installation_intent_sha256!=installation))return KAD_E_ARGUMENT;
  candidate.p_->expected_active_sha256=digest;candidate.p_->installation_intent_sha256=installation;return KAD_OK;
}
KadStatus Manager::activate(Candidate &candidate, const Observer &observer) {
  if (geteuid() != 0)
    return KAD_E_PERMISSION;
  if (!candidate || candidate.root() != p_->path)
    return KAD_E_ARGUMENT;
  return boundary([&]() -> KadStatus {
    const bool scoped=candidate.level()==Level::NativeComponentsVerified;
    if(!scoped)return KAD_E_STATE;
    std::shared_ptr<ProductProof> proof;
    std::string expected_active_sha256;
    std::string installation_intent_sha256;
    {
      std::lock_guard<std::mutex> guard(candidate.p_->mutex);
      proof = candidate.p_->proof;
      expected_active_sha256=candidate.p_->expected_active_sha256;
      installation_intent_sha256=candidate.p_->installation_intent_sha256;
    }
    // Recheck the immutable signed snapshot outside our exclusive lock. The
    // candidate retain and inherited lease cover the entire proof/commit
    // window.
    KadCandidateVerifyArgsV1 verify{};
    verify.size = sizeof verify;
    verify.abi_version = 1;
    verify.role = candidate.role();
    verify.root_path = bytes(p_->path);
    std::copy(candidate.generation().begin(), candidate.generation().end(),
              verify.generation);
    std::copy(candidate.tcid().begin(), candidate.tcid().end(), verify.tcid);
    KadSnapshotV1 *checked = nullptr;
    auto result = kad_snapshot_verify_candidate_v1(&verify, &checked);
    std::unique_ptr<KadSnapshotV1, decltype(&kad_snapshot_release_v1)> pin(
        checked, kad_snapshot_release_v1);
    if (result != KAD_OK)
      return result;
    Lock lock(p_->root.n, LOCK_EX);
    p_->recovered(observer);
    if(scoped){
      KadSnapshotV1*again=nullptr;result=kad_management_verify_locked_v1(&verify,&again);
      std::unique_ptr<KadSnapshotV1,decltype(&kad_snapshot_release_v1)> rechecked(again,kad_snapshot_release_v1);
      if(result!=KAD_OK)return result;
    }
    const auto old = optional_active(p_->root.n);
    if(!expected_active_sha256.empty()&&hash(old)!=expected_active_sha256)fail(KAD_E_RECOVERY);
    Active before;
    if (!old.empty())
      before = decode_active(old);
    else before.epoch=disabled_epoch(p_->root.n);
    const auto authorization = p_->journal(candidate.transaction());
    if (string(authorization,"schema")!="kad.manager-journal/1" ||
        string(authorization,"transaction_id")!=candidate.transaction() ||
        string(authorization,"generation")!=format_digest(candidate.generation()) ||
        string(authorization,"tcid")!=format_digest(candidate.tcid()) ||
        !authorization.at("retained").is_boolean())fail(KAD_E_STATE);
    const auto state=string(authorization,"state");
    const bool retained=authorization.at("retained").get<bool>();
    // A completed activation is idempotent only when its durable receipt
    // describes the current pointer. ABORTED/REJECTED cannot take this path.
    if(!old.empty() && before.generation==candidate.generation() &&
       state=="ACTIVE" && !retained &&
       string(authorization,"new_active_bytes")==old &&
       (installation_intent_sha256.empty() ||
        authorization.value("installation_intent_sha256",std::string{})==installation_intent_sha256))return KAD_OK;
    if(state!="NATIVE_COMPONENTS_VERIFIED" || !retained)fail(KAD_E_STATE);
    if(!old.empty()&&before.generation==candidate.generation()){
      // A repeated target still needs a durable receipt for this exact RPM
      // handoff. It grants no new permission and does not change ACTIVE/epoch.
      { // A fresh verified transaction for the current GID also needs a receipt.
        auto record=authorization;record["state"]="ACTIVE";record["retained"]=false;
        record["old_active_bytes"]=old;record["new_active_bytes"]=old;
        if(!installation_intent_sha256.empty())record["installation_intent_sha256"]=installation_intent_sha256;
        p_->journal(candidate.transaction(),record);
      }
      return KAD_OK;
    }
    if (before.epoch == std::numeric_limits<uint64_t>::max())
      fail(KAD_E_RESOURCE);
    Json next = {{"schema", "kad.active/1"},
                 {"epoch", before.epoch + 1},
                 {"generation", format_digest(candidate.generation())},
                 {"previous", old.empty()
                                  ? Json(nullptr)
                                  : Json(format_digest(before.generation))},
                 {"activation_id", candidate.transaction()}};
    const auto next_bytes = encode(next);
    auto gens = directory_at(p_->root.n, "generations");
    auto gen = directory_at(gens.n, format_digest(candidate.generation()));
    auto manifest = json(read_at(gen.n, "generation.json", 4 * 1024 * 1024));
    Json intent = {
        {"schema", "kad.transaction/1"},
        {"state", "COMMIT_INTENT"},
        {"transaction_id", candidate.transaction()},
        {"generation", format_digest(candidate.generation())},
        {"epoch", before.epoch + 1},
        {"old_active_bytes", old},
        {"new_active_bytes", next_bytes},
        {"old_active_sha256", hash(old)},
        {"new_active_sha256", hash(next_bytes)},
        {"registry_sha256", string(manifest.at("registry"), "sha256")},
        {"config_sha256", string(manifest.at("config"), "sha256")}};
    if(!installation_intent_sha256.empty())intent["installation_intent_sha256"]=installation_intent_sha256;
    atomic_write(p_->root.n, "transaction.json", encode(intent));
    observe(observer, Point::IntentDurable);
    const auto temporary = "active.new." + candidate.transaction();
    write_new(p_->root.n, temporary, next_bytes);
    if (renameat(p_->root.n, temporary.c_str(), p_->root.n, "active.json"))
      fail(KAD_E_RESOURCE);
    observe(observer, Point::ActiveRenamed);
    durable(p_->root.n);
    observe(observer, Point::ActiveParentDurable);
    intent["state"] = "COMMITTED";
    atomic_write(p_->root.n, "transaction.json", encode(intent));
    observe(observer, Point::CommitDurable);
    auto record = p_->journal(candidate.transaction());
    record["state"] = "ACTIVE";
    record["retained"] = false;
    record["old_active_bytes"] = old;
    record["new_active_bytes"] = next_bytes;
    if(!installation_intent_sha256.empty())record["installation_intent_sha256"]=installation_intent_sha256;
    p_->journal(candidate.transaction(), record);
    if (unlinkat(p_->root.n, "transaction.json", 0))
      fail(KAD_E_RESOURCE);
    durable(p_->root.n);
    return KAD_OK;
  });
}
KadStatus Manager::recover(const Observer &observer) {
  if (geteuid() != 0)
    return KAD_E_PERMISSION;
  return boundary([&]() -> KadStatus {
    Lock lock(p_->root.n, LOCK_EX);
    p_->recovered(observer);
    return KAD_OK;
  });
}
KadStatus Manager::disable(const Observer &observer) {
  if(geteuid()!=0)return KAD_E_PERMISSION;
  return boundary([&]()->KadStatus {
    Lock lock(p_->root.n,LOCK_EX);p_->recovered(observer);
    return p_->disable_locked(observer);
  });
}
KadStatus Manager::disable_if_idle(GcResult &out,const Observer &observer) {
  out={};if(geteuid()!=0)return KAD_E_PERMISSION;
  return boundary([&]()->KadStatus {
    Lock lock(p_->root.n,LOCK_EX);p_->recovered(observer);
    for(const auto &pin:projects(p_->root.n))out.retained.push_back(string(pin,"generation"));
    if(!out.retained.empty())return KAD_E_STATE;
    auto gens=directory_at(p_->root.n,"generations");std::vector<Fd> held;
    for(const auto &name:list(gens.n)) {
      if(!hex(name))fail(KAD_E_INTEGRITY);
      auto gen=directory_at(gens.n,name),lease=file_at(gen.n,".lease",0);
      if(flock(lease.n,LOCK_EX|LOCK_NB)) {
        if(errno==EAGAIN||errno==EWOULDBLOCK){out.busy.push_back(name);continue;}
        fail(KAD_E_RESOURCE);
      }
      held.push_back(std::move(lease));
    }
    if(!out.busy.empty())return KAD_E_STATE;
    // A new resolver cannot acquire a lease between this check and disabling:
    // its activation SH lock conflicts with this EX lock. Hold every EX lease
    // until the disabled pointer is durable. No persistent retention is erased.
    return p_->disable_locked(observer);
  });
}
KadStatus Manager::uninstall(GcResult &out,const Observer &observer) {
  return uninstall_with_payload(out,{},observer);
}
KadStatus Manager::uninstall_with_payload(GcResult &out,
                                         const std::function<KadStatus()> &remove_payload,
                                         const Observer &observer) {
  out={};if(geteuid()!=0)return KAD_E_PERMISSION;
  bool payload_started=false,payload_returned=false,payload_removed=false;
  const auto result=boundary([&]()->KadStatus {
    Lock lock(p_->root.n,LOCK_EX);p_->recovered(observer);
    for(const auto &pin:projects(p_->root.n))out.retained.push_back(string(pin,"generation"));
    const auto persistent=gnu_retention(p_->root.n);
    for(auto i=persistent.begin();i!=persistent.end();++i)out.retained.push_back(i.key());
    if(!out.retained.empty())return KAD_E_STATE;
    auto gens=directory_at(p_->root.n,"generations");
    std::vector<Fd> held;
    for(const auto &name:list(gens.n)) {
      if(!hex(name))fail(KAD_E_INTEGRITY);
      auto gen=directory_at(gens.n,name),lease=file_at(gen.n,".lease",0);
      if(flock(lease.n,LOCK_EX|LOCK_NB)) {
        if(errno==EAGAIN||errno==EWOULDBLOCK){out.busy.push_back(name);continue;}
        fail(KAD_E_RESOURCE);
      }
      held.push_back(std::move(lease));
    }
    if(!out.busy.empty())return KAD_E_STATE;
    if(remove_payload) {
      // Reject a known non-mutating disable failure before touching packages.
      const auto active_bytes=optional_active(p_->root.n);
      if(!active_bytes.empty() && decode_active(active_bytes).epoch==std::numeric_limits<uint64_t>::max())
        return KAD_E_RESOURCE;
      payload_started=true;
      const auto payload_status=remove_payload();
      payload_returned=true;
      if(payload_status!=KAD_OK)return payload_status;
      payload_removed=true;
    }
    auto status=p_->disable_locked(observer);if(status!=KAD_OK)return status;
    auto journals=directory_at(p_->root.n,"journal");
    for(const auto &name:list(journals.n)) {
      if(name.size()!=37||name.substr(32)!=".json"||!hex(name.substr(0,32),32))fail(KAD_E_RECOVERY);
      auto record=json(read_at(journals.n,name,65536));
      if(string(record,"schema")!="kad.manager-journal/1"||string(record,"transaction_id")!=name.substr(0,32)||!record.at("retained").is_boolean())fail(KAD_E_RECOVERY);
      if(!record.at("retained").get<bool>())continue;
      record["state"]="ABORTED";record["retained"]=false;record["product_authorized"]=false;
      p_->journal(name.substr(0,32),record);
    }
    // Discovery remains excluded by the same activation lock after releasing
    // these EX leases, so gc can reacquire them without any new reader race.
    held.clear();status=p_->gc_locked(out,observer);
    if(status!=KAD_OK)return status;
    return out.busy.empty()&&out.retained.empty()?KadStatus(KAD_OK):KadStatus(KAD_E_STATE);
  });
  // No normal failure code after an unconfirmed or successful payload change:
  // callers must retain the install intent and perform explicit recovery.
  return result!=KAD_OK && (payload_removed || (payload_started&&!payload_returned))
    ?KadStatus(KAD_E_RECOVERY):result;
}
KadStatus Manager::active(Active &out) const {
  return boundary([&] { return active_at(p_->root.n, out); });
}
KadStatus Manager::inspect_active(const std::string &path, Active &out) {
  return boundary([&] {
    const auto root = root_at(path);
    if (read_at(root.n, "native14-state.json", 4096) != native_state_marker)
      fail(KAD_E_INTEGRITY);
    return active_at(root.n, out);
  });
}
KadStatus Manager::abandon(Candidate &candidate) {
  if (geteuid() != 0)
    return KAD_E_PERMISSION;
  if (!candidate || candidate.root() != p_->path)
    return KAD_E_ARGUMENT;
  return boundary([&]() -> KadStatus {
    Lock lock(p_->root.n, LOCK_EX);
    p_->recovered({});
    auto record = p_->journal(candidate.transaction());
    record["state"] = "ABORTED";
    record["retained"] = false;
    record["product_authorized"] = false;
    p_->journal(candidate.transaction(), record);
    candidate = Candidate{};
    return KAD_OK;
  });
}
KadStatus Manager::prepare_rollback(const Digest &generation, const Digest &tcid,
                                    uint32_t role, Candidate &candidate) {
  auto result = prepare(p_->path + "/generations/" + format_digest(generation),
                        generation, tcid, role, candidate);
  return result == KAD_E_COMPONENT ? KadStatus(KAD_E_PIN_EXPIRED) : result;
}
KadStatus Manager::rollback(const Digest &generation, const Digest &tcid,
                            uint32_t role, const ProductValidator &validator,
                            const Observer &observer) {
  Candidate candidate;
  auto result = prepare_rollback(generation, tcid, role, candidate);
  if (result != KAD_OK)
    return result;
  (void)validator; bool applicable=false;
  result = verify_compile(candidate, applicable);
  if (result != KAD_OK)
    return result;
  return activate(candidate, observer);
}
KadStatus Manager::gc(GcResult &out, const Observer &observer) {
  out = {};
  if (geteuid() != 0)
    return KAD_E_PERMISSION;
  return boundary([&]() -> KadStatus {
    Lock lock(p_->root.n, LOCK_EX);
    return p_->gc_locked(out,observer);
  });
}

KadStatus Manager::project_pin(const ProjectPin &pin,bool write_configuration) {
  if(geteuid()!=0)return KAD_E_PERMISSION;
  if(!project_name(pin.project)||!nonzero(pin.generation)||!nonzero(pin.tcid))return KAD_E_ARGUMENT;
  return boundary([&]()->KadStatus {
    (void)parts(pin.configuration,true);
    Lock lock(p_->root.n,LOCK_EX);p_->recovered({});
    KadCandidateVerifyArgsV1 args{};args.size=sizeof args;args.abi_version=1;args.role=KAD_ROLE_NATIVE;args.root_path=bytes(p_->path);
    std::copy(pin.generation.begin(),pin.generation.end(),args.generation);std::copy(pin.tcid.begin(),pin.tcid.end(),args.tcid);
    KadSnapshotV1 *snapshot=nullptr;const auto status=kad_management_verify_locked_v1(&args,&snapshot);
    std::unique_ptr<KadSnapshotV1,decltype(&kad_snapshot_release_v1)> held(snapshot,kad_snapshot_release_v1);
    if(status!=KAD_OK)return status;
    KadNative14ProjectPaths paths;
    const auto path_status=kad_native14_project_paths(snapshot,paths);
    if(path_status!=KAD_OK)return path_status;
    ProjectOutput output;
    if(write_configuration) {
      output=prepare_project_output(pin,project_shell(pin,paths));
    }
    auto entries=projects(p_->root.n);
    Json value={{"project",pin.project},{"owner",pin.owner},{"generation",format_digest(pin.generation)},
      {"tcid",format_digest(pin.tcid)},{"configuration",pin.configuration}};
    if(entries.contains(pin.project)&&entries.at(pin.project)!=value)return KAD_E_STATE;
    retain_gnu(p_->root.n,format_digest(pin.generation),format_digest(pin.tcid),paths);
    entries[pin.project]=value;save_projects(p_->root.n,entries);
    if(write_configuration)publish_project_output(output);
    return KAD_OK;
  });
}
KadStatus Manager::project_show(const std::string &id, ProjectPin &out) const {
  out={};if(geteuid()!=0)return KAD_E_PERMISSION;
  if(!project_name(id))return KAD_E_ARGUMENT;
  return boundary([&]()->KadStatus {
    Lock lock(p_->root.n,LOCK_SH);
    if(exists(p_->root.n,"transaction.json"))return KAD_E_RECOVERY;
    const auto entries=projects(p_->root.n);if(!entries.contains(id))return KAD_E_STATE;
    const auto &v=entries.at(id);out.project=id;out.owner=v.at("owner").get<uint32_t>();
    out.generation=parse_digest(string(v,"generation"));out.tcid=parse_digest(string(v,"tcid"));out.configuration=string(v,"configuration");return KAD_OK;
  });
}
KadStatus Manager::project_unpin(const std::string &id) {
  if(geteuid()!=0)return KAD_E_PERMISSION;
  if(!project_name(id))return KAD_E_ARGUMENT;
  return boundary([&]()->KadStatus {
    Lock lock(p_->root.n,LOCK_EX);p_->recovered({});auto entries=projects(p_->root.n);
    if(!entries.contains(id))return KAD_E_STATE;
    entries.erase(id);save_projects(p_->root.n,entries);return KAD_OK;
  });
}
KadStatus Manager::gnu_release_retention(const Digest &generation,bool builds_stopped) {
  if(geteuid()!=0)return KAD_E_PERMISSION;
  if(!builds_stopped || !nonzero(generation))return KAD_E_ARGUMENT;
  return boundary([&]()->KadStatus {
    Lock lock(p_->root.n,LOCK_EX);p_->recovered({});
    const auto gid=format_digest(generation);auto entries=gnu_retention(p_->root.n);
    if(!entries.contains(gid))return KAD_E_STATE;
    for(const auto &pin:projects(p_->root.n))
      if(string(pin,"generation")==gid)return KAD_E_STATE;
    const auto active=optional_active(p_->root.n);
    if(!active.empty() && format_digest(decode_active(active).generation)==gid)return KAD_E_STATE;
    auto gens=directory_at(p_->root.n,"generations"),gen=directory_at(gens.n,gid);
    auto lease=file_at(gen.n,".lease",0);
    if(flock(lease.n,LOCK_EX|LOCK_NB)) {
      if(errno==EAGAIN||errno==EWOULDBLOCK)return KAD_E_STATE;
      fail(KAD_E_RESOURCE);
    }
    // This EX lease checks current children only. The explicit administrator
    // assertion is also required because an unmodified GNU parent can be idle
    // between children. No automatic expiry or inference from a zero lease.
    auto journals=directory_at(p_->root.n,"journal");
    for(const auto &name:list(journals.n)) {
      if(name.size()!=37||name.substr(32)!=".json"||!hex(name.substr(0,32),32))fail(KAD_E_RECOVERY);
      auto record=json(read_at(journals.n,name,65536));
      if(string(record,"schema")!="kad.manager-journal/1" || string(record,"transaction_id")!=name.substr(0,32)
         || !record.at("retained").is_boolean())fail(KAD_E_RECOVERY);
      if(string(record,"generation")!=gid || !record.at("retained").get<bool>())continue;
      record["state"]="ABORTED";record["retained"]=false;record["product_authorized"]=false;
      p_->journal(name.substr(0,32),record);
    }
    entries.erase(gid);save_gnu_retention(p_->root.n,entries);
    return KAD_OK;
  });
}
} // namespace kad::generation
