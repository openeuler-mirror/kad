/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../../tools/install/native14.cc"
#include <filesystem>
#include <iostream>

namespace {
void require(bool ok,const char* message) {
  if (!ok) throw std::runtime_error(message);
}

void check_layout() {
  const std::set<std::string> paths={"bin/tool","bin/alias","libexec/tool","lib/tool.so","lib/tool.so.1"};
  const std::map<std::string,std::string> links={{"bin/tool","../libexec/tool"},{"bin/alias","tool"},{"lib/tool.so","tool.so.1"}};
  std::set<std::string> components;
  require(kad::sdk_paths::valid_layout(paths,links,&components),"ordinary relative SDK links");
  require(components.count("libexec/tool")&&components.count("lib/tool.so.1")&&!components.count("bin/alias"),"resolved SDK targets");
  require(!kad::sdk_paths::valid_layout({"bin/tool"},{{"bin/tool",""}}),"missing link target");
}

void check_output(const std::string& executable) {
  kad::install::Context context;
  const auto result=context.must({executable,"--sample-output"});
  const std::string payload(32768,'s');
  require(result.out==payload,"stdout contains only data");
  require(context.result.at("commands").back().at("stderr")==std::string(32768,'w'),"diagnostic channel");
}

void check_cache() {
  using namespace kad::install;
  char pattern[]="/tmp/kad-cache-unit-XXXXXX";
  if (!mkdtemp(pattern)) throw std::runtime_error("make cache directory");
  struct Cleanup {
    const char* path;
    ~Cleanup() { std::error_code error; std::filesystem::remove_all(path,error); }
  } cleanup{pattern};
  Fd dir(open(pattern,O_RDONLY|O_DIRECTORY|O_CLOEXEC));
  Fd source(openat(dir.n,"source",O_CREAT|O_RDWR|O_EXCL|O_CLOEXEC,0600));
  require(source.n>=0&&write(source.n,"input",5)==5,"write input");
  Fd partial(openat(dir.n,"item",O_CREAT|O_RDWR|O_EXCL|O_CLOEXEC,0600));
  require(partial.n>=0&&write(partial.n,"in",2)==2,"write incomplete cache");
  bool rejected=false;
  try {cache_file(source.n,dir.n,"item",32,0600,true);}
  catch (const Failure&) {rejected=true;}
  require(rejected,"published cache must retain its identity");
  cache_file(source.n,dir.n,"item",32,0600,false);
  cache_file(source.n,dir.n,"item",32,0600,true);
  auto cached=file_at(dir.n,"item",32);
  require(fd_sha(cached.n)==fd_sha(source.n),"repaired cache matches input");
  publish_original(source.n,dir.n,"original",32,0600);
  publish_original(source.n,dir.n,"original",32,0600);
  auto original=file_at(dir.n,"original",32);
  require(fd_sha(original.n)==fd_sha(source.n),"published original remains identical");
  require(kad::generation::bounded_flock(source.n,LOCK_EX)==0,"normal private file lock");
  auto same_file=file_at(dir.n,"source",32);
  require(kad::generation::bounded_flock(same_file.n,LOCK_EX,std::chrono::milliseconds(50))==EBUSY,
          "bounded wait for an independent owner of the test file");
}
}

int main(int argc,char** argv) {
  if (argc==2&&std::string(argv[1])=="--sample-output") {
    std::cerr<<std::string(32768,'w');
    std::cout<<std::string(32768,'s');
    return 0;
  }
  try {
    check_layout();
    check_output(std::filesystem::absolute(argv[0]).string());
    if (geteuid()==0) check_cache();
    else std::cout<<"Root-owned cache test skipped for this uid.\n";
    return 0;
  } catch (const std::exception& e) {std::cerr<<e.what()<<'\n';}
    catch (...) {std::cerr<<"Bundle unit check failed.\n";}
  return 1;
}
