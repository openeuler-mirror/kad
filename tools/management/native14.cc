/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "native14.h"
#include "../install/package.h"
#include "../generation/generation.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <cctype>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>
using Json=nlohmann::json;
namespace kad::management {
namespace {
struct Error {KadStatus status;std::string operation;};
void checked(KadStatus status,const std::string &op){if(status!=KAD_OK)throw Error{status,op};}
void argument(const std::string &what){throw Error{KAD_E_ARGUMENT,what};}
std::string required(const std::map<std::string,std::string>&o,const std::string&key){auto i=o.find(key);if(i==o.end())argument("missing "+key);return i->second;}
generation::Digest digest(const std::string &s){
 generation::Digest d{};try{d=generation::parse_digest(s);}catch(...){argument("invalid SHA256");}
 if(!std::any_of(d.begin(),d.end(),[](uint8_t b){return b!=0;}))argument("zero SHA256");
 return d;
}
uint32_t owner(const std::string&s){
 if(s.empty()||s.size()>10||s.find_first_not_of("0123456789")!=std::string::npos)argument("invalid owner uid");
 uint64_t value=0;for(char c:s){value=value*10+unsigned(c-'0');if(value>UINT32_MAX)argument("owner uid range");}return uint32_t(value);
}
void absolute(const std::string&s){
 if(s.empty()||s.front()!='/'||s.back()=='/'||s.find('\0')!=std::string::npos||
    s.find("//")!=std::string::npos||s.find("/../")!=std::string::npos||s.find("/./")!=std::string::npos||
    (s.size()>=3&&s.substr(s.size()-3)=="/..")||(s.size()>=2&&s.substr(s.size()-2)=="/."))argument("absolute canonical path required");
}
Json project(const generation::ProjectPin&p){return {{"project",p.project},{"owner",p.owner},{"generation",generation::format_digest(p.generation)},{"tcid",generation::format_digest(p.tcid)},{"configuration",p.configuration},{"configuration_written",false}};}
}
int native14_command(int argc,char**argv){
 Json out={{"schema","kad14.ctl-result/1"},{"product_authorized",false},{"uid",getuid()}};
 try{
  if(argc<2||argc>32)argument("command required or argument limit");
  std::string command=argv[1];int first=2;
  if(command=="package") {
   if(argc<3)argument("package operation required");
   install::PackageOptions request;request.command=argv[2];
   std::set<std::string> allowed={"--state-root"};
   if(request.command=="install")allowed.insert({"--source","--trust-dir"});
   if(request.command=="install"||request.command=="current")
    allowed.insert({"--payload-root","--config-root"});
   if(request.command=="rollback")allowed.insert("--generation");
   std::map<std::string,std::string> options;
   for(int i=3;i<argc;i+=2) {
    const std::string key=argv[i];
    if(!allowed.count(key)||i+1>=argc)argument("unknown/missing package option");
    const std::string value=argv[i+1];
    if(value.empty()||value.rfind("--",0)==0||!options.emplace(key,value).second)argument("invalid/duplicate package option");
   }
   if(options.count("--state-root"))request.state_root=options.at("--state-root");
   if(options.count("--trust-dir"))request.trust_directory=options.at("--trust-dir");
   if(options.count("--payload-root"))request.payload_root=options.at("--payload-root");
   if(options.count("--config-root"))request.config_root=options.at("--config-root");
   if(options.count("--generation"))request.generation=options.at("--generation");
   if(request.command=="install")request.source=required(options,"--source");
   const auto result=install::execute_package(request);const bool success=result.value("success",false);
   (success?std::cout:std::cerr)<<result.dump(2)<<'\n';return success?0:1;
  }
  if(command=="project"){
   if(argc<3)argument("project pin|show|unpin required");
   command+=" "+std::string(argv[2]);first=3;
  }
  out["command"]=command;
  const std::set<std::string> commands={"init","activate","current","rollback","disable","recover","gc","uninstall","gnu-release","project pin","project show","project unpin"};
  if(!commands.count(command))argument("unknown command");
  std::set<std::string> allowed={"--state-root"};
  if(command=="activate"||command=="rollback"||command=="project pin")allowed.insert({"--generation","--tcid"});
  if(command=="activate")allowed.insert("--source");
  if(command=="gnu-release")allowed.insert({"--generation","--confirm-builds-stopped"});
  if(command.rfind("project ",0)==0)allowed.insert("--project");
  if(command=="project pin")allowed.insert({"--owner","--configuration","--format"});
  std::map<std::string,std::string> opts;
  for(int i=first;i<argc;i+=2){
   const std::string key=argv[i];
   if(!allowed.count(key)||i+1>=argc)argument("unknown/missing option");
   const std::string value=argv[i+1];if(value.empty()||value.size()>4096||value.rfind("--",0)==0)argument("invalid option value");
   if(!opts.emplace(key,value).second)argument("duplicate option");
  }
  const auto state=required(opts,"--state-root");absolute(state);
  generation::Digest gid{},tcid{};generation::ProjectPin pin;
  if(command=="activate"||command=="rollback"||command=="project pin"){
   gid=digest(required(opts,"--generation"));tcid=digest(required(opts,"--tcid"));
  }
  if(command=="activate")absolute(required(opts,"--source"));
  if(command=="gnu-release") {
   gid=digest(required(opts,"--generation"));
   if(required(opts,"--confirm-builds-stopped")!="yes")argument("explicit stopped-builds confirmation required");
  }
  if(command.rfind("project ",0)==0){
   pin.project=required(opts,"--project");
   if(pin.project.size()>128||pin.project=="."||pin.project==".."||pin.project.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")!=std::string::npos)argument("invalid project id");
  }
  if(command=="project pin"){
   pin.owner=owner(required(opts,"--owner"));pin.configuration=required(opts,"--configuration");absolute(pin.configuration);pin.generation=gid;pin.tcid=tcid;
   if(opts.count("--format") && opts.at("--format")!="shell" && opts.at("--format")!="metadata")argument("project format must be shell or metadata");
  }
  if(command!="init"){
   struct stat st{};const auto marker=state+"/native14-state.json";
   if(lstat(marker.c_str(),&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||(st.st_mode&0022))throw Error{KAD_E_STATE,"native14 state is not initialized"};
  }
  std::unique_ptr<generation::Manager> manager;checked(generation::Manager::open(state,manager),"open");out["state_root"]=state;
  if(command=="init")out["status"]="NAMESPACE_READY";
  else if(command=="activate"){
   generation::Candidate candidate;checked(manager->prepare(required(opts,"--source"),gid,tcid,KAD_ROLE_NATIVE,candidate),"prepare");bool applicable=false;
   checked(manager->verify_compile(candidate,applicable),"verify components");if(!applicable||candidate.level()!=generation::Level::NativeComponentsVerified)throw Error{KAD_E_STATE,"native component verification level"};
   checked(manager->activate(candidate),"activate");out["status"]="COMPONENTS_ACTIVE";out["generation"]=generation::format_digest(gid);out["tcid"]=generation::format_digest(tcid);
  }else if(command=="current"){
   generation::Active active;const auto status=manager->active(active);
   if(status==KAD_E_STATE)out["status"]="NO_CURRENT";
   else {checked(status,"current");out["status"]="COMPONENTS_ACTIVE";out["generation"]=generation::format_digest(active.generation);out["epoch"]=active.epoch;out["previous"]=active.has_previous?Json(generation::format_digest(active.previous)):Json(nullptr);}
  }else if(command=="rollback"){
   generation::LiveProductValidator unused;checked(manager->rollback(gid,tcid,KAD_ROLE_NATIVE,unused),"rollback");out["status"]="COMPONENTS_ACTIVE";out["generation"]=generation::format_digest(gid);out["tcid"]=generation::format_digest(tcid);
  }else if(command=="disable"){checked(manager->disable(),"disable");out["status"]="DISABLED";
  }else if(command=="recover"){checked(manager->recover(),"recover");out["status"]="RECOVERED";
  }else if(command=="gc"||command=="uninstall"){
   generation::GcResult result;const auto status=command=="gc"?manager->gc(result):manager->uninstall(result);
   out["removed"]=result.removed;out["busy"]=result.busy;out["retained"]=result.retained;checked(status,command);out["status"]=command=="gc"?"GC_RESULT":"GENERATIONS_REMOVED";
  }else if(command=="gnu-release"){
   checked(manager->gnu_release_retention(gid,true),"GNU release retention");
   out["status"]="GNU_RETENTION_RELEASED";out["generation"]=generation::format_digest(gid);
   out["files_removed"]=false;
  }else if(command=="project pin"){
   const bool write=opts.count("--format") && opts.at("--format")=="shell";
   const auto status=manager->project_pin(pin,write);
   if(status!=KAD_OK && write)out["project_reference_may_be_retained"]=true;
   checked(status,"project pin");out["status"]=write?"PROJECT_CONFIGURATION_WRITTEN":"PROJECT_REFERENCE_RETAINED";
   out["project"]=project(pin);out["project"]["configuration_written"]=write;
  }else if(command=="project show"){const auto project_id=pin.project;checked(manager->project_show(project_id,pin),"project show");out["status"]="PROJECT_REFERENCE";out["project"]=project(pin);
  }else if(command=="project unpin"){checked(manager->project_unpin(pin.project),"project unpin");out["status"]="PROJECT_REFERENCE_RELEASED";out["project_id"]=pin.project;}
  std::cout<<out.dump(2)<<'\n';return 0;
 }catch(const Error&e){out["status"]="REJECTED";out["error_code"]=e.status;out["operation"]=e.operation;}
  catch(const std::exception&e){out["status"]="REJECTED";out["error_code"]=KAD_E_INTEGRITY;out["operation"]=e.what();}
  catch(...){out["status"]="REJECTED";out["error_code"]=KAD_E_INTEGRITY;out["operation"]="unexpected failure";}
 std::cerr<<out.dump(2)<<'\n';return 1;
}
}
