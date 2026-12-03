// SPDX-License-Identifier: GPL-3.0-or-later
// Native14 integration driver: real signed candidates only, no verifier fixture.
#include "generation.h"
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>
using namespace kad::generation;
static void ok(KadStatus s,const char *what){if(s!=KAD_OK)throw std::runtime_error(std::string(what)+": status="+std::to_string(s));}
static void require(bool v,const char *what){if(!v)throw std::runtime_error(what);}
int main(int argc,char**argv){try{
 if(argc<3)throw std::runtime_error("init ROOT | exercise ROOT SOURCE_A GID_A SOURCE_B GID_B TCID");
 std::unique_ptr<Manager> m;ok(Manager::open(argv[2],m),"open");
 const std::string command=argv[1];
 if(command=="init"&&argc==3){std::cout<<"NATIVE14_NAMESPACE_INITIALIZED\n";return 0;}
 if(command!="exercise"||argc!=8)throw std::runtime_error("invalid arguments");
 const auto ga=parse_digest(argv[4]),gb=parse_digest(argv[6]),tcid=parse_digest(argv[7]);
 require(ga!=gb,"A/B must be distinct signed generations");
 Candidate a,b;bool applicable=false;
 ok(m->prepare(argv[3],ga,tcid,KAD_ROLE_NATIVE,a),"prepare A");
 require(a.level()==Level::IntegrityVerified,"prepare must not activate");
 require(m->activate(a)==KAD_E_STATE,"unverified activate must fail");
 LiveProductValidator unavailable;require(m->verify_product(a,unavailable)==KAD_NOT_IMPLEMENTED,"no legacy product proof");
 ok(m->verify_compile(a,applicable),"verify A");require(applicable&&a.level()==Level::NativeComponentsVerified,"native component level");
 ok(m->activate(a),"activate A");Active current;ok(m->active(current),"current A");require(current.generation==ga,"A selected");
 const auto first_epoch=current.epoch;
 ok(m->activate(a),"repeat activated A");ok(m->active(current),"current repeated A");require(current.epoch==first_epoch,"repeat must preserve epoch");
 Candidate same;ok(m->prepare(argv[3],ga,tcid,KAD_ROLE_NATIVE,same),"prepare current A");ok(m->verify_compile(same,applicable),"verify current A");ok(m->activate(same),"activate current A");ok(m->activate(same),"repeat current A receipt");same=Candidate{};
 Candidate abandoned;ok(m->prepare(argv[3],ga,tcid,KAD_ROLE_NATIVE,abandoned),"prepare abandoned A");ok(m->verify_compile(abandoned,applicable),"verify abandoned A");Candidate stale=abandoned;ok(m->abandon(abandoned),"abandon A copy");require(m->activate(stale)==KAD_E_STATE,"abandoned current GID must not activate");stale=Candidate{};
 ok(m->active(current),"current after stale refusal");require(current.generation==ga&&current.epoch==first_epoch,"stale refusal must preserve A");
 ProjectPin pin;pin.project="native14-integration";pin.owner=1000;pin.generation=ga;pin.tcid=tcid;pin.configuration="/nonexistent/project/native14.conf";
 ok(m->project_pin(pin),"pin A");ProjectPin shown;ok(m->project_show(pin.project,shown),"show pin");require(shown.generation==ga&&shown.tcid==tcid&&shown.owner==pin.owner&&shown.configuration==pin.configuration,"pin identity");
 ok(m->prepare(argv[5],gb,tcid,KAD_ROLE_NATIVE,b),"prepare B");ok(m->verify_compile(b,applicable),"verify B");
 ok(m->activate(b),"activate B");ok(m->active(current),"current B");require(current.generation==gb,"B selected");
 GcResult gc;ok(m->gc(gc),"gc pinned A");require(gc.removed.empty(),"GC must retain A/B");
 ok(m->project_show(pin.project,shown),"pin after B");require(shown.generation==ga,"pin must remain A");
 auto conflict=pin;conflict.generation=gb;require(m->project_pin(conflict)==KAD_E_STATE,"pin must not silently replace");
 auto busy=m->uninstall(gc);require(busy==KAD_E_STATE,"pin blocks uninstall");ok(m->active(current),"current after pin busy");require(current.generation==gb,"busy keeps active B");
 ok(m->project_unpin(pin.project),"unpin");require(m->uninstall(gc)==KAD_E_STATE,"live lease blocks uninstall");ok(m->active(current),"current after lease busy");require(current.generation==gb,"lease busy keeps B");
 ok(m->rollback(ga,tcid,KAD_ROLE_NATIVE,unavailable),"rollback A");ok(m->active(current),"current rollback");require(current.generation==ga,"rollback selected A");
 const auto pid=fork();require(pid>=0,"fork");
 if(!pid){Candidate next;bool scope=false;std::unique_ptr<Manager> child; if(Manager::open(argv[2],child)!=KAD_OK||child->prepare(argv[5],gb,tcid,KAD_ROLE_NATIVE,next)!=KAD_OK||child->verify_compile(next,scope)!=KAD_OK)_exit(90);(void)child->activate(next,[](Point p){if(p==Point::ActiveRenamed)_exit(41);});_exit(91);}
 int status=0;require(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==41,"crash point reached");
 ok(m->recover(),"recover after rename");ok(m->active(current),"current recovered");require(current.generation==gb,"recover B");
 a=Candidate{};b=Candidate{};ok(m->uninstall(gc),"uninstall after release");require(m->active(current)==KAD_E_STATE,"no active after uninstall");
 std::cout<<"NATIVE14_MANAGER_COMPONENTS_PASS product_authorized=false uid="<<getuid()<<"\n";return 0;
 }catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
