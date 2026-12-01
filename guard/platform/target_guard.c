/* SPDX-License-Identifier: MIT
 * Collect and evaluate AArch64 Linux target facts using the generated policy.
 */
#define _GNU_SOURCE
#include "target_guard.h"
#include "policy_runtime_generated.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sched.h>
#include <sys/utsname.h>
#include <sys/auxv.h>
#include <unistd.h>
#include <fcntl.h>
/* Bind to the stable libc ABI even when build headers redirect strtoull to
 * GLIBC_2.38's C23 entry. The bounded runtime uses only base-10/base-16 syntax. */
extern unsigned long long kad_platform_strtoull(const char*,char**,int) __asm__("strtoull");
#ifndef KAD_PLATFORM_LINUX_ABI
#define KAD_PLATFORM_LINUX_ABI 0
#endif
#define LIMIT 65536u
static KadTargetResult result(int state,int rc,const char *reason){KadTargetResult r={state,rc,reason};return r;}
KadTargetResult kad_platform_target_evaluate(const KadTargetFacts *f) {
 if(!f||!f->arch||!f->os||!f->version||f->online_count>LIMIT||f->allowed_count>LIMIT||f->cpu_count>LIMIT)return result(2,2,"FACT_CPU_LIMIT");
 if((f->online_count&&!f->online)||(f->allowed_count&&!f->allowed)||(f->cpu_count&&!f->cpus))return result(2,2,"FACT_CPU_LIMIT");
 /* Check the CPU number before narrowing it to an array index. */
 for(size_t i=0;i<f->online_count;i++)if(f->online[i]>=LIMIT)return result(2,2,"FACT_CPU_ID_RANGE");
 for(size_t i=0;i<f->allowed_count;i++)if(f->allowed[i]>=LIMIT)return result(2,2,"FACT_CPU_ID_RANGE");
 for(size_t i=0;i<f->cpu_count;i++) {
  if(f->cpus[i].id>=LIMIT)return result(2,2,"FACT_CPU_ID_RANGE");
  if(f->cpus[i].midr>UINT32_MAX)return result(2,2,"FACT_MIDR_RANGE");
 }
 if(strcmp(f->arch,"aarch64"))return result(1,0,"HOST_ARCH");
 if(!f->environment_valid)return result(2,0,"OS_UNAVAILABLE");
 if(KAD_PLATFORM_LINUX_ABI ? strcmp(f->os,"linux") : (strcmp(f->os,kad_platform_policy_os)||strcmp(f->version,kad_platform_policy_version)))return result(1,0,"OS_UNSUPPORTED");
 if(!f->sets_valid||!f->stable||!f->online_count||!f->allowed_count)return result(2,0,"CPU_SET_UNCONFIRMED");
 unsigned char *online=calloc(LIMIT,1),*allowed=calloc(LIMIT,1);
 if(!online||!allowed){free(online);free(allowed);return result(2,0,"CPU_SET_UNCONFIRMED");}
 int inconsistent=0;
 for(size_t i=0;i<f->online_count;i++){unsigned id=(unsigned)f->online[i];if(online[id])inconsistent=1;online[id]=1;}
 for(size_t i=0;i<f->allowed_count;i++){unsigned id=(unsigned)f->allowed[i];if(allowed[id]||!online[id])inconsistent=1;allowed[id]=1;}
 free(online);free(allowed);
 if(inconsistent)return result(2,0,"CPU_SET_INCONSISTENT");
 /* The collector emits one CPU row per online ID in that exact order. Once
  * set uniqueness has been checked above, this shape proves a unique row
  * without rescanning the complete CPU table at every online ID. Arbitrary
  * external fact vectors retain the original duplicate and reason ordering. */
 int same_order=f->cpu_count==f->online_count;
 if(same_order)for(size_t i=0;i<f->online_count;i++)
  if(f->cpus[i].id!=f->online[i]){same_order=0;break;}
 int missing=0,heterogeneous=0;unsigned first_impl=0,first_part=0;int have_first=0;
 for(size_t i=0;i<f->online_count;i++) {
  const KadTargetCpu *cpu=same_order?&f->cpus[i]:NULL;
  if(!same_order)for(size_t k=0;k<f->cpu_count;k++)if(f->cpus[k].id==f->online[i]) {
   if(cpu)return result(2,0,"CPU_DUPLICATE");
   cpu=&f->cpus[k];
  }
  if(!cpu||!cpu->valid){missing=1;continue;}
  unsigned impl=(unsigned)(cpu->midr>>24)&255u,part=(unsigned)(cpu->midr>>4)&4095u;
  unsigned variant=(unsigned)(cpu->midr>>20)&15u,rev=(unsigned)cpu->midr&15u;
  if(!have_first){first_impl=impl;first_part=part;have_first=1;}
  else if(first_impl!=impl||first_part!=part)heterogeneous=1;
  int found=0;
  for(size_t k=0;k<sizeof(kad_platform_entries)/sizeof(kad_platform_entries[0]);k++) {
   const KadPlatformPolicyEntry *e=&kad_platform_entries[k];
   if(e->implementer!=impl||e->part!=part)continue;
   found=1;
   if(e->state==1)return result(1,0,"CPU_KNOWN_DENIED");
   if(e->state!=0||variant<e->variant_min||variant>e->variant_max||rev<e->revision_min||rev>e->revision_max)missing=1;
  }
  if(!found)missing=1;
 }
 if(missing)return result(2,0,"CPU_UNKNOWN_OR_MISSING");
 if(heterogeneous)return result(2,0,"HETEROGENEOUS_DOMAIN");
 if(!f->hwcap_valid||!f->hwcap2_valid)return result(2,0,"HWCAP_UNAVAILABLE");
 if((f->hwcap&kad_platform_required_hwcap)!=kad_platform_required_hwcap||(f->hwcap2&kad_platform_required_hwcap2)!=kad_platform_required_hwcap2)return result(1,0,"HWCAP_INSUFFICIENT");
 return result(0,0,"NATIVE_DOMAIN_MATCH");
}
#ifdef KAD_PLATFORM_EMBED
static int read_text(const char *path,char *buffer,size_t capacity) {
 if(capacity<2)return 0;
 int fd=open(path,O_RDONLY|O_CLOEXEC);if(fd<0)return 0;
 size_t n=0;int ok=1,eof=0;
 while(n<capacity-1) {
  ssize_t got=read(fd,buffer+n,capacity-1-n);
  if(got<0){if(errno==EINTR)continue;ok=0;break;}
  if(!got){eof=1;break;}n+=(size_t)got;
 }
 if(ok&&!eof) {
  char extra;ssize_t got;
  do {got=read(fd,&extra,1);}while(got<0&&errno==EINTR);
  ok=got==0;
 }
 if(close(fd))ok=0;
 ok=ok&&!memchr(buffer,0,n);buffer[n]=0;return ok;
}
#endif
int kad_platform_os_parse(const char *raw,char *os,size_t oc,char *version,size_t vc) {
 char id[128]="",release[128]="",pretty[256]="";unsigned seen=0;
 if(!raw||oc<12||vc<12)return 0;
 snprintf(os,oc,"UNAVAILABLE");snprintf(version,vc,"UNAVAILABLE");
 const char *at=raw;
 while(*at) {
  const char *end=strchr(at,'\n');if(!end)end=at+strlen(at);
  size_t n=(size_t)(end-at);if(n&&at[n-1]=='\r')n--;
  char line[512];if(n>=sizeof(line))return 0;memcpy(line,at,n);line[n]=0;
  char *eq=strchr(line,'=');
  if(eq) {
   *eq=0;char *v=eq+1,*dest=NULL;unsigned bit=0;size_t cap=0;
   if(!strcmp(line,"ID")){dest=id;cap=sizeof(id);bit=1;}
   if(!strcmp(line,"VERSION_ID")){dest=release;cap=sizeof(release);bit=2;}
   if(!strcmp(line,"PRETTY_NAME")){dest=pretty;cap=sizeof(pretty);bit=4;}
   if(dest) {
    if(seen&bit)return 0;
    seen|=bit;size_t len=strlen(v);
    if(len>=2&&((v[0]=='"'&&v[len-1]=='"')||(v[0]=='\''&&v[len-1]=='\''))){v[len-1]=0;v++;len-=2;}
    if(len>=cap)return 0;
    memcpy(dest,v,len+1);
   }
  }
  at=*end?end+1:end;
 }
 if((seen&1)&&id[0])snprintf(os,oc,"%s",id);
 if(seen!=7||!id[0]||!release[0])return 0;
 const char *sp[]={"SP1","SP3"};
 for(size_t i=0;i<2;i++) {
  char exact[256];int n=snprintf(exact,sizeof(exact),"openEuler %s (LTS-%s)",release,sp[i]);
  if(n<0||(size_t)n>=sizeof(exact))return 0;
  if(!strcmp(exact,pretty)){if(snprintf(version,vc,"%s-%s",release,sp[i])>=(int)vc)return 0;return 1;}
 }
 return 0;
}
#ifdef KAD_PLATFORM_EMBED
static int cpu_set(const char *text,uint64_t *ids,size_t *count) {
 *count=0;const char *p=text;
 while(*p&&!isspace((unsigned char)*p)) {
  if(!isdigit((unsigned char)*p))return 0;
  errno=0;char *end;unsigned long long a=kad_platform_strtoull(p,&end,10),b=a;
  if(errno||a>=LIMIT)return 0;
  p=end;
  if(*p=='-'){p++;if(!isdigit((unsigned char)*p))return 0;errno=0;b=kad_platform_strtoull(p,&end,10);if(errno||b>=LIMIT||b<a)return 0;p=end;}
  for(unsigned long long c=a;c<=b;c++){if(*count>=LIMIT)return 0;if(ids)ids[*count]=c;(*count)++;}
  if(*p==','){p++;if(!isdigit((unsigned char)*p))return 0;}else break;
 }
 while(isspace((unsigned char)*p))p++;
 return !*p&&*count!=0;
}
static int read_midr(uint64_t id,uint64_t *midr) {
 if(id>=LIMIT)return 0;
 char path[128],buf[64];snprintf(path,sizeof(path),"/sys/devices/system/cpu/cpu%llu/regs/identification/midr_el1",(unsigned long long)id);
 if(!read_text(path,buf,sizeof(buf)))return 0;
 const char *start=buf;while(isspace((unsigned char)*start))start++;
 if(start[0]!='0'||(start[1]!='x'&&start[1]!='X'))return 0;
 size_t digits=0;while(isxdigit((unsigned char)start[2+digits]))digits++;
 if(!digits||digits>16)return 0;
 errno=0;char *end;unsigned long long value=kad_platform_strtoull(start,&end,0);
 if(errno||end!=start+2+digits||value>UINT32_MAX)return 0;
 while(isspace((unsigned char)*end))end++;
 if(*end)return 0;
 *midr=value;return 1;
}
/* CPU observations and storage are local to each invocation. */
void __kad_platform_guard(void) {
 KadTargetFacts f={0};struct utsname u={0};char os[128],version[128],raw[8192],first[65536],after[65536];
 f.arch=uname(&u)==0?u.machine:"UNAVAILABLE";f.os=os;f.version=version;
 snprintf(os,sizeof(os),"UNAVAILABLE");snprintf(version,sizeof(version),"UNAVAILABLE");
 if(KAD_PLATFORM_LINUX_ABI) {
  f.environment_valid=!strcmp(u.sysname,"Linux");
  snprintf(os,sizeof(os),"linux");snprintf(version,sizeof(version),"native-abi");
 } else if(read_text("/etc/os-release",raw,sizeof(raw)))f.environment_valid=kad_platform_os_parse(raw,os,sizeof(os),version,sizeof(version));
 size_t count=0;
 int online_valid=read_text("/sys/devices/system/cpu/online",first,sizeof(first))&&cpu_set(first,NULL,&count);
 uint64_t *online=online_valid?calloc(count,sizeof(*online)):NULL,*allowed=NULL;
 KadTargetCpu *cpus=online_valid?calloc(count,sizeof(*cpus)):NULL;
 size_t bytes=CPU_ALLOC_SIZE(LIMIT);cpu_set_t *mask=CPU_ALLOC(LIMIT),*last=CPU_ALLOC(LIMIT);
 f.online=online;f.cpus=cpus;
 if(online&&cpus&&mask&&last&&cpu_set(first,online,&f.online_count)) {
  CPU_ZERO_S(bytes,mask);
  if(sched_getaffinity(0,bytes,mask)==0) {
   size_t allowed_count=(size_t)CPU_COUNT_S(bytes,mask);
   allowed=calloc(allowed_count?allowed_count:1,sizeof(*allowed));f.allowed=allowed;
   if(allowed)for(unsigned i=0;i<LIMIT&&f.allowed_count<allowed_count;i++)
    if(CPU_ISSET_S(i,bytes,mask))allowed[f.allowed_count++]=i;
   f.sets_valid=allowed!=NULL;f.cpu_count=f.online_count;
   for(size_t i=0;i<f.online_count;i++){cpus[i].id=online[i];cpus[i].valid=read_midr(online[i],&cpus[i].midr);}
   f.stable=read_text("/sys/devices/system/cpu/online",after,sizeof(after))&&!strcmp(first,after);
   for(size_t i=0;i<f.cpu_count;i++)if(cpus[i].valid){uint64_t v=0;if(!read_midr(cpus[i].id,&v)||v!=cpus[i].midr)f.stable=0;}
   CPU_ZERO_S(bytes,last);if(sched_getaffinity(0,bytes,last)!=0||memcmp(mask,last,bytes))f.stable=0;
  }
 }
 errno=0;f.hwcap=getauxval(AT_HWCAP);f.hwcap_valid=errno==0;
 errno=0;f.hwcap2=getauxval(AT_HWCAP2);f.hwcap2_valid=errno==0;
 KadTargetResult r=kad_platform_target_evaluate(&f);
 free(online);free(allowed);free(cpus);if(mask)CPU_FREE(mask);if(last)CPU_FREE(last);
 if(r.state!=0||r.rc) {
  const char *state=r.state==1?"DENIED":"UNKNOWN";
  dprintf(STDERR_FILENO,"KAD_GUARD_REJECT status=%s reason=%s policy=%s sha=%s exit=125\n",state,r.reason,kad_platform_policy_id,kad_platform_policy_sha);
  _exit(125);
 }
}
#ifndef KAD_MAIN_DECISION_GUARD
__attribute__((constructor(101))) static void kad_platform_initialization_barrier(void){__kad_platform_guard();}
#endif
#endif
