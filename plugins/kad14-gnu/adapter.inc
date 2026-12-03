/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "cgraph.h"
#include "origin.inc"
#include "facts.inc"
#include "install.inc"
namespace {
void *core_handle;
KadGnuLtoV2 lto_decide;
using GuardCompatFn = const KadGuardTextCompatV1* (*)(const KadGuardTextV1*);
GuardCompatFn guard_compat;
kad_lto_origin producer_origin;
bool have_producer_origin, lto_checked, lto_validated, producer_reference_written;
// Keep the link dependency in IR until all input records have been validated.
#if defined (__aarch64__)
static const char consumer_ir_reference[] =
  ".pushsection .kad.consumer.required,\"awR\",%progbits\n"
#else
static const char consumer_ir_reference[] =
  ".pushsection .kad.consumer.required,\"awR\",@progbits\n"
#endif
  ".hidden __kad_v1_consumer_required\n"
  ".quad __kad_v1_consumer_required\n.popsection\n";
static bool consumer_reference_p(const asm_node *node) {
  return node && node->asm_str && TREE_CODE(node->asm_str)==STRING_CST
    && TREE_STRING_LENGTH(node->asm_str)==sizeof consumer_ir_reference
    && !memcmp(TREE_STRING_POINTER(node->asm_str),consumer_ir_reference,sizeof consumer_ir_reference);
}
static void remove_validated_consumer_references() {
  asm_node **link=&symtab->asmnodes,*last=nullptr;
  while(*link) {
    asm_node *node=*link;
    if(consumer_reference_p(node))*link=node->next;
    else {last=node;link=&node->next;}
  }
  symtab->asm_last_node=last;
}

bool core(bool lto) {
  int installed=installed_open();
  if(installed<0) {error("KAD GNU installed component rejected");return false;}
  if (!installed && !core_handle) core_handle=dlopen((component_directory+"/libkad-core.so").c_str(),RTLD_NOW|RTLD_LOCAL);
  if (!installed && !core_handle) { error("KAD cannot load matching GNU Core"); return false; }
  if (!installed) {
    int fd=open((component_directory+"/libkad-core.so").c_str(),O_RDONLY|O_CLOEXEC);
    void *declaration=dlsym(core_handle,"plugin_is_GPL_compatible");
    bool declared=fd>=0 && installed_image(fd,declaration,false);
    if(fd>=0)close(fd);
    if(!declared){error("KAD GNU Core lacks a matching GPL compatibility declaration");return false;}
  }
  auto attach=reinterpret_cast<Kad14CompilerAttachFnV1>(installed?installed_symbol("kad14_compiler_attach_v1"):dlsym(core_handle,"kad14_compiler_attach_v1"));
  if(!attach || attach(&compiler_abi)) {error("KAD GNU native compiler ABI rejected");return false;}
  guard_compat=reinterpret_cast<GuardCompatFn>(installed?installed_symbol("kad14_guard_compat_v1"):dlsym(core_handle,"kad14_guard_compat_v1"));
  if (lto) {
    lto_decide=reinterpret_cast<KadGnuLtoV2>(installed?installed_symbol("kad_gnu_lto_v2"):dlsym(core_handle,"kad_gnu_lto_v2"));
    if (!lto_decide) { error("KAD GNU LTO Core ABI unavailable"); return false; }
  } else {
    decide=reinterpret_cast<KadGnuFrontendDecideV1>(installed?installed_symbol("kad_gnu_frontend_decide_v1"):dlsym(core_handle,"kad_gnu_frontend_decide_v1"));
    if (!decide) { error("KAD GNU Core ABI unavailable"); return false; }
  }
  return true;
}
void plan() {
  if (planned) return;
  planned=true;
  if(ifcvt==1 && installed_open()<0) {
    error("KAD GNU installed explicit algorithm component rejected");return;
  }
  if (in_lto_p || flag_wpa || flag_ltrans) {
    enabled=ifcvt==1;
    if (diagnostics) fprintf(stderr,"KAD14_GNU LTO deferred wpa=%u ltrans=%u output=%d\n",unsigned(flag_wpa!=nullptr),unsigned(flag_ltrans),int(flag_lto_linker_output));
    return;
  }
  if (automatic_off || ifcvt==0 || ifcvt==1) { enabled=ifcvt==1; return; }
  KadGnuFrontendRequestV1 r=request_facts();
  if (r.frontend.lto) {
    if (!core(true)) return;
    KadGnuLtoRequestV2 input={}; input.size=sizeof input; input.abi_version=2;
    input.operation=KAD_GNU_LTO_PRODUCE_V2; input.frontend=r;
    KadGnuLtoResponseV2 out={}; out.size=sizeof out; out.abi_version=2;
    if (lto_decide(&input,&out) || out.size<sizeof out || out.abi_version!=2
        || (out.selected&~1u) || out.main_obligation!=out.selected) {
      error("KAD GNU Core rejected LTO producer"); return;
    }
    enabled=out.selected!=0; main_obligation=out.main_obligation!=0; guard=out.guard;
    if (out.selected) {
      if (!valid_record(out.origin)) { error("KAD GNU invalid producer provenance"); return; }
      producer_origin=out.origin; have_producer_origin=true;
    }
  } else {
    if (!core(false)) return;
    KadGnuFrontendResponseV1 out={}; out.size=sizeof out; out.abi_version=1;
    if (decide(&r,&out) || out.size<sizeof out || out.abi_version!=1
        || (out.selected&~1u) || out.main_obligation!=out.selected) {
      error("KAD GNU Core rejected frontend request"); return;
    }
    enabled=out.selected!=0; main_obligation=out.main_obligation!=0; guard=out.guard;
  }
  if (diagnostics) fprintf(stderr,"KAD14_GNU plan selected=%u main=%u producer=%u\n",unsigned(enabled),unsigned(main_obligation),unsigned(have_producer_origin));
}
}
static const KadGuardTextV1 *kad_frontend_guard() { return guard; }
static const KadGuardTextCompatV1 *kad_frontend_guard_compat(const KadGuardTextV1* primary) {
  return guard_compat ? guard_compat(primary) : nullptr;
}
static bool kad_frontend_selected() { plan(); return main_obligation; }
static bool kad_frontend_lto_validated() { return lto_validated; }
static void kad_frontend_record_origins() {
  if (!have_producer_origin || in_lto_p) return;
  cgraph_node *node;
  unsigned recorded=0;
  FOR_EACH_DEFINED_FUNCTION(node) {
    if (lookup_attribute(output_role,DECL_ATTRIBUTES(node->decl))
        || !kad_lto_write_origin(node->decl,producer_origin))
      error("KAD GNU cannot record producer function provenance");
    else ++recorded;
  }
  if(flag_generate_lto && recorded) {
    symtab->finalize_toplevel_asm(build_string(sizeof consumer_ir_reference,consumer_ir_reference));
    producer_reference_written=true;
  }
}
#include "main.inc"
static void verify_lto_inputs() {
  if (!(in_lto_p || flag_wpa || flag_ltrans) || lto_checked) return;
  lto_checked=true;
  unsigned controlled=0,core_calls=0,protected_mains=0;
  bool unprotected_main=false,consumer_reference=false;
  for(asm_node *node=symtab->first_asm_symbol();node;node=node->next)
    consumer_reference|=consumer_reference_p(node);
  struct Consumption {
    std::string text[3]; uint32_t fields[7]; const KadGuardTextV1 *resource;
    bool same(const Consumption &r) const {
      for(unsigned i=0;i<3;++i)if(text[i]!=r.text[i])return false;
      for(unsigned i=0;i<7;++i)if(fields[i]!=r.fields[i])return false;
      return true;
    }
  };
  // One callback, one immutable Core handle. Every tree record and role is
  // still parsed; only identical complete origins share a consume decision.
  std::vector<Consumption> consumed;
  cgraph_node *node;
  FOR_EACH_DEFINED_FUNCTION(node) {
    kad_lto_origin origin={};
    auto state=kad_lto_read_origin(node->decl,&origin);
    bool role=lookup_attribute(main_identity,DECL_ATTRIBUTES(node->decl));
    bool output_role_present=lookup_attribute(output_role,DECL_ATTRIBUTES(node->decl));
    bool guard_definition=lookup_attribute(guard_identity,DECL_ATTRIBUTES(node->decl));
    bool guard_reference=false;
    for(cgraph_edge *edge=node->callees;edge;edge=edge->next_callee)
      if (lookup_attribute(guard_identity,DECL_ATTRIBUTES(edge->callee->decl))) guard_reference=true;
    if (guard_definition || state==KAD_LTO_INVALID
        || ((role || guard_reference || output_role_present) && state!=KAD_LTO_VALID)) {
      error("KAD GNU damaged controlled function provenance"); continue;
    }
    if (state!=KAD_LTO_VALID) {
      if(program_main_p(node->decl) && !node->in_other_partition)unprotected_main=true;
      continue;
    }
    ++controlled;
    bool witness=lookup_attribute(output_role,DECL_ATTRIBUTES(node->decl));
    bool known=flag_lto_linker_output==LTO_LINKER_OUTPUT_EXEC || flag_lto_linker_output==LTO_LINKER_OUTPUT_PIE;
    bool inherited=flag_ltrans && flag_lto_linker_output==LTO_LINKER_OUTPUT_UNKNOWN;
    if ((!known && !inherited) || (inherited && !output_witness(node->decl,origin,LTO_LINKER_OUTPUT_UNKNOWN))
        || (witness && !flag_ltrans) || (known && witness && !output_witness(node->decl,origin,flag_lto_linker_output))) {
      error("KAD GNU controlled LTO requires executable or PIE output"); continue;
    }
    Consumption key={{origin.tcid,origin.combination,origin.recipe},
      {origin.scenarios,origin.prepare,origin.generate,origin.use,origin.actions,origin.restrictions,origin.main_obligation},nullptr};
    for(const auto &previous:consumed)if(previous.same(key)) {key.resource=previous.resource;break;}
    if(!key.resource) {
      if (!core(true)) continue;
      KadGnuLtoRequestV2 input={}; input.size=sizeof input; input.abi_version=2;
      input.operation=KAD_GNU_LTO_CONSUME_V2; input.frontend=request_facts(); input.origin=origin;
      input.frontend.frontend.output_allows_auto=1; // Actual checked output/witness above.
      KadGnuLtoResponseV2 out={}; out.size=sizeof out; out.abi_version=2;
      ++core_calls;
      int status=lto_decide(&input,&out);
      if (diagnostics && status) fprintf(stderr,"KAD14_GNU LTO Core status=%d\n",status);
      if (status || out.size<sizeof out || out.abi_version!=2
          || out.selected || out.main_obligation!=1 || !resource_valid_p(out.guard)) {
        error("KAD GNU Core rejected controlled LTO provenance"); continue;
      }
      key.resource=out.guard; consumed.push_back(key);
    }
    if (guard && (strcmp(guard->entry_symbol,key.resource->entry_symbol)
                  || strcmp(guard->contract_digest,key.resource->contract_digest))) {
      error("KAD GNU mixed guard identities"); continue;
    }
    guard=key.resource;
    if (flag_wpa && !write_output_witness(node->decl,origin)) {
      error("KAD GNU cannot record validated WPA output"); continue;
    }
    if (program_main_p(node->decl) || role) {
      // This origin has passed the Core consume decision above.  The unit-wide
      // latch is deliberately not set until every function has been visited.
      // Keep the global primary unchanged for independently checked helpers.
      const auto* main_guard=select_main_guard(guard,node->decl,true);
      if (!program_main_p(node->decl) || !main_guard) {
        error("KAD GNU selected main role is missing or damaged"); continue;
      }
      unsigned calls=0;
      for(cgraph_edge *edge=node->callees;edge;edge=edge->next_callee) {
        tree decl=edge->callee->decl;
        bool tagged=lookup_attribute(guard_identity,DECL_ATTRIBUTES(decl));
        bool named=!strcmp(IDENTIFIER_POINTER(DECL_ASSEMBLER_NAME(decl)),main_guard->entry_symbol);
        if (!tagged && !named) continue;
        if (!identity_matches(decl,guard_identity,main_guard) || !DECL_EXTERNAL(decl)
            || !TREE_PUBLIC(decl) || !DECL_ARTIFICIAL(decl) || TREE_READONLY(decl)
            || DECL_PURE_P(decl) || TYPE_ARG_TYPES(TREE_TYPE(decl))!=void_list_node
            || TREE_TYPE(TREE_TYPE(decl))!=void_type_node) { error("KAD GNU selected guard role is damaged"); continue; }
        ++calls;
      }
      if (calls!=1) error("KAD GNU selected main requires exactly one owned guard call");
      else if(!node->in_other_partition)++protected_mains;
    }
  }
  if(consumer_reference && !controlled)
    error("KAD GNU controlled input lacks producer provenance");
  if(controlled && !flag_ltrans && !consumer_reference)
    error("KAD GNU controlled input lacks its release consumer reference");
  if(controlled && !flag_ltrans && protected_mains!=1)
    error("KAD GNU controlled input requires a protected IR main; recompile the main source");
  if(controlled && unprotected_main)
    error("KAD GNU controlled input requires a protected main; recompile the main source");
  if(seen_error())return;
  lto_validated=controlled!=0;
  if(lto_validated)remove_validated_consumer_references();
  if (diagnostics) fprintf(stderr,"KAD14_GNU LTO validated=%u core_calls=%u wpa=%u ltrans=%u\n",controlled,core_calls,unsigned(flag_wpa!=nullptr),unsigned(flag_ltrans));
}
static void register_main_passes(const char *name) {
  register_callback(name,PLUGIN_START_UNIT,[](void*,void*){plan();},nullptr);
  register_callback(name,PLUGIN_PASS_EXECUTION,[](void*,void*) {
    if((in_lto_p || flag_wpa || flag_ltrans) && !lto_checked) {
      cgraph_node *node; FOR_EACH_DEFINED_FUNCTION(node) { verify_lto_inputs(); break; }
    }
  },nullptr);
  register_callback(name,PLUGIN_ALL_IPA_PASSES_START,[](void*,void*){if(flag_ltrans) verify_lto_inputs();},nullptr);
  register_callback(name,PLUGIN_FINISH_UNIT,[](void*,void*) {
    // Native incremental LTO bypasses the optimization-pass callbacks. It is
    // unsupported for controlled input; still reject it if trees are loaded.
    if(in_lto_p || flag_wpa || flag_ltrans) { verify_lto_inputs(); return; }
    cgraph_node *node;FOR_EACH_DEFINED_FUNCTION(node)
      if(lookup_attribute(output_role,DECL_ATTRIBUTES(node->decl)))
        error("KAD GNU unexpected WPA output role in source producer");
    // Native-only late output: never serialize this reference into LTO IR.
    if (flag_generate_lto && producer_reference_written) {
#if SUPPORTS_SHF_GNU_RETAIN
      section *previous=in_section;
      switch_to_section(get_section(".kad.consumer.required",SECTION_WRITE|SECTION_RETAIN,nullptr));
      assemble_align(POINTER_SIZE);
      const char *symbol="__kad_v1_consumer_required";
      fputs("\t.hidden ",asm_out_file);assemble_name_raw(asm_out_file,symbol);fputc('\n',asm_out_file);
      assemble_integer(gen_rtx_SYMBOL_REF(Pmode,symbol),POINTER_SIZE/BITS_PER_UNIT,POINTER_SIZE,1);
      if(previous)switch_to_section(previous);
#else
      error("controlled LTO requires retained-section assembler support");
#endif
    }
  },nullptr);
  register_pass_info early={};
  early.pass=make_pass_kad_main(g); early.reference_pass_name="profile";
  early.ref_pass_instance_number=1; early.pos_op=PASS_POS_INSERT_AFTER;
  register_callback(name,PLUGIN_PASS_MANAGER_SETUP,nullptr,&early);
  register_pass_info late={};
  late.pass=make_pass_kad_main_reanchor(g); late.reference_pass_name="*warn_function_noreturn";
  late.ref_pass_instance_number=1; late.pos_op=PASS_POS_INSERT_AFTER;
  register_callback(name,PLUGIN_PASS_MANAGER_SETUP,nullptr,&late);
}
