/* GNU G1 is adapted from the unsigned case of the openEuler GCC rule at
   b70584ea96ef5c9503b89a8a0b54234c9163d697, gcc/match.pd:5867-5893.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include "gcc-plugin.h"
#include "plugin-version.h"
#include "target.h"
#include "kad14/compatibility.h"
#include <link.h>
#include <sys/stat.h>
#include "tree.h"
#include "tree-pass.h"
#include "context.h"
#include "function.h"
#include "basic-block.h"
#include "gimple.h"
#include "gimple-iterator.h"
#include "gimple-expr.h"
#include "ssa.h"
#include "tree-ssa.h"
#include "tree-ssanames.h"
#include "ssa-iterators.h"
#include "fold-const.h"
#include "tree-cfg.h"
#include "diagnostic-core.h"
#include <cstdio>
#include <cstring>
#include "opts.h"
#include "flags.h"
#include "langhooks.h"
#include "toplev.h"
#include "tm.h"
#include "product-bridge-v2.h"
#include <dlfcn.h>
#include <string>
#include <vector>
#include "stringpool.h"
#include "attribs.h"

#if defined(KAD14_INSTALLED_ADAPTER) && KAD14_INSTALLED_ADAPTER
#include "host-pairing.inc"
#endif

int plugin_is_GPL_compatible;

namespace {
bool enabled = false;
 bool diagnostics = false;
bool automatic_off = false;
int ifcvt = -1;
bool planned;
KadGnuFrontendDecideV1 decide;
const KadGuardTextV1 *guard;
bool main_obligation;
std::string component_directory;
void plan();
unsigned long long total_candidates = 0;
unsigned long long total_transforms = 0;

bool unsigned_word_type(tree t)
{
  return TREE_CODE(t) == INTEGER_TYPE && TYPE_UNSIGNED(t)
         && !TYPE_SATURATING(t)
         && (TYPE_PRECISION(t) == 32 || TYPE_PRECISION(t) == 64);
}

bool comparison_code(enum tree_code c)
{
  return c == EQ_EXPR || c == NE_EXPR || c == LT_EXPR || c == LE_EXPR
         || c == GT_EXPR || c == GE_EXPR;
}

bool ordinary_integer(tree x)
{
  tree t = TREE_TYPE(x);
  return INTEGRAL_TYPE_P(t) && !TYPE_SATURATING(t)
         && TYPE_PRECISION(t) <= 64
         && (TREE_CODE(x) == SSA_NAME || TREE_CODE(x) == INTEGER_CST);
}

gimple *only_assignment(basic_block bb)
{
  if (!gimple_seq_empty_p(phi_nodes(bb)))
    return nullptr;
  gimple *found = nullptr;
  for (gimple_stmt_iterator it = gsi_start_bb(bb); !gsi_end_p(it); gsi_next(&it)) {
    gimple *s = gsi_stmt(it);
    if (is_gimple_debug(s) || gimple_code(s) == GIMPLE_LABEL
        || gimple_code(s) == GIMPLE_NOP)
      continue;
    if (found || !is_gimple_assign(s) || gimple_has_volatile_ops(s)
        || gimple_vuse(s) || gimple_vdef(s))
      return nullptr;
    found = s;
  }
  return found;
}

tree append_assign(gimple_seq *seq, tree type, enum tree_code code,
                   tree a, tree b = nullptr)
{
  tree name = make_temp_ssa_name(type, nullptr, "kad_g1");
  gassign *stmt = b ? gimple_build_assign(name, code, a, b)
                    : gimple_build_assign(name, code, a);
  SSA_NAME_DEF_STMT(name) = stmt;
  gimple_seq_add_stmt(seq, stmt);
  return name;
}

bool abnormal_name(tree operand)
{
  return TREE_CODE(operand) == SSA_NAME && SSA_NAME_OCCURS_IN_ABNORMAL_PHI(operand);
}

/* Exactly one conditional arm has exactly one pure binary assignment, the
   other is the direct edge to a join containing exactly one PHI.  We keep
   the branch and its old pure computation; existing GNU cleanup removes
   them later.  Only the PHI result is replaced with unsigned arithmetic. */
bool visit_join(basic_block join, bool &candidate)
{
  candidate = false;
  if (EDGE_COUNT(join->preds) != 2)
    return false;
  gphi_iterator pi = gsi_start_phis(join);
  if (gsi_end_p(pi))
    return false;
  gphi *phi = pi.phi();
  gphi_iterator next = pi;
  gsi_next(&next);
  if (!gsi_end_p(next) || gimple_phi_num_args(phi) != 2)
    return false;
  tree result = gimple_phi_result(phi);
  tree type = TREE_TYPE(result);
  if (!unsigned_word_type(type) || abnormal_name(result))
    return false;

  edge direct = nullptr, via = nullptr, to_middle = nullptr;
  basic_block cond_bb = nullptr, middle = nullptr;
  gimple *operation = nullptr;
  for (unsigned i = 0; i != 2; ++i) {
    edge d = EDGE_PRED(join, i);
    edge v = EDGE_PRED(join, 1 - i);
    basic_block c = d->src, m = v->src;
    /* A loop header can otherwise look like a triangle with its own direct
       edge.  Values defined by its condition must not be hoisted to the
       start of that same block.  Only three distinct blocks are accepted. */
    if (c == join || m == join || c == m)
      continue;
    if (EDGE_COUNT(c->succs) != 2 || !single_pred_p(m)
        || !single_succ_p(m) || single_succ(m) != join
        || single_pred(m) != c)
      continue;
    gimple *op = only_assignment(m);
    if (!op)
      continue;
    direct = d;
    via = v;
    cond_bb = c;
    middle = m;
    operation = op;
    to_middle = single_pred_edge(m);
    break;
  }
  if (!operation || (direct->flags & (EDGE_ABNORMAL | EDGE_EH))
      || (via->flags & (EDGE_ABNORMAL | EDGE_EH))
      || (to_middle->flags & (EDGE_ABNORMAL | EDGE_EH)))
    return false;
  gimple_stmt_iterator last_it = gsi_last_bb(cond_bb);
  gimple *last = gsi_end_p(last_it) ? nullptr : gsi_stmt(last_it);
  if (!last || gimple_code(last) != GIMPLE_COND
      || gimple_has_volatile_ops(last))
    return false;
  gcond *condition = as_a<gcond *>(last);
  enum tree_code cmp = gimple_cond_code(condition);
  tree cl = gimple_cond_lhs(condition), cr = gimple_cond_rhs(condition);
  if (!comparison_code(cmp) || !ordinary_integer(cl) || !ordinary_integer(cr)
      || abnormal_name(cl) || abnormal_name(cr))
    return false;
  if (!(to_middle->flags & (EDGE_TRUE_VALUE | EDGE_FALSE_VALUE)))
    return false;
  enum tree_code op = gimple_assign_rhs_code(operation);
  if (op != PLUS_EXPR && op != MINUS_EXPR && op != BIT_IOR_EXPR && op != BIT_XOR_EXPR)
    return false;
  if (gimple_assign_rhs_class(operation) != GIMPLE_BINARY_RHS)
    return false;
  tree value = gimple_assign_lhs(operation);
  tree base = gimple_assign_rhs1(operation);
  tree constant = gimple_assign_rhs2(operation);
  if (TREE_CODE(value) != SSA_NAME || abnormal_name(value) || abnormal_name(base)
      || !has_single_use(value)
      || !types_compatible_p(type, TREE_TYPE(value))
      || !types_compatible_p(type, TREE_TYPE(base))
      || (TREE_CODE(base) != SSA_NAME && TREE_CODE(base) != INTEGER_CST)
      || TREE_CODE(constant) != INTEGER_CST
      || !types_compatible_p(type, TREE_TYPE(constant)))
    return false;
  if (TREE_CODE(base) == SSA_NAME && !SSA_NAME_IS_DEFAULT_DEF(base)) {
    basic_block def_bb = gimple_bb(SSA_NAME_DEF_STMT(base));
    if (def_bb == middle || def_bb == join)
      return false;
  }
  if (PHI_ARG_DEF_FROM_EDGE(phi, via) != value
      || !operand_equal_p(PHI_ARG_DEF_FROM_EDGE(phi, direct), base, 0))
    return false;

  candidate = true;
  if (!integer_pow2p(constant))
    return false;
  int shift = tree_log2(constant);
  if (shift < 0 || shift >= TYPE_PRECISION(type))
    return false;
  if (!enabled)
    return false;

  gimple_seq seq = nullptr;
  tree truth = append_assign(&seq, boolean_type_node, cmp, cl, cr);
  if (to_middle->flags & EDGE_FALSE_VALUE)
    truth = append_assign(&seq, boolean_type_node, BIT_XOR_EXPR,
                          truth, boolean_true_node);
  tree amount = append_assign(&seq, type, NOP_EXPR, truth);
  if (shift)
    amount = append_assign(&seq, type, LSHIFT_EXPR, amount,
                           build_int_cst(integer_type_node, shift));
  tree replacement = append_assign(&seq, type, op, base, amount);
  gimple_stmt_iterator pos = gsi_after_labels(join);
  gsi_insert_seq_before(&pos, seq, GSI_SAME_STMT);
  replace_uses_by(result, replacement);
  remove_phi_node(&pi, true);
  return true;
}

const pass_data data = {
  GIMPLE_PASS, "kad_g1", OPTGROUP_NONE, TV_NONE,
  PROP_cfg | PROP_ssa, 0, 0, 0, 0
};

class probe_pass : public gimple_opt_pass {
public:
  explicit probe_pass(gcc::context *ctx) : gimple_opt_pass(data, ctx) {}
  bool gate(function *) final override {
    plan();
    return enabled && (ifcvt == 1 ? optimize >= 1
                                : optimize >= 3 && !optimize_size
                                  && flag_if_conversion && flag_if_conversion2);
  }
  unsigned int execute(function *fun) final override {
    unsigned long long candidates = 0, transforms = 0;
    basic_block bb;
    FOR_EACH_BB_FN(bb, fun) {
      bool candidate;
      if (visit_join(bb, candidate))
        ++transforms;
      if (candidate)
        ++candidates;
    }
    total_candidates += candidates;
    total_transforms += transforms;
    const char *name = DECL_NAME(fun->decl)
                       ? IDENTIFIER_POINTER(DECL_NAME(fun->decl)) : "<unnamed>";
    if (diagnostics) std::fprintf(stderr,
      "KAD14_G1 function=%s mode=%s candidates=%llu transforms=%llu\n",
      name, enabled ? "on" : "off", candidates, transforms);
    return transforms ? TODO_update_ssa | TODO_cleanup_cfg : 0;
  }
};

void finish(void *, void *)
{
  if (diagnostics) std::fprintf(stderr, "KAD14_G1 total mode=%s candidates=%llu transforms=%llu\n",
               enabled ? "on" : "off", total_candidates, total_transforms);
}
} // namespace

namespace {
Kad14CompilerAttachV1 compiler_abi{};
bool compatible_runtime_abi() {
  compiler_abi={sizeof compiler_abi,1,1,
    unsigned(in_lto_p || flag_wpa || flag_ltrans ? 2:1),14,3,0,KAD14_CONTROLLED_FORMAT_ABI,
    sizeof(void*),sizeof(long),1,0,
    {sizeof(global_options),sizeof(global_options_set),sizeof(targetm),sizeof(integer_types)}};
  const char *names[]={"global_options","global_options_set","targetm","integer_types"};
  struct stat self{};if(stat("/proc/self/exe",&self))return false;
  for(unsigned i=0;i<4;++i) {
    void *address=dlsym(RTLD_DEFAULT,names[i]),*extra=nullptr;Dl_info info{};
    if(!address || !dladdr1(address,&info,&extra,RTLD_DL_SYMENT) || !extra || !info.dli_fname)return false;
    auto *symbol=static_cast<const ElfW(Sym)*>(extra);struct stat image{};
    if(ELF64_ST_TYPE(symbol->st_info)!=STT_OBJECT || symbol->st_size!=compiler_abi.objects[i]
       || stat(info.dli_fname,&image) || image.st_dev!=self.st_dev || image.st_ino!=self.st_ino)return false;
  }
  return true;
}
}
#include "backend.h"
#include "rtl.h"
#include "output.h"
#include "adapter.inc"
int plugin_init(plugin_name_args *info, plugin_gcc_version *version)
{
#if defined(KAD14_INSTALLED_ADAPTER) && KAD14_INSTALLED_ADAPTER
  if (!compatible_paired_gnu_host()) {
    std::fprintf(stderr, "KAD14_G1 incompatible GCC build\n");
    return 1;
  }
#endif
  if (!version || !version->basever || std::strcmp(version->basever,"14.3.0") || !compatible_runtime_abi()) {
    std::fprintf(stderr, "KAD14_G1 incompatible GCC build\n");
    return 1;
  }
  for (int i = 0; i < info->argc; ++i) {
    const char *key = info->argv[i].key, *value = info->argv[i].value;
    if (!value) return 1;
    if (!std::strcmp(key, "diagnostics") && !std::strcmp(value, "on")) diagnostics = true;
    else if (!std::strcmp(key, "mode")) {
      if (!std::strcmp(value, "auto")) automatic_off = false;
      else if (!std::strcmp(value, "off")) automatic_off = true;
      else { error("KAD invalid mode"); return 1; }
    } else if (!std::strcmp(key, "ifcvt")) {
      if (!std::strcmp(value, "auto")) ifcvt = -1;
      else if (!std::strcmp(value, "on")) ifcvt = 1;
      else if (!std::strcmp(value, "off")) ifcvt = 0;
      else { error("KAD invalid ifcvt"); return 1; }
    } else { error("KAD unknown plugin argument"); return 1; }
  }
  char *resolved=realpath(info->full_name,nullptr);
  if(!resolved) {error("KAD plugin path cannot be resolved");return 1;}
  std::string filename(resolved);free(resolved);
  size_t slash = filename.rfind('/');
  component_directory = slash == std::string::npos ? "." : filename.substr(0, slash);
  register_pass_info pass_info;
  pass_info.pass = new probe_pass(g);
  pass_info.reference_pass_name = "phiopt";
  pass_info.ref_pass_instance_number = 1;
  pass_info.pos_op = PASS_POS_INSERT_BEFORE;
  register_callback(info->base_name, PLUGIN_PASS_MANAGER_SETUP, nullptr, &pass_info);
  register_callback(info->base_name, PLUGIN_FINISH, finish, nullptr);
  register_main_passes(info->base_name);
  return 0;
}
