// SPDX-License-Identifier: GPL-3.0-or-later
#include <cstdio>
#include <cstring>
#include <type_traits>

union tree_node;
typedef tree_node *tree;
#include "oe-compiler-extension.h"

extern "C" { int plugin_is_GPL_compatible; }

#ifdef KAD_DRIVER_DISPATCH
using role_entry = oe_driver_entry;
#else
using role_entry = oe_frontend_entry;
#endif

using role_function = std::remove_pointer<role_entry>::type;

#define KAD_ROLE(name) \
  extern "C" const oe_extension_layout name ## _layout; \
  extern "C" role_function name;
#include "kad-role-variants.inc"
#undef KAD_ROLE

namespace
{
struct variant
{
  const oe_extension_layout *layout;
  role_entry entry;
};

const variant variants[] = {
#define KAD_ROLE(name) { &name ## _layout, name },
#include "kad-role-variants.inc"
#undef KAD_ROLE
};

role_entry
select_role (const oe_extension_layout *host)
{
  if (host)
    for (const variant &v : variants)
      if (!std::memcmp (host, v.layout, sizeof *host))
        return v.entry;
  return nullptr;
}
}

#ifdef KAD_DRIVER_DISPATCH
extern "C" bool
kad14_oe_driver_extension_v1 (const oe_extension_layout *host,
                              const oe_driver_facts *facts, oe_driver_plan *plan)
{
  role_entry entry = select_role (host);
  return entry && entry (host, facts, plan);
}
#else
extern "C" const oe_frontend_hooks *
kad14_oe_frontend_extension_v1 (const oe_extension_layout *host,
                                const oe_option_executor *executor)
{
  role_entry entry = select_role (host);
  return entry ? entry (host, executor) : nullptr;
}
#endif
