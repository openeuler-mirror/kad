/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "../../adapters/oe/product-api-v1.h"
#include <cstring>
namespace kad14 {
inline bool native_key_valid(const char *key) {
  const void *end=std::memchr(key,0,KAD_OE_KEY_BYTES_V1);
  if (!end || key[0]!='-' || !key[1]) return false;
  for (const char *p=key;*p;++p)
    if (!((*p>='a' && *p<='z') || (*p>='A' && *p<='Z')
          || (*p>='0' && *p<='9') || *p=='-' || *p=='_' || *p=='=')) return false;
  return true;
}
inline bool native_scalars_valid(const KadOeScalarV1 *values, uint32_t count) {
  if (count>KAD_OE_SCALARS_MAX_V1 || (count && !values)) return false;
  for (uint32_t i=0;i<count;++i) {
    const auto& v=values[i];
    if (!native_key_valid(v.key) || v.type!=KAD_OE_INT32_V1 || v.reserved
        || !(v.capabilities&KAD_OE_READ_V1) || (v.capabilities&~15u)
        || v.origin>KAD_OE_AUTO_V3 || v.minimum>v.maximum
        || ((v.capabilities&KAD_OE_WRITE_V1)
            && (v.capabilities&(KAD_OE_FUNCTION_V1|KAD_OE_NATIVE_LTO_V1))
               !=(KAD_OE_FUNCTION_V1|KAD_OE_NATIVE_LTO_V1))) return false;
    for (uint32_t j=0;j<i;++j) if (!std::strcmp(v.key,values[j].key)) return false;
  }
  return true;
}
inline const KadOeScalarV1 *native_scalar_find(const KadOeScalarV1 *values,
                                             uint32_t count,const char *key) {
  for (uint32_t i=0;i<count;++i) if (!std::strcmp(values[i].key,key)) return values+i;
  return nullptr;
}
}
