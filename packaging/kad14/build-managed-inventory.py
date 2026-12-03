#!/usr/bin/env python3
"""Generate the unsigned inventory for a customer RPM build."""
import argparse
import ctypes
import hashlib
import json
import pathlib
import re
import shutil


class Identity(ctypes.Structure):
 _fields_=[('size',ctypes.c_uint32),('abi',ctypes.c_uint32),('family',ctypes.c_uint32),('arch',ctypes.c_uint32),('development',ctypes.c_uint32),('reserved',ctypes.c_uint32),('version',ctypes.c_char*64),('tcid',ctypes.c_char*65),('combination',ctypes.c_char*65),('recipe',ctypes.c_char*65),('policy',ctypes.c_char*65),('compilers',(ctypes.c_char*65)*6)]
def customer_inventory(root,m,out):
 digest=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
 canonical=lambda v:(json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
 write=lambda name,value:(out/name).write_bytes(canonical(value))
 core=root/'libkad-core.so';lib=ctypes.CDLL(str(core.resolve()));query=lib.kad14_component_identity_v2
 query.argtypes=[ctypes.c_char_p,ctypes.POINTER(Identity)];query.restype=ctypes.c_int32
 header=(pathlib.Path(__file__).resolve().parents[2]/'include/kad14/compatibility-keys.h').read_text(encoding='utf-8')
 keys={}
 for family in ['OE','GNU']:
  found=re.findall(r'^#define KAD14_'+family+r'_COMPAT_KEY "([0-9a-f]{64})"$',header,re.M)
  assert len(found)==1,'missing unique semantic compatibility key: '+family
  keys[family]=found[0]
 libdir=out/'lib';libdir.mkdir();shutil.copyfile(core,libdir/'libkad-core.so');entries={};bindings={}
 for number,family in enumerate(['OE','GNU']):
  key=keys[family];v=Identity();v.size=ctypes.sizeof(v);v.abi=1
  assert query(key.encode(),ctypes.byref(v))==0 and v.family==number and v.arch==0
  text=lambda b:bytes(b).split(b'\0',1)[0].decode()
  assert all(not text(part) for part in v.compilers)
  identity={name:text(getattr(v,name)) for name in ['version','tcid','combination','recipe','policy']}
  assert identity['version']==m['component_version'] and identity['tcid']==key
  entries[key]=dict(family=family,architecture='aarch64',compiler_version='14.3.1' if family=='OE' else '14.3.0',core='core',adapter='gnu-plugin' if family=='GNU' else None,component_version=identity['version'],combination=identity['combination'],recipe=identity['recipe'],policy=identity['policy'])
  bindings[family]=identity
 for src,dest in [(root/'kad.so',libdir/'kad.so'),(root/'native-generation/libkad14-install.so.1.0.0',libdir/'libkad14-install.so.1')]:shutil.copyfile(src,dest)
 loader=m.get('customer_loader_path','/usr/lib64/kad/libkad14-install.so.1')
 (libdir/'install.conf').write_text('schema=kad14.gnu-install/2\nstate-root=/var/lib/kad\nloader='+loader+'\n')
 tcids=[keys[f] for f in ['OE','GNU']]
 write('registry.json',dict(schema='kad14.customer-registry/1',toolchains=entries));write('config.json',dict(schema='kad14.config/1',toolchains=tcids))
 parts=[('core','core','lib/libkad-core.so'),('gnu-plugin','adapter','lib/kad.so'),('gnu-config','tool','lib/install.conf'),('install-bootstrap','tool','lib/libkad14-install.so.1')]
 for role in ['oe-driver','oe-frontend']:
  name=role+'.so'
  shutil.copyfile(root/name,libdir/name)
  parts.append((role,'adapter','lib/'+name))
 write('unsigned-inventory.json',dict(schema='kad14.unsigned-inventory/1',role='native',component_abi=1,components=[dict(id=id,type=kind,path=path,sha256=digest(out/path)) for id,kind,path in parts],registry=dict(path='registry.json',sha256=digest(out/'registry.json')),config=dict(path='config.json',sha256=digest(out/'config.json')),toolchains=tcids))
 write('component-identity.json',dict(schema='kad14.component-bindings/2',version=m['component_version'],core_sha256=digest(core),bindings=bindings,customer_mode=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('components', type=pathlib.Path)
    parser.add_argument('input', type=pathlib.Path)
    parser.add_argument('output', type=pathlib.Path)
    args = parser.parse_args()

    metadata = json.loads(args.input.read_text(encoding='utf-8'))
    if not isinstance(metadata, dict) or metadata.get('customer_mode') is not True:
        parser.error('customer build metadata must set customer_mode to true')

    args.output.mkdir()
    customer_inventory(args.components, metadata, args.output)


if __name__ == '__main__':
    main()
