#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build customer RPM components and their unsigned inventory."""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys


def remove_plugin_runpath(plugin, work):
    """Remove the build SDK's library search path before inventory and signing."""
    def dynamic_tags():
        dynamic = subprocess.check_output(['readelf', '-dW', plugin], text=True)
        entries = re.findall(r'\((NEEDED|RPATH|RUNPATH)\)[^\n]*?\[([^\n]*)\]', dynamic)
        needed = [value for tag, value in entries if tag == 'NEEDED']
        paths = [value for tag, value in entries if tag in ('RPATH', 'RUNPATH')]
        return needed, paths

    needed, paths = dynamic_tags()
    if not paths:
        return
    # Native development SDK specs can add an rpath even when the plugin's
    # link command doesn't request one. Use CMake's ELF install operation
    # to clear the tag and its string without changing the SDK.
    script = work / 'remove-plugin-runpath.cmake'
    script.write_text('file(RPATH_REMOVE FILE "${plugin}")\n', encoding='utf-8')
    subprocess.run(['cmake', '-Dplugin=' + str(plugin), '-P', script], check=True)
    if dynamic_tags() != (needed, []):
        raise ValueError(f'RPATH removal changed the dynamic dependencies of {plugin.name}')
    data = plugin.read_bytes()
    if any(path and os.fsencode(path) in data for path in paths):
        raise ValueError(f'{plugin.name} retains the SDK runtime search path')


def write_gnu_host_pairing(source, build, gcc, gxx, gfortran):
    command = [sys.executable, source / 'plugins/kad14-gnu/build-host-pairing.py',
               '--gcc', gcc, '--gxx', gxx, '--out', build / 'kad14-gnu-paired-hosts.h',
               '--gfortran', gfortran]
    subprocess.run(command, check=True)


def customer_build(m,source,work,jobs,input_path):
 """Build against installed development interfaces, without an SDK payload."""
 def run(cmd):subprocess.run(list(map(str,cmd)),check=True)
 def query(driver,option):
  value=subprocess.check_output([str(driver),option],text=True).strip();path=pathlib.Path(value)
  if not path.is_absolute() or not path.exists():raise ValueError('compiler did not resolve '+option)
  return path
 build=work/'components';guard=work/'guard';compilers={}
 for family,version in [('OE','14.3.1'),('GNU','14.3.0')]:
  stem=family.lower();gcc=pathlib.Path(m.get(stem+'_gcc', '/opt/kad-toolchains/'+stem+'14/bin/gcc')).resolve();gxx=pathlib.Path(m.get(stem+'_gxx', '/opt/kad-toolchains/'+stem+'14/bin/g++')).resolve()
  gfortran=pathlib.Path(m.get(stem+'_gfortran', '/opt/kad-toolchains/'+stem+'14/bin/gfortran')).resolve()
  for driver in [gcc,gxx,gfortran]:
   if subprocess.check_output([str(driver),'-dumpfullversion'],text=True).strip()!=version:raise ValueError('unsupported development compiler version')
   if not subprocess.check_output([str(driver),'-dumpmachine'],text=True).strip().startswith('aarch64'):raise ValueError('native AArch64 development compiler required')
  probe=work/('probe-'+stem);probe.mkdir(parents=True,exist_ok=True)
  for driver,suffix,text in [(gcc,'c','int main(void){return 0;}'),(gxx,'cc','int main(){return 0;}'),(gfortran,'f90','program probe\nend program probe\n')]:
   unit=probe/('probe.'+suffix);unit.write_text(text)
   run([driver,'-fsyntax-only',unit])
  query(gfortran,'-print-prog-name=f951')
  compilers[family]=dict(DRIVER_GCC=gcc,DRIVER_GXX=gxx,CC1=query(gcc,'-print-prog-name=cc1'),CC1PLUS=query(gxx,'-print-prog-name=cc1plus'),LTO1=query(gcc,'-print-prog-name=lto1'),LTO_WRAPPER=query(gcc,'-print-prog-name=lto-wrapper'))
  if family == 'GNU':
   gnu_fortran = gfortran
 run(['python3',source/'guard/generate.py','--policy',source/'src/kad14/policy.json','--compiler',compilers['OE']['DRIVER_GCC'],'--protection-contract','main-decision-v1','--out',guard])
 command=['cmake','-S',source/'src/kad14','-B',build,'-DCMAKE_BUILD_TYPE=Release','-DKAD14_FAMILY=BOTH','-DKAD14_CUSTOMER_COMPATIBILITY=ON','-DKAD14_BUILD_MANAGEMENT=ON','-DKAD14_COMPONENT_VERSION='+m['component_version'],'-DKAD14_GUARD_DIR='+str(guard)]
 command.append('-DKAD14_RELEASE_LISTS=ON')
 for option in ['LTO','G1','GNU_LTO','DRIVER']:command.append('-DKAD14_DEVELOPMENT_'+option+'=ON')
 for option in ['PCXX','AUTO_BOLT']:command.append('-DKAD14_DEVELOPMENT_'+option+'=OFF')
 for family,values in compilers.items():
  stem='KAD14_' if family=='OE' else 'KAD14_GNU_'
  for option,value in values.items():command.append('-D'+stem+option+'='+str(value))
 run(command);run(['cmake','--build',build,'--target','kad14_core','kad14_install','kadctl_native14','--parallel',jobs])
 oe_cxx = pathlib.Path(m.get('oe_extension_cxx', compilers['OE']['DRIVER_GXX'])).resolve(strict=True)
 oe_command=[sys.executable,source/'packaging/community-source/build-oe-extensions.py',
      '--gxx',oe_cxx,
      '--include',m.get('oe_extension_include','/usr/include/gcc-oe14-extension/1'),
      '--source',source/'plugins/kad14-oe','--output',build]
 for include_path in m.get('oe_extension_variant_includes', []):
  oe_command.extend(['--variant-include', include_path])
 run(oe_command)
 if m.get('oe_extension_cxx'):
  for role in ('oe-driver.so', 'oe-frontend.so'):
   remove_plugin_runpath(build / role, work)
 gnu_gcc = compilers['GNU']['DRIVER_GCC']
 gnu_gxx = compilers['GNU']['DRIVER_GXX']
 include = (pathlib.Path(m['gnu_plugin_include']) if m.get('gnu_plugin_include')
            else query(gnu_gcc, '-print-file-name=plugin/include'))
 include = include.resolve(strict=True)
 for driver in (gnu_gcc, gnu_gxx, gnu_fortran):
  if query(driver, '-print-file-name=plugin/include').resolve(strict=True) != include:
   raise ValueError('GNU plugin headers must belong to the selected development compiler build')
 header=(include/'plugin-version.h').read_text()
 for part,expected in [('MAJOR',14),('MINOR',3),('PATCHLEVEL',0)]:
  match=re.search(r'^#define\s+GCCPLUGIN_VERSION_'+part+r'\s+(\d+)',header,re.M)
  if not match or int(match.group(1))!=expected:raise ValueError('GNU plugin headers must match GNU 14.3.0')
 write_gnu_host_pairing(source, build, gnu_gcc, gnu_gxx, gnu_fortran)
 plugin = build / 'kad.so'
 run([gnu_gxx, '-std=c++11', '-O2', '-fPIC', '-shared', '-fno-rtti',
      '-DKAD14_INSTALLED_ADAPTER=1', '-ffile-prefix-map=' + str(source) + '=.',
      '-ffile-prefix-map=' + str(include) + '=gcc-plugin/include',
      '-I' + str(include), '-I' + str(build), '-I' + str(source / 'include'), '-I' + str(source / 'adapters/gnu'),
      source / 'plugins/kad14-gnu/g1.cc',
      '-Wl,--version-script=' + str(source / 'plugins/kad14-gnu/exports.map'),
      '-ldl', '-o', plugin])
 remove_plugin_runpath(plugin, work)
 run(['python3',source/'packaging/community-source/validate-development-plugin.py','--gcc',gnu_gcc,'--gxx',gnu_gxx,'--gfortran',gnu_fortran,'--plugin',build/'kad.so','--work',work/'plugin-interface-check'])
 for relative in ['libkad-core.so','kad.so','oe-driver.so','oe-frontend.so','native-generation/libkad14-install.so.1.0.0','native-generation/kadctl']:
  elf = build / relative
  run(['objcopy', '--only-keep-debug', elf, elf.with_name(elf.name + '.debug')])
  run(['strip', '--strip-unneeded', '-R', '.comment', elf])
  data = elf.read_bytes()
  if any(os.fsencode(root) in data for root in (source, work, include)):
   raise ValueError('release component retains an absolute build path: ' + relative)
 run(['python3',source/'packaging/kad14/build-managed-inventory.py',build,input_path,work/'candidate'])

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=pathlib.Path, required=True)
    parser.add_argument('--source', type=pathlib.Path, required=True)
    parser.add_argument('--work', type=pathlib.Path, required=True)
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error('positive jobs required')

    metadata = json.loads(args.input.read_text(encoding='utf-8'))
    if not isinstance(metadata, dict) or metadata.get('customer_mode') is not True:
        parser.error('customer build metadata must set customer_mode to true')

    source = args.source.resolve()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    customer_build(metadata, source, work, args.jobs, args.input.resolve())


if __name__ == '__main__':
    main()
