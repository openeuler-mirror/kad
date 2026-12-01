# GCC4OE 14.3.1 extension development package

This AArch64 build dependency supplies the plugin headers for KAD's GCC4OE driver and frontend extensions. Use headers from the matching compiler build. GCC generates option definitions for each configuration, so the upstream version alone does not establish compatibility.

## Build from the public GCC4OE source

The source recipe applies the included patch to the upstream `gcc-14` baseline `e358ddfaf65292e7c989a75f77dadb4c50ca1b23`. The resulting tree is `d5c2d669083497a9c856f1addccae44d7c318012`, corresponding to integration commit `96371beabf7e6aa52e546983c65bc7a69932526e`. Building from the baseline and patch requires only the public upstream checkout.

```sh
git init gcc4oe-upstream
git -C gcc4oe-upstream fetch --depth=1 https://gitcode.com/openeuler/gcc.git \
  e358ddfaf65292e7c989a75f77dadb4c50ca1b23
gcc_source=$(realpath gcc4oe-upstream)
rpm_build="$(pwd)/oe-extension-rpm"
python3 prepare-source.py --gcc-source "$gcc_source" --topdir "$rpm_build"
rpmbuild --define "_topdir $rpm_build" -bs "$rpm_build/SPECS/gcc-oe14-extension-source.spec"
rpmbuild --define "_topdir $rpm_build" --rebuild \
  "$rpm_build"/SRPMS/gcc-oe14-extension-devel-1-7*.src.rpm
```

If the Git service restricts fetching by hash, fetch the `gcc-14` branch with enough history to include the pinned commit. The preparation command verifies the baseline and patched tree. The SRPM includes the baseline archive, patch and SHA-256 manifest.

The resulting RPM provides `gcc-oe14-extension-devel = 1` and installs the generated headers under `/usr/include/gcc-oe14-extension/1`. Use a host compiler with the corresponding extension interface.

## Prepare a header archive from an existing build

For an existing GCC build, use its source checkout, exact commit and native build directory. If its plugin headers are already installed, pass that include directory directly to `prepare.py`.

```sh
make -C "$gcc_build/gcc" DESTDIR="$headers_stage" install-plugin
include=$(find "$headers_stage" -type f -path '*/plugin/include/gcc-plugin.h' -printf '%h\n')
python3 prepare.py --include "$include" --gcc-source "$gcc_source" \
  --gcc-commit "$gcc_commit" --topdir "$rpm_build"
rpmbuild --define "_topdir $rpm_build" -ba "$rpm_build/SPECS/gcc-oe14-extension-devel.spec"
```

The header archive includes GCC notices, the compiler commit and a digest for each input. The SPEC verifies these digests during a rebuild. Install the resulting AArch64 RPM alongside the compiler development packages in the KAD build environment.

Include the matching `gcc-toolset-14-libgcc` among the openEuler 14.3.1 build dependencies. It provides `libgcc_s.so.1` for linking the extensions.
