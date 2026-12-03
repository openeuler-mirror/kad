# GNU 14.3.0 development dependency

The native AArch64 `gcc-gnu14-kad-devel` RPM provides
`kad-build-gnu-devel = 14.3.0`. It builds the unmodified GNU GCC 14.3.0
release with C, C++, Fortran and plugin support. It installs the drivers,
frontends and their generated headers under `/opt/kad-toolchains/gnu14`.
The prefix keeps this SDK independent of the distribution's GCC and system
runtime-library providers. The KAD product RPM uses the development package
as a build dependency.

The GCC project publishes the tarball, SHA-512 checksum file and detached
signature together. The SPEC validates the SHA-512 digest before extraction.
The source recipe applies no compiler patches and uses no prebuilt SDK.
[GNU GCC 14.3.0 release](https://gcc.gnu.org/pub/gcc/releases/gcc-14.3.0/) ·
[Published SHA-512 checksums](https://gcc.gnu.org/pub/gcc/releases/gcc-14.3.0/sha512.sum)

From this directory on AArch64, install the SPEC's BuildRequires from the
distribution build repository, then create and rebuild the source RPM.

```sh
topdir=$(mktemp -d)
mkdir -p "$topdir"/SOURCES
url=https://gcc.gnu.org/pub/gcc/releases/gcc-14.3.0
curl --fail --location --output "$topdir/SOURCES/gcc-14.3.0.tar.xz" \
  "$url/gcc-14.3.0.tar.xz"
rpmbuild --define "_topdir $topdir" -bs gcc-gnu14-kad-devel.spec
rpmbuild --define "_topdir $topdir" --rebuild "$topdir"/SRPMS/gcc-gnu14-kad-devel-*.src.rpm
```

Install the resulting AArch64 RPM in the KAD build environment. It provides
the compiler and matching headers needed to build the GNU plugin.
