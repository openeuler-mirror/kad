/* SPDX-License-Identifier: MIT */
#include "target_guard.c"
#include <assert.h>

int __real_open(const char *, int, ...);

int __wrap_open(const char *path, int flags, ...) {
  if (!strcmp(path, "/sys/devices/system/cpu/cpu0/regs/identification/midr_el1"))
    path = "midr.txt";
  return __real_open(path, flags);
}

static void midr_case(const char *text, int valid, uint64_t expected) {
  FILE *file = fopen("midr.txt", "w");
  assert(file && fputs(text, file) >= 0);
  assert(fclose(file) == 0);
  uint64_t value = 0;
  assert(read_midr(0, &value) == valid);
  if (valid) assert(value == expected);
}

static void parsers(void) {
  uint64_t ids[6];
  size_t count = 0;
  assert(cpu_set("0-3,5\n", ids, &count) && count == 5 && ids[4] == 5);
  assert(cpu_set("65535 \t\n", ids, &count) && count == 1 && ids[0] == 65535);
  const char *invalid[] = {"0-", "3-1", "65536", "x", " 0", "0,", "0 1", ""};
  for (size_t i = 0; i < sizeof invalid / sizeof *invalid; ++i)
    assert(!cpu_set(invalid[i], NULL, &count));

  char os[128], version[128];
  assert(kad_platform_os_parse("ID=openeuler\nVERSION_ID=\"24.03\"\n"
          "PRETTY_NAME='openEuler 24.03 (LTS-SP3)'\n", os, sizeof os, version, sizeof version));
  assert(!strcmp(os, "openeuler") && !strcmp(version, "24.03-SP3"));
  assert(!kad_platform_os_parse("ID=x\nID=y\n", os, sizeof os, version, sizeof version));
  assert(!kad_platform_os_parse("ID=x\nVERSION_ID=24.03\n", os, sizeof os, version, sizeof version));

  midr_case(" \t0X480fd020 \n", 1, 0x480fd020);
  midr_case("0xffffffff", 1, UINT32_MAX);
  const char *bad_midr[] = {"", "0x", "123", "0xg", "0x12z", "0x100000000", "0x00000000000000001"};
  for (size_t i = 0; i < sizeof bad_midr / sizeof *bad_midr; ++i)
    midr_case(bad_midr[i], 0, 0);
}

int main(int argc, char **argv) {
  assert(argc == 2);
  if (!strcmp(argv[1], "live")) {
    __kad_platform_guard();
    return 0;
  }
  int linux_abi = !strcmp(argv[1], "linux");
  uint64_t id = 0;
  KadTargetCpu cpu = {0, 0, 1};
  KadTargetFacts f = {"aarch64", linux_abi ? "linux" : "fixture", "test-release",
                      1, 1, 1, 1, 1, 5, 2, &id, &id, 1, 1, &cpu, 1};
  for (unsigned v = 0; v < 16; ++v)
    for (unsigned rev = 0; rev < 16; ++rev) {
      cpu.midr = 0x480fd020u | (v << 20) | rev;
      assert(kad_platform_target_evaluate(&f).state == 0);
      cpu.midr = 0x480fd060u | (v << 20) | rev;
      assert(kad_platform_target_evaluate(&f).state == 0);
    }
  cpu.midr = 0x480fd030;
  assert(kad_platform_target_evaluate(&f).state == 1);
  cpu.midr = 0x480fd040;
  assert(kad_platform_target_evaluate(&f).state == 2);
  cpu.midr = 0x410fd020;
  assert(kad_platform_target_evaluate(&f).state == 2);
  cpu.midr = 0x480fd020;
  f.version = "other";
  assert(kad_platform_target_evaluate(&f).state == (linux_abi ? 0 : 1));
  f.os = "other";
  assert(kad_platform_target_evaluate(&f).state == 1);
  f.os = linux_abi ? "linux" : "fixture";
  f.version = "test-release";
  f.hwcap = 1;
  assert(kad_platform_target_evaluate(&f).state == 1);
  f.hwcap = 5;
  f.hwcap2 = 0;
  assert(kad_platform_target_evaluate(&f).state == 1);
  parsers();
  return 0;
}
