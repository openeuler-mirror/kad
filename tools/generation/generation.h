/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "kad/abi.h"
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace kad_qualification { class CompleteCandidateSelftest; }
namespace kad::generation {
using Digest = std::array<uint8_t, 32>;
enum class Level : uint32_t {
  IntegrityVerified = 1,
  ProductVerified = 2,
  FixtureVerified = 3,
  ScopedCompileVerified = 4,
  NativeComponentsVerified = 5
};
enum class Point : uint32_t {
  IntentDurable = 1,
  ActiveRenamed = 2,
  ActiveParentDurable = 3,
  CommitDurable = 4,
  TrashRenamed = 5,
  DisabledRenamed = 6
};
using Observer = std::function<void(Point)>;
class Manager;
class LiveProductValidator;
namespace testing {
class FixtureAuthority;
}
class Candidate {
  struct Impl;
  std::shared_ptr<Impl> p_;
  friend class Manager;
  friend class LiveProductValidator;
  friend class testing::FixtureAuthority;
  explicit Candidate(std::shared_ptr<Impl>);

public:
  Candidate();
  ~Candidate();
  Candidate(const Candidate &);
  Candidate &operator=(const Candidate &);
  const Digest &generation() const;
  const Digest &tcid() const;
  const std::string &root() const;
  const std::string &transaction() const;
  uint32_t role() const;
  Level level() const;
  int lease_fd() const;
  explicit operator bool() const noexcept;
};
/* A validated candidate held by its in-process consumer. */
class ProductProof {
  Digest generation_{}, tcid_{};
  std::string root_;
  bool fixture_ = false;
  // Keep the owner alive through verification and commit.
  friend class Manager;
  friend class LiveProductValidator;
  friend class testing::FixtureAuthority;
  ProductProof(const Candidate &, bool);

public:
  ~ProductProof();
  ProductProof(const ProductProof &) = delete;
  ProductProof &operator=(const ProductProof &) = delete;
};
class ProductValidator {
public:
  virtual ~ProductValidator() = default;
  virtual KadStatus verify(const Candidate &,
                           std::unique_ptr<ProductProof> &) const = 0;
};
/* Validate the pinned candidate and its sealed result. Incomplete validation
 * returns KAD_NOT_IMPLEMENTED without issuing a proof. */
class LiveProductValidator final : public ProductValidator {
public:
  KadStatus verify(const Candidate &,
                   std::unique_ptr<ProductProof> &) const override;
};
struct Active {
  uint64_t epoch = 0;
  Digest generation{};
  Digest previous{};
  bool has_previous = false;
  std::string activation_id;
};
struct GcResult {
  std::vector<std::string> removed, busy, retained;
};
struct ProjectPin {
  std::string project, configuration;
  uint32_t owner = 0;
  Digest generation{}, tcid{};
};
class Manager {
  struct Impl;
  std::unique_ptr<Impl> p_;
  explicit Manager(std::unique_ptr<Impl>);

public:
  ~Manager();
  Manager(const Manager &) = delete;
  Manager &operator=(const Manager &) = delete;
  /* Root only, protected absolute root. Creates only its missing own directory
   * and state children; never imports trust keys from a candidate. */
  static KadStatus open(const std::string &root, std::unique_ptr<Manager> &out);
  /* Source is a root-owned complete signed generation tree. Imported immutable
   * files are fsynced, published with retain journal, then independently
   * verified via the candidate API outside our exclusive activation lock. No
   * ACTIVE write. */
  KadStatus prepare(const std::string &source, const Digest &, const Digest &,
                    uint32_t role, Candidate &);
  KadStatus verify_product(Candidate &, const ProductValidator &);
  // Trusted internal range validation; applicable is output, never authority.
  KadStatus verify_compile(Candidate &, bool &applicable);
  // Concurrency assertion only. It cannot change a candidate's verification
  // level. The digest is checked under the existing activation lock.
  KadStatus expect_active(Candidate &, const Digest &active_bytes_sha256,
                          const std::string &installation_intent_sha256 = {});
  KadStatus activate(Candidate &, const Observer &observer = {});
  // Prepare only an already retained target. This grants no permission; normal
  // management must perform its trusted purpose validation before activate.
  KadStatus prepare_rollback(const Digest &, const Digest &, uint32_t role,
                             Candidate &);
  KadStatus rollback(const Digest &, const Digest &, uint32_t role,
                     const ProductValidator &, const Observer &observer = {});
  KadStatus recover(const Observer &observer = {});
  /* Revoke new discovery atomically; running sessions keep their original
   * immutable leases. The same durable transaction journal completes crashes.
   * disabled.json carries only the epoch high-water mark, never authorization. */
  KadStatus disable(const Observer &observer = {});
  KadStatus uninstall(GcResult &, const Observer &observer = {});
  KadStatus gc(GcResult &, const Observer &observer = {});
  // Standard RPM preun: pins or real live leases refuse erase without
  // changing active. Historical GNU retention is not a live process.
  KadStatus disable_if_idle(GcResult &, const Observer & = {});
  // Installer-only callback, under the same activation EX and all generation
  // EX leases. It must not call Manager; on failure it restores/validates its
  // payload or returns RECOVERY. Manager leaves active unchanged on nonzero.
  KadStatus uninstall_with_payload(GcResult &,
                                  const std::function<KadStatus()> &,
                                  const Observer & = {});
  // Optional shell configuration uses only the verified registry. Persist the
  // reference before publishing; a publication failure conservatively retains it.
  KadStatus project_pin(const ProjectPin &, bool write_configuration = false);
  KadStatus project_show(const std::string &, ProjectPin &) const;
  KadStatus project_unpin(const std::string &);
  // Administrative GNU cleanup only, after stopping builds/configuration use.
  // Child-lease absence cannot establish that the GNU parent is quiescent.
  // This releases retention; it neither removes files nor changes current.
  KadStatus gnu_release_retention(const Digest &, bool builds_stopped);
  // Read the initialized, protected activation state without creating or
  // recovering it. This operation is available to ordinary users.
  static KadStatus inspect_active(const std::string &root, Active &);
  KadStatus abandon(Candidate &);
  KadStatus active(Active &) const;
  const std::string &root() const;
};
Digest parse_digest(const std::string &);
std::string format_digest(const Digest &);
} // namespace kad::generation
