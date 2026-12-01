/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <cerrno>
#include <chrono>
#include <sys/file.h>
#include <thread>

namespace kad::generation {
// Return zero, EBUSY at the deadline, or the underlying system error.
inline int bounded_flock(int fd,int kind,std::chrono::milliseconds timeout=std::chrono::seconds(3)) {
  const auto deadline=std::chrono::steady_clock::now()+timeout;
  while (flock(fd,kind|LOCK_NB)!=0) {
    const int error=errno;
    if (error!=EWOULDBLOCK && error!=EAGAIN && error!=EINTR) return error;
    if (std::chrono::steady_clock::now()>=deadline) return EBUSY;
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  return 0;
}
}
