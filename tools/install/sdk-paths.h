/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <deque>
#include <map>
#include <set>
#include <string>
#include <utility>

namespace kad::sdk_paths {
// Names are canonical paths relative to the SDK root. Interpret a target
// component by component, expanding each declared link before its suffix.
inline bool valid_layout(const std::set<std::string>& paths,
                         const std::map<std::string,std::string>& links,
                         std::set<std::string>* nonlinks=nullptr) {
  for (const auto& path : paths) {
    for (auto end=path.find('/');end!=std::string::npos;end=path.find('/',end+1))
      if (links.count(path.substr(0,end))) return false;
  }
  for (const auto& link : links) {
    std::deque<std::string> pending{link.first};
    std::string resolved;
    unsigned expansions=0;
    while (!pending.empty()) {
      auto input=std::move(pending.front());
      pending.pop_front();
      auto end=input.find('/');
      const auto part=input.substr(0,end);
      if (end!=std::string::npos) pending.push_front(input.substr(end+1));
      if (part.empty() || part==".") continue;
      if (part=="..") {
        if (resolved.empty()) return false;
        const auto cut=resolved.rfind('/');
        if (cut==std::string::npos) resolved.clear();
        else resolved.resize(cut);
        continue;
      }
      const auto next=resolved.empty()?part:resolved+"/"+part;
      if (next.size()>4096) return false;
      const auto found=links.find(next);
      if (found==links.end()) {
        resolved=next;
        if (nonlinks) nonlinks->insert(next);
        continue;
      }
      const auto& target=found->second;
      if (++expansions>40 || target.empty() || target.front()=='/' ||
          target.size()>4096 || target.find('\0')!=std::string::npos) return false;
      pending.push_front(target);
    }
    if (resolved.empty()) return false;
  }
  return true;
}
}
