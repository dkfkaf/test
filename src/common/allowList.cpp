#include "common/allowList.h"
#include <glog/logging.h>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>

namespace {
AllowListPtr g_allowList = std::make_shared<const AllowList>();   // 초기 = 빈 목록(공격 fail-safe로 skip)
}
AllowListPtr currentAllowList()        { return std::atomic_load(&g_allowList); }
void         setAllowList(AllowListPtr p) { std::atomic_store(&g_allowList, std::move(p)); }

// ★ 임시 테스트 로더 — work B reload가 대체. setAllowList 인터페이스는 동일.
bool loadAllowListFromFile(const std::string& path) {
    std::ifstream in(path);
    if (!in) { LOG(WARNING) << "테스트 allowlist 열기 실패: " << path << " (빈 목록 유지 → 공격 skip)"; return false; }

    auto al = std::make_shared<AllowList>();
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream ls(line);
        std::string type, mac;
        if (!(ls >> type >> mac)) continue;                    // 토큰 2개 미만 → 스킵
        Mac m;
        try { m = Mac::fromString(mac); }
        catch (...) { LOG(WARNING) << "잘못된 MAC 스킵: " << mac; continue; }
        if      (type == "CA") al->companyAps.insert(m);
        else if (type == "EA") al->exceptionAps.insert(m);
        else if (type == "CS") al->companyStas.insert(m);
        else LOG(WARNING) << "알 수 없는 type 스킵: " << type;
    }
    LOG(INFO) << "테스트 allowlist 로드: CA=" << al->companyAps.size()
              << " EA=" << al->exceptionAps.size()
              << " CS=" << al->companyStas.size();
    setAllowList(std::move(al));                                // shared_ptr<AllowList> → shared_ptr<const> 암묵 변환
    return true;
}
