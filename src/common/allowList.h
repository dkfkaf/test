#pragma once
// 정책 레이어 — sync(SQLite)에서 적재, inotify 재로드. 관측 모델과 분리.
#include "common/mac.h"
#include <memory>
#include <set>

struct AllowList {
    std::set<Mac> companyStas;    // CS
    std::set<Mac> companyAps;     // CA
    std::set<Mac> exceptionAps;   // EA
};

// 거의 안 변하고(재로드 시에만) read 빈번 → mutex 대신 atomic shared_ptr 교체(lock-free read).
//   재로드: 새로 만들어 std::atomic_store(&p, fresh);  읽기: auto snap = std::atomic_load(&p);
using AllowListPtr = std::shared_ptr<const AllowList>;

// 현재 스냅샷(소비자: 매 tick) / 교체(기동 로더 or reload 스레드, work B)
AllowListPtr currentAllowList();
void         setAllowList(AllowListPtr p);

// ★ 임시(테스트용) — work B(reload+SQLite+inotify)가 대체.
//   파일 형식: 한 줄당 "<type> <mac>" (type: CA/EA/CS, '#'·빈 줄 무시). 성공 시 setAllowList 호출.
bool loadAllowListFromFile(const std::string& path);
