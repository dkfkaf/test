#include "common/allowList.h"
#include <utility>

namespace {
AllowListPtr g_allowList = std::make_shared<const AllowList>();   // 초기 = 빈 목록(공격 fail-safe로 skip)
}
AllowListPtr currentAllowList()        { return std::atomic_load(&g_allowList); }
void         setAllowList(AllowListPtr p) { std::atomic_store(&g_allowList, std::move(p)); }
