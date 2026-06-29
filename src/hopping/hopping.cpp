#include "hopping/hopping.h"
#include "param.h"          
#include <cstdio>         
#include <set>
#include <memory>          
#include <sstream>
#include <algorithm>       
#include <iostream>       
#include <cerrno>         
#include <csignal>       
#include <unistd.h>       
#include <sys/wait.h>      
#include <glog/logging.h>


// 핵심 기능: 호퍼 설정을 멤버에 저장만 하는 친구 이후 start()를 호출하면 스레드 뜸
//move란 내용물을 그대로 옮기는 것이다. 여기서는 호퍼 설정을 멤버로 옮긴다고 생각하면 된다.
ChannelHopper::ChannelHopper(std::string               iface,
                             std::chrono::milliseconds dwell,
                             std::atomic<int>*         currentChannel,
                             std::vector<int>          channels)
    : iface_(std::move(iface)),
      dwell_(dwell),
      channels_(std::move(channels)),
      currentChannel_(currentChannel) {}

// 핵심 기능: stop() 으로 워커 스레드를 멈추고 join 함.
ChannelHopper::~ChannelHopper() { stop(); }

// 핵심 기능: 호핑 워커 스레드를 띄운다.
// exchange(true): running_ 에 true 를 넣으면서 이전 값을 돌려주는 친구인데, 쉽게 말하면 그냥 여러번 불러도 상관없게 true가 지속된다고 보면 된다.
// joinable(): 예전 스레드가 남아있는지 확인하고, 남아있으면 join()으로 정리 후 스레드를 새로 띄운다(worker_ = std::thread([this] { run(); });).
//[this]: 자기 자신의 포인터를 봐서 run() 멤버 함수에 접근할 수 있게 하는 친구다.
bool ChannelHopper::start() {
    if (running_.exchange(true)) return true;     
    if (worker_.joinable()) worker_.join();       
    worker_ = std::thread([this] { run(); });
    return true;
}

// 핵심 기능: 워커 스레드를 멈추라고 신호 보내고, 끝날 때까지 기다렸다(join) 정리한다.
void ChannelHopper::stop() {
    running_.store(false);     
    stopCv_.notify_all();       // sleepOrUntilStop을 깨운다.
    if (worker_.joinable()) worker_.join();   
}

// 핵심 기능: dwell 혹은 200ms 동안 자되, stop()(running_=false)이 호출되면 즉시 깨어나는 친구다.
void ChannelHopper::sleepOrUntilStop(std::chrono::milliseconds dur) {
    std::unique_lock<std::mutex> lock(stopMtx_);
    stopCv_.wait_for(lock, dur, [this] { return !running_.load(); });
}


//프리비어스 채널
//핵심 기능: updateChannels()로 바뀐 채널 목록을 run()이 다음 바퀴에 읽도록 하여, 공격 스레드가 따라갈 채널을 바꾼다(공격 스레드가 공격할 채널목록 갱신이라 생각하면 된다).
void ChannelHopper::updateChannels(std::vector<int> channels) {
    std::lock_guard<std::mutex> lk(channelsMtx_);
    channels_ = std::move(channels);   // run()이 다음 바퀴에 갱신된 channels 목록을 읽는다
}


//작명을 바꿔야해. Channeling
//핵심 기능: set_channel()을 호출해 채널을 바꾼다.
// 결과값(성공시): currentChannel_에 채널을 공개해 공격 스레드가 읽게함. 
// 결과값(실패시): 경고 로그(glog)를 남기고 false를 반환한다.
bool ChannelHopper::setChannel(int channel) {
    if (set_channel(iface_.c_str(), channel)) {
        if (currentChannel_) currentChannel_->store(channel);   // 공격 스레드가 읽을 수 있게 채널 공개하는 곳
        return true;
    }
    LOG(WARNING) << "[hopper] 채널 " << channel << " 변경 실패 — 다음 바퀴에 자동 재시도 "
                    "('iw dev " << iface_ << " set channel " << channel << "' 수동 확인)";
    return false;
}



// 핵심 기능: 워커 스레드 본체로 running_ 동안 채널 목록을 순서대로(idx) 한 칸씩 돌며 채널 설정하고(setChannel) 이후,dwell_(sleepOrUntilStop) 만큼 머문다.
void ChannelHopper::run() {
    size_t idx = 0;
    while (running_.load()) {
        int  ch     = 0;
        bool haveCh = false;
        {
            std::lock_guard<std::mutex> lk(channelsMtx_);   // 채널 목록이 updateChannels 로 바뀔 수 있어 락 잡고 읽게한다
            if (!channels_.empty()) {
                if (idx >= channels_.size()) idx = 0;    // 채널 목록이 바뀌고, 수집 스레드가 보내주는 타겟 채널이 줄어들면 idx을 0으로 초기화해서 처음부터 채널목록을 다시 읽는다.
                ch  = channels_[idx];
                idx = (idx + 1) % channels_.size(); 
                haveCh = true;
            }
        }
        if (!haveCh) {                           // 갈 채널 없는 경우다. 처음에 mon1이 빈 채로 시작하기 때문에 조건을 검사한다,
            sleepOrUntilStop(std::chrono::milliseconds(200)); //200ms 쉬고 다음 바퀴에 채널이 채워졌는지 확인한다.
            continue;
        }
        setChannel(ch);                          // 이 채널로 맞춤(실패해도 다음 바퀴 자동 재시도)
        sleepOrUntilStop(dwell_);                // 이 채널에 머무는 시간
    }
}

//=============================================================================================================


namespace {
// 핵심 기능: 자식(pid)이 끝났는지 파라미터값으로 던져준 timeoutMS시간 동안 10ms간격으로 관찰하면서 거두는 친구(reap).
// 결과값: 거두면(r==pid) status를 채우고 true, 못 거두거나(r<0) 타임아웃이면 false(호출부가 kill·정리)
// r값 케이스: r==pid → 종료됨(status 유효) / r==0 → 아직 살아있음 / r<0 → 에러
//낯선 개념1: WNOHANG: 자식이 아직 안 끝났으면 블로킹하지 말고 즉시 리턴하라는 옵션.
//낯선 개념2: EINTR: 시그널 때문에 waitpid 가 중간에 끊긴 것(진짜 에러 아님) → 포기 말고 재시도.
bool reap_bounded(pid_t pid, int& status, int timeoutMs) {
    for (int waited = 0; waited < timeoutMs; waited += 10) {
        const pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return true;                    // 정상 수확( r==pid) — status 유효
       
        if (r < 0 && errno != EINTR) return false; //r<0 이고 errno==EINTR 이면 wnohang으로 가서 다시 재시도,  errno!=EINTR 이면 → 진짜 에러(false)
        usleep(10 * 1000);                             // r=0일때 오는 줄, 자식 프로세스를 한번 확인하고 10ms 기다렸다가 다시 확인
    }
    return false;   // timeout 동안 자식이 끝나지 않음 — false
}
}  

// 핵심 기능: `iw dev <ifname> set channel N` 을 자식 프로세스로 실행해 NIC 채널을 바꾼다.
// 결과값: iw가 정상종료(exit 0)하면 true, 실패하거나 타임아웃이면 false를 반환한다.
// 타임아웃시: iw 가 2000ms(reap_bounded(pid, status, 2000)) 내로 안 끝나면 SIGKILL 로 강제 종료시킴
bool set_channel(const char* ifname, int channel) {
    const std::string ch = std::to_string(channel);
    pid_t pid = fork();                          // 자식 프로세스 만들기
    if (pid < 0) return false;                   // fork 실패여부 체크
    if (pid == 0) {                              // 자식프로세스를: iw 로 갈아끼움
        execlp("iw", "iw", "dev", ifname, "set", "channel", ch.c_str(), static_cast<char*>(nullptr));
        _exit(127);                              // execlp 명령어 실패 시 127로 종료한다.
    }

    int status = 0;
     // 부모: 자식(iw)을 2000ms 까지 기다려 거둔다.
    if (reap_bounded(pid, status, 2000))
        return WIFEXITED(status) && WEXITSTATUS(status) == 0;   // 자식 프로세스(iw)가 정상적으로 종료되었는지 체크
    kill(pid, SIGKILL);
    reap_bounded(pid, status, 200);
    std::cerr << "[!] set_channel: iw 가 2000ms 내 응답 없음 — 강제 종료(채널 " << channel << ")\n";
    return false;
}


namespace {
// 핵심기능 : 명령어 실행 후 out 으로 출력을 담는다.
//   argv   : {"iw", "dev", ifname, "info", nullptr} — nullptr 로 끝나는 argv 배열이다.
//   out    : 명령어 출력 담는 곳. 실패 시 비워둔다.
//   return : 성공 시 true, 실패 시 false
//   {"iw","dev",ifname,"info",nullptr} -> "iw dev ifname info 2>/dev/null" 로 변환해 실행한다.
bool run_command(const std::vector<const char*>& argv, std::string& out) {
    out.clear();
    std::string command;
    for (const char* a : argv) {
        if (a == nullptr) break;                  // nullptr 이면 여기까지
        if (!command.empty()) command += ' ';     // 단어들 사이에 공백을 넣는다.
        command += a;
    }
    command += " 2>/dev/null";                    // 에러 출력은 버림

    FILE* p = popen(command.c_str(), "r");        // 명령어를 실행하고 그 출력을 읽기모드로 연결해 p 로 담는다.
    if (!p) return false;

    char buf[4096];
    for (size_t n; (n = std::fread(buf, 1, sizeof buf, p)) > 0; )   // n 에 p 를 통해 읽은 buf 만큼을 담는다.
        out.append(buf, n);                       // 명령어 실행 결과를 out 에 담는다.

    return pclose(p) == 0;                         // 명령어가 정상 종료(exit 0)되었는지 확인한다.
}




// 핵심 기능: `iw dev <ifname> info` 출력에서 "wiphy N" 의 N을 뽑는다. 못 찾으면 -1을 반환한다.
//  뽑는 이유: mon0와 mon1을 구분하기 위해서다. 단순히 mon0 mon1 이름만으로는 둘을 구분할 수 없기 때문이다.
//  칩을 안 집고 `iw phy info` 만 하면 시스템의 '모든 칩' 채널이 섞여 나오는 문제점이 있다. — 물론 동일 무선랜 어댑터라 큰 문제는 아니지만, 안전하게 가려고 추가했다.
//  우리는 mon0, mon1 이름만 아니까, 먼저 "이 mon(dev)가 어느 칩(phy N)이냐"를 알아내는 친구다.
//  여기서 어느 칩(phy N)인지 알아내고, get_supported_channels 에서 그 칩만 콕 찝어 채널을 조회한다.
int parse_wiphy_index(const std::string& devInfo) {
    const size_t p = devInfo.find("wiphy ");            // `iw dev <ifname> info` 출력 속에서 "wiphy"의 시작 위치를 찾는다.
    if (p == std::string::npos) return -1;              // "wiphy"가 없으면 → -1을 반환하고 ALL_CHANNELS 로 수집 스레드가 탐색하게 한다.
    int idx = -1;
    // "wiphy " 는 6글자(w·i·p·h·y·공백)이기에 → p+6 은 바로 뒤 숫자의 자리다. 거기서 정수(해당 칩 번호)를 읽고 idx에 담는다. 없으면 -1로 처리
    std::sscanf(devInfo.c_str() + p + 6, "%d", &idx);
    return idx;                                          // 예: "wiphy 0" → 0  (이 0으로 phy0 조회 후 parse_channels 가 채널 추출)
}

// 핵심 기능: `iw phy phyN info` 출력의 채널 목록을 읽어 채널 번호만 모은다.
//   한 줄 예: "* 2412.0 MHz [1] (20.0 dBm)"  → 대괄호 [1] 안의 1 이 채널 번호 (추출).
//   "(disabled)"(규제로 못 쓰는 채널) 줄은 아예 건너뜀.
void parse_channels(const std::string& phyInfo, std::vector<int>& out) {
    std::set<int> seenChannels;   // seenChannels 에 담은 채널 기록(중복 방지)
    std::istringstream phyStream(phyInfo);
    for (std::string line; std::getline(phyStream, line); ) {
        const size_t mhzPos = line.find("MHz [");   // mhzPos == "MHz [" 가 시작하는 위치
        if (mhzPos == std::string::npos)                     continue;   // 채널 정보 없으면 넘어가고
        if (line.find("disabled")        != std::string::npos) continue;  // disabled 채널이면 건너뛴다
        int ch = 0;
        // mhzPos + 5 == 채널 번호 있는 곳. 거기서 채널 번호를 읽는다.
        if (std::sscanf(line.c_str() + mhzPos + 5, "%d", &ch) == 1 && ch > 0
            && seenChannels.insert(ch).second)   // 처음 보는 채널일 때만 seenChannels 에 넣어둔다.
            out.push_back(ch);
    }
}
}  // namespace

// 지원하는 채널을 파싱하는 부분이다.
// 1. 위의 parse_wiphy_index() 함수에서 얻은 phyN을 이용하여 iw phy phyN info 명령어를 실행한다.
// 2. 그 결과를 parse_channels() 함수에 전달하여 채널 번호를 추출한다.
// 3. channels에 채널번호를 저장하는데 sort로 오름차순으로 정렬하여 저장한다.
std::vector<int> get_supported_channels(const char* ifname) {
    std::vector<int> channels;
    std::string devInfo;
    if (!run_command({"iw", "dev", ifname, "info", nullptr}, devInfo)) return channels;
    const int phyIdx = parse_wiphy_index(devInfo);
    if (phyIdx < 0) return channels;
    const std::string phyName = "phy" + std::to_string(phyIdx);
    std::string phyInfo;
    if (!run_command({"iw", "phy", phyName.c_str(), "info", nullptr}, phyInfo)) return channels;
    parse_channels(phyInfo, channels);
    std::sort(channels.begin(), channels.end());
    return channels;
}


// api 임. 내부에서 ChannelHopper 두 개를 만들어 든다.
//   - mon0(param.monCapture_) = 수집: 지원 채널 전부 순회(탐지). 채널은 따로 공개 안 함(nullptr).
//   - mon1(param.monAttack_)  = 공격: 빈 채로 시작 → 수집 스레드가 updateAttackChannels()로 채널을 건네줌.
namespace hopping {
namespace {
std::atomic<int>               g_attackChannel{0};   // mon1 이 지금 맞춘 채널(공격 스레드가 읽음)
std::unique_ptr<ChannelHopper> g_mon0;               // 수집 호퍼 — 지원 채널 전부 순회
std::unique_ptr<ChannelHopper> g_mon1;               // 공격 호퍼 — 수집 스레드가 건넨 채널만 따라감
}  // namespace

void start() {
    if (g_mon0 || g_mon1) return;                          // mon0/mon1 둘 다 이미 돌고 있으면 return 한다.
    const Param& param = _param;                           // param.h 의 extern _param 을 읽고 mon0와 mon1 호퍼를 초기화한다.

    // mon0(수집): 지원 채널 조회 → 실패 시 ALL_CHANNELS 로 호퍼 생성해서 시작한다.
    std::vector<int> chans = get_supported_channels(param.monCapture_.c_str());
    if (chans.empty()) chans = ALL_CHANNELS;
    g_mon0 = std::make_unique<ChannelHopper>(             // make_unique 는 예외가 나도 메모리 누수가 안 생기도록 보장하려고 사용
        param.monCapture_,                                // mon0의 인터페이스 이름
        std::chrono::milliseconds(param.hoppingIntervalMs_),  // dwell 시간
        nullptr,                                          // 현재 채널은 굳이 안 공개(수집은 공격 스레드가 안 읽음)
        std::move(chans));                                // 수집 호퍼가 돌 채널 목록
    g_mon0->start();

    // mon1(공격): 빈 채로 시작 → updateAttackChannels()가 채움. 맞춘 채널은 g_attackChannel 로 공개.
    g_mon1 = std::make_unique<ChannelHopper>(             // 위와 동일
        param.monAttack_,                                 // mon1의 인터페이스 이름
        std::chrono::milliseconds(param.hoppingIntervalMs_),  // dwell 시간
        &g_attackChannel,                                 // 공격 스레드에게 현재 채널 정보를 제공
        std::vector<int>{});                              // 처음엔 돌 채널 목록이 비어있고 나중에 수집 스레드가 채움
    g_mon1->start();
}

// mon0(수집)·mon1(공격) 두 호퍼가 동작 중이면 stop()으로 정지시킨다.
void stop() {
    if (g_mon0) { g_mon0->stop(); g_mon0.reset(); }
    if (g_mon1) { g_mon1->stop(); g_mon1.reset(); }
}

// mon1(공격) 호퍼가 따라갈 채널 목록을 수집 스레드가 주입한다.
// 빈 목록이면 mon1 은 잠깐 쉬며 새 채널이 들어오길 기다린다.
void updateAttackChannels(std::vector<int> channels) {
    if (g_mon1) g_mon1->updateChannels(std::move(channels));
}

// mon1(공격) 호퍼가 도는 채널을 공격 스레드가 읽는 부분이다. currentChannel()는 mon1 의 현재 채널을 반환한다. 공격 스레드는 이 값만 읽으면 된다.
std::atomic<int>& currentChannel() { return g_attackChannel; }
}
