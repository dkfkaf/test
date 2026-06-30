#include "hopping/hopping.h"
#include "param.h"
#include "common/model.h"   // _apMap: 수집 스레드가 채운 AP 채널(mon1 getChannels 가 읽는 단일 원본)
#include <cstdio>         
#include <set>
#include <memory>          
#include <sstream>
#include <cassert>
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
                             ChannelListFn             getChannels)
    : iface_(std::move(iface)),
      dwell_(dwell),
      getChannels_(std::move(getChannels)),
      currentChannel_(currentChannel) {
    assert(getChannels_ && "ChannelHopper: getChannels(채널 소스)는 필수");
}

// 핵심 기능: stop() 으로 워커 스레드를 멈추고 join 함.
ChannelHopper::~ChannelHopper() { stop(); }

// 핵심 기능: 호핑 워커 스레드를 띄운다.
// exchange(true): running_ 에 true 를 넣으면서 이전 값을 돌려주는 친구인데, 쉽게 말하면 그냥 여러번 불러도 상관없게 true가 지속된다고 보면 된다.
// joinable(): 예전 스레드가 남아있는지 확인하고, 남아있으면 join()으로 정리 후 스레드를 새로 띄운다(worker_ = std::thread([this] { run(); });).
//[this]: 자기 자신의 포인터를 봐서 run() 멤버 함수에 접근할 수 있게 하는 친구다.
void ChannelHopper::start() {
    if (running_.exchange(true)) return;     
    if (worker_.joinable()) worker_.join();       
    worker_ = std::thread([this] { run(); });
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


//핵심 기능: set_channel()을 호출해 채널을 바꾼다.
// 결과값(성공시): currentChannel_에 채널을 공개해 공격 스레드가 읽게함. 
// 실패시: 경고 로그(glog)만 남긴다(반환값 없음 — 다음 바퀴에 run()이 자동 재시도).
void ChannelHopper::switchChannel(int channel) {
    if (set_channel(iface_.c_str(), channel)) {
        if (currentChannel_) currentChannel_->store(channel);   // 공격 스레드가 읽을 수 있게 채널 공개하는 곳
        return;
    }
    LOG(WARNING) << "[hopper] 채널 " << channel << " 변경 실패 — 다음 바퀴에 자동 재시도 "
                    "('iw dev " << iface_ << " set channel " << channel << "' 수동 확인)";
}



// 핵심 기능: 워커 스레드 본체. running_ 동안 매 바퀴 getChannels_() 로 최신 채널 목록을 받아
//            순서대로(idx) 한 칸씩 돌며 채널을 맞추고(switchChannel), dwell_(sleepOrUntilStop) 만큼 머문다.
void ChannelHopper::run() {
    size_t idx = 0;
    while (running_.load()) {
        // 채널의 단일 소스 = getChannels. 매 바퀴 호출해 "지금 돌 채널 목록"을 새로 받는다.
        // (락은 getChannels 내부가 담당한다. 예: mon1 의 getChannels 는 _apMap 을 잠가 읽음)
        std::vector<int> channels = getChannels_();   // 생성자 assert 로 항상 유효(non-null) 보장

        if (channels.empty()) {                  // 갈 채널 없음(예: mon1 시작 직후 _apMap 이 빔)
            sleepOrUntilStop(std::chrono::milliseconds(200));  // 200ms 쉬고 다음 바퀴에 다시 확인
            continue;
        }
        idx %= channels.size();                  // 줄었으면 범위 안으로 (+ 다음 바퀴 자동 wrap)
        const int ch = channels[idx++];
        switchChannel(ch);                          // 이 채널로 맞춤(실패해도 다음 바퀴 자동 재시도)
        sleepOrUntilStop(dwell_);                // 이 채널에 머무는 시간
    }
}

//=============================================================================================================


namespace {
// 핵심 기능: 자식(pid)을 timeoutMs 동안 WNOHANG 폴링으로 거둔다. 거두면 true(status 유효), 타임아웃/에러면 false.
//   논블로킹 폴링이라 iw 가 D-state 로 박혀도 스레드를 안 막고 빠져나온다(타임아웃 시 호출부가 kill·정리).
bool reap_bounded(pid_t pid, int& status, int timeoutMs) {
    for (int waited = 0; waited < timeoutMs; waited += 10) {   // 10ms 간격 폴링
        const pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid)                return true;        // 자식 종료(r==pid) — status 유효
        if (r < 0 && errno != EINTR) return false;       // 진짜 에러 — false (EINTR 은 시그널 끊김이라 재시도)
        usleep(10 * 1000);                               // 아직 실행 중(r==0) → 10ms 쉬고 재확인
    }
    return false;                                        // timeout 동안 자식이 안 끝남
}

// 핵심기능 : 명령어 실행 후 out 으로 출력을 담는다.
//   argv   : {"iw", "dev", ifname, "info"} — 실행할 명령과 인자들.
//   out    : 명령어 출력 담는 곳. 실패 시 비워둔다.
//   return : 성공 시 true, 실패 시 false
//   {"iw","dev",ifname,"info"} -> "iw dev ifname info 2>/dev/null" 로 변환해 실행한다.
bool run_command(const std::vector<const char*>& argv, std::string& out) {
    out.clear();
    if (argv.empty()) return false;               // 빈 명령은 실행할 게 없음

    std::string command = argv[0];                // 첫 인자로 시작 → 이후엔 공백+인자만 붙임(분기 불필요)
    for (size_t i = 1; i < argv.size(); ++i) {
        command += ' ';
        command += argv[i];
    }

    FILE* p = popen(command.c_str(), "r");        // popen 으로 stdout 읽기 연결(stderr 는 안 읽힘)
    if (!p) return false;

    char buf[4096];
    for (size_t n; (n = std::fread(buf, 1, sizeof(buf), p)) > 0; )   // n 에 p 를 통해 읽은 buf 만큼을 담는다.
        out.append(buf, n);                       // 명령어 실행 결과를 out 에 담는다.

    return pclose(p) == 0;                         // 명령어가 정상 종료(exit 0)되었는지 확인한다.
}

// 핵심 기능: `iw dev <ifname> info` 출력에서 "wiphy N" 의 N을 뽑는다. 못 찾으면 -1을 반환한다.
//  이유: 채널은 phy(칩) 단위로 조회해야 하는데 `iw phy info` 만 하면 모든 칩 채널이 섞임.
//  그래서 dev→phy 매핑(phyN)을 먼저 구하고, get_supported_channels 가 그 칩만 조회한다.
int parse_wiphy_index(const std::string& devInfo) {
    const size_t p = devInfo.find("wiphy ");             // `iw dev <ifname> info` 출력 속에서 "wiphy"의 시작 위치를 찾는다.
    if (p == std::string::npos) return -1;              // "wiphy"가 없으면 → -1을 반환하고 ALL_CHANNELS 로 수집 스레드가 탐색하게 한다.
    int idx = -1;
    // p + (sizeof("wiphy ")-1) = "wiphy " 바로 뒤 숫자 자리. 길이는 리터럴에서 도출(매직 넘버 회피).
    std::sscanf(devInfo.c_str() + p + (sizeof("wiphy ") - 1), "%d", &idx);
    return idx;                                          // 예: "wiphy 0" → 0  (이 0으로 phy0 조회 후 parse_channels 가 채널 추출)
}

// 핵심 기능: `iw phy phyN info` 출력에서 채널 번호만 모아 정렬·중복제거된 vector 로 돌려준다.
//   한 줄 예: "* 2412.0 MHz [1] (20.0 dBm)"  → 대괄호 [1] 안의 1 이 채널 번호 (추출).
//   "(disabled)"(규제로 못 쓰는 채널) 줄은 아예 건너뜀.
std::vector<int> parse_channels(const std::string& phyInfo) {
    std::set<int> channelNumbers;   // set 이 정렬 + 중복제거를 담당(호출부 sort 불필요)
    std::istringstream phyStream(phyInfo);
    for (std::string line; std::getline(phyStream, line); ) {
        const size_t mhzPos = line.find("MHz [");   // mhzPos == "MHz [" 가 시작하는 위치
        if (mhzPos == std::string::npos)                     continue;   // 채널 정보 없으면 넘어가고
        if (line.find("disabled")        != std::string::npos) continue;  // disabled 채널이면 건너뛴다
        int ch = 0;
        // mhzPos + (sizeof("MHz [")-1) == "MHz [" 바로 뒤, 채널 번호 자리. 길이는 리터럴에서 도출(매직 넘버 회피).
        if (std::sscanf(line.c_str() + mhzPos + (sizeof("MHz [") - 1), "%d", &ch) == 1 && ch > 0)
            channelNumbers.insert(ch);   // 중복은 set 이 알아서 무시
    }
    return std::vector<int>(channelNumbers.begin(), channelNumbers.end());   // 정렬+유니크 완료된 vector
}
}  // namespace

// ── 공개 free 함수 (헤더 선언) ──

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
    if (reap_bounded(pid, status, 2000))
        return WIFEXITED(status) && WEXITSTATUS(status) == 0;   // 자식 프로세스(iw)가 정상적으로 종료되었는지 체크
    kill(pid, SIGKILL);
    reap_bounded(pid, status, 200);
    LOG(ERROR) << "set_channel: iw 가 2000ms 내 응답 없음 — 강제 종료(채널 " << channel << ")";
    return false;
}

// 지원하는 채널을 파싱하는 부분이다.
// 1. 위의 parse_wiphy_index() 함수에서 얻은 phyN을 이용하여 iw phy phyN info 명령어를 실행한다.
// 2. 그 결과를 parse_channels() 함수에 전달하여 채널 번호를 추출한다.
// 3. parse_channels 가 정렬·중복제거까지 끝낸 vector 를 그대로 돌려준다.
std::vector<int> get_supported_channels(const char* ifname) {
    std::string devInfo;
    if (!run_command({"iw", "dev", ifname, "info"}, devInfo)) return {};
    const int phyIdx = parse_wiphy_index(devInfo);
    if (phyIdx < 0) return {};
    const std::string phyName = "phy" + std::to_string(phyIdx);
    std::string phyInfo;
    if (!run_command({"iw", "phy", phyName.c_str(), "info"}, phyInfo)) return {};
    return parse_channels(phyInfo);   // 이미 정렬+유니크 → 별도 sort 불필요
}


// api 임. 내부에서 ChannelHopper 두 개를 만들어 든다.
//   - mon0(param.monCapture_) = 수집: 지원 채널 전부 순회(탐지). 채널은 따로 공개 안 함(nullptr).
//   - mon1(param.monAttack_)  = 공격: getChannels 가 매 dwell 마다 _apMap 의 유효 채널을 돌려줌.
namespace hopping {
namespace {

// 호핑 모듈 런타임 상태 한 묶음 (관련 전역 3개를 하나로). 인스턴스는 g 하나.
struct State {
    std::atomic<int>               attackChannel{-1}; // -1 = 아직 채널 미배정(첫 채널 잡기 전 attack 오매칭 방지). mon1 이 맞추면 실채널로 갱신
    std::unique_ptr<ChannelHopper> mon0;              // 수집 호퍼(지원채널들만) 
    std::unique_ptr<ChannelHopper> mon1;              // 공격 호퍼(getChannels 가 돌려주는 채널만)
}; State g;

// 핵심 기능: _apMap 에서 유효 채널(channel_>0)만 중복 없이 모아 오름차순으로 돌려준다.
//   mon1 의 getChannels 로 주입된다 → run() 이 매 dwell 마다 호출해 최신 목록을 받는다.
//   channel_==0 == "아직 채널 미확정" 이므로 공격 후보에서 뺀다.
std::vector<int> collectAttackChannels() {
    std::set<int> attackChannels;                     // set 이 정렬 + 중복제거를 대신함
    {
        std::lock_guard<std::mutex> lk(_apMap.mtx_);  // 수집 스레드가 쓰는 중일 수 있어 락
        for (const auto& [bssid, ap] : _apMap)
            if (ap.channel_ > 0)  //채널 값이 0이거나 그보다 작으면 채널 미확정이기에, 공격 후보에서 제외함.
                attackChannels.insert(ap.channel_);
    }
    return std::vector<int>(attackChannels.begin(), attackChannels.end());  //vector로 변환 왜냐하면 호퍼 run()이 vector로 받기 때문
}
}  // namespace

void start() {
    if (g.mon0 || g.mon1) return;                          // mon0/mon1 둘 다 이미 돌고 있으면 return 한다.
    const Param& param = _param;                           // param.h 의 extern _param 을 읽고 mon0와 mon1 호퍼를 초기화한다.

    // mon0(수집) getChannels: 지원 채널을 한 번 조회(실패 시 ALL_CHANNELS)해 두고, 매 dwell 그 고정 목록을 그대로 돌려준다.
    std::vector<int> chans = get_supported_channels(param.monCapture_.c_str());
    if (chans.empty()) chans = ALL_CHANNELS;
    ChannelHopper::ChannelListFn supportedList = [caps = std::move(chans)] { return caps; };  //이거 람다 문법 어려웡

    // mon1(공격) getChannels: 매 dwell 마다 _apMap 의 유효 채널을 새로 계산해 돌려준다.
    ChannelHopper::ChannelListFn fromApMap = collectAttackChannels;  //219라인의

    g.mon0 = std::make_unique<ChannelHopper>(             // make_unique 는 예외가 나도 메모리 누수가 안 생기도록 보장하려고 사용
        param.monCapture_,                                // mon0의 인터페이스 이름
        std::chrono::milliseconds(param.hoppingIntervalMs_),  // dwell 시간
        nullptr,                                          // 현재 채널은 굳이 안 공개(수집은 공격 스레드가 안 읽음)
        std::move(supportedList));                        // 위에서 만든 "고정 목록" 함수
    g.mon0->start();

    g.mon1 = std::make_unique<ChannelHopper>(             // 위와 동일
        param.monAttack_,                                 // mon1의 인터페이스 이름
        std::chrono::milliseconds(param.hoppingIntervalMs_),  // dwell 시간
        &g.attackChannel,                                 // 공격 스레드에게 현재 채널 정보를 제공
        std::move(fromApMap));                            // 위에서 만든 "_apMap pull" 함수
    g.mon1->start();
}

// mon0(수집)·mon1(공격) 두 호퍼를 정지시킨다. (별도 피드 스레드가 없어 정지 순서 신경 쓸 게 없다)
void stop() {
    if (g.mon0) { g.mon0->stop(); g.mon0.reset(); }
    if (g.mon1) { g.mon1->stop(); g.mon1.reset(); }
}

// mon1(공격) 호퍼가 도는 채널을 공격 스레드가 읽는 부분이다. currentChannel()는 mon1 의 현재 채널을 반환한다. 공격 스레드는 이 값만 읽으면 된다.
std::atomic<int>& currentChannel() { return g.attackChannel; }
}
