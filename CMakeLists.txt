cmake_minimum_required(VERSION 3.20)
project(game_accel CXX C)

set(GA_VERSION "0.0.4")
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

# 外部依赖: OpenSSL (只用 EVP 原语), c-ares (异步 DNS) 和 nlohmann/json
# (header-only, 本地监控快照的 JSON 编解码). ngtcp2 随 QUIC 一起移除了 —
# 重传/拥塞控制/丢包恢复本来就不该由库来决定.
#
# 链接的是 OpenSSL::Crypto 而不是 OpenSSL::SSL: 我们不需要 libssl 的任何一个
# 符号, 包括它的证书验证栈.
find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
find_package(c-ares CONFIG REQUIRED)
find_package(nlohmann_json 3.2.0 REQUIRED)

# 实现编成静态库, `ga` 只是它的壳. 拆库的唯一理由是单测: `ga` 的绝大多数逻辑
# 要走真实 socket 和事件循环, 而 tests/ 需要直接构造 Session, BlockSender,
# LossMonitor 这些对象. 库和可执行文件编的是同一批源码, 不存在两套路径.
# 源码清单用 glob 维护, CONFIGURE_DEPENDS 让增删文件时构建系统自动重新
# configure, 不用每次手工改清单. 入口 main.cpp 只属于 ga 可执行文件, 这里排除.
file(GLOB_RECURSE GA_CORE_SOURCES CONFIGURE_DEPENDS "src/*.cpp")
list(REMOVE_ITEM GA_CORE_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp")
list(FILTER GA_CORE_SOURCES EXCLUDE REGEX "/src/observer/")
add_library(ga_core STATIC ${GA_CORE_SOURCES})

target_include_directories(ga_core PUBLIC src)
target_link_libraries(
  ga_core
  PUBLIC OpenSSL::Crypto c-ares::cares nlohmann_json::nlohmann_json
)
# 零警告是基线 (见 AGENTS.md 的"提交前检查"一节). -Werror 把"下次再说"变成构建失败 — 这个仓库的
# 失败大多不带症状, 警告是唯一提前出现的信号.
target_compile_options(
  ga_core
  PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
)

add_executable(ga src/main.cpp)
target_link_libraries(ga PRIVATE ga_core)

# ga-observer: 独立常驻观察者/Web 服务进程. 只做本地监控读取, 日志采集与
# 只读 HTTP, 不链接数据面库; 与 ga 共享同一份 GA_BUILD_ID 与 monitor 协议.
# 核心逻辑拆成静态库, 供 ga-observer 与单测共用.
file(GLOB GA_OBSERVER_CORE_SOURCES CONFIGURE_DEPENDS "src/observer/*.cpp")
list(REMOVE_ITEM GA_OBSERVER_CORE_SOURCES
     "${CMAKE_CURRENT_SOURCE_DIR}/src/observer/observer_main.cpp"
)
add_library(ga_observer_core STATIC ${GA_OBSERVER_CORE_SOURCES})
target_include_directories(ga_observer_core PUBLIC src)
target_link_libraries(ga_observer_core PUBLIC nlohmann_json::nlohmann_json)
target_compile_options(
  ga_observer_core
  PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
)
add_executable(
  ga-observer src/observer/observer_main.cpp src/monitor/monitor.cpp
)
target_link_libraries(ga-observer PRIVATE ga_observer_core)

# ga-tui: 独立终端界面客户端, 只读 ga-observer HTTP API; 渲染层与单测共用.
file(GLOB GA_TUI_SOURCES CONFIGURE_DEPENDS "src/observer/tui/*.cpp")
list(REMOVE_ITEM GA_TUI_SOURCES
     "${CMAKE_CURRENT_SOURCE_DIR}/src/observer/tui/tui_main.cpp"
)
add_library(ga_tui_core STATIC ${GA_TUI_SOURCES} src/tools/format.cpp)
target_include_directories(ga_tui_core PUBLIC src)
target_link_libraries(ga_tui_core PUBLIC nlohmann_json::nlohmann_json)
target_compile_options(
  ga_tui_core
  PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
)
add_executable(ga-tui src/observer/tui/tui_main.cpp src/monitor/monitor.cpp)
target_link_libraries(ga-tui PRIVATE ga_tui_core)

# 版本信息里嵌构建时的 git 修订与 ISO 构建时间. 发布容器内没有 git, 由
# build-trixie.sh 在宿主机算出后经 GA_GIT_REV / GA_BUILD_TIME / GA_BUILD_ID 传入;
# 本地构建直接从仓库读, 读不到就写 unknown. 监控校验用的 build id 由短 commit
# 加构建时间组成 (<= 31 字节, 适配 monitor 头的 kBuildMax), 同一 dirty 修订重编
# 也会得到不同的 build id.
if(DEFINED ENV{GA_GIT_REV} AND NOT "$ENV{GA_GIT_REV}" STREQUAL "")
  set(GA_GIT_REV "$ENV{GA_GIT_REV}")
else()
  find_package(Git QUIET)
  set(GA_GIT_REV "unknown")
  if(GIT_FOUND)
    execute_process(
      COMMAND
        "${GIT_EXECUTABLE}" -C "${CMAKE_CURRENT_SOURCE_DIR}" describe --always
        --dirty
      OUTPUT_VARIABLE GA_GIT_REV OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET
    )
    if(NOT GA_GIT_REV)
      set(GA_GIT_REV "unknown")
    endif()
  endif()
endif()
if(DEFINED ENV{GA_BUILD_TIME} AND NOT "$ENV{GA_BUILD_TIME}" STREQUAL "")
  set(GA_BUILD_TIME "$ENV{GA_BUILD_TIME}")
else()
  string(TIMESTAMP GA_BUILD_TIME "%Y-%m-%dT%H:%M:%SZ" UTC)
endif()
if(DEFINED ENV{GA_BUILD_ID} AND NOT "$ENV{GA_BUILD_ID}" STREQUAL "")
  set(GA_BUILD_ID "$ENV{GA_BUILD_ID}")
else()
  find_package(Git QUIET)
  set(GA_GIT_SHORT "unknown")
  if(GIT_FOUND)
    execute_process(
      COMMAND
        "${GIT_EXECUTABLE}" -C "${CMAKE_CURRENT_SOURCE_DIR}" rev-parse --short=7
        HEAD
      OUTPUT_VARIABLE GA_GIT_SHORT OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET
    )
    if(NOT GA_GIT_SHORT)
      set(GA_GIT_SHORT "unknown")
    endif()
  endif()
  set(GA_BUILD_ID "${GA_GIT_SHORT}@${GA_BUILD_TIME}")
endif()
message(STATUS "git revision: ${GA_GIT_REV} (built ${GA_BUILD_TIME})")
target_compile_definitions(
  ga
  PRIVATE
    GA_VERSION="${GA_VERSION}" GA_GIT_REV="${GA_GIT_REV}"
    GA_BUILD_TIME="${GA_BUILD_TIME}" GA_BUILD_ID="${GA_BUILD_ID}"
)
target_compile_definitions(
  ga-observer
  PRIVATE
    GA_VERSION="${GA_VERSION}" GA_GIT_REV="${GA_GIT_REV}"
    GA_BUILD_TIME="${GA_BUILD_TIME}" GA_BUILD_ID="${GA_BUILD_ID}"
)
target_compile_definitions(
  ga-tui
  PRIVATE
    GA_VERSION="${GA_VERSION}" GA_GIT_REV="${GA_GIT_REV}"
    GA_BUILD_TIME="${GA_BUILD_TIME}" GA_BUILD_ID="${GA_BUILD_ID}"
)
target_compile_options(
  ga
  PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
)
target_compile_options(
  ga-observer
  PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
)
target_compile_options(
  ga-tui
  PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
)

# 覆盖率构建, 只给本地/CI 统计用, 默认关.
#
# 开着它不只是加 --coverage, 还会把 GA_COVERAGE 定义递给 main.cpp: gcov 只在
# exit() 时把计数器写盘, 而 tunnel-server 按设计永不退出, 所有端到端回归又都是
# kill 收场 — 没有那个 SIGTERM 钩子, 服务端整条路径在报表上永远是 0, 覆盖率
# 会系统性地骗人 (见 AGENTS.md 的"覆盖率"一节).
option(GA_COVERAGE "instrument with gcov and dump profiles on SIGTERM" OFF)
if(GA_COVERAGE)
  target_compile_options(ga_core PUBLIC --coverage -O0 -g)
  target_link_options(ga_core PUBLIC --coverage)
  target_compile_definitions(ga_core PUBLIC GA_COVERAGE)
endif()

# `ctest` 是统一的测试入口. 需要 root 的检查 (netns 台,
# regress-open-fatal.sh) 不挂在这里 — ctest 应当能在无权限环境下跑完.
enable_testing()

option(GA_BUILD_TESTS "build tests/ (vendored doctest)" ON)
if(GA_BUILD_TESTS)
  file(GLOB GA_TEST_SOURCES CONFIGURE_DEPENDS "tests/*.cpp")
  add_executable(ga_tests ${GA_TEST_SOURCES})
  target_link_libraries(ga_tests PRIVATE ga_core ga_observer_core ga_tui_core)
  target_include_directories(ga_tests PRIVATE tests)
  # doctest 是 vendored 的第三方单头. SYSTEM 只挡它自己的实现, tests/ 下的代码
  # 仍然吃 -Werror — 否则一个"从框架里漏出来的警告"会把我们的基线弄脏.
  target_include_directories(ga_tests SYSTEM PRIVATE tests/third_party)
  target_compile_options(
    ga_tests
    PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
  )
  add_test(NAME unit COMMAND ga_tests)
endif()

add_test(NAME selftest COMMAND ga selftest)
# main.cpp 的子命令是匿名 namespace 里的静态函数, 单测链接不到 — 只能从
# 可执行文件这一层冒烟. 不需要 root, 也不碰 netns.
add_test(
  NAME cli_smoke
  COMMAND
    bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/regress-cli-smoke.sh
    $<TARGET_FILE:ga>
)
