// doctest 的 main, 只存在于 `ga_tests` 这个可执行文件里.
//
// 为什么单测和 `ga selftest` 并存而不是把它搬走: 两者的失败含义不同.
// selftest 回答"这台机器上整机还能不能跑", 单测回答"这条错误分支以后还会不会
// 按预期拒绝". 前者需要完整二进制, 后者只需要链接 ga_core.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
