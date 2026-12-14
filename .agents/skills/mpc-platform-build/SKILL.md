---
name: mpc-platform-build
description: 为 cndt-mpc-core 构建和验证 RV1106、Android、iOS 及主机测试产物，检查交叉工具链、libc、C ABI、ELF 与 SDK 打包。适用于平台接入、编译链接和性能复现。
---

# MPC 平台构建

读取根目录 `AGENTS.md` 及架构文档的目标矩阵。先核对实际 `Cargo.toml`、工具链和构建脚本；不存在的产物不能以配置草案宣称已完成。

Rust 目录模块使用 `mod.rs` 管理声明和显式再导出。调整打包路径时同时覆盖 `mod.rs` 与具名实现文件，保留 Cargo 入口，核查各目标所需的条件编译模块、头文件与导出符号。

## 选择构建路线

| 交付 | 目标与核查重点 |
| --- | --- |
| RV1106 独立程序 | `armv7-unknown-linux-musleabihf`；确认真正静态链接、CPU 指令集和内核兼容 |
| RV1106 `.a` / `.so` | `armv7-unknown-linux-uclibceabihf`；匹配 uClibc-ng 1.0.31 和 Rockchip SDK，不套用 glibc std |
| Android | `aarch64-linux-android`；匹配 NDK、API level、ABI 和动态依赖 |
| iOS | `aarch64-apple-ios`；核对真机/模拟器切片、静态库与 XCFramework |
| OP-TEE | 独立 TA 构建和平台移植；Linux 产物不自动等于 TA |

uClibc 目标的标准库和交叉工具链需要单独验证。不能仅替换 linker 名称就声称兼容；musl 程序独立运行与 musl `.a` 混链 uClibc 是不同问题。

## 执行与核验

1. 记录 `rustc -Vv`、Cargo.lock、后端 commit/features、C 编译器版本、sysroot、设备固件及实际目标。不要由工具链前缀猜 GCC 精确版本。
2. 复用已有脚本，以锁定依赖构建；系统工具缺失时先报告并完成其余检查，不修改用户全局工具链或整套 SDK。
3. 用 `file`、目标工具链的 `readelf` / `nm` 等检查机器类型、硬浮点 ABI、加载器、动态依赖和导出符号。Android/iOS 分别检查其平台打包结构。
4. 有设备授权与连接时做最小运行验证：熵源、存储、线程/时钟与合成测试 DKG/签名。只交叉编译时明确标为“编译通过，未上板”。
5. SDK 打包记录 target、版本、ABI、协议/profile 兼容、摘要及依赖。测试和打包不自动授权发布、升级真实设备或签名真实交易。

## 性能口径

分开统计冷启动、稳态、算法、等待、链路和持久化；报告原始样本量和峰值内存。FROST trusted-dealer 的生成时间不能作为两方 DKG 时间，序列化 keyshare 大小不能作为工作内存。整个 OP-TEE 1M 不等于 MPC 可用堆。
