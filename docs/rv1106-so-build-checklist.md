# RV1106 动态库编译资料清单

CNDT MPC SDK 0.1.3 ｜ U 盾固件团队 ｜ 2026-12-13

请提供与目标固件同一版本的交叉编译工具链、sysroot 和编译配置，并确认业务进程能否加载第三方 `.so`。SDK 团队负责 Rust 环境、交叉编译和 C 调用示例，固件团队无需安装 Rust。

## 01　首轮请提供以下四项

| 资料 | 请提供的文件或信息 |
| --- | --- |
| 交叉编译工具链 | 请提供固件实际使用的完整工具链包，包含 GCC、binutils、运行库和环境初始化脚本。注明编译主机的系统、CPU 架构及容器要求。 |
| 目标系统开发文件 | 请提供该工具链使用的 sysroot，包含目标头文件、启动文件、链接脚本、动态加载器及链接所需的库。若已随工具链提供，注明相对路径即可。 |
| 版本与编译参数 | 请注明板型、固件版本、Rockchip BSP、Linux 内核及 Buildroot 版本（如适用）。附实际生效的 CFLAGS、LDFLAGS，或一组脱敏的编译和链接命令。请保留 CPU、FPU、浮点 ABI 和 sysroot 参数。 |
| 动态库加载方式 | 请确认目标进程是否支持第三方动态库，采用构建时链接还是运行时 dlopen。请注明安装路径、依赖库限制及签名要求。若仅支持静态链接，请优先反馈。 |

## 02　请核对目标环境

现有记录为 RV1106、Cortex-A7、ARMv7-A 32 位、uClibc-ng 1.0.31。预计使用硬浮点 ABI，请以实际固件为准。若配置有变化，请在回传时标出差异。

- 工具链前缀为 `arm-rockchip830-linux-uclibcgnueabihf`。
- 目标为 Linux 用户态的 `libcndt_mpc_host.so` 和 `cndt_mpc_host.h`。若要求在 OP-TEE 内执行，请提前说明，以便另行评估可信应用的构建方案。

## 03　可选参考与后续联调

- 如有可分享的最小 C 示例，请附已在目标板上运行的示例库、调用代码和 Makefile。也可只提供示例库的 readelf 输出及 uClibc 构建配置。
- 上板阶段再安排测试板或由固件团队代测。届时验证动态加载、系统随机源、线程、Unix 域套接字、存储和内存峰值。首轮无需寄送开发板。

> 请通过内部受控渠道回传，保留目录结构、执行权限和符号链接。无需提供业务源码、整机镜像、生产密钥、钱包分片、签名证书私钥或登录凭证。

---

## 04　环境采集与回传

### 编译主机　｜　首轮采集

请先加载平时编译固件所用的环境。若实际前缀不同，请修改第一行。请将输出保存为 `build-env.txt`，另附项目实际编译和链接参数。编译器默认值无法反映项目覆盖的选项。

```sh
CROSS=arm-rockchip830-linux-uclibcgnueabihf-
CC="${CROSS}gcc"
uname -smr
cat /etc/os-release
command -v "$CC"
"$CC" -v 2>&1
"$CC" -dumpmachine
"$CC" -print-sysroot
"$CC" -print-search-dirs
"${CROSS}ld" --version
"$CC" -Q --help=target | grep -E 'march=|mcpu=|mfpu=|mfloat-abi='
```

若不便共享示例库，可在同一终端执行以下命令。请先替换示例路径。

```sh
"${CROSS}readelf" -h -A -d ./libexample.so
```

### RV1106 测试板　｜　有板时补充

请将可用命令的输出保存为 `board-env.txt`。精简固件缺少的命令可跳过，无需安装工具。

```sh
uname -smr
grep -E '^(Processor|model name|Features|CPU architecture)' /proc/cpuinfo
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
ls -l /lib /usr/lib
ls -l /dev/random /dev/urandom
ulimit -a
```

### 回传模板　｜　可直接复制填写

```text
板型 / 固件 / BSP / 内核 / Buildroot（如适用）：
编译主机系统与架构 / 环境初始化方法：
工具链包内部位置 / sysroot 相对路径：
实际编译与链接参数或附件名：
第三方 .so 支持情况 / 加载方式 / 安装路径 / 限制：
与现有记录的差异 / 缺少的资料 / 可用测试方式：
```

> 发送前请检查日志，脱敏账号、内部地址和设备标识。若工具链受限，请先回传允许共享的版本信息、参数和采集结果，并说明能否在内部构建机上代编译。
