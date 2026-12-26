# Coruna Jailbreak

### arm64e userspace jailbreak research on iPhone 11 / iOS 17.2.1

项目主页 / Live project page: <https://niyokistone.github.io/coruna-jailbreak/>

这是一个已在一台 **iPhone 11 (`iPhone12,1`) / iOS 17.2.1 `21C66` / A13 arm64e**
上跑通的技术复现仓库。它记录了如何从 Coruna WebKit 利用链进入 34306
TweakLoader outer，再由自写 raw arm64e 宿主加载并驱动官方 Relaxin v0.5.7
Engine，最终完成持久越狱。

项目同时提供一个本机运行的 [**One-Click Console**](oneclick/README.md)：把已验证
链路收敛为一个「一键越狱」按钮，实时展示探针、Engine 阶段与重启后进程。公开
版本可以用显式 `--mock` 在本机直接体验完整交互；真实模式采用自带后端配置，不
包含私有端点或二进制。

> **核心越狱研究仍是源码与补丁配方；公开一键控制台默认是显式 MOCK 演示。**
> 仓库不包含 Coruna、TweakLoader、Relaxin 或其预编译/破解二进制，也没有可直接
> 公网访问的一键利用服务。请从各自上游取得你有权使用的组件；只在你拥有或获准
> 测试的设备上使用。不同 iOS 版本、SoC、二进制构建都可能需要重新定位偏移，未在
> 本仓库测试范围外的设备上验证。

## 已验证的结果

最终真机运行由官方 Engine 自己的日志确认完成了以下阶段（节选）：

```text
[5/12] privilege escalation
bootstrap preparation complete
[6/12] bootstrap preparation

BaseBin CDHashes randomized and trust cache published
BaseBin trust cache verified for jbctl, opainject, and launchdhook
[7/12] BaseBin trust

launchd primitive handoff completed
[8/12] launchd handoff

jailbreakd check-in completed attempt=1
[9/12] jailbreakd check-in

[10/12] SystemHook activation

phase=prep_bootstrap begin
bootstrap finalization completed
bootstrap finalization complete
[11/12] bootstrap finalization

phase=reboot_spawn begin
phase=reboot_ready begin; waiting for the reboot
phase=kernel_access_finalize status=0; access retired
```

Engine 交还重启后，新用户态里实际出现并持续运行：

```text
launchd       pid 1
jailbreakd    pid 611
SpringBoard   pid 622
backboardd    pid 652
Sileo         pid 830
MobileSafari  pid 848
```

这说明结果不依赖原 SpringBoard 或注入进程的内存。这里验证的是
**userspace reboot 后的持久状态**；没有宣称冷启动、DFU 恢复后仍自动越狱，
也没有做长期稳定性或全插件兼容性保证。

## 原理概览

```text
Safari / Coruna WebKit chain
        │  native bridge / handoff
        ▼
34306 TweakLoader outer (already mapped executable in SpringBoard)
        │  patch __SBTweak RX slot + repair hash-only CodeDirectory
        ▼
our freestanding raw arm64e loader
        │  raw syscalls, own PAC helpers, custom chained-fixup loader,
        │  live dlsym binding, ObjC runtime calls, Rocket kernel access
        ▼
official RelaxinEngine v0.5.7 + libjailbreak/libchoma/libxpf/resources
        │
        ├─ Task 5: platformize + bootstrap identity
        ├─ Task 6: extract/install bootstrap
        ├─ Task 7: randomize BaseBin CDHashes + publish trust cache
        ├─ Task 8: launchd handoff / launchdhook / jailbreakd spawn
        ├─ Task 9–11: check-in, SystemHook, bootstrap finalization
        └─ Task 12: userspace reboot carrier
```

### 1. outer-direct 执行

Coruna 的原生桥已经把 TweakLoader outer 映射并执行在 SpringBoard 中。内核
AMFI 会拒绝新写入磁盘的未签名 dylib，因此没有走外写 `dlopen` 路线。
[`patch_outer_direct.py`](src/transport/patch_outer_direct.py) 把位置无关的 raw
镜像放进 outer 已有的 RX 槽，并将 `_dyld_lv_bypass_init` 入口改为分支到该槽，
同时修复 outer 两个 slice 的 hash-only CodeDirectory。执行仍在内核已经认可的
映射里。

### 2. 自写 raw arm64e 宿主

[`loader.c`](src/host/loader.c) 是不依赖 iOS SDK/libc 的 freestanding 宿主，
入口与 PAC 辅助在 [`entry.S`](src/host/entry.S)，直接 socket 读取在
[`net_asm.S`](src/host/net_asm.S)。它实现了：

- 手写 chained-fixup 应用、PAC 签名与运行时 `dlsym` 绑定；
- 将 libjailbreak / libchoma / libxpf / RelaxinEngine 映射到匿名可执行内存；
- ObjC 运行时、Block ABI、KVC 与选择器调用；
- Rocket KRW、root 凭据桥接和完整阶段遥测。

### 3. Task5 的关键修复：adopt trampoline

实际官方 v0.5.7 的 `-[RLXKernelAccess(PrivilegeEscalation) escalatePrivileges]`
自己完成 platformize，然后调用旧的 fork 式 `adoptBootstrapIdentity`。在
SpringBoard 这种多线程宿主里，直接依赖该旧 fork 路径无法稳定完成身份提交。

[`adopt_trampoline.S`](src/engine/adopt_trampoline.S) 替换旧
`_kernel_exploit_adopt_root_credential_self` 入口的一小段代码：从 Engine 的
只读字面量槽取得 monitor 上下文和宿主 helper 的 PAC 签名指针，经
`blraaz` 同步调用宿主 `rlx_host_adopt_for_engine()`。

最终效果：

- 宿主不再抢先调用 platformize，官方 Task5 是唯一 platformize 调用者；
- helper 取到 kernel proc 凭据并更新 self proc 的 ucred；
- 验证真实 `getuid/geteuid/getgid/getegid==0` 以及 `/var` 可访问；
- 官方 Engine 因此输出真实的 `privilege escalation complete ... /var_access=true`，
  并保持自己的状态机继续 Task6/7。

注意：最终跑通的版本把 self proc 指向 kernel proc 的 ucred（借用/别名语义），
并不是官方新版源码里的私有原地 ucred 事务。它在测试设备上成功完成全链，但
不应被视为所有设备上最稳健的凭据方案。

### 4. `exit(224)` 根因：未解析导入 trap

调试过程中一个非常关键、容易误判的现象是：运行到
`randomizing BaseBin CDHashes and bootstrapping trust` 后 SpringBoard 消失且
没有 crash report。真正原因不是内核 panic，也不是 watchdog：

```text
SpringBoard[...] exited due to exit(224)
```

`224 = 0xE0` 来自 raw 宿主的 `_rlx_external_trap`。早期绑定只为
libjailbreak/Engine 解析了大多数系统导入，libchoma 与 libxpf 的部分导入仍
指向该 trap。Stage7 深层路径第一次调用这些槽时主动退出了。

最终 [`loader.c`](src/host/loader.c) 在 `map_and_relocate()` 中：

- 对 libchoma 的外部导入实时调用宿主 `dlsym`；
- 对 libxpf 的 libchoma 导入使用已映射的 libchoma 导出；
- 对 libxpf 的其他 libSystem/framework 导入也实时调用宿主 `dlsym`；
- 任一缺失都让映射返回负错误码，而不是留下可触发的 trap。

补齐后，同一个真实 randomization/trustcache helper 正常返回，日志继续打印
`BaseBin CDHashes randomized and trust cache published`，随后 Stage8–12 全通。

### 5. `jbctl` / LaunchdHandoff / jailbreakd

BaseBin trust 成功后，Engine 通过 boomerang 端口把自身原语交给 PID1 中的
launchdhook，再由 `opainject` 注入 `launchdhook.dylib`。launchd 中的 hook
启动 `jailbreakd` 并反向联系 Engine；check-in 成功后激活 SystemHook、执行
bootstrap finalization，并通过 reboot carrier 进入新用户态。

## 仓库内容

| 路径 | 用途 |
| --- | --- |
| [`src/host/loader.c`](src/host/loader.c) | 最终成功宿主源码（含完整 dlsym 修复），诊断遥测仍在 |
| [`src/host/entry.S`](src/host/entry.S) | raw 入口、PAC call leaf、未解析导入 trap |
| [`src/host/net_asm.S`](src/host/net_asm.S) | raw syscall socket HTTP 客户端；端点已占位符化 |
| [`src/host/resource_table.h`](src/host/resource_table.h) | Relaxin 资源清单 |
| [`src/host/build_loader.sh`](src/host/build_loader.sh) | WSL/Linux clang + ld64.lld 构建脚本 |
| [`src/transport/patch_outer_direct.py`](src/transport/patch_outer_direct.py) | 将 raw 镜像写入 TweakLoader outer RX 槽并修复签名 |
| [`src/transport/patch_tweakloader.py`](src/transport/patch_tweakloader.py) | outer 布局解析、hash-only CodeDirectory 修复库 |
| [`src/transport/test_patch_tweakloader.py`](src/transport/test_patch_tweakloader.py) | 相关自测 |
| [`src/engine/adopt_trampoline.S`](src/engine/adopt_trampoline.S) | Task5 adopt 桥 trampoline 汇编 |
| [`src/engine/adopt_trampoline.bin`](src/engine/adopt_trampoline.bin) | 上述 56 B trampoline 的汇编产物 |
| [`tools/patch_relaxin_engine.py`](tools/patch_relaxin_engine.py) | 对用户自备的固定官方 arm64e Engine 应用 trampoline，并校验输入/输出 SHA-256 |
| [`oneclick/`](oneclick/) | 一键越狱控制台：aiohttp 后端、SSE、前端、可选 RSD 自动化驱动、MOCK 演示与测试 |
| [`local_relay.py`](local_relay.py) | 供控制台托管的本机 HTTP 中继，上游默认占位符，由环境变量指定 |
| [`tools/pymd_userspace.py`](tools/pymd_userspace.py) | 只读进程探测使用的 pymobiledevice3 包装器 |

### 成功运行时的哈希（不含私有二进制）

最终成功组合的 SHA-256 记录如下。完整原始 raw/outer 含私有测试端点，因此
不随仓库分发；下面源码中的端点是占位符，重新构建后的哈希会不同。

```text
successful raw (withheld; embedded private endpoint)
  1e9b235fd647173cc2ef4122dc2c5245f84b53d33aac78646ba0c42a3f6c9766
successful outer (withheld)
  e3a6801dd3736bb5a1b772f56e3171666a3381c63d891e8621a6e08676ccb6bb
patched Engine produced by tools/patch_relaxin_engine.py
  144e47a6ec952aaad0d4d30b7eb667c48824db6f8c23797f74573fef0f80d212
input official arm64e Engine slice expected by that tool
  bec95588b2a90d7dbf5cf93d82e64fd33a1744fdc9f5a6bfd83f1c1883a630bd
```

## 一键控制台预览

```bash
cd oneclick
python -m pip install -r requirements.txt
python server.py --mock --port 8765
```

打开 `http://127.0.0.1:8765/`。Mock 明确标注为本地模拟，不访问设备或上游；真实
模式需要自行部署上游、配置自己的 RSD 地址与三份匹配哈希的本地文件。完整配置、
成功判据、安全边界和测试说明见 [`oneclick/README.md`](oneclick/README.md)。

![Coruna Jailbreak One-Click Console MOCK success screen](docs/assets/oneclick-console.png)

## 构建宿主

需要 Linux/WSL、clang（支持 `arm64e-apple-ios17.2`）、`ld64.lld`、LLVM binutils
和 Python 3。Windows 上可用 WSL Ubuntu：

```bash
cd src/host
chmod +x build_loader.sh
./build_loader.sh
```

脚本会编译 `entry.S`、`loader.c`、`net_asm.S`，链接 arm64e Mach-O，抽出
`__TEXT` 全部可加载内容为 raw 镜像，并检查 78,992 B 槽限。**发布版源码已用
此脚本实际编译链接通过**；占位符版本 raw 为 20,506 B。

### 换成你自己的测试服务器

公开源码故意只包含 RFC 2606 / RFC 5737 占位符：

```text
hostname: example.com
IPv4:     203.0.113.10  (documentation TEST-NET-3)
```

在 [`src/host/loader.c`](src/host/loader.c) 搜索 `example.com` 与
`0x0a7100cbU`；在 [`src/host/net_asm.S`](src/host/net_asm.S) 搜索
`example.com`、`movk x8, #0x00cb` 和 `movk x8, #0x0a71`。把它们换成你自己
服务器的主机名、IPv4（以及 little-endian 打包的 sockaddr word）后重新编译。
原始宿主使用 80 端口纯 HTTP，由你自己的服务器提供四库、Engine 和资源清单
对应路径及探针接收接口。请勿在本仓库里提交真实服务器地址、域名、token 或
证书私钥。

## 构建 Engine 诊断副本

自备与上表输入哈希一致的官方 arm64e RelaxinEngine 切片，然后：

```bash
python3 tools/patch_relaxin_engine.py /path/to/RelaxinEngine.official.arm64e /path/to/RelaxinEngine.patched
```

脚本只改文件偏移 `0x7b7d8..0x7b80f` 的 56 字节 trampoline，并强制校验：

```text
input  SHA-256 = bec95588b2a90d7dbf5cf93d82e64fd33a1744fdc9f5a6bfd83f1c1883a630bd
output SHA-256 = 144e47a6ec952aaad0d4d30b7eb667c48824db6f8c23797f74573fef0f80d212
```

宿主 `loader.c` 在映射前会检查 cave 指令字与两个零字面量槽并填入 PAC 签名
helper 与 monitor 指针，所以 **宿主和 Engine 必须成对构建/上线**。官方
libjailbreak、libchoma、libxpf 不需要修改；最终成功用的是未短接的原始代码。

## 包装 outer

自备与 `PINNED_BASE_SHA256` 匹配的上游 TweakLoader outer，然后：

```bash
PYTHONPATH=src/transport python3 src/transport/patch_outer_direct.py \
  --base /path/to/TweakLoader.dylib \
  --raw src/host/build/loader_L1.raw \
  --output /path/to/TweakLoader.patched.dylib
```

脚本同时处理 arm64/arm64e 两片并核对 hash-only CodeDirectory。发布仓库不提供
已修补的 TweakLoader 或 Coruna 载荷；页面投递与你自己的测试服务器部署属于
外部步骤，本仓库只保存经过验证的原生桥接部分和配方。

## 调试经验

- **不要把跨字符串读取当成日志。** 原生日志 tap 必须遇到 NUL 立即停止并结束
  该条消息，否则会把相邻只读字符串拼进日志，误以为后续阶段成功。
- **不要把 `exit(224)` 归因于内核。** 检查设备 unified log 的 launchd 退出码；
  自写 trap 的退出码非常明确。
- **不要为了越过错误而伪造成功。** 强制 Stage7 helper 返回 0 虽然能让 Engine
  打印 `published` 并走到 Stage8，但 `jbctl` 随后会以 `status=85 Bad executable`
  失败。只有补齐真实导入后，真实 trustcache 发布与后续阶段才成立。
- 首次资源同步耗时长时，测试屏幕自动熄灭会让 SpringBoard 内的写盘返回
  `EACCES`。自动触发时需保持解锁/亮屏或使用稳定的常驻会话，避免把资源同步
  失败误判为 Engine 失败。

## 隐私与发布范围

公开树是独立重建的发布副本，不是原研究目录的历史导出。已剔除：

- 所有个人域名、云服务器 IP/账号/登录信息、SSH 密码、SOCKS/代理设置；
- 设备 UDID、序列号、原始日志、截图、crash report、syslog archive；
- 研究过程中的中间二进制、诊断短接版本、旧日志和实验草稿；
- 任何上游受版权保护的 IPA/DEB/dylib 二进制。

发布树中的服务器地址均为占位符。提交历史只包含脱敏后的最终发布内容。

## 许可与致谢

本仓库原创 glue code 与文档按 [`LICENSE`](LICENSE) 的 MIT 条款提供；第三方
项目名称仅用于说明互操作性，详见 [`NOTICE.md`](NOTICE.md)。感谢 Coruna、
34306 TweakLoader、Relaxin、libjailbreak、libchoma、libxpf 等上游工作。
