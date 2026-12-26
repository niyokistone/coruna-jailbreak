# Coruna Jailbreak · One-Click Console

本机运行的「一键越狱」控制台，是 **Coruna Jailbreak** 项目的交互层。它把已验证的
Coruna → TweakLoader outer → 自写 arm64e 宿主 → 官方 Relaxin Engine 链路收敛为
一个按钮，并用真实探针、页面阶段和重启后的只读进程列表驱动界面。

> **公开仓库只包含控制台源码和模拟场景，不包含 Coruna / TweakLoader / Relaxin
> 二进制、私有上游地址、RSD 地址、账号或凭据。** `--mock` 是展示用模拟器，不会
> 触碰设备，也绝不会被当成真实越狱结果。真实模式需要你自己已经部署完整上游，
> 并使用你有权使用的组件和已授权测试设备。

![Coruna Jailbreak 一键越狱控制台 MOCK 成功界面](../docs/assets/oneclick-console.png)

## 直接看界面：显式 Mock 演示

只需要 Python 3.10+ 和 `aiohttp`：

```bash
cd oneclick
python -m pip install -r requirements.txt
python server.py --mock --port 8765
```

打开 <http://127.0.0.1:8765/>。页面顶部会持续显示 `MOCK · 本地演示`，设备面板
明确标注进程来自本地模拟场景。完整演示约 14 秒：

```text
设备只读检查 → 触发 → Stage 1 / 2 / 3 交接 → Engine Task 5–12
→ 用户态重启 → jailbreakd + Sileo 持久存活
```

可用环境变量 `ONECLICK_MOCK_SPEED=0.5` 放慢演示，`ONECLICK_STATE_DIR` 指定演示
证据目录。模拟只能由 `ONECLICK_MOCK=1` 或 `--mock` 显式开启，`--real` 可强制
关闭；缺省是真实模式，不存在静默回退。

## 真实模式：自带后端

真实模式是本机私有工作台，适合已经能按主项目 [README](../README.md) 自行搭建
测试环境的研究者。控制台不内置利用载荷，也不自动修改任何远端。

### 1. 本地产物与哈希约束

把你自己构建/暂存的三份本地文件放到 `oneclick/artifacts/`，或用环境变量指定：

| 文件 / 环境变量 | 默认相对路径 | 必须匹配的 SHA-256 |
| --- | --- | --- |
| `ONECLICK_OUTER_CANDIDATE` | `artifacts/TweakLoader.patched.dylib` | `e3a6801dd3736bb5a1b772f56e3171666a3381c63d891e8621a6e08676ccb6bb` |
| `ONECLICK_ENGINE_CANDIDATE` | `artifacts/RelaxinEngine.patched.dylib` | `144e47a6ec952aaad0d4d30b7eb667c48824db6f8c23797f74573fef0f80d212` |
| `ONECLICK_LIBJAILBREAK_BASELINE` | `artifacts/libjailbreak.baseline.dylib` | `8755127924324aac090430e6fd1dec73d8f93ee2299fcac2241df1f75c094578` |

前两个分别由主仓库的 `src/transport/patch_outer_direct.py` 与
`tools/patch_relaxin_engine.py` 产生。仓库不发布这些二进制；哈希不匹配或文件
缺失时预检会拒绝继续。

### 2. 上游契约

`ONECLICK_UPSTREAM` 指向你自己已经部署好的 Coruna/Relaxin 测试源。控制台只做
只读预检与观测，以及让 iPhone Safari 打开该源上的页面：

- `GET /api/health`、`/api/sessions`、`/api/session/<id>`、`/api/probes`；
- `/payloads/TweakLoader.dylib` 必须是上表外层候选的字节；
- `/native/relaxin/patched/RelaxinEngine.dylib` 必须是上表 Engine 候选的字节；
- 首页加载自动触发脚本并带 `data-coruna-oneclick` 标记。参考
  [`autopilot.js`](autopilot.js)：等待页面、选择 `full`、勾选 `#armCheck`，只点击
  一次 `#runBtn`。它只操作页面，不判断越狱是否成功。

上游是完整测试台的一部分，不是本目录附带的通用云服务。你可以复用任意静态托管
或自己的站点，只要满足上述只读预检契约。控制台不会替你上传或回滚远端文件。

### 3. 启动模板

PowerShell 示例，尖括号内容全部由你本机配置：

```powershell
$env:ONECLICK_UPSTREAM = "https://<YOUR_UPSTREAM>"
$env:ONECLICK_RELAY_UPSTREAM = $env:ONECLICK_UPSTREAM
$env:ONECLICK_RSD_ADDR = "<RSD_HOST:PORT>"
$env:ONECLICK_RELAY_MODE = "managed"
$env:ONECLICK_DEVICE_URL_HOST = "<HOTSPOT_GATEWAY_REACHABLE_BY_IPHONE>"
$env:ONECLICK_DEVICE_URL_PORT = "8080"
$env:ONECLICK_OUTER_CANDIDATE = "artifacts/TweakLoader.patched.dylib"
$env:ONECLICK_ENGINE_CANDIDATE = "artifacts/RelaxinEngine.patched.dylib"
$env:ONECLICK_LIBJAILBREAK_BASELINE = "artifacts/libjailbreak.baseline.dylib"
python server.py --real --port 8765
```

打开 <http://127.0.0.1:8765/>，确认「运行前检查」通过。默认只监听回环地址，
没有登录层，**不要**改成公网监听或反向代理给他人使用。RSD 地址和任何远端登录
信息只通过本机环境变量提供，不写入源码、不写入公开仓库、不记录到日志。

### 常见配置

| 环境变量 | 默认值 | 作用 |
| --- | --- | --- |
| `ONECLICK_HOST` / `ONECLICK_PORT` | `127.0.0.1` / `8765` | 控制台监听地址 |
| `ONECLICK_MOCK` / `ONECLICK_MOCK_SPEED` | 关 / `1.0` | 显式模拟开关与时间倍率 |
| `ONECLICK_STATE_DIR` | `oneclick/state` | 本地证据与运行状态 |
| `ONECLICK_UPSTREAM` | `https://upstream.invalid` | 观测 API 与缺省中继上游占位符 |
| `ONECLICK_RSD_ADDR` | 空 | 真实模式必填 `HOST:PORT` |
| `ONECLICK_RELAY_MODE` | `managed` | `managed` 启停自有中继；`external` 只使用既有中继；`disabled` 不管理中继 |
| `ONECLICK_RELAY_BIND` / `ONECLICK_RELAY_PORT` | `0.0.0.0` / `8080` | 本地中继监听 |
| `ONECLICK_RELAY_SCRIPT` / `ONECLICK_RELAY_UPSTREAM` | `../local_relay.py` / 等于上游 | 中继实现与转发上游 |
| `ONECLICK_DEVICE_URL_SCHEME/HOST/PORT` | `http` / `192.0.2.10` / 等于中继端口 | iPhone Safari 打开的地址，占位符必须覆盖 |
| `ONECLICK_PYTHON` / `ONECLICK_PYMD_WRAPPER` | 当前解释器 / `../tools/pymd_userspace.py` | 子进程与只读进程查询 |
| `ONECLICK_RUN_TIMEOUT` / `ONECLICK_DRIVER_TIMEOUT` | `300` / `180` | 秒 |
| `ONECLICK_POLL_INTERVAL` / `ONECLICK_PROCESS_INTERVAL` | `0.35` / `2.0` | 实机轮询间隔，mock 自动更快 |

## 点击按钮后到底发生什么

1. **只读检查**：通过 `pymobiledevice3` 查询进程。若已有 `jailbreakd`，显示已越狱并
   拒绝重复触发。正常未越狱设备不能已有该进程。
2. **离线与在线预检**：校验本地三份文件 SHA-256、RSD 配置、自动化文件；读取上游
   健康检查与页面/候选文件实际哈希，确认自动触发标记。
3. **自动触发**：`managed` 模式启动 [local_relay.py](../local_relay.py)，再用
   [rsd_driver.py](rsd_driver.py) 在同一 RSD 会话里完成唤醒、底边上滑解锁、启动
   Safari、点地址栏、写设备剪贴板、点 URL 建议与前往。资源同步期间向右边缘发送
   保活触摸；一旦观测到宿主 `code 0` 或 Engine 心跳就停止触摸并关闭 RSD，中继保留
   到运行收束。
4. **真实进度**：同时记录页面 `/api/sessions` 阶段与 `/api/probes`。`901` 解码
   `ft=(position<<32)|count`、`dec=(stage<<32)|status`；`3150/3151/3152` 是凭据桥
   遥测；`2000..` 原生日志按 24 字节重新拼行；`1200..` 是诊断日志块。界面只有这些
   事件对应的阶段，没有虚构百分比或定时器推进。
5. **成功判据**：Task 12 的 reboot 信号只表示「等待重启」。只有本次运行观察到原生
   交接/Engine 信号后，只读进程列表出现 `jailbreakd` 才判定成功；有 `Sileo` 记录为
   更强判据 `jailbreakd+sileo`。单独 `Sileo`、宿主退出码、日志中的 published 或
   verified 都不算成功。

### 单飞与重试

- `POST /api/run` 必须带 `{"confirm":true}`；前端只在用户确认授权后解锁主按钮。
- 同一时间只允许一个 run/一个 driver；成功后不重复运行。
- 只有触发提交之前的准备错误允许人工重试 `retry_safe=true`。一旦页面触发已经提交，
  Engine 错误、helper 失败、超时、驱动异常或重启后没有进程都会锁定重试并返回
  `409 retry_not_allowed`。不自动重试内核阶段，不清理旧证据。

## 观测接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 进程状态、模式、版本 |
| GET | `/api/state` | UI 快照：阶段、run、device、preflight、事件 |
| GET | `/api/preflight` | 最近一次只读预检 |
| GET | `/api/events` | SSE 快照/增量；断开时前端自动退回轮询 |
| POST | `/api/run` | 单飞运行；准备错误可重试，内核阶段错误锁定 |

每次运行在 `ONECLICK_STATE_DIR/runs/<run_id>/` 落盘原始探针、去重快照、事件与最终
状态。上游的探针环只有有限容量，本机持久记录不会因环驱逐而丢失已经观测到的阶段。

## 测试

```bash
cd oneclick
python -m unittest tests.test_oneclick -v
```

公开脱敏版共 19 项测试，覆盖显式 mock、单飞并发、成功后/已越狱不重复触发、准备
错误人工重试、Engine 错误锁定、探针/原生日志/诊断块解析、去重与环驱逐、托管和外部
中继生命周期、驱动提前停止保活、离线哈希预检等。

## 范围与限制

- 原始真机成功由官方 Engine 日志与重启后 `jailbreakd`、`Sileo` 证实；本目录的自动
  触发驱动、单飞状态机与 UI 已通过自动化 mock/单元测试。**公开构建没有在物理设备上
  重新执行一遍完整的一键实机流程**，真实模式前请先看预检并自行验收。
- 仅支持完成主项目所述改造的匹配环境；不是跨版本通用越狱器，不包含漏洞代码或
  第三方二进制，不应用于非授权设备。
- `rsd_driver.py` 会发送真实触摸/按键并让设备自动导航。无密码锁屏、USB/RSD 授权、
  已挂载 DDI 等前置条件由使用者保证。

## 目录

| 路径 | 说明 |
| --- | --- |
| [`server.py`](server.py) / [`oneclick/`](oneclick/) | aiohttp 服务、状态机、探针翻译、预检、进程探测、持久化 |
| [`static/`](static/) | 无外部 CDN 的 Coruna Jailbreak 仪表台 |
| [`rsd_driver.py`](rsd_driver.py) | 可选真实 RSD 自动化驱动 |
| [`autopilot.js`](autopilot.js) | 自托管上游的可选页面自动点击参考 |
| [`tests/test_oneclick.py`](tests/test_oneclick.py) | 自动化测试 |
