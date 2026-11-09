<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dt-white.png">
    <img src="docs/assets/logo-dt.png" width="96" alt="谛听 Diting logo">
  </picture>
</p>

# 谛听（Diting）· Diting Sensor

> **给云服务器和 AI 集群装上内核级的耳朵。**
> 谛听是一个基于 eBPF 的 Linux 主机安全探针：听得见进程、文件、网络、GPU 和模型文件的动静，辨得出真假，轻到可以忽略。
>
> *An eBPF-based host security sensor for cloud servers and AI clusters — File Integrity Monitoring (FIM),
> full runtime telemetry (process / network / privilege / namespace events),
> GPU & AI workload protection for private LLM clusters — near-zero overhead,
> event-driven, MITRE ATT&CK mapped.* **[English README](README.en.md)**

![30 秒演示：安装谛听探针 → cat /etc/shadow → 收到 critical 告警](docs/release-assets/demo-30s.gif)

## 实测数字（v1.0.0，云上稳态）

| 指标 | 实测值 |
|------|--------|
| 内存占用 RSS | 138.3 MB（红线 150 MB） |
| CPU 稳态均值 | 0.88% |
| 长稳验证 | 133.2 小时连续运行，零重启、零丢包（双机：Ubuntu 24.04 / kernel 6.8 与 22.04 / 5.15） |
| 攻击用例自检 | 36 个内置攻击用例，双机安装矩阵 72/72 全绿 |
| 全新安装耗时 | 0.78 s（预编译 tarball，解压即装） |
| 检测规则 | DSL 规则 30 条，覆盖 ATT&CK 执行/持久化/防御规避/提权/凭据访问/挖矿六类 |
| 合规检查 | CIS 基线 40 项，等保 2.0 映射（输出为测评辅助证据，不构成法定测评结论） |

适配等保2.0、服务器运维、工控、容器安全、云主机与 AI 工作负载防护场景。
项目正从「eBPF LSM FIM 工具」演进为「云安全与 AI 安全监控探针」。

## 核心功能

- **基线快照管理**：文件哈希/权限/属主采集入 SQLite，可信基准全生命周期管理（snapshot / list / delete / check / clean）
- **实时文件监控双模式**：纯 YAML 规则监控；基线监控模式（开机自检 + 实时篡改校验，区分存量风险与运行时入侵）
- **运行时遥测**：网络 connect/accept/bind 五元组、DNS 查询域名、权限事件（setuid/capset/ptrace/内核模块）、命名空间事件（mount/unshare/setns），全部携带进程归属与容器 ID，JSON 结构化输出
- **规则检测引擎**：规则 DSL v1 + 解析/匹配引擎，core 规则包覆盖执行类（TA0002）与凭据类（TA0006）攻击手法，配套 14 个攻击用例端到端验证与日常操作误报扫描
- **资产清点**：五类主机资产落库 + AI 资产发现——GPU 统一接口（NVIDIA 已适配，昇腾/海光预留）、模型文件识别（扩展名+魔数双判）、AI 进程三特征识别（cmdline / maps / 环境变量）
- **告警降噪与外发**：四级 severity + min_level 路由 + 静默窗口 + 外发侧窗口聚合（实测降幅 99.88%，落库逐条不受影响），钉钉/异步 webhook 渠道，失败重试不影响落库
- **合规交付**：HTML 审计报表、告警历史查询、事件汇总导出
- **低资源开销**：事件驱动无轮询，遥测开关默认关闭、对既有功能零影响；云上稳态 CPU 0.88%、RSS 138.3MB（红线 150MB），133.2h 零重启零丢包

## 安装与快速上手

### 方式一：预编译包安装（推荐，<2 分钟）

按目标系统选择对应 tarball（ubuntu-22.04 / ubuntu-24.04，各自由对应系统容器构建保证 ABI 对口）：

```bash
tar xzf diting-v1.0.0-ubuntu-24.04-x86_64.tar.gz
cd diting-v1.0.0-ubuntu-24.04-x86_64
sudo bash install.sh          # 前置检测（内核/sudo/磁盘）→ 装二进制+配置+规则+systemd
sudo systemctl start diting   # 装完即起
```

安装产物布局：

| 路径 | 内容 |
|------|------|
| `/usr/local/bin/diting` | 主二进制（libbpf 静态链接，运行时零外部 libbpf 依赖） |
| `/etc/diting/monitor.yaml` | monitor 运行配置（rules_dir 指向下方规则目录） |
| `/etc/diting/check.yaml` | check 工具配置（`diting check -c` 用，与 monitor 配置口径分离） |
| `/etc/diting/rules/core/` | DSL 核心规则包（30 条）；`rules/examples/` 为示例 |
| `/var/lib/diting/` | baseline.db / events.db（systemd WorkingDirectory） |
| `/var/log/diting/` | 运行日志与审计报表 |

### 方式二：源码编译安装（兜底路径）

无匹配预编译包时 install.sh 自动走源码全量编译（前置检测会校验工具链：
g++/clang/bpftool/make + libelf-dev zlib1g-dev libssl-dev libfmt-dev
libyaml-cpp-dev libsqlite3-dev libcurl4-openssl-dev）：

```bash
sudo bash install.sh          # 在仓库根目录执行，自动检测并编译
```

开发态手动流程：

```bash
make                                                # 编译（libbpf 静态链接 third_party/ 内 vendored 1.4.5）
sudo ./diting baseline snapshot /etc        # 采集基线
sudo ./diting baseline check                # 离线核查
sudo ./diting monitor --db baseline.db -c config.yaml   # 实时监控
```

自行构建预编译包：`bash deploy/build_tarball.sh`（产物在 `dist/`，用法见脚本头注释）。

开启遥测（`baselines/default.yaml` 中 `telemetry.network/dns/privilege` 置 true）后：

```bash
sudo ./diting monitor -c baselines/default.yaml
curl -s http://example.com -o /dev/null   # → network.connect
dig example.com                            # → network.dns
sudo -u nobody id                          # → priv.setuid
```

## 文档与帮助

| 文档 | 内容 |
|------|------|
| [docs/help/index.html](docs/help/index.html) | **帮助中心**（浏览器打开） |
| [docs/help/fim-guide.html](docs/help/fim-guide.html) | FIM 完整使用手册：子命令参数、双模式、告警规则、钉钉配置 |
| [docs/help/telemetry-guide.html](docs/help/telemetry-guide.html) | 遥测手册：开关、采集点、事件字段、触发验证、已知限制 |
| [docs/kernel-compat-matrix.md](docs/kernel-compat-matrix.md) | 采集点内核兼容矩阵（4.18 / 5.4 / 5.10 / 6.x） |
| [docs/ring_buffer_optimization.md](docs/ring_buffer_optimization.md) | ring buffer 水位背压优化 |

## 目录结构

```
├── src/            # 用户态：baseline(FIM+遥测消费) / alerts / storage / cli / ops / common
│                   # asset(资产清点+AI资产发现) / detect(规则DSL引擎)；预留：ai(M4) / ebpf
├── manager/        # [M9 预留] 管理中心（企业版）
├── bpf/            # lsm_file / net_watch / priv_watch 探针 + 完整版 vmlinux.h（CO-RE）
├── rules/          # core 规则包（执行/凭据类）+ examples + perf/storm 压测规则
├── docs/           # 帮助中心(help/) + 兼容矩阵 + 设计文档 + 开发日志
├── tests/          # unit / integration / attack-cases(14 个攻击用例) / perf / fixtures
└── Makefile
```

## 内核版本要求

| 内核 | 能力 |
|------|------|
| ≥5.8 | 全功能：文件监控（可阻断）+ 遥测（network/dns/privilege/store）+ 进程树富化 |
| 5.7 | 文件监控（perf buffer，可阻断）；无遥测、无水位背压 |
| 5.4~5.6 | 文件监控（kprobe，仅告警无阻断）；无遥测 |
| 4.18（RHEL8 系） | 设计目标，待实测（依赖 BTF backport，当前版本拒绝 <5.4 启动） |
| <5.4 | 不支持 |

遥测功能需内核 ≥5.8（ring buffer 依赖）；详见 [docs/kernel-compat-matrix.md](docs/kernel-compat-matrix.md)。

## 技术栈与环境

C++17 · libbpf CO-RE（LSM BPF / kprobe / tracepoint）· yaml-cpp · SQLite（WAL）· spdlog · nlohmann/json
推荐内核 5.10+/6.x；4.18、5.4 降级路径见兼容矩阵。开发验证环境：Ubuntu 24.04，clang 18，libbpf 1.3。

## 版本与路线图

- ✅ **v0.3 已冻结**：FIM 全量功能（基线子命令、双模式监控、三类告警隔离、HTML 报表）
- ✅ **运行时遥测已入库**：网络/DNS/权限/命名空间事件 + 容器归属（内核 6.x/7.0 实测验收）
- ✅ **事件总线 + 落库管道**：10k/s × 5min 用户态零丢失，丢点计数全暴露
- ✅ **资产清点（M1）**：主机五类资产 + GPU/模型文件/AI 进程识别，`asset collect/list` 子命令
- ✅ **规则检测（M3 引擎）**：规则 DSL v1 端到端可用，core 规则包 8 条 + 误报扫描口径建立（W6 D1：日常操作仅 1 条已知双义误报）
- ✅ **告警外发链路**：severity 分级 / 路由 / 静默 / 聚合四层降噪（外发降幅 99.88%，三方对账误差 0）
- 🔄 **迭代中**：core 规则包扩充至 20+ 条、CIS 40 项接入 check 引擎、AI 告警升级（设计已定稿）、管理中心（M9）

## 商业服务与许可证

企业定制与等保交付服务：邮箱 kabc005009@163.com · 微信 houduankf · [知乎](https://www.zhihu.com/people/xiaobaimao-linux)

本项目采用 [Apache License 2.0](LICENSE)，名称与 Logo 的权利保留说明见 [docs/brand.md](docs/brand.md)。
