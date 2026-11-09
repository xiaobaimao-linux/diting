# Diting Sensor · 谛听

> **Give your cloud servers and AI clusters a kernel-level ear.**
> Diting is an eBPF-based Linux host security sensor: it hears processes, files, network, GPUs and model files, tells truth from disguise, and stays light enough to ignore.
>
> *Diting is named after the mythical creature that hears everything and tells truth from disguise.*

[中文 README](README.md)

![30s demo: install the sensor → cat /etc/shadow → critical alert received](docs/release-assets/demo-30s.gif)

## Measured numbers (v1.0.0, steady state on cloud VMs)

| Metric | Measured value |
|--------|----------------|
| Memory (RSS) | 138.3 MB (red line: 150 MB) |
| CPU (steady-state average) | 0.88% |
| Soak test | 133.2 hours continuous, zero restarts, zero event loss (Ubuntu 24.04 / kernel 6.8 and 22.04 / 5.15) |
| Attack self-check | 36 built-in attack cases, 72/72 green across the two-machine install matrix |
| Fresh install time | 0.78 s (prebuilt tarball) |
| Detection rules | 30 DSL rules covering six ATT&CK tactics (execution, persistence, defense evasion, privilege escalation, credential access, mining) |
| Compliance | 40 CIS baseline checks with Chinese MLPS 2.0 mapping (output is assessment-supporting evidence, not a statutory assessment conclusion) |

## What it does

- **File Integrity Monitoring (FIM)**: baseline snapshots in SQLite; real-time tamper detection distinguishing pre-existing risk from runtime intrusion.
- **Runtime telemetry**: network connect/accept/bind tuples, DNS queries, privilege events (setuid/capset/ptrace/kernel module), namespace events — all with process attribution and container ID, structured as JSON.
- **Rule engine**: declarative condition DSL; the core rule pack ships 30 rules verified end-to-end by 36 attack simulation cases.
- **AI workload protection as a first-class citizen**: GPU inventory (NVIDIA supported, Ascend/DCU reserved), model-file discovery (extension + magic bytes), AI process identification (cmdline / maps / env).
- **Alerting**: four severity levels, routing, silence windows, outbound aggregation (measured 99.88% reduction; per-event database records unaffected), DingTalk / async webhook channels, syslog (RFC 5424).
- **Compliance as output**: 40 CIS checks, HTML/JSON reports, per-item remediation commands.
- **Near-zero overhead**: event-driven, no polling; CO-RE single binary across kernels (libbpf 1.4.5 vendored, statically linked).

## Install (under 2 minutes)

Pick the tarball matching your target system (ubuntu-22.04 / ubuntu-24.04, x86_64; each built inside its own container for ABI fidelity):

```bash
tar xzf diting-v1.0.0-ubuntu-24.04-x86_64.tar.gz
cd diting-v1.0.0-ubuntu-24.04-x86_64
sudo bash install.sh          # preflight checks → binary + config + rules + systemd
sudo systemctl start diting   # runs right away
```

No matching prebuilt package? `install.sh` falls back to a full source build automatically. See [README.md](README.md) for the full documentation map (Chinese).

## Requirements

- Kernel ≥ 5.8 (BTF + LSM BPF) for full functionality; 5.4–5.7 run a degraded kprobe/perf-buffer path (see [docs/kernel-compat-matrix.md](docs/kernel-compat-matrix.md)).
- Root privileges. Supported: Ubuntu 22.04 / 24.04, x86_64.

## License

[Apache License 2.0](LICENSE). Name and logo usage: see [docs/brand.md](docs/brand.md).
