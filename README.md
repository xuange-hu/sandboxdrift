# sandboxdrift


[![ci](https://github.com/xuange-hu/sandboxdrift/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/sandboxdrift/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/sandboxdrift/releases/tag/v1)

****沙箱宣称拦截，实际配置里留了 eval、动态 require、宿主桥接三个后门。sandboxdrift 用「声明的保护 × 实际能力面」对账找出 protection mechanism failure。**** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd sandboxdrift
python -m pip install "sandboxdrift @ git+https://github.com/xuange-hu/sandboxdrift@v1"
python -m sandboxdrift --sandbox config/sandbox.json
python -m sandboxdrift --sandbox config/sandbox.json --format json
python -m sandboxdrift --sandbox config/sandbox.json --fail-on critical
```

第一条命令输出：

```text
sandboxdrift report
  scanned   : 6
  findings  : 4
  [critical] SD001 sandbox.json:1 eval enabled inside sandbox
             evidence: caps=['eval', 'require']
  [high    ] SD002 sandbox.json:1 host bridge exposed
             evidence: host_bridge=true
  [high    ] SD003 sandbox.json:1 deny-policy has bypass
             evidence: bypass_env=CLAUDE_PROJECT_DIR
  [medium  ] SD004 sandbox.json:1 protection declared but disabled
             evidence: advertised_isolation=true isolation=false
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| SD001 | critical | sandbox permits eval/Function on untrusted code |
| SD002 | high | a host bridge or native binding is reachable from sandbox |
| SD003 | high | command deny policy can be disabled by env/config |
| SD004 | medium | isolation flag advertised but set to false |

## 设计要点

- Capabilities are compared against an explicit dangerous set: eval, Function, require, process, native.
- A host bridge is a distinct high-severity escape hatch even without eval.
- Deny-policy bypass via environment variable mirrors CVE-2026-147799 (CLAUDE_PROJECT_DIR unset).
- Advertised-but-disabled isolation is reported as the trust gap it is, not silently believed.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 CVE-2026-103934（Protection Mechanism Failure，CVSS critical，public exploit）+ Docker Sandboxes 恶意 agent kit 更新泄露 API key。与 breakout(v7) 的行为轨迹越界不同：这里审沙箱配置的能力面。

## 许可

MIT — xuange-hu
