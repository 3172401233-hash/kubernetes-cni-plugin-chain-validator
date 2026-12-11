# Kubernetes CNI Plugin Chain Validator

纯 Python 标准库实现的 **CNI IPAM / route / policy 插件链代次安全校验器与确定性事故验收器**。
它不连接真实 Kubernetes 节点、不调用 `ip`/`iptables`、不启动 Daemon，也没有第三方依赖；
而是把题面中的 Pod sandbox 重建、插件 Daemon 滚动重启、延迟 DEL/CLEANUP、Ready 竞态、
路由/IP/netns 复用和内存队列压力建模为可重复执行的离散状态机。

当前环境使用 Python 3.14 验证，代码按 Python 3.10+ 语法编写。

## 一分钟运行

```bash
# 编译、26 个 unittest、完整 80 集混沌和 14 项严格验收
./run_checks.sh

# 只运行完整验收并写 artifacts/cni-chain-report.json
python3 validate.py

# 快速验收：20 集混沌、较小 SLO 样本
python3 validate.py --quick

# 查看 canonical 时间线
python3 -m cni_chain demo

# 只看故意不安全的负对照
python3 -m cni_chain --naive

# 只运行五类内存上限压力
python3 -m cni_chain --pressure

# 只运行 SLO 成本模型
python3 -m cni_chain --benchmark

# 只运行单元测试
python3 -m unittest discover -s tests -v
```

`run_checks.sh` 将编译、测试和验收输出同时写入 `artifacts/run-checks.log`。
任何不变量、SLO、内存上限、混沌或负对照门禁失败时，`validate.py` 返回非零退出码。

## 最近一次完整结果

- `26/26` 个 unittest 通过。
- `14/14` 项验收门禁通过，总体状态 `PASS`。
- Canonical 受影响 attachment 的切换逻辑耗时 `598 ms`，硬上限 `2000 ms`。
- 两次早期 Ready 轮询均在 policy 完成前被拒绝。
- 延迟旧 DEL 被代次围栏标记为 `FENCED`；旧 IP 释放遇到新租约时返回 `FENCED_REUSE_GUARD`，
  新 attachment 的 IP、路由和 netns 未被删除。
- 跨 Pod/namespace 复用同一 IP 或 netns path 的两次尝试均抛出 `ResourceConflict`。
- policy 部分失败分支中，IPAM/route/policy 全部按逆序回滚，失败代次保持 `ROLLED_BACK`，
  从未 Ready；重试 g3 成功。
- 未受影响 `platform/billing-api-81800` 的 `140` 次探测（120 次早期周期 + 20 次收尾）全部 `DELIVERED`。
- 受影响 Pod 最终 `36/36` 次探测到达当前 g2 路由；失败重试 Pod `8/8` 成功。
- SLO 确定性模型：P99 开销 `5.25%`（门禁 `<= 10%`），吞吐比 `0.9382`（门禁 `>= 0.80`）。
- `80` 个固定种子混沌 interleaving 全部通过审计，注入的插件故障均进入回滚/重试终态。
- 五类内存压力用例全部精确触发 `MEMORY_CAPACITY_EXCEEDED`。
- 故意保留旧行为的负对照稳定复现 6 类病理，包括两条残留默认路由、旧清理删除新路由、
  延迟 DEL 释放新 IP、过早 Ready 和流量送到上一代 Pod。

这些毫秒是场景内逻辑时钟时间，用于验证协议顺序、截止时间和预算；真实生产 CNI 的 P99/吞吐
仍需在真实节点和插件 Daemon 上压测。报告中的 `wall_smoke` 只提供本机 Python 围栏计算的墙钟烟雾数据。

## 事故剧本

Canonical 种子固定为 `81800`，关键对象使用 `81800` 后缀：

| 对象 | 模拟值 |
| --- | --- |
| 受影响 namespace/Pod | `cni-81800/cni-demo-81800` |
| Attachment key | `cni-81800/pod-uid-cni-demo-81800/eth0` |
| 复用 netns path | `/var/run/netns/cni-demo-81800` |
| 稳定 IP | `10.244.818.10/24` |
| 默认网关/设备 | `10.244.818.1` / `veth-<attachment-digest>` |
| 未受影响 Pod | `platform/billing-api-81800`，IP `10.244.818.11` |
| 部分失败 Pod | `cni-fail-81800/cni-policy-fail-81800`，IP `10.244.818.20` |
| 跨域复用者 | `other-namespace/intruder-81800` |

关键时间线（逻辑毫秒）：

1. `t=0–136`：受影响 attachment g1 按 `IPAM -> route -> policy` 完成，全链提交后 Ready。
2. `t=200–995`：g1 与未受影响 billing Pod 持续探测；billing 使用独立 namespace、IP 和 netns。
3. `t=350`：跨 namespace/Pod 尝试复用受影响 netns path 和 IP，资源注册表拒绝。
4. `t=1200`：Pod sandbox 重建，开始 g2；同一 netns path/IP 允许同一 Pod/attachment 的新代次复用，
   但获得新的 generation、fence token、netns epoch 和 lease/route/policy 资源 ID。
5. `t=1180–1740`：IPAM、route、policy 三个插件 Daemon 依次进入滚动重启窗口；调用延迟和重试
   被确定性建模，路由安装使用代次化 route ID，重试不会产生重复默认路由。
6. `t=1382`：IPAM 完成后 Kubelet 早期 Ready 轮询被 `CHAIN_RESULT_INCOMPLETE` 拒绝。
7. `t=1596`：route 完成后第二次 Ready 轮询仍因 policy 未完成被拒绝；此时到期的 g1 延迟 DEL
   被处理。它只携带 g1 fence 和 g1 资源 ID，精确删除 g1 route/policy/lease/netns 历史记录；
   IP 地址索引已指向 g2，旧 lease 释放触发 `FENCED_REUSE_GUARD`。
8. `t=1798`：policy 完成，三个必要插件 outcome 齐全且制品可核验，`ChainResult` 才原子提交；
   随后 sandbox 标记 Ready。g2 切换延迟 `598 ms`。
9. `t=1850+`：受影响 Pod 24 次探测全部选择 g2 当前默认路由；billing 继续通信。
10. `t=1900–2036`：独立失败剧本先建立 g1。
11. `t=2100–2316`：g2 的 policy 注入 `POLICY_COMMIT_TIMEOUT`；协调器逆序回滚 policy/route/IP，
    取消尚未执行的下游等待器，g2 不进入 Ready。
12. `t=2600–2736`：g3 新代次重试成功；g1 旧清理在 g3 提交后执行并被围栏，失败 Pod 探测恢复。

## 核心不变量

### 1. 每个代次只有一个完整插件链结果

`AttachmentRef.key` 使用复合身份：

```text
namespace / pod_uid / attachment_id
```

每个 `AttachmentGeneration` 有单调 `generation` 和确定性 `fence_token`：

```text
fence = sha256(seed | attachment_key | generation)[:20]
```

`ChainResult.result_key = <attachment_key>#g<generation>`。只有 `IPAM`、`ROUTE`、`POLICY`
三个必要插件全部 `ok=True` 且有 artifact 记录时，`ChainResult.complete=True`。同一代次不会
出现第二个完整结果；插件重试通过代次化资源 ID 和幂等键收敛，不重复安装路由/策略。

### 2. 旧 DEL/CLEANUP 不能删除新 netns、IP 或路由

所有资源都保存精确 owner 三元组：

```text
(attachment_key, generation, fence)
```

清理作业从旧链结果生成精确资源 ID 快照，而不是只按共享 netns path 或 IP 地址做模糊删除。
删除前 `require_same_owner()` 校验 fence；资源注册表还维护：

- `netns_path -> current_netns_id`
- `ip_address -> current_lease_id`
- `(table, destination, gateway, device) -> current_route_id`

当旧资源已被新代次取代时，旧清理只能清理旧 ID/历史记录；若路径或地址索引指向新 owner，
注册表不会删除当前 netns path、不会释放当前 IP 租约，也不会弹出新路由索引。审计器逐条检查
已处理清理决策中的资源 owner 是否等于作业代次/fence。

### 3. 部分失败必须明确回滚

`run_chain()` 按固定顺序执行插件。任一插件返回失败或发生异常时：

1. 代次进入 `ROLLING_BACK`。
2. 按 `POLICY -> ROUTE -> IPAM` 逆序补偿已提交 artifact。
3. 每个删除动作生成 `Mutation` 记录；fence 不匹配会记录为 `FENCE_REJECTED`。
4. 取消该代次尚未完成的插件等待器。
5. 代次进入 `ROLLED_BACK`，并保留 `rollback_actions`。
6. 失败代次绝不会调用或通过 Ready 屏障。

若补偿本身失败，清理作业会进入有界重试队列；超过 `max_attempts` 后标记 `FAILED` 并由验收
报告暴露，而不是静默成功。

### 4. Ready 不能早于全部必要插件提交

`Kubelet`/sandbox Ready 只能通过 `attempt_kubelet_ready()`：

- `ChainResult` 不存在或 `is_complete()==False` 时抛出 `READY_BARRIER_NOT_MET`；
- 代次状态不是 `COMMITTED/READY` 时拒绝；
- 请求代次不是 attachment 当前代次时拒绝；
- 只有全部通过后才写 `ready_at_ms`、`record.ready_generation` 和 sandbox Ready 状态。

Ready 时间必须不早于链提交时间，提交时间不早于最后一个插件完成时间。审计器扫描所有
`ready_attempts`，任何 `allowed=True` 但链不完整都会判失败。

### 5. IP 和 netns 复用不能跨 Pod 或 namespace

同一 Pod/attachment 的新代次可以复用同一路径/地址，但必须创建新的 resource epoch/lease/route
身份并携带新 fence。跨 `(namespace, pod_uid)` 复用同一 IP 或 netns path 会抛出
`RESOURCE_CONFLICT`。注册表最终扫描 active IP/path owner，发现跨作用域所有者即审计失败。

### 6. 性能与资源上限

`MemoryLimits` 为以下族同时设置条目数和估算字节数硬上限：

- attachments
- generations/chain results
- IP leases
- netns
- routes
- policy rules
- plugin outcomes/results
- plugin result waiters
- cleanup queue
- events/probes

`BoundedDict`、`BoundedQueue`、`BoundedSet`、`RingLog` 和 `CleanupQueue` 在超限时抛出
`MEMORY_CAPACITY_EXCEEDED`，不做静默淘汰。Canonical 运行结束时审计器检查所有容器
`items <= max_items` 且 `bytes <= max_bytes`；`tests/test_canonical_acceptance.py` 和
`cni_chain.pressure` 用极小上限精确触发五类溢出。

SLO 使用固定种子成本模型比较无围栏基线和硬化路径：围栏校验、owner 检查、有界记账和审计
摘要增加的成本被计入 P99 与总操作成本。门禁与题面一致：切换 `<= 2000ms`、P99 增加 `<= 10%`、
吞吐比 `>= 0.80`。

## 代码结构

| 文件 | 职责 |
| --- | --- |
| `cni_chain/models.py` | 枚举、Pod/Attachment 复合身份、Generation、ChainResult、资源、Waiter、CleanupJob、Probe |
| `cni_chain/bounded.py` | 条目/字节双上限容器、`MemoryLimits`、用量峰值和拒绝计数 |
| `cni_chain/clock.py` | 确定性虚拟时钟和事件堆 |
| `cni_chain/identity.py` | owner 三元组、fence 校验和跨 scope 断言 |
| `cni_chain/resources.py` | netns/IP/route/policy 注册表、复用索引、精确围栏删除和复用保护 |
| `cni_chain/plugins.py` | IPAM/route/policy 基础延迟、Daemon 滚动重启窗口、故障注入和 outcome |
| `cni_chain/waiters.py` | 有界插件结果等待注册表、解析、超时和取消 |
| `cni_chain/world.py` | 组装世界状态、有界清理堆、事件日志和内存快照 |
| `cni_chain/coordinator.py` | 全链顺序执行、Ready 屏障、逆序回滚、清理处理和流量探测 |
| `cni_chain/naive.py` | 无围栏旧行为负对照，稳定复现题面病理 |
| `cni_chain/metrics.py` | 确定性 P99/吞吐 SLO 模型和墙钟烟雾 |
| `cni_chain/pressure.py` | 五类内存上限压力用例 |
| `cni_chain/scenario.py` | UID 81800 canonical 时间线、80 集混沌和确定性重复检查 |
| `cni_chain/verifier.py` | 独立不变量审计器和门禁证据 |
| `cni_chain/acceptance.py` | 14 项验收、JSON/trace 产物和 CLI |
| `tests/` | 26 个 unittest，覆盖容器、身份资源、协调器、剧本、负对照、SLO、压力和 CLI |

## 需求到证据映射

| 题面要求 | 实现/证据 |
| --- | --- |
| 每代次只能有一个完整插件链结果 | `ChainResult.result_key`、`is_complete()`、`InvariantAuditor._check_unique_complete_chains`；`tests/test_canonical_acceptance.py` |
| 旧 DEL/CLEANUP 不能删除新 netns/IP/路由 | 精确资源 ID + fence、地址/path/route 索引保护、`FENCED_REUSE_GUARD`；`tests/test_identity_resources.py`、`tests/test_coordinator.py` |
| 部分失败必须明确回滚 | `CniChainCoordinator._abort_chain()` / `rollback_generation()`；policy 故障测试和 canonical 门禁 |
| Ready 不能早于全部必要插件提交 | `attempt_kubelet_ready()` 屏障、两次早期拒绝、审计 Ready 时间顺序；`test_ready_before_chain_is_denied` |
| IP/netns 复用不能跨 Pod 或 namespace | `ResourceRegistry` scope 冲突、跨域拒绝计数、审计 `ip-netns-pod-namespace-scope` |
| 切换不超过 2 秒 | Canonical `598ms`；门禁 `switch-within-2-seconds` |
| Pod 网络就绪 P99 增加不超过 10% | 固定种子 SLO 模型结果 `5.25%`；`test_slo_budgets` |
| 正常吞吐保持基线 80% | 成本模型吞吐比 `0.9382`；门禁 `throughput-at-least-80-percent` |
| attachment、IP、路由、等待结果、清理队列内存有真实上限 | `MemoryLimits` + `Bounded*`/`CleanupQueue`；5 个压力用例和 canonical 内存审计 |
| 未受影响 Pod 保持通信 | billing `140` 次探测零失败；`test_traffic_for_affected_and_unaffected` |
| 故障模型不是 happy-path 自证 | `naive.py` 复现过早 Ready、双默认路由、误删新路由、误释放新 IP、误路由；`test_naive_control_reproduces_pathologies` |
| 滚动重启和交错竞态 | canonical 三个 Daemon 重启窗口 + `run_chaos_suite(80)` 固定种子 interleavings |

## 编程接口示例

```python
from cni_chain.scenario import run_canonical_scenario

result = run_canonical_scenario()
assert result.audit.passed
summary = result.report["summary"]
assert summary["affected_switch_latency_ms"] <= 2000
assert summary["traffic"]["platform/billing-api-81800"]["misrouted"] == 0
```

运行完整验收并读取机器可读报告：

```python
from cni_chain.acceptance import run_acceptance

report = run_acceptance(quick=False, output_dir="artifacts")
assert report["overall_passed"]
print(report["slo"])
```

## 产物

运行验收后生成：

- `artifacts/cni-chain-report.json`：14 项门禁、canonical 完整报告、审计、负对照、压力、SLO、80 集混沌。
- `artifacts/cni-chain-trace.jsonl`：canonical 世界的确定性事件流。
- `artifacts/cni-naive-control.json`：旧行为负对照完整时间线和病理码。
- `artifacts/cni-memory-pressure.json`：五类容量上限压力结果。
- `artifacts/run-checks.log`：`run_checks.sh` 的编译、测试和验收输出。

本项目是协议/状态机校验器，不是真实 CNI 插件；它适合作为事故回归模型、评审清单和验收门禁，
不替代真实集群中的 CNI 插件版本、内核路由、Daemon 滚动顺序和压测验证。
