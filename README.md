# 实训网关策略与通讯证据

校区网安值班员按明确的实训网段、服务地址、DNS 主机名、TLS 证书公钥指纹和课期准备放行策略。每台网关有独立的策略代际和收录序号。控制端分开显示已安排、已应用、已拒绝和已关闭的策略。上传顺序有缺口时可在网关侧保留待交接材料，直到收到对端签发的收录证明。

工具在隔离环境中处理本地通讯元数据和已核验的证据。网关端提供参考裁决，实际部署由可信采集或执行组件传递来源地址、目的地址、端口、主机名、TLS 验证结果和公钥指纹。参考裁决不打开网络连接，也不替代真实网关的报文过滤和 TLS 校验。示例使用文档地址和虚构域名。

## 安装与验证

使用 Python 3.11 或以上版本和 SQLite 3.37 或以上版本。程序使用标准库。从项目根目录运行。

```sh
python3 -m campusguard --help
python3 -B -m unittest discover -s tests -v
python3 -m compileall -q campusguard
PYTHONPATH=. python3 -B tests/acceptance.py
```

最后一条在临时目录通过真实的控制端、网关端和文件交接命令完成一次策略发布，收录网关证据并检查发现的偏差。

## 现场运行

数据文件和交换目录须由操作系统权限保护。用 `new-key` 为各个网关生成独立密钥，密钥由两端分别安全保管，交换目录只放普通报文文件。HMAC 用于鉴别报文内容和通讯方向，报文仍需要存放于受限目录。网关和控制端是该密钥的信任范围。目录复核记录包含操作人的说明，直接调用本地命令的权限由操作系统控制。

```sh
mkdir -p local/keys local/exchange
python3 -m campusguard control --db local/control.sqlite init
python3 -m campusguard gateway --db local/north.sqlite init
python3 -m campusguard new-key local/keys/north-edge.secret
python3 -m campusguard new-key local/keys/south-edge.secret
python3 -m campusguard control --db local/control.sqlite catalog-import --keys local/keys --input fixtures/training.json
python3 -m campusguard gateway --db local/north.sqlite enroll north-edge --key local/keys/north-edge.secret
```

1. `control draft` 接受 `release`、`note`、`targets`、`from`、`until` 和 `grants`。许可含 `segment`、`endpoint`、`from` 和 `until`。时间为 UTC Unix 秒，含起点，到终点即失效。策略最长七天，空许可清单表示默认全部拒绝。目录中端点的地址、端口和指纹列表是明确允许集合。
2. `preview` 返回与当前确认策略相比增加、减少和变更的许可，`probe` 可用 `at` 和 `flow` 的数组比对具体通讯。每个网关先用 `review` 取得待复核摘要，再用 `approve` 导入 `release`、`gateway`、`approval_digest`、`reviewer` 和 `rationale`。父策略或目录发生变化时重新检查，不沿用过期复核。下发前可收回复核。
3. `schedule` 为已复核策略安排下发。如果指定多个网关，同一次排程整体成功或回退。每台网关同一时刻允许一项未确认交付。用 `exchange send-plan` 导出，用 `exchange take-plan` 收取。新代际在网关应用时立即接替父策略，尚未到新策略起点时会拒绝通讯。签收失败或超期拒绝不改变已应用代际。
4. 在网关用 `sample` 批量裁决带 `source`、`address`、`port`、`host`、`transport`、`tls_verified` 和 `pin` 的本地通讯元数据。实际执行组件可用 `record` 提供 `flow` 和 `actual` 对象。策略拒绝未知网段、非 TLS 通讯、未核验握手和证书指纹不符的会话。用 `hold` 暂停本地放行，下一次成功应用新代际后恢复。
5. 用 `exchange send-reports`、`take-reports`、`take-confirmation` 交付报文。报文按连续序号正常收录，相同签名报文重送得到相同的收录凭证。控制端如已收录但尚未写出回执文件，只需重新交付原转包。每个文件名绑定网关和序号范围，已有不同内容不覆盖。也可用 `gateway outbox`、`control upload`、`gateway confirm` 直接交接 JSON。
6. 接管人员可查 `delivery-chain`、`fleet`、`coverage`、`arrivals` 和 `triage`。正处置中的异常会按优先级显示。查到异常后可登记复核及关闭，关闭记录不清除网关策略差异。覆盖统计来自已确认策略和时间窗，通讯证据是否完整应另查收录进度。

## 存档与状态核对

`control backup --output <存档路径>` 生成一致性副本，`control --db <存档路径> inspect-archive` 验证引用、策略摘要和收录边界，已有文件不会被覆盖。控制端可用 `checkup-request` 请求网关给出独立的短时状态证明，网关用 `checkup-reply` 回传，控制端通过 `checkup-verify` 比较网关实际已见代际、本地已确认上传和收录流水。状态证明只提供诊断，不补造正常策略签收或通讯证据。存档用于调查和比对。

## 控制权交接恢复（换盘/接管）

控制端磁盘更换、只剩较早存档时，按“存档 + 新发现场核对 + 仍可信交接材料”三方互证办理接管。恢复不把网关拉回存档旧策略：网关仍在运行且未过期的确认策略继续保护网络，恢复后的第一个新发布只能以核对过的实际代际为父代。

```sh
# 1. 核验保住的较早存档（只读），取得每网关存档代际链与收录边界
python3 -m campusguard control --db archive.sqlite recovery-archive --archive archive.sqlite

# 2. 把存档复制为恢复工作库并初始化（只补交接表，不改动存档文件）
cp archive.sqlite recovered-control.sqlite
python3 -m campusguard control --db recovered-control.sqlite init

# 3. 用恢复库新发核对挑战，网关签出短时状态证明，恢复库核验
python3 -m campusguard control --db recovered-control.sqlite checkup-request north-edge \
  --key keys/north-edge.secret --purpose archive --lifetime 600 > checkup-req-north.json
python3 -m campusguard gateway --db north.sqlite checkup-reply \
  --input checkup-req-north.json --key keys/north-edge.secret > checkup-reply-north.json
python3 -m campusguard control --db recovered-control.sqlite checkup-verify \
  --input checkup-reply-north.json --key keys/north-edge.secret

# 4. 扫描手头交接目录：逐个 HMAC 验签、核对文件名跨度与序号连续性；
#    伪造/改号材料标记为无效，绝不进入收录
python3 -m campusguard control --db recovered-control.sqlite recovery-scan \
  --material-dir handoff --keys keys --output scan.json

# 5. 生成交接决定（写 decision.json，并在恢复库登记缺口/异常/锚点）
python3 -m campusguard control --db recovered-control.sqlite recovery-decide \
  --archive archive.sqlite --scan scan.json --output decision.json \
  --operator 控制权交接恢复组 --evidence-dir evidence/

# 6. 激活接管：写入交接围栏代际(epoch=2)、签发每网关证书、把收录游标
#    接续到核对证明的边界；缺失区间只登记 recovery_gap/finding，不造 receipt
python3 -m campusguard control --db recovered-control.sqlite recovery-activate \
  --decision decision.json --output decision-activated.json \
  --cert-dir certs --keys keys --reviewer 交接值班员 --rationale "..."

# 7. 每台网关登记围栏证书；此后旧控制谱系的任何策略都会被 takeover_fence 拒绝
python3 -m campusguard gateway --db north.sqlite takeover \
  --input certs/takeover.north-edge.json --key keys/north-edge.secret
```

顺序要点：**合法补交与存档待确认项的真实拒绝/应用结清，必须在 `recovery-decide` 与 `recovery-activate` 之前完成**（补交走 `exchange take-reports`/`take-confirmation`；存档中现场从未接受的旧待确认计划用网关 `take-plan --refuse` 产生真实拒绝回执后补交），这样决定中的 `real_head`、缺失区间与边界接续才反映补交后的真实账本；围栏证书交付后，网关只接受携带当前 `fence` 的新发布。`tests/recovery_acceptance.py` 是这一顺序的可执行完整范例。

判定口径（`recovery-decide` 输出并固化在决定文档中）：

- **策略与父代际可恢复**：现场核对的 `(generation, digest)` 与存档 `deployment` 摘要一致（存档中为 `pending` 但网关已签出运行证明的，属“存档已知、现场已接受”），或与交接目录中验签通过的 `plan` 原件一致；`parent` 链逐代回到 0 并在决定中列出。
- **收录边界**：存档边界是存档库 `gateway.stream_head`；合法补交只走既有 `exchange take-reports` / `control upload` 连续收录通道，相同签名重送得到相同凭证。恢复库真实 receipt 前缀之后、现场核对头之前的序号区间列为缺失：网关 `acknowledged` 边界证明曾收到收录证明并清理本地报文、但报文与凭证均无法找回的，记为 `confirmed_lost` 开放异常（`evidence_interval_missing`，高优先级），**不得统计成没有异常**；人工填入或验签失败的序号/签收一律拒绝。
- **无法核实的策略站**：现场代际在存档与可信材料中均无匹配时，该站 `next_acceptance=blocked`，写 `recovery_anchor` 并置 `reconcile=1`、登记 `unverified_policy_config` 异常；网关导出的已安装策略（`gateway export-state`）与残留签名转包原样保全到证据目录。随后用 `recovery-narrow` 从锚点代际 `+1`、以空许可（默认全拒）或最小许可创建安全收窄发布，走正常签名下发-应用-收录闭环。
- **单一有效发布历史**：激活后恢复库持有 epoch=2 的 `takeover` 围栏，新发布清单自动携带 `fence{epoch,cert}`；网关 `apply` 校验围栏，旧控制端（含换盘后恢复上线的旧库）即使重新排程/导出，其无围栏或低代际策略在网关侧被 `takeover_fence` 拒绝。可用 `recovery-lineage --decision decision-activated.json` 判定任意控制库是 `successor_control_lineage` 还是 `pre_takeover_lineage`；旧库可作为只读证据用 `recovery-clear-check` 匹配待核对锚点并结清，但它的发布历史不合并进接管库。
- **恢复后首个新发布**：只能从决定中核对过的实际代际起步（北父=现场 gen2、南父=现场 gen1 这类），经 `draft/review/approve/schedule` 与既有下发、采样、收录、确认流程完成；每台设备的 `next_acceptance`（`eligible`/`blocked`）与决定、补交材料去向、缺失时段、异常 finding 一一关联。

端到端演练（在 `local/recovery-drill/` 重建完整事故并执行上述全部步骤，57 项断言）：

```sh
PYTHONPATH=. python3 -B tests/recovery_acceptance.py
```

演练同时把激活后的交接决定写到 `recovery/handover-decision.json`、核验报告写到 `recovery/drill-report.json`；回归测试见 `tests/test_recovery.py`（覆盖对账、缺失区间、伪造拒绝、围栏冲突、锚点收窄与接管后首发闭环）。
