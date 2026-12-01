# 控制权交接恢复决定（实训网关基线 07）

- 决定编号：`handover-1796168066-2a4892ff7bc9`
- 激活后决定文档摘要：`0df6a4657164dfcfa52a28f2a6206b1d5d606018681455fab857db118c1dbfa2`（证书内绑定的是激活前决定摘要；完整字段见 `handover-decision.json`）
- 执行时间：2026-12-01 23:34 UTC（决定/激活时间戳 1796168066）
- 经办人：控制权交接恢复组；激活复核：交接值班员
- 保留存档：`local/recovery-drill/archive/control-early.sqlite`
- 存档 SHA-256：`31cdba970f72663f32379974394d92370f663963fc1da1a549808d16c6e5a583`
- 机器记录：`recovery/handover-decision.json`（激活后的完整决定，含每网关材料去向）、`recovery/drill-report.json`（58 项断言结果）
- 执行方式：`PYTHONPATH=. python3 -B tests/recovery_acceptance.py`（真实 `campusguard` CLI + exchange 命令，全部通过；回归 `python3 -B -m unittest discover -s tests` 25 项通过，`tests/acceptance.py` 通过）

本记录把**交接决定、补交材料与去向、不能恢复的时段、每台设备能否进入下一次受理**逐条关联。所有结论均由项目自身的签名核验、收录账本、状态核对和发布链得出；没有任何序号是人工填入后被当作真实签收。

## 1. 事故态势与判定总览

控制端磁盘更换，仅保住较早存档（存档一致性核验通过：3 网关、4 条部署、5 条收录、23 条操作流水）。存档时刻北/南各有一项已排程待确认的二代策略，东校区刚登记尚无策略。三台现场网关库完好，随后的现场演进与材料存留各不相同，因此逐站判定：

| 设备 | 现场核对（新发证明） | 策略/父代际恢复结论 | 收录边界结论 | 缺失区间 | 交接后资格 |
|---|---|---|---|---|---|
| `north-edge` 北校区 | 运行 gen2 `evening-north`（摘要与存档 pending 行一致）；头 10 / 已确认 10 | **可恢复**：存档持有 gen1(父0,applied)→gen2(父1,pending) 完整链；gen2 的真实签收 ack（序号4）随 4..7 转包合法补交，gen2 转为 applied | 存档头 3；补交后真实 receipt 到 7；边界接续到现场确认水线 10 | **8..10 已确认但报文/凭证无法找回**（`confirmed_lost`） | **eligible**（缺失异常保持开放，不阻塞从核对状态起步的新发布） |
| `south-edge` 南校区 | 仍运行 gen1 `baseline-south`（与存档 applied 一致）；头 3 / 已确认 3 | **可恢复且无需回退**：gen1 全程在存档；存档中的 gen2 从未被现场接受，用真实拒绝回执（序号3）将其置为 `rejected` | 存档头 2；拒绝回执补交后真实 receipt 1..3 连续 | 无 | **eligible** |
| `east-edge` 东校区 | 运行 gen1 `east-field-release`，摘要在存档与可信材料中均无匹配；头 4 / 已确认 4 | **存档无法核实 → 待核对（blocked）**：以签名核对 + 网关导出件 + 残留签名转包保全证据；从锚点 gen1 接续发 `safe-narrow-east` gen2（空许可默认全拒）安全收窄 | 存档头 0；边界接续到 4；收窄 ack(5) 与新报文 6..7 正常收录 | 1..4 属 `unverified_lineage`（转包文件仍保全，未混入正式 receipt 流） | 决定时 **blocked**；旧控制镜像证据结清 + 异常关闭后，经 `east-reopen-01` gen3 重新受理并闭环 |

接管围栏代际 `epoch=2`，三台网关均登记同一决定的交接证书（指纹见 `handover-decision.json` 的 `fence.certificates`）。

## 2. 不能恢复的时段（明确标记，不得计为无异常）

| 设备 | 序号区间 | 性质 | 佐证 | 登记 | 处置 |
|---|---|---|---|---|---|
| `north-edge` | **8–10** | 网关在该区间后持有控制器签发的收录证明并已清理本地报文（核对证明 `acknowledged=10`），但旧控制库随坏盘丢失、`upload.8.10` 与 `confirm.8.10` 转包在演练中按事故设定删除，**报文内容与裁决永久不可重造** | 新 checkup nonce（见决定 `checkup_challenge`）；边界表 `recovery_boundary` | `recovery_gap#2` + 开放 finding `#3 evidence_interval_missing`（high） | 保留在 triage 开放队列；其中第 9 号报文在事故构造中含一次 `unexpected_deny`，但恢复方不推测内容，按“可能含未处置异常”管理，要求现场补采后续证据 |
| `east-edge` | **1–4** | 现场运行的 gen1 谱系不在存档；1..4 真实签名转包 `upload.east-edge.1.4.json` 仍在交接目录（含 gen1 ack 与两条采样、一条心跳），但因控制端无对应发布/复核账本，不能按正常连续流把 ack 当作 canonical 签收 | checkup nonce；网关 `export-state` 导出的已安装策略摘要一致 | `recovery_gap#1` + finding `#2 unverified_policy_config`（high，后经证据结清并按 `resolve` 关闭） | 材料原样复制到 `evidence/` 保全；先空许可收窄，再用恢复库自身发布链替代 |

北校区另有随 4..7 补交恢复的真实偏差 finding `#1 unexpected_allow`（序号 6：受信执行端记录实际放行，而 gen2 对该 render 流的裁决为拒绝），至今保持 `open`，与缺失区间异常一同在 `triage` 队列按优先级显示。关闭记录不会清除策略差异。

## 3. 补交材料、核验与去向

扫描目录 `local/recovery-drill/handoff`（递归），每份文件都做 HMAC 验签、角色/网关绑定、文件名跨度与序号连续性核对；扫描清单写入 `scan.json` 并由 `recovery-scan --output` 固化。决定中每份材料都带 `source → destination` 与处置说明，保全副本在 `local/recovery-drill/evidence/`：

| 材料 | 类别/签名 | 去向与处置 |
|---|---|---|
| `plan.north-edge.2.json` | 控制器签名策略原件（gen2，摘要与现场一致） | 与存档 deployment 互证；作为发布链证据留存，已在恢复库支撑 gen2 真实 ack 补交后转 applied |
| `upload.north-edge.4.7.json` | 网关签名转包（seq4 ack + seq5 课程流 + seq6 偏差 + seq7 心跳） | **经 `exchange take-reports` 合法补交进恢复库**，控制端写出 `confirm.north-edge.4.7.json`；网关侧幂等同步（其 acknowledged 已为 10，重放全部跳过）。seq6 偏差恢复为开放 critical finding |
| `confirm.north-edge.1.3.json` / `confirm.north-edge.4.7.json` | 旧控制端签名收录凭证 | 归档备查；凭证只用于网关幂等同步，不改变恢复库边界 |
| `plan.south-edge.2.json` | 控制器签名 gen2（现场从未应用） |  recovery 阶段由南网关 `take-plan --refuse` 产生**真实拒绝 ack（seq3）**，经 `send-reports/take-reports` 补交，恢复库将 gen2 置 `rejected`，南网关边界到 3 |
| `upload.east-edge.1.4.json` | 网关签名转包（gen1 未知谱系） | 签名有效但控制端无对应发布；**不伪造 deployment/ack 入账**，原样复制到 `evidence/upload.east-edge.1.4.json` 作为待核对证据 |
| `east-installed-state.json` | 网关 `export-state` 导出（含已安装 gen1 完整正文与摘要） | 与 checkup 摘要互证；复制到 `evidence/east-installed-state.json`，写入 `recovery_anchor` |
| `forged-upload.json` / `forged-list.json` | 篡改 tag 的伪 ack（声称 seq999 已签收） | 扫描标记 `signature_valid=false`；`control upload` 直接以 `bad_signature` 拒绝（CLI 退出码 2）。**人工序号不能变成真实签收** |
| 交接证书 `certs/takeover.<gateway>.json` | 恢复库 epoch2 围栏证书（控制器签名） | 逐台 `gateway takeover` 登记，重放幂等；证书指纹写入恢复库 `takeover` 与网关 `takeover` 表，并由后续发布清单的 `fence{epoch,cert}` 引用 |

## 4. 围栏：原控制端恢复上线不能形成另一条有效历史

- 场景中旧控制端完整镜像 `revived/control-old-revived.sqlite`（坏盘后恢复上线的模拟）经 `recovery-lineage` 判定为 `pre_takeover_lineage`；接管恢复库判定为 `successor_control_lineage`。
- 旧库中仍持有对北校区的竞争发布 `old-comeback-policy` gen3（父=gen2、空许可）。从旧库 `packet north-edge 3` 导出的无围栏策略投递到已接管北网关时，被网关以 **`takeover_fence`** 拒绝（58 项断言之一）；旧库中该代际至今仍为 `pending`——它没有、也不能在已接管设备上成为有效发布历史。
- 接管后恢复库的所有新发布（`post-recovery-01`、`safe-narrow-east`、`east-reopen-01`）清单均携带 epoch2 围栏凭证，网关校验通过后才应用。
- 旧镜像随后仅作**只读证据**使用：`recovery-clear-check --gateway east-edge --evidence-db revived/...` 在旧库中匹配到东校 gen1 `east-field-release` 的完整发布与复核（策略摘要 `64903c8b1d38b8388fc31b79257d61d3dd968cab88e3a0275b89a404ede27847`，父代 0，旧库状态 applied，与现场核对/网关导出件三方一致，见 `east-clearance.json`），锚点置 `cleared`；旧库发布历史**未合并**进接管库（接管库东校 deployment 始终只有收窄 gen2 与重发 gen3 两行）。

## 5. 恢复后的第一个新发布与后续收录（已实际验证）

首个新发布 `post-recovery-01` 只从核对过的实际状态起步，一次排北、南两台（单事务整体成功）：

| 设备 | 父代依据 | 新代际 | 应用 | 真实签收/收录 |
|---|---|---|---|---|
| `north-edge` | 补交后实际 active=gen2 | gen3（parent=2，携带围栏） | 网关应用成功 | ack 为 receipt #11；采样流 #12 同批收录并确认，`delivery-chain` 为 applied |
| `south-edge` | 拒绝旧 gen2 后实际 active=gen1 | gen3（parent=1，携带围栏） | 网关应用成功 | ack 为 receipt #4；南校区采样 #5 收录确认，`delivery-chain` 为 applied |

东校在待核对状态下先完成安全收窄 `safe-narrow-east` gen2（parent=锚点 gen1，空许可全部拒绝；ack receipt #5 + 两条拒绝采样 #6/#7 闭环）；证据结清与异常关闭后，再以正常流程发布 `east-reopen-01` gen3（parent=收窄 gen2），应用并完成 ack #8 + 采样 #9 收录。

三轮终态 `checkup`（恢复库新挑战 → 网关证明 → 核验）对三台均给出 `policy_status=same_generation`、`stream_status=same_boundary`。最终恢复库状态：北 active gen3、receipt 集合 {1..7,11,12}（8..10 为登记缺口）；南 active gen3、receipt 1..5 连续；东 active gen3、receipt 5..9。开放队列只剩北校区两条真实事项：`unexpected_allow`（seq6）与 `evidence_interval_missing`（8..10）。

## 6. 复跑与回归

```sh
# 端到端恢复演练（重建 local/recovery-drill，58 项断言；刷新 recovery/ 下记录）
PYTHONPATH=. python3 -B tests/recovery_acceptance.py

# 项目回归（含 tests/test_recovery.py 的对账/缺口/伪造/围栏/收窄/首发闭环）
python3 -B -m unittest discover -s tests -v
PYTHONPATH=. python3 -B tests/acceptance.py
python3 -m compileall -q campusguard
```

运行数据（密钥、SQLite、交换目录）全部位于 gitignore 的 `local/`；本决定与核验报告位于 `recovery/`。演练脚本与新增恢复能力（`campusguard/recovery.py`、`campusguard/handover.py`、CLI `recovery-*` / 网关 `takeover`、`export-state`）及 `fixtures/recovery-training.json` 构成可重复的项目内办理流程。

## 7. 办理结论

批准以 `handover-1796168066-2a4892ff7bc9` 执行控制权交接：北、南两台按核对后的实际代际接管并进入下一受理轮次；东校先待核对、安全收窄，凭旧谱系只读证据结清后也已重新受理并验证。北校区 8–10 序号区间与东校区 1–4 谱系区间按上表永久标记为材料缺失/不可并入，相关异常保留在案。恢复全程未要求任何网关回退到存档旧策略，未用人工序号冒充签收，旧控制端无法对已接管设备建立第二条有效发布历史。
