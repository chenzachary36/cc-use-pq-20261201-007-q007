#!/usr/bin/env python3
"""控制权交接恢复——端到端实弹演练（全部通过 campusguard CLI / exchange 命令完成）。

构造的事故场景：
- 旧控制端磁盘损坏，仅保住较早存档 archive/control-early.sqlite（存档中北/南各有
  一项待确认新代际，东校区尚未有策略）；
- 三台现场网关库完好：北校区已运行存档内的二代且一段 8..10 序号证据被确认后随坏盘丢失，
  但 4..7 真实转包仍在交接目录；南校区仍运行存档一代，存档二代从未被接受；
  东校区运行一项存档与材料均无法核实的一代策略（网关导出件+签名转包留存）；
- 旧控制端在场景末尾留下可恢复的完整镜像（含对北的三代竞争发布），用于验证围栏。

演练执行：建场景 -> 存档 -> 现场演进 -> 恢复库 -> 合法补交 -> 新发核对 ->
扫描/决定/激活围栏/证书 -> 围栏拒绝旧谱系 -> 东校安全收窄 -> 恢复后首个新发布
（北+南）发布-应用-采样-收录-确认 -> 终态核对 -> 旧库证据结清东校 -> 东校重新受理发布。

运行：PYTHONPATH=. python3 -B tests/recovery_acceptance.py
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from campusguard import codec as c, wire  # noqa: E402

PY = sys.executable
ROOT = REPO
WORK = REPO / "local" / "recovery-drill"
REPORT_DIR = REPO / "recovery"
FIXTURE = REPO / "fixtures" / "recovery-training.json"

NORTH, SOUTH, EAST = "north-edge", "south-edge", "east-edge"
KEYS = {code: WORK / "keys" / f"{code}.secret" for code in (NORTH, SOUTH, EAST)}


def flow(source="192.0.2.12", **overrides):
    value = {
        "source": source, "address": "198.51.100.16", "port": 443,
        "host": "compute.training.example", "transport": "tls",
        "tls_verified": True, "pin": "a" * 64,
    }
    value.update(overrides)
    return value


def course_flow(source="192.0.2.12", **overrides):
    return flow(source, address="198.51.100.17", host="files.training.example",
                pin="b" * 64, **overrides)


class Drill:
    def __init__(self):
        self.checks: list[dict] = []
        self.now = int(time.time())
        self.t_past = self.now - 7200
        self.t_future = self.now + 172_800
        self.g_past = self.now - 3600
        self.g_future = self.now + 170_000
        self.old_db = WORK / "old" / "control-orig.sqlite"
        self.gw = {code: WORK / "gw" / f"gw-{code}.sqlite" for code in KEYS}
        self.archive = WORK / "archive" / "control-early.sqlite"
        self.handoff = WORK / "handoff"
        self.hconf = self.handoff / "confirms-old"
        self.old_stage = WORK / "old-staging"
        self.old_conf = WORK / "old-confirms"
        self.lost = WORK / "lost"
        self.rec = WORK / "recovered" / "control-takeover.sqlite"
        self.rec_conf = WORK / "rec-confirms"
        self.south_out = WORK / "south-out"
        self.east_out = WORK / "east-out"
        self.post_out = WORK / "post-out"
        self.certs = WORK / "certs"
        self.evidence = WORK / "evidence"
        self.revived = WORK / "revived" / "control-old-revived.sqlite"
        self.scan = WORK / "scan.json"
        self.decision = WORK / "decision.json"
        self.activated = WORK / "decision-activated.json"
        self.checkdir = WORK / "checkup"
        self.plans1 = WORK / "plans-phase1"

    def check(self, name, condition, detail=""):
        record = {"name": name, "ok": bool(condition), "detail": detail}
        self.checks.append(record)
        print(("  PASS " if condition else "  FAIL ") + name + (f" :: {detail}" if detail and not condition else ""))
        if not condition:
            raise AssertionError(f"校验失败: {name} {detail}")

    def run(self, *args, expect_error=None):
        env = dict(os.environ, PYTHONPATH=str(REPO))
        proc = subprocess.run([PY, "-B", "-m", "campusguard", *map(str, args)],
                              cwd=str(REPO), capture_output=True, text=True, timeout=120, env=env)
        if expect_error is not None:
            if proc.returncode != 2:
                raise AssertionError(f"预期错误 {expect_error} 但退出码 {proc.returncode}\n{proc.stdout}\n{proc.stderr}")
            try:
                payload = json.loads(proc.stderr)
                code = payload["error"]["code"]
            except Exception:
                code = None
            self.check(f"拒绝路径 {args[0] if args else ''} {args[1] if len(args)>1 else ''}",
                       code == expect_error, f"got={code} stderr={proc.stderr.strip()[:200]}")
            return payload
        if proc.returncode != 0:
            raise AssertionError(f"命令失败({proc.returncode}): {' '.join(map(str, args))}\n"
                                  f"STDOUT:{proc.stdout}\nSTDERR:{proc.stderr}")
        if not proc.stdout.strip():
            return None
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {"_raw": proc.stdout.strip()}

    def ctl_old(self, *args):
        return self.run("control", "--db", self.old_db, *args)

    def ctl_rec(self, *args):
        return self.run("control", "--db", self.rec, *args)

    def ctl_db(self, db, *args):
        return self.run("control", "--db", db, *args)

    def node(self, code, *args):
        return self.run("gateway", "--db", self.gw[code], *args)

    def exchange(self, action, db_role, db, key, *args):
        return self.run("exchange", action, "--db", db, "--key", key, *args)

    def write_json(self, path: Path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(c.dump(value) + "\n", encoding="utf-8")
        return path

    def release_item(self, name, codes, grants):
        return {
            "release": name, "note": "控制权交接恢复演练",
            "from": self.t_past, "until": self.t_future, "targets": codes, "grants": grants,
        }

    def grant(self, segment, endpoint):
        return {"segment": segment, "endpoint": endpoint, "from": self.g_past, "until": self.g_future}

    def publish(self, ctl, name, item, codes):
        req = self.write_json(WORK / f"req-{name}.json", item)
        ctl("draft", "--input", req)
        for code in codes:
            card = ctl("review", name, code)
            approve = {
                "release": name, "gateway": code, "reviewer": "网安值班员",
                "rationale": "已核对实训网段、服务指纹与课期窗口",
                "approval_digest": card["approval_digest"],
            }
            self.write_json(WORK / f"approve-{name}-{code}.json", approve)
            ctl("approve", "--input", WORK / f"approve-{name}-{code}.json")
        scheduled = ctl("schedule", name)
        return {d["gateway"]: d for d in scheduled["deliveries"]}

    def sql_heads(self, db):
        con = sqlite3.connect(str(db))
        try:
            return {r[0]: {"active_plan": r[1], "stream_head": r[2], "reconcile": r[3]}
                    for r in con.execute("SELECT code,active_plan,stream_head,reconcile FROM gateway")}
        finally:
            con.close()

    def build_world(self):
        for d in (KEYS[NORTH].parent, WORK / "gw", self.old_db.parent, self.archive.parent,
                  self.handoff, self.hconf,
                  self.old_stage, self.old_conf, self.lost, self.rec.parent,
                  self.rec_conf, self.south_out, self.east_out, self.post_out, self.certs,
                  self.evidence, self.revived.parent, self.checkdir, self.plans1):
            d.mkdir(parents=True, exist_ok=True)
        for code, key_path in KEYS.items():
            self.run("new-key", key_path)
        self.ctl_old("init")
        for code in KEYS:
            self.node(code, "init")
        imported = self.ctl_old("catalog-import", "--input", FIXTURE, "--keys", KEYS[NORTH].parent)
        self.check("目录登记三台网关", len(imported["gateways"]) == 3, str([g["code"] for g in imported["gateways"]]))
        for code in KEYS:
            enrolled = self.node(code, "enroll", code, "--key", KEYS[code])
            self.check(f"{code} 网关登记", enrolled["generation"] == 0)

        # 北一代基线 + 连续收录 1..3
        north_base = self.release_item("baseline-north", [NORTH], [self.grant("north-lab", "render-service")])
        plans = self.publish(self.ctl_old, "baseline-north", north_base, [NORTH])
        g1 = plans[NORTH]["generation"]
        self.exchange("send-plan", "control", self.old_db, KEYS[NORTH], NORTH, g1, "--folder", self.plans1)
        self.exchange("take-plan", "gateway", self.gw[NORTH], KEYS[NORTH],
                      "--input", self.plans1 / f"plan.{NORTH}.{g1}.json")
        self.write_json(WORK / "samples-n1.json", [flow(), flow(tls_verified=False)])
        self.node(NORTH, "sample", "--input", WORK / "samples-n1.json", "--key", KEYS[NORTH])
        batch = self.exchange("send-reports", "gateway", self.gw[NORTH], KEYS[NORTH], "--folder", self.handoff)
        ing = self.exchange("take-reports", "control", self.old_db, KEYS[NORTH],
                            "--input", batch["path"], "--folder", self.hconf)
        self.exchange("take-confirmation", "gateway", self.gw[NORTH], KEYS[NORTH],
                      "--input", ing["path"] if "path" in ing else self.hconf / Path(batch["path"]).name.replace("upload", "confirm"))
        # 南一代基线 + 收录 1..2
        south_base = self.release_item("baseline-south", [SOUTH], [self.grant("south-lab", "render-service")])
        plans = self.publish(self.ctl_old, "baseline-south", south_base, [SOUTH])
        g1s = plans[SOUTH]["generation"]
        sp1 = WORK / "plans-s1"
        sp1.mkdir(exist_ok=True)
        self.exchange("send-plan", "control", self.old_db, KEYS[SOUTH], SOUTH, g1s, "--folder", sp1)
        self.exchange("take-plan", "gateway", self.gw[SOUTH], KEYS[SOUTH],
                      "--input", sp1 / f"plan.{SOUTH}.{g1s}.json")
        self.write_json(WORK / "samples-s1.json", [flow(source="192.0.2.70")])
        self.node(SOUTH, "sample", "--input", WORK / "samples-s1.json", "--key", KEYS[SOUTH])
        sp_out, sp_conf = WORK / "south-phase1", WORK / "south-phase1-c"
        sp_out.mkdir(exist_ok=True); sp_conf.mkdir(exist_ok=True)
        batch = self.exchange("send-reports", "gateway", self.gw[SOUTH], KEYS[SOUTH], "--folder", sp_out)
        ing = self.exchange("take-reports", "control", self.old_db, KEYS[SOUTH],
                            "--input", batch["path"], "--folder", sp_conf)
        self.exchange("take-confirmation", "gateway", self.gw[SOUTH], KEYS[SOUTH], "--input", ing["path"])

        # 存档点：北/南二代待确认，计划文件进入保留交接目录
        north_evening = self.release_item("evening-north", [NORTH], [self.grant("north-lab", "course-files")])
        plans = self.publish(self.ctl_old, "evening-north", north_evening, [NORTH])
        self.check("北二代排程为 gen2", plans[NORTH]["generation"] == 2)
        self.exchange("send-plan", "control", self.old_db, KEYS[NORTH], NORTH, 2, "--folder", self.handoff)
        south_evening = self.release_item("evening-south", [SOUTH], [self.grant("south-lab", "course-files")])
        plans = self.publish(self.ctl_old, "evening-south", south_evening, [SOUTH])
        self.check("南二代排程为 gen2", plans[SOUTH]["generation"] == 2)
        self.exchange("send-plan", "control", self.old_db, KEYS[SOUTH], SOUTH, 2, "--folder", self.handoff)

        backup = self.ctl_old("backup", "--output", self.archive)
        self.check("较早存档生成且引用一致", backup["counts"]["deployment"] == 4
                   and backup["counts"]["receipt"] == 5, json.dumps(backup["counts"]))
        inspected = self.run("control", "--db", self.archive, "inspect-archive")
        self.check("存档 inspect-archive 通过", inspected["schema"] == 4101)

        # 存档后：北二代现场生效，4..7 真实报文完成一轮交接
        self.exchange("take-plan", "gateway", self.gw[NORTH], KEYS[NORTH],
                      "--input", self.handoff / f"plan.{NORTH}.2.json")
        self.write_json(WORK / "samples-n2.json", [course_flow()])
        self.node(NORTH, "sample", "--input", WORK / "samples-n2.json", "--key", KEYS[NORTH])
        self.write_json(WORK / "outside-n2.json", [{"actual": "allow", "flow": flow()}])
        self.node(NORTH, "record", "--input", WORK / "outside-n2.json", "--key", KEYS[NORTH])
        self.node(NORTH, "heartbeat", "--key", KEYS[NORTH])
        batch = self.exchange("send-reports", "gateway", self.gw[NORTH], KEYS[NORTH], "--folder", self.handoff)
        self.check("北 4..7 转包跨度", (batch["first"], batch["last"]) == (4, 7), str(batch))
        ing = self.exchange("take-reports", "control", self.old_db, KEYS[NORTH],
                            "--input", batch["path"], "--folder", self.hconf)
        self.exchange("take-confirmation", "gateway", self.gw[NORTH], KEYS[NORTH], "--input", ing["path"])

        # 北 8..10：旧控制收录并确认后，转包与凭证随坏盘丢失
        self.write_json(WORK / "samples-n3.json", [course_flow()])
        self.node(NORTH, "sample", "--input", WORK / "samples-n3.json", "--key", KEYS[NORTH])
        self.write_json(WORK / "outside-n3.json", [{"actual": "deny", "flow": course_flow()}])
        self.node(NORTH, "record", "--input", WORK / "outside-n3.json", "--key", KEYS[NORTH])
        self.node(NORTH, "heartbeat", "--key", KEYS[NORTH])
        batch = self.exchange("send-reports", "gateway", self.gw[NORTH], KEYS[NORTH], "--folder", self.lost)
        self.check("北 8..10 转包跨度", (batch["first"], batch["last"]) == (8, 10), str(batch))
        ing = self.exchange("take-reports", "control", self.old_db, KEYS[NORTH],
                            "--input", batch["path"], "--folder", self.lost)
        self.exchange("take-confirmation", "gateway", self.gw[NORTH], KEYS[NORTH], "--input", ing["path"])
        shutil.rmtree(self.lost)  # 模拟材料无法找回

        # 东校区：存档无法核实的一代策略；1..4 真实转包保留在交接目录
        east_field = self.release_item("east-field-release", [EAST], [self.grant("east-lab", "render-service")])
        plans = self.publish(self.ctl_old, "east-field-release", east_field, [EAST])
        self.check("东校旧谱系 gen1", plans[EAST]["generation"] == 1)
        self.exchange("send-plan", "control", self.old_db, KEYS[EAST], EAST, 1, "--folder", self.old_stage)
        self.exchange("take-plan", "gateway", self.gw[EAST], KEYS[EAST],
                      "--input", self.old_stage / f"plan.{EAST}.1.json")
        self.write_json(WORK / "samples-e1.json",
                        [flow(source="192.0.2.130"), flow(source="192.0.2.131", tls_verified=False)])
        self.node(EAST, "sample", "--input", WORK / "samples-e1.json", "--key", KEYS[EAST])
        self.node(EAST, "heartbeat", "--key", KEYS[EAST])
        batch = self.exchange("send-reports", "gateway", self.gw[EAST], KEYS[EAST], "--folder", self.handoff)
        self.check("东 1..4 转包保留", (batch["first"], batch["last"]) == (1, 4), str(batch))
        ing = self.exchange("take-reports", "control", self.old_db, KEYS[EAST],
                            "--input", batch["path"], "--folder", self.old_conf)
        self.exchange("take-confirmation", "gateway", self.gw[EAST], KEYS[EAST], "--input", ing["path"])

        # 旧控制端竞争发布（北三代，空许可）及其恢复上线镜像
        comeback = self.release_item("old-comeback-policy", [NORTH], [])
        plans = self.publish(self.ctl_old, "old-comeback-policy", comeback, [NORTH])
        self.check("旧控制竞争代际为北 gen3", plans[NORTH]["generation"] == 3)
        self.exchange("send-plan", "control", self.old_db, KEYS[NORTH], NORTH, 3, "--folder", self.old_stage)
        self.ctl_old("backup", "--output", self.revived)
        self.check("旧控制端恢复镜像已生成", self.revived.exists())

    def forge_material(self):
        forged_ack = wire.send({
            "kind": "ack", "gateway": NORTH, "sequence": 999, "at": self.now + 999,
            "generation": 2, "parent": 1, "digest": "d" * 64,
            "result": "applied", "reason": "installed",
        }, "gateway", KEYS[NORTH].read_bytes())
        forged_ack["tag"] = "0" * 64
        self.write_json(self.handoff / "forged-upload.json", {"gateway": NORTH, "packets": [forged_ack]})
        self.write_json(WORK / "forged-list.json", [forged_ack])

    def _key(self, code):
        return KEYS[code].read_bytes()

    def recover(self):
        shutil.copy2(self.archive, self.rec)
        self.ctl_rec("init")  # 为存档副本补齐交接表（IF NOT EXISTS）
        heads0 = self.sql_heads(self.rec)
        self.check("恢复库初始边界来自存档",
                   heads0[NORTH]["stream_head"] == 3 and heads0[SOUTH]["stream_head"] == 2
                   and heads0[EAST]["stream_head"] == 0, str(heads0))

        # 伪造序号/签名材料不得进入收录
        self.run("control", "--db", self.rec, "upload", NORTH, "--key", KEYS[NORTH],
                 "--input", WORK / "forged-list.json", expect_error="bad_signature")

        # 北 4..7 真实转包合法补交（同一签名报文，幂等凭证）
        b47 = self.handoff / f"upload.{NORTH}.4.7.json"
        ing = self.exchange("take-reports", "control", self.rec, KEYS[NORTH],
                            "--input", b47, "--folder", self.rec_conf)
        self.check("北 4..7 补交 4 份真实报文", ing["count"] == 4, str(ing))
        self.exchange("take-confirmation", "gateway", self.gw[NORTH], KEYS[NORTH],
                      "--input", ing["path"])

        # 南存档二代由真实拒绝回执结清
        self.exchange("take-plan", "gateway", self.gw[SOUTH], KEYS[SOUTH],
                      "--input", self.handoff / f"plan.{SOUTH}.2.json", "--refuse")
        batch = self.exchange("send-reports", "gateway", self.gw[SOUTH], KEYS[SOUTH],
                              "--folder", self.south_out)
        self.check("南拒绝回执 seq3", batch["first"] == 3 and batch["last"] == 3, str(batch))
        ing = self.exchange("take-reports", "control", self.rec, KEYS[SOUTH],
                            "--input", batch["path"], "--folder", self.rec_conf)
        self.exchange("take-confirmation", "gateway", self.gw[SOUTH], KEYS[SOUTH], "--input", ing["path"])

        # 东校现场状态导出（可用证据）
        state = self.node(EAST, "export-state", "--key", KEYS[EAST])
        self.write_json(self.handoff / "east-installed-state.json", state)
        self.check("东校导出件携带未知一代摘要", bool(state.get("installed_digest"))
                   and state["generation"] == 1)

        # 新发现场核对三轮
        self.answers = {}
        for i, code in enumerate((NORTH, SOUTH, EAST)):
            req = self.ctl_rec("checkup-request", code, "--key", KEYS[code],
                               "--purpose", "archive", "--lifetime", "600")
            req_path = self.checkdir / f"req-{code}.json"
            self.write_json(req_path, req)
            reply = self.node(code, "checkup-reply", "--input", req_path, "--key", KEYS[code])
            rep_path = self.checkdir / f"reply-{code}.json"
            self.write_json(rep_path, reply)
            ans = self.ctl_rec("checkup-verify", "--input", rep_path, "--key", KEYS[code])
            self.answers[code] = ans
        self.check("北核对：代际一致但控制端缺 8..10 证据",
                   self.answers[NORTH]["policy_status"] == "same_generation"
                   and self.answers[NORTH]["stream_status"] == "controller_missing_acknowledged_evidence",
                   json.dumps(self.answers[NORTH], ensure_ascii=False))
        self.check("南核对：仍在存档一代", self.answers[SOUTH]["policy_status"] == "same_generation",
                   json.dumps(self.answers[SOUTH], ensure_ascii=False))
        self.check("东核对：存档无法核实配置", self.answers[EAST]["policy_status"] == "unknown_configuration",
                   json.dumps(self.answers[EAST], ensure_ascii=False))

        # 材料扫描
        scan = self.ctl_rec("recovery-scan", "--material-dir", self.handoff,
                            "--keys", KEYS[NORTH].parent, "--output", self.scan)
        forged = next(m for m in scan["materials"] if m["name"] == "forged-upload.json")
        self.check("扫描标记伪造转包签名无效", forged["signature_valid"] is False)
        self.scan_doc = json.loads(self.scan.read_text(encoding="utf-8"))

        # 交接决定
        summary = self.ctl_rec("recovery-decide", "--archive", self.archive, "--scan", self.scan,
                               "--output", self.decision, "--operator", "控制权交接恢复组",
                               "--evidence-dir", self.evidence)
        self.decision_doc = json.loads(self.decision.read_text(encoding="utf-8"))
        gw = self.decision_doc["gateways"]
        self.check("北决定：存档二代+真实补交可恢复，1 个缺失区间，可进入受理",
                   gw[NORTH]["policy_verdict"] == "recovered_archive_pending_accepted"
                   and len(gw[NORTH]["collection"]["missing_intervals"]) == 1
                   and gw[NORTH]["next_acceptance"] == "eligible",
                   json.dumps(summary["gateways"][NORTH], ensure_ascii=False))
        self.check("南决定：存档一代已确认，无缺失，可进入受理",
                   gw[SOUTH]["policy_verdict"] == "recovered_archive_applied"
                   and not gw[SOUTH]["collection"]["missing_intervals"]
                   and gw[SOUTH]["next_acceptance"] == "eligible")
        self.check("东决定：无法核实 -> 待核对、阻断受理",
                   gw[EAST]["policy_verdict"] == "unverifiable_policy"
                   and gw[EAST]["next_acceptance"] == "blocked")
        reasons = {p["reason"] for p in self.decision_doc["unrecoverable_periods"]}
        self.check("缺失区间类型覆盖 confirmed_lost 与 unverified_lineage",
                   reasons == {"confirmed_lost", "unverified_lineage"}, str(reasons))

        findings = self.ctl_rec("findings", "--gateway", NORTH, "--state", "open", "--limit", "50")
        codes = {f["code"] for f in findings["findings"]}
        self.check("北缺失区间作为开放异常存在（未计为无异常）", "evidence_interval_missing" in codes, str(codes))
        triage = self.ctl_rec("triage", "--limit", "50")
        all_codes = {f["code"] for f in triage["open"]}
        self.check("待核对策略异常进入优先级队列", "unverified_policy_config" in all_codes, str(all_codes))

        # 激活接管
        activation = self.ctl_rec("recovery-activate", "--decision", self.decision,
                                  "--output", self.activated, "--cert-dir", self.certs,
                                  "--keys", KEYS[NORTH].parent,
                                  "--reviewer", "交接值班员",
                                  "--rationale", "存档、新发核对与可信材料互证；按决定接管并接续收录边界")
        self.activation = activation
        self.check("接管围栏代际为 2", activation["epoch"] == 2)
        heads = self.sql_heads(self.rec)
        self.check("边界接续：北 10 / 南 3 / 东 4",
                   heads[NORTH]["stream_head"] == 10 and heads[SOUTH]["stream_head"] == 3
                   and heads[EAST]["stream_head"] == 4, str(heads))
        for code in KEYS:
            cert = self.certs / f"takeover.{code}.json"
            acc = self.node(code, "takeover", "--input", cert, "--key", KEYS[code])
            self.check(f"{code} 接受交接围栏证书", acc["epoch"] == 2 and acc["replayed"] is False)
            replay = self.node(code, "takeover", "--input", cert, "--key", KEYS[code])
            self.check(f"{code} 围栏证书重放幂等", replay["replayed"] is True)
        lineage_new = self.ctl_rec("recovery-lineage", "--decision", self.activated)
        self.check("恢复库谱系判定为唯一后继", lineage_new["classification"] == "successor_control_lineage",
                   lineage_new["classification"])
        lineage_old = self.ctl_db(self.revived, "recovery-lineage", "--decision", self.activated)
        self.check("恢复上线的旧控制库判定为接管前谱系",
                   lineage_old["classification"] == "pre_takeover_lineage", lineage_old["classification"])

        # 旧控制竞争代际被网关围栏拒绝
        old_packet = self.ctl_db(self.revived, "packet", NORTH, 3, "--key", KEYS[NORTH])
        old_plan = self.write_json(WORK / "old-gen3-north.json", old_packet)
        self.run("gateway", "--db", self.gw[NORTH], "apply", "--input", old_plan,
                 "--key", KEYS[NORTH], expect_error="takeover_fence")
        old_status = self.ctl_db(self.revived, "status", NORTH)
        gen3 = next(d for d in old_status["deployments"] if d["generation"] == 3)
        self.check("旧控制北三代在旧库仍为 pending（从未成为有效历史）", gen3["state"] == "pending")

    def narrow_east(self):
        narrow_item = self.release_item("safe-narrow-east", [EAST], [])
        plan = self.ctl_rec("recovery-narrow", "--input", WORK / "req-safe-narrow-east.json"
                             if (WORK / "req-safe-narrow-east.json").exists()
                             else self.write_json(WORK / "req-safe-narrow-east.json", narrow_item),
                             "--decision", self.activated, "--reviewer", "安全收窄值班",
                             "--rationale", "存档无法核实的东校策略先以空许可默认全拒收窄，证据保全待核")
        self.check("东校收窄发布锚定 gen1 -> gen2",
                   plan["generation"] == 2 and plan["parent"] == 1, str(plan))
        packet = self.ctl_rec("packet", EAST, 2, "--key", KEYS[EAST])
        plan_path = self.write_json(WORK / "narrow-plan-east.json", packet)
        applied = self.node(EAST, "apply", "--input", plan_path, "--key", KEYS[EAST])
        self.check("东校收窄二代被网关应用（围栏通过）", applied["result"] == "applied")
        self.write_json(WORK / "samples-e-narrow.json",
                        [flow(source="192.0.2.130"), flow(source="192.0.2.131")])
        self.node(EAST, "sample", "--input", WORK / "samples-e-narrow.json", "--key", KEYS[EAST])
        batch = self.exchange("send-reports", "gateway", self.gw[EAST], KEYS[EAST], "--folder", self.east_out)
        ing = self.exchange("take-reports", "control", self.rec, KEYS[EAST],
                            "--input", batch["path"], "--folder", self.rec_conf)
        self.exchange("take-confirmation", "gateway", self.gw[EAST], KEYS[EAST], "--input", ing["path"])
        chain = self.ctl_rec("delivery-chain", EAST, 2)
        self.check("东校收窄二代发布-签收-收录闭环", chain["delivery"]["state"] == "applied"
                   and chain["receipt"] is not None)

    def first_post_release(self):
        item = self.release_item("post-recovery-01", [NORTH, SOUTH],
                                 [self.grant("north-lab", "render-service"),
                                  self.grant("south-lab", "render-service")])
        plans = self.publish(self.ctl_rec, "post-recovery-01", item, [NORTH, SOUTH])
        self.check("恢复后首发北 gen3 父=核对实际 gen2",
                   plans[NORTH]["generation"] == 3 and plans[NORTH]["parent"] == 2, str(plans[NORTH]))
        self.check("恢复后首发南 gen3 父=核对实际 gen1",
                   plans[SOUTH]["generation"] == 3 and plans[SOUTH]["parent"] == 1, str(plans[SOUTH]))
        for code, sample_file, sample_value in (
                (NORTH, "samples-post-n.json", [flow()]),
                (SOUTH, "samples-post-s.json", [flow(source="192.0.2.70")])):
            gen = plans[code]["generation"]
            packet = self.ctl_rec("packet", code, gen, "--key", KEYS[code])
            plan_path = self.write_json(WORK / f"post-plan-{code}.json", packet)
            applied = self.node(code, "apply", "--input", plan_path, "--key", KEYS[code])
            self.check(f"{code} 首发新代际应用", applied["result"] == "applied", str(applied))
            self.write_json(WORK / sample_file, sample_value)
            self.node(code, "sample", "--input", WORK / sample_file, "--key", KEYS[code])
            out_dir = self.post_out / code
            out_dir.mkdir(parents=True, exist_ok=True)
            batch = self.exchange("send-reports", "gateway", self.gw[code], KEYS[code], "--folder", out_dir)
            ing = self.exchange("take-reports", "control", self.rec, KEYS[code],
                                "--input", batch["path"], "--folder", self.rec_conf)
            self.exchange("take-confirmation", "gateway", self.gw[code], KEYS[code], "--input", ing["path"])
            chain = self.ctl_rec("delivery-chain", code, gen)
            self.check(f"{code} 首发新发布完成签收与收录",
                       chain["delivery"]["state"] == "applied" and chain["receipt"] is not None,
                       json.dumps(chain["delivery"], ensure_ascii=False))

    def final_checkup_and_clear(self):
        for i, code in enumerate((NORTH, SOUTH, EAST)):
            req = self.ctl_rec("checkup-request", code, "--key", KEYS[code],
                               "--purpose", "delivery", "--lifetime", "600")
            req_path = self.checkdir / f"final-req-{code}.json"
            self.write_json(req_path, req)
            reply = self.node(code, "checkup-reply", "--input", req_path, "--key", KEYS[code])
            rep_path = self.checkdir / f"final-reply-{code}.json"
            self.write_json(rep_path, reply)
            ans = self.ctl_rec("checkup-verify", "--input", rep_path, "--key", KEYS[code])
            self.check(f"终态核对 {code} 同代际同边界",
                       ans["policy_status"] == "same_generation"
                       and ans["stream_status"] == "same_boundary",
                       json.dumps(ans, ensure_ascii=False))
        clearance = self.ctl_rec("recovery-clear-check", "--gateway", EAST,
                                 "--evidence-db", self.revived,
                                 "--reviewer", "证据核对员",
                                 "--rationale", "在恢复上线的旧控制镜像中找到与现场代际摘要一致的发布与复核")
        self.check("东校待核对锚点由旧谱系证据结清（仅作证据，不合并历史）",
                   clearance["matched_release"] == "east-field-release")
        self.write_json(WORK / "east-clearance.json", clearance)

        # 待核对异常经项目既有的处置关闭通道结项（关闭不清除边界记录）。
        east_open = self.ctl_rec("findings", "--gateway", EAST, "--state", "open", "--limit", "50")
        for finding in east_open["findings"]:
            if finding["code"] == "unverified_policy_config":
                self.ctl_rec("resolve", finding["id"],
                             "旧控制镜像已找到一致发布与复核，锚点结清并完成收窄重发",
                             "--gateway", EAST)
        east_after = self.ctl_rec("findings", "--gateway", EAST, "--state", "open", "--limit", "50")
        self.check("东校待核对异常已按处置流程关闭",
                   all(f["code"] != "unverified_policy_config" for f in east_after["findings"]))

        # 结清后东校进入下一次正常受理并完成发布收录
        reopen = self.release_item("east-reopen-01", [EAST], [self.grant("east-lab", "render-service")])
        plans = self.publish(self.ctl_rec, "east-reopen-01", reopen, [EAST])
        self.check("东校结清后可进入下一次受理（gen3 父=收窄 gen2）",
                   plans[EAST]["generation"] == 3 and plans[EAST]["parent"] == 2, str(plans[EAST]))
        packet = self.ctl_rec("packet", EAST, 3, "--key", KEYS[EAST])
        plan_path = self.write_json(WORK / "reopen-plan-east.json", packet)
        applied = self.node(EAST, "apply", "--input", plan_path, "--key", KEYS[EAST])
        self.check("东校重新受理发布被网关应用", applied["result"] == "applied")
        self.write_json(WORK / "samples-e-reopen.json", [flow(source="192.0.2.130")])
        self.node(EAST, "sample", "--input", WORK / "samples-e-reopen.json", "--key", KEYS[EAST])
        out_dir = self.post_out / EAST
        out_dir.mkdir(parents=True, exist_ok=True)
        batch = self.exchange("send-reports", "gateway", self.gw[EAST], KEYS[EAST], "--folder", out_dir)
        ing = self.exchange("take-reports", "control", self.rec, KEYS[EAST],
                            "--input", batch["path"], "--folder", self.rec_conf)
        self.exchange("take-confirmation", "gateway", self.gw[EAST], KEYS[EAST], "--input", ing["path"])
        chain = self.ctl_rec("delivery-chain", EAST, 3)
        self.check("东校重新受理发布完成收录闭环", chain["delivery"]["state"] == "applied"
                   and chain["receipt"] is not None)

    def publish_artifacts(self):
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.activated, REPORT_DIR / "handover-decision.json")
        result = {
            "drill": "recovery_acceptance",
            "finished_at": int(time.time()),
            "workdir": str(WORK),
            "checks_total": len(self.checks),
            "checks_passed": sum(1 for ch in self.checks if ch["ok"]),
            "checks": self.checks,
            "decision_id": self.decision_doc["decision_id"],
            "epoch": self.activation["epoch"],
            "per_gateway": {
                code: {
                    "policy_verdict": self.decision_doc["gateways"][code]["policy_verdict"],
                    "next_acceptance": self.decision_doc["gateways"][code]["next_acceptance"],
                    "missing_intervals": self.decision_doc["gateways"][code]["collection"]["missing_intervals"],
                } for code in KEYS
            },
            "unrecoverable_periods": self.decision_doc["unrecoverable_periods"],
        }
        self.write_json(WORK / "drill-result.json", result)
        self.write_json(REPORT_DIR / "drill-report.json", result)
        return result

    def run_all(self):
        if WORK.exists():
            shutil.rmtree(WORK)
        WORK.mkdir(parents=True)
        print(f"== 场景构建与事故冻结 -> {WORK}")
        self.build_world()
        print("== 伪造材料与恢复接管")
        self.forge_material()
        self.recover()
        print("== 东校安全收窄")
        self.narrow_east()
        print("== 恢复后首个新发布（北+南）与后续收录")
        self.first_post_release()
        print("== 终态核对、证据结清与东校重新受理")
        self.final_checkup_and_clear()
        result = self.publish_artifacts()
        print(json.dumps({"checks": f"{result['checks_passed']}/{result['checks_total']} passed",
                          "decision_id": result["decision_id"],
                          "per_gateway": result["per_gateway"]}, ensure_ascii=False, indent=2))
        return result


def main():
    drill = Drill()
    try:
        result = drill.run_all()
    except Exception as error:
        print(f"\nDRILL FAILED: {error}", file=sys.stderr)
        try:
            drill.write_json(WORK / "drill-failure.json",
                             {"error": str(error), "checks": drill.checks})
        except Exception:
            pass
        sys.exit(1)
    if result["checks_passed"] != result["checks_total"]:
        sys.exit(1)
    print("\nRECOVERY DRILL OK")


if __name__ == "__main__":
    main()
