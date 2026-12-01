from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from campusguard import checkup, codec as c, recovery, wire
from campusguard.control import catalog, evidence, inventory, releases, review, snapshot, triage
from campusguard.gateway import delivery, inspection
from campusguard.storage import Storage

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures/recovery-training.json"
NORTH, SOUTH, EAST = "north-edge", "south-edge", "east-edge"
SEG_N, SEG_S, SEG_E = "north-lab", "south-lab", "east-lab"
RENDER, COURSE = "render-service", "course-files"
PIN_A = "a" * 64
PIN_B = "b" * 64
T0 = 1_796_000_000
KEYS = {
    NORTH: bytes(range(32)),
    SOUTH: bytes(range(31, -1, -1)),
    EAST: bytes(range(10, 42)),
}


def fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def flow(source="192.0.2.12", **overrides):
    value = {
        "source": source, "address": "198.51.100.16", "port": 443,
        "host": "compute.training.example", "transport": "tls",
        "tls_verified": True, "pin": PIN_A,
    }
    value.update(overrides)
    return value


def course_flow(source="192.0.2.12", **overrides):
    return flow(source, address="198.51.100.17", host="files.training.example", pin=PIN_B, **overrides)


def release_item(name, codes, grants, *, start=T0 + 100, end=T0 + 20_000):
    return {
        "release": name, "note": "交接恢复演练发布", "from": start, "until": end,
        "targets": codes, "grants": grants,
    }


def grant(segment, endpoint, *, start=None, end=None, pin=None):
    return {"segment": segment, "endpoint": endpoint,
            "from": start if start is not None else T0 + 210,
            "until": end if end is not None else T0 + 19_000}


def write_key_file(path: Path, key: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(key)


class RecoveryHandoverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "keys").mkdir()
        for code, key in KEYS.items():
            write_key_file(self.root / "keys" / f"{code}.secret", key)
        self.handoff = self.root / "handoff"
        self.handoff.mkdir()
        (self.handoff / "confirms-old").mkdir()
        self.old_conf = self.root / "old-confirms"
        self.old_conf.mkdir()
        self.lost = self.root / "lost"
        self.lost.mkdir()
        self.old_staging = self.root / "old-staging"
        self.old_staging.mkdir()
        self.archive_dir = self.root / "archive"
        self.archive_dir.mkdir()
        self.recovered_dir = self.root / "recovered"
        self.recovered_dir.mkdir()
        self.rec_conf = self.root / "rec-confirms"
        self.rec_conf.mkdir()
        self.south_out = self.root / "south-out"
        self.south_out.mkdir()
        self.certs = self.root / "certs"
        self.evidence = self.root / "evidence"
        self.revived_dir = self.root / "revived"
        self.revived_dir.mkdir()

        self.control = Storage(self.root / "control-orig.sqlite", "control")
        self.control.initialize()
        with self.control.transact(T0) as tx:
            catalog.provision(tx, fixture(), KEYS)
        self.nodes = {}
        for code, key in KEYS.items():
            node = Storage(self.root / f"gw-{code}.sqlite", "gateway")
            node.initialize()
            with node.transact(T0) as tx:
                delivery.enroll(tx, code, key)
            self.nodes[code] = node

    # -- helpers ---------------------------------------------------------
    def ctl(self, now, writable=True):
        return self.control.transact(T0 + now if isinstance(now, int) and now < 10_000 else now,
                                     writable=writable)

    def node(self, code, now, writable=True):
        return self.nodes[code].transact(T0 + now if isinstance(now, int) and now < 10_000 else now,
                                         writable=writable)

    def freeze_approve(self, item, now, codes=None):
        codes = codes or item["targets"]
        with self.control.transact(T0 + now) as tx:
            releases.draft(tx, item)
            for code in codes:
                card = review.summary(tx, item["release"], code)
                review.approve(tx, {"release": item["release"], "gateway": code,
                                    "approval_digest": card["approval_digest"],
                                    "reviewer": "演练值班", "rationale": "已核对课期与父代际"})

    def schedule(self, name, now, codes=None):
        with self.control.transact(T0 + now) as tx:
            return releases.schedule(tx, name, codes)["deliveries"]

    def packet(self, code, gen, now):
        with self.control.transact(T0 + now, writable=False) as tx:
            return releases.packet(tx, code, gen, KEYS[code])

    def apply(self, code, message, now, refuse=False):
        with self.nodes[code].transact(T0 + now) as tx:
            return delivery.apply(tx, message, KEYS[code], refuse=refuse)

    def queued(self, code, now):
        with self.nodes[code].transact(T0 + now, writable=False) as tx:
            return delivery.outbox(tx, KEYS[code], 100)["packets"]

    def send(self, code, packets, now, store=None):
        store = store or self.control
        with store.transact(T0 + now) as tx:
            return evidence.receive_batch(tx, code, packets, KEYS[code])

    def confirm(self, code, result, now):
        with self.nodes[code].transact(T0 + now) as tx:
            return delivery.synchronize(tx, result["confirmation"], KEYS[code])

    def sample(self, code, items, now):
        with self.nodes[code].transact(T0 + now) as tx:
            return inspection.capture(tx, KEYS[code], items)

    def external(self, code, records, now):
        with self.nodes[code].transact(T0 + now) as tx:
            return inspection.ingest_decisions(tx, KEYS[code], records)

    def heartbeat(self, code, now):
        with self.nodes[code].transact(T0 + now) as tx:
            return inspection.heartbeat(tx, KEYS[code])

    def flush_file_cycle(self, code, now, out_dir, confirm_dir, *, store=None):
        from campusguard import exchange
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        Path(confirm_dir).mkdir(parents=True, exist_ok=True)
        batch = exchange.outbound_observations(self.nodes[code], Path(out_dir), KEYS[code], T0 + now, 50)
        ingested = exchange.inbound_observations(
            store or self.control, Path(batch["path"]), Path(confirm_dir), KEYS[code], T0 + now + 1)
        confirm_path = Path(confirm_dir) / f"confirm.{code}.{batch['first']}.{batch['last']}.json"
        exchange.inbound_confirmation(self.nodes[code], confirm_path, KEYS[code], T0 + now + 2)
        return batch, ingested

    def checkup_round(self, store, code, now, mode="archive"):
        with store.transact(T0 + now) as tx:
            request = checkup.request(tx, code, KEYS[code], mode, 600)
        with self.nodes[code].transact(T0 + now + 1) as tx:
            reply = checkup.respond(tx, request, KEYS[code])
        with store.transact(T0 + now + 2) as tx:
            return checkup.verify(tx, reply, KEYS[code])

    # -- the full recovery narrative ------------------------------------
    def test_handover_recovery_reconcile_fence_narrow_and_next_release(self):
        from campusguard import exchange

        # 1) 较早存档之前：北、南各有一代已确认策略与连续收录。
        north_base = release_item("baseline-north", [NORTH], [grant(SEG_N, RENDER)])
        self.freeze_approve(north_base, 100)
        self.assertEqual(self.schedule("baseline-north", 101)[0]["generation"], 1)
        self.apply(NORTH, self.packet(NORTH, 1, 102), 103)
        self.sample(NORTH, [flow(), flow(tls_verified=False)], 110)
        self.flush_file_cycle(NORTH, 120, self.handoff, self.handoff / "confirms-old")

        south_base = release_item("baseline-south", [SOUTH],
                                  [grant(SEG_S, RENDER)], start=T0 + 100, end=T0 + 20_000)
        self.freeze_approve(south_base, 130)
        self.schedule("baseline-south", 131)
        self.apply(SOUTH, self.packet(SOUTH, 1, 132), 133)
        self.sample(SOUTH, [flow(source="192.0.2.70")], 140)
        self.flush_file_cycle(SOUTH, 141, self.root / "south-phase1", self.root / "south-phase1-c")

        # 2) 存档点：北/南各有一项已排程但现场尚未确认的新代际。
        north_evening = release_item(
            "evening-north", [NORTH], [grant(SEG_N, COURSE)], start=T0 + 200, end=T0 + 20_000)
        self.freeze_approve(north_evening, 200)
        self.assertEqual(self.schedule("evening-north", 201)[0]["generation"], 2)
        exchange.outbound_plan(self.control, self.handoff, KEYS[NORTH], T0 + 202, NORTH, 2)
        south_evening = release_item(
            "evening-south", [SOUTH], [grant(SEG_S, COURSE)], start=T0 + 200, end=T0 + 20_000)
        self.freeze_approve(south_evening, 203)
        self.schedule("evening-south", 204)
        exchange.outbound_plan(self.control, self.handoff, KEYS[SOUTH], T0 + 205, SOUTH, 2)

        archive_path = self.archive_dir / "control-early.sqlite"
        backup = snapshot.backup(self.control, archive_path)
        self.assertEqual(backup["counts"]["deployment"], 4)
        arch = recovery.archive_summary(archive_path)
        self.assertEqual({g["code"]: g["stream_head"] for g in arch["gateways"]},
                         {NORTH: 3, SOUTH: 2, EAST: 0})

        # 3) 存档之后、原控制端磁盘损坏前：北二代在现场生效并经历两段收录。
        exchange.inbound_plan(self.nodes[NORTH], self.handoff / "plan.north-edge.2.json",
                              KEYS[NORTH], T0 + 300, refuse=False)
        self.sample(NORTH, [course_flow()], 310)
        self.external(NORTH, [{"actual": "allow", "flow": flow()}], 311)  # 对二代是偏差
        self.heartbeat(NORTH, 312)
        self.flush_file_cycle(NORTH, 313, self.handoff, self.handoff / "confirms-old")
        # 第二段 8..10 已被旧控制收录并确认，随后报文与凭证随坏盘/清理彻底丢失。
        self.sample(NORTH, [course_flow()], 320)
        self.external(NORTH, [{"actual": "deny", "flow": course_flow()}], 321)
        self.heartbeat(NORTH, 322)
        self.flush_file_cycle(NORTH, 323, self.lost, self.lost)
        shutil.rmtree(self.lost)

        # 4) 东校区在旧控制谱系接受了一项存档无法核实的策略（含真实报文转包存留）。
        east_field = release_item("east-field-release", [EAST], [grant(SEG_E, RENDER)],
                                  start=T0 + 200, end=T0 + 20_000)
        self.freeze_approve(east_field, 400, codes=[EAST])
        self.assertEqual(self.schedule("east-field-release", 401, codes=[EAST])[0]["generation"], 1)
        exchange.outbound_plan(self.control, self.old_staging, KEYS[EAST], T0 + 402, EAST, 1)
        exchange.inbound_plan(self.nodes[EAST], self.old_staging / "plan.east-edge.1.json",
                              KEYS[EAST], T0 + 410, refuse=False)
        self.sample(EAST, [flow(source="192.0.2.130"), flow(source="192.0.2.131", tls_verified=False)], 420)
        self.heartbeat(EAST, 421)
        self.flush_file_cycle(EAST, 422, self.handoff, self.old_conf)

        # 5) 旧控制端还排了一项北三代竞争发布（未交付），并在最后留下可恢复的旧库镜像。
        comeback = release_item("old-comeback-policy", [NORTH], [], start=T0 + 500, end=T0 + 20_000)
        self.freeze_approve(comeback, 500)
        self.assertEqual(self.schedule("old-comeback-policy", 501)[0]["generation"], 3)
        exchange.outbound_plan(self.control, self.old_staging, KEYS[NORTH], T0 + 502, NORTH, 3)
        revived_path = self.revived_dir / "control-old-revived.sqlite"
        snapshot.backup(self.control, revived_path)

        # 伪造/手填序号的材料：签名无效，扫描必须标记且不得进入收录。
        forged_ack = wire.send({
            "kind": "ack", "gateway": NORTH, "sequence": 999, "at": T0 + 999,
            "generation": 2, "parent": 1, "digest": "d" * 64,
            "result": "applied", "reason": "installed",
        }, "gateway", KEYS[NORTH])
        forged_ack["tag"] = "0" * 64
        (self.handoff / "forged-upload.json").write_text(
            c.dump({"gateway": NORTH, "packets": [forged_ack]}) + "\n", encoding="utf-8")
        with self.assertRaises(c.Rejected) as raised:
            self.send(NORTH, [forged_ack], 599)
        self.assertEqual(raised.exception.code, "bad_signature")

        # 6) 以较早存档副本建立恢复工作库；合法补交仍存留的北 4..7 真实转包。
        rec_path = self.recovered_dir / "control-takeover.sqlite"
        shutil.copy2(archive_path, rec_path)
        rec = Storage(rec_path, "control")
        rec.initialize()
        batch47 = self.handoff / "upload.north-edge.4.7.json"
        ingested = exchange.inbound_observations(
            rec, batch47, self.rec_conf, KEYS[NORTH], T0 + 600)
        self.assertEqual(ingested["count"], 4)
        exchange.inbound_confirmation(
            self.nodes[NORTH], self.rec_conf / "confirm.north-edge.4.7.json", KEYS[NORTH], T0 + 601)

        # 南校区存档中的二代从未被现场接受：用真实拒绝回执结清该待确认代际。
        exchange.inbound_plan(self.nodes[SOUTH], self.handoff / "plan.south-edge.2.json",
                              KEYS[SOUTH], T0 + 610, refuse=True)
        south_batch = exchange.outbound_observations(
            self.nodes[SOUTH], self.south_out, KEYS[SOUTH], T0 + 611, 50)
        exchange.inbound_observations(rec, Path(south_batch["path"]), self.rec_conf,
                                      KEYS[SOUTH], T0 + 612)
        exchange.inbound_confirmation(
            self.nodes[SOUTH], self.rec_conf / "confirm.south-edge.3.3.json", KEYS[SOUTH], T0 + 613)

        # 东校区导出现场安装策略作为证据。
        with self.nodes[EAST].transact(T0 + 620) as tx:
            state = delivery.export_state(tx, KEYS[EAST])
        (self.handoff / "east-installed-state.json").write_text(c.dump(state) + "\n", encoding="utf-8")

        # 7) 新发的现场核对（恢复库签发新挑战，网关签出证明，恢复库核验）。
        answers = {code: self.checkup_round(rec, code, 620 + i * 8)
                   for i, code in enumerate(KEYS)}
        self.assertEqual(answers[NORTH]["policy_status"], "same_generation")
        self.assertEqual(answers[NORTH]["stream_status"], "controller_missing_acknowledged_evidence")
        self.assertEqual(answers[SOUTH]["policy_status"], "same_generation")
        self.assertEqual(answers[EAST]["policy_status"], "unknown_configuration")

        scan = recovery.scan_directory(self.handoff, self.root / "keys")
        forged_item = next(m for m in scan["materials"] if m["name"] == "forged-upload.json")
        self.assertFalse(forged_item["signature_valid"])

        decision_path = self.root / "decision.json"
        with rec.transact(T0 + 640) as tx:
            summary = recovery.decide(tx, archive_path=archive_path, scan=scan,
                                      output_path=decision_path, operator="恢复测试员",
                                      evidence_dir=self.evidence)
        self.assertEqual(summary["gateways"][NORTH]["policy"],
                         "recovered_archive_pending_accepted")
        self.assertEqual(summary["gateways"][NORTH]["collection_gaps"], 1)
        self.assertEqual(summary["gateways"][NORTH]["next_acceptance"], "eligible")
        self.assertEqual(summary["gateways"][SOUTH]["policy"], "recovered_archive_applied")
        self.assertEqual(summary["gateways"][SOUTH]["collection_gaps"], 0)
        self.assertEqual(summary["gateways"][EAST]["policy"], "unverifiable_policy")
        self.assertEqual(summary["gateways"][EAST]["next_acceptance"], "blocked")
        self.assertEqual({g["reason"] for g in summary["unrecoverable_periods"]},
                         {"confirmed_lost", "unverified_lineage"})

        with rec.transact(T0 + 641, writable=False) as tx:
            codes_open = {f["code"] for f in triage.queue(
                tx, site=None, limit=20, after_rank=0, after_id=0)["open"]}
            self.assertIn("evidence_interval_missing", codes_open)
            self.assertIn("unverified_policy_config", codes_open)
            self.assertIn("unexpected_allow", codes_open)  # 北 seq6 偏差随真实补交恢复

        # 8) 激活接管：围栏证书 + 边界接续。
        activated_path = self.root / "decision-activated.json"
        with rec.transact(T0 + 650) as tx:
            activation = recovery.activate(tx, decision_path=decision_path,
                                           output_path=activated_path, cert_dir=self.certs,
                                           keys_dir=self.root / "keys",
                                           reviewer="交接值班", rationale="存档与现场核对一致，按决定接管")
        self.assertEqual(activation["epoch"], 2)
        for code in KEYS:
            cert = c.parse((self.certs / f"takeover.{code}.json").read_bytes())
            with self.nodes[code].transact(T0 + 660) as tx:
                accepted = delivery.accept_takeover(tx, cert, KEYS[code])
            self.assertFalse(accepted["replayed"])
            with self.nodes[code].transact(T0 + 661) as tx:
                self.assertTrue(delivery.accept_takeover(tx, cert, KEYS[code])["replayed"])

        with rec.transact(T0 + 651, writable=False) as tx:
            heads = {r["code"]: r["stream_head"]
                     for r in tx.rows("SELECT code,stream_head FROM gateway")}
            self.assertEqual(heads, {NORTH: 10, SOUTH: 3, EAST: 4})
            lineage_new = recovery.lineage(tx, decision_path=activated_path)
        self.assertEqual(lineage_new["classification"], "successor_control_lineage")

        # 9) 原控制端恢复上线：其旧谱系三代策略被网关围栏拒绝，不能形成有效历史。
        revived = Storage(revived_path, "control")
        with revived.transact(T0 + 670, writable=False) as tx:
            old_gen3 = releases.packet(tx, NORTH, 3, KEYS[NORTH])
            lineage_old = recovery.lineage(tx, decision_path=activated_path)
        self.assertEqual(lineage_old["classification"], "pre_takeover_lineage")
        with self.assertRaises(c.Rejected) as raised:
            self.apply(NORTH, old_gen3, 671)
        self.assertEqual(raised.exception.code, "takeover_fence")
        with revived.transact(T0 + 672, writable=False) as tx:
            self.assertEqual(releases.deployment(tx, NORTH, 3)["state"], "pending")

        # 10) 东校区安全收窄：从锚点代际 1 发空许可（默认全拒）的二代。
        narrow_req = release_item("safe-narrow-east", [EAST], [], start=T0 + 700, end=T0 + 20_000)
        with rec.transact(T0 + 700) as tx:
            narrow_plan = recovery.narrow(tx, raw=narrow_req, decision_path=activated_path,
                                          reviewer="安全值班", rationale="未核实策略先全量收窄")
        self.assertEqual((narrow_plan["generation"], narrow_plan["parent"]), (2, 1))
        with rec.transact(T0 + 701, writable=False) as tx:
            narrow_packet = releases.packet(tx, EAST, 2, KEYS[EAST])
        applied = self.apply(EAST, narrow_packet, 702)
        self.assertEqual(applied["result"], "applied")
        self.sample(EAST, [flow(source="192.0.2.130"), flow(source="192.0.2.131")], 710)
        east_packets = self.queued(EAST, 711)
        east_result = self.send(EAST, east_packets, 720, store=rec)
        self.assertTrue(all(r["state"] == "consistent" for r in east_result["receipts"][1:]))
        self.confirm(EAST, east_result, 721)
        with rec.transact(T0 + 722, writable=False) as tx:
            self.assertEqual(releases.deployment(tx, EAST, 2)["state"], "applied")
            self.assertEqual(inventory.gateway_record(tx, EAST)["active_plan"], 2)

        # 11) 恢复后第一个新发布只从核对过的实际状态起步：北父=2、南父=1，一次排两台。
        post = release_item("post-recovery-01", [NORTH, SOUTH],
                            [grant(SEG_N, RENDER, start=T0 + 810, end=T0 + 19_000),
                             grant(SEG_S, RENDER, start=T0 + 810, end=T0 + 19_000)],
                            start=T0 + 800, end=T0 + 20_000)
        with rec.transact(T0 + 800) as tx:
            releases.draft(tx, post)
            for code in (NORTH, SOUTH):
                card = review.summary(tx, post["release"], code)
                review.approve(tx, {"release": post["release"], "gateway": code,
                                    "approval_digest": card["approval_digest"],
                                    "reviewer": "交接后值班", "rationale": "基于核对后的实际代际发布"})
            plans = releases.schedule(tx, post["release"])["deliveries"]
        by_code = {p["gateway"]: p for p in plans}
        self.assertEqual((by_code[NORTH]["generation"], by_code[NORTH]["parent"]), (3, 2))
        self.assertEqual((by_code[SOUTH]["generation"], by_code[SOUTH]["parent"]), (3, 1))
        for code, src in ((NORTH, flow()), (SOUTH, flow(source="192.0.2.70"))):
            gen = by_code[code]["generation"]
            with rec.transact(T0 + 810, writable=False) as tx:
                msg = releases.packet(tx, code, gen, KEYS[code])
            self.assertEqual(self.apply(code, msg, 811)["result"], "applied")
            self.sample(code, [src], 812)
            packets = self.queued(code, 813)
            result = self.send(code, packets, 820, store=rec)
            self.confirm(code, result, 821)
            with rec.transact(T0 + 822, writable=False) as tx:
                chain = watch_chain(tx, code, gen)
                self.assertEqual(chain["delivery"]["state"], "applied")
                self.assertIsNotNone(chain["receipt"])

        # 12) 终态核对：三台均 same_generation / same_boundary。
        for i, code in enumerate(KEYS):
            ans = self.checkup_round(rec, code, 900 + i * 10, mode="delivery")
            self.assertEqual(ans["policy_status"], "same_generation", code)
            self.assertEqual(ans["stream_status"], "same_boundary", code)

        # 13) 旧库证据结清东校区待核对锚点；结清不合并旧谱系发布历史。
        with rec.transact(T0 + 950) as tx:
            clearance = recovery.clear_check(tx, gateway=EAST, evidence_db=revived_path,
                                             reviewer="证据核对员",
                                             rationale="在恢复上线的旧控制库中找到一致策略与复核")
            anchor = tx.one("SELECT status FROM recovery_anchor WHERE gateway=?", (EAST,))
        self.assertEqual(clearance["matched_release"], "east-field-release")
        self.assertEqual(anchor["status"], "cleared")
        with rec.transact(T0 + 951, writable=False) as tx:
            # 新库中只有交接收窄二代；存档无法核实的旧一代从未被重造为发布记录。
            self.assertEqual(tx.one("SELECT count(*) AS n FROM deployment WHERE gateway='east-edge'")["n"], 1)
            self.assertEqual(tx.one("SELECT generation FROM deployment WHERE gateway='east-edge'")["generation"], 2)


def watch_chain(tx, code, gen):
    from campusguard.control import watch
    return watch.chain(tx, code, gen)


if __name__ == "__main__":
    unittest.main()
