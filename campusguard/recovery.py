"""控制权交接恢复：存档比对、现场核对、材料核验、边界接续与围栏接管。

本模块只使用项目既有的签名、收录与发布原语：
- 策略真实性以 HMAC 信封、策略摘要和存档/网关安装记录为准；
- 通讯记录只承认 receipt 表中由连续真实报文形成的收录；
- 缺失区间写成 recovery_gap/finding，绝不插入伪造 receipt 或人工序号签收；
- 接管后通过 handover 围栏保证旧控制谱系不能再为已接管设备形成有效发布历史。
"""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

from . import codec as c
from . import handover, wire
from .control import inventory, releases, review, snapshot
from .storage import Tx, VERSIONS, unpack


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _ro_connect(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    return db


def archive_summary(path: Path) -> dict:
    """核验较早存档并抽取每台网关的策略代际链与收录边界（只读）。"""
    path = Path(path)
    with closing(_ro_connect(path)) as db:
        inspected = snapshot.verify(db)
        gateways = []
        for row in db.execute("SELECT * FROM gateway ORDER BY code"):
            deploys = [dict(r) for r in db.execute(
                "SELECT gateway,generation,parent,release,state,digest,body,planned_at,"
                "applied_at,settled_at,receipt_sequence,review_id FROM deployment "
                "WHERE gateway=? ORDER BY generation", (row["code"],))]
            receipts = [dict(r) for r in db.execute(
                "SELECT sequence,kind,claimed_at,received_at,fingerprint FROM receipt "
                "WHERE gateway=? ORDER BY sequence", (row["code"],))]
            gateways.append({
                "code": row["code"], "site": row["site"], "label": row["label"],
                "active": bool(row["active"]), "active_plan": row["active_plan"],
                "stream_head": row["stream_head"], "last_observed": row["last_observed"],
                "reconcile": bool(row["reconcile"]),
                "deployments": [{k: d[k] for k in d if k != "body"} | {"body": unpack(d["body"])}
                                for d in deploys],
                "receipts": receipts,
            })
    return {
        "path": str(path.resolve()), "sha256": sha256_file(path),
        "inspect": inspected, "gateways": gateways,
    }


# ---------------------------------------------------------------------------
# 交接材料扫描
# ---------------------------------------------------------------------------

def _envelope_kind(envelope: dict) -> str | None:
    payload = envelope.get("payload")
    return payload.get("kind") if isinstance(payload, dict) else None


def _verify_envelope(envelope: dict, role: str, key: bytes):
    return wire.receive(envelope, role, key)


def _key_for(keys_dir: Path | None, code: str | None) -> bytes | None:
    if keys_dir is None or not code:
        return None
    path = Path(keys_dir) / (code + ".secret")
    if not path.is_file():
        return None
    return wire.read_key(path)


def _scan_envelope(path: Path, item: dict, keys_dir: Path | None) -> dict:
    envelope = item
    kind = _envelope_kind(envelope)
    payload = envelope["payload"]
    base = {"path": str(path.resolve()), "name": path.name, "sha256": sha256_file(path),
            "bytes": path.stat().st_size, "classification": "signed_envelope",
            "gateway": None, "signature_valid": False, "role": None, "kind": kind,
            "spans": [], "sequences": [], "error": None}
    try:
        if kind == "manifest":
            body = payload["manifest"]
            code = body["gateway"]
            base["gateway"] = code
            base["role"] = "controller"
            key = _key_for(keys_dir, code)
            if key is None:
                base["error"] = "缺少网关密钥，无法核验签名"
                return base
            _verify_envelope(envelope, "controller", key)
            if c.digest(body) != payload["digest"]:
                base["error"] = "策略正文与随附摘要不一致"
                return base
            base.update(classification="plan_manifest", signature_valid=True,
                        generation=body["generation"], digest=payload["digest"],
                        spans=[[body["generation"], body["generation"]]],
                        detail={"release": body["release"], "parent": body["parent"],
                                "from": body["from"], "until": body["until"]})
        elif kind == "upload_confirmation":
            code = payload["gateway"]
            base["gateway"] = code
            base["role"] = "controller"
            key = _key_for(keys_dir, code)
            if key is None:
                base["error"] = "缺少网关密钥，无法核验签名"
                return base
            _verify_envelope(envelope, "controller", key)
            seqs = [r["sequence"] for r in payload["receipts"]]
            base.update(classification="confirmation", signature_valid=True, sequences=seqs,
                        spans=_spans(seqs), detail={"receipts": payload["receipts"]})
        elif kind == "checkup_request":
            code = payload["gateway"]
            base["gateway"] = code
            base["role"] = "controller"
            key = _key_for(keys_dir, code)
            if key is None:
                base["error"] = "缺少网关密钥，无法核验签名"
                return base
            _verify_envelope(envelope, "controller", key)
            base.update(classification="checkup_request", signature_valid=True,
                        detail={"nonce": payload["nonce"], "until": payload["until"],
                                "mode": payload["mode"]})
        elif kind == "checkup_response":
            code = payload["gateway"]
            base["gateway"] = code
            base["role"] = "gateway"
            key = _key_for(keys_dir, code)
            if key is None:
                base["error"] = "缺少网关密钥，无法核验签名"
                return base
            _verify_envelope(envelope, "gateway", key)
            base.update(classification="checkup_response", signature_valid=True,
                        generation=payload["generation"], digest=payload["digest"],
                        sequences=[payload["stream_head"]],
                        detail={"nonce": payload["nonce"], "checked_at": payload["checked_at"],
                                "stream_head": payload["stream_head"],
                                "acknowledged": payload["acknowledged"], "hold": payload["hold"]})
        elif kind == "takeover":
            code = payload["gateway"]
            base["gateway"] = code
            base["role"] = "controller"
            key = _key_for(keys_dir, code)
            if key is None:
                base["error"] = "缺少网关密钥，无法核验签名"
                return base
            handover.read_certificate(envelope, key)
            base.update(classification="takeover_certificate", signature_valid=True,
                        generation=payload["epoch"], digest=handover.fingerprint(envelope),
                        detail={"epoch": payload["epoch"], "decision_id": payload["decision_id"]})
        else:
            base["classification"] = "unknown_envelope"
            base["error"] = f"未知信封类型 {kind}"
    except c.Rejected as error:
        base["signature_valid"] = False
        base["error"] = f"{error.code}: {error}"
    except (KeyError, TypeError, ValueError) as error:
        base["error"] = f"材料结构无效: {error}"
    return base


def _spans(numbers: list[int]) -> list[list[int]]:
    if not numbers:
        return []
    ordered = sorted(numbers)
    spans = []
    start = prev = ordered[0]
    for value in ordered[1:]:
        if value == prev + 1:
            prev = value
            continue
        spans.append([start, prev])
        start = prev = value
    spans.append([start, prev])
    return spans


def _scan_batch(path: Path, item: dict, keys_dir: Path | None) -> dict:
    code = item.get("gateway") if isinstance(item.get("gateway"), str) else None
    packets = item.get("packets")
    base = {"path": str(path.resolve()), "name": path.name, "sha256": sha256_file(path),
            "bytes": path.stat().st_size, "classification": "gateway_batch",
            "gateway": code, "signature_valid": False, "role": "gateway", "kind": "upload_batch",
            "spans": [], "sequences": [], "kinds": [], "packets": [], "error": None}
    if not isinstance(packets, list) or not packets:
        base["classification"] = "unrecognized_json"
        base["error"] = "转包缺少 packets 列表"
        return base
    key = _key_for(keys_dir, code)
    if key is None:
        base["error"] = "缺少网关密钥，无法核验报文签名"
        return base
    sequences, kinds, all_valid = [], [], True
    for envelope in packets:
        try:
            payload = wire.receive(envelope, "gateway", key)
            event = None
            from .gateway import messages as gw_messages
            event = gw_messages.parse(payload)
            sequences.append(event["sequence"])
            kinds.append(event["kind"])
            base["packets"].append({"sequence": event["sequence"], "kind": event["kind"],
                                    "generation": event.get("generation"), "valid": True})
        except c.Rejected as error:
            all_valid = False
            base["packets"].append({"valid": False, "error": f"{error.code}: {error}"})
        except (KeyError, TypeError, ValueError) as error:
            all_valid = False
            base["packets"].append({"valid": False, "error": f"材料结构无效: {error}"})
    base["signature_valid"] = all_valid
    base["sequences"] = sequences
    base["kinds"] = kinds
    base["spans"] = _spans(sequences)
    if not all_valid:
        base["error"] = "转包中存在签名或内容无效的报文（整包不得作为真实签收）"
    return base


def _read_json(path: Path):
    with Path(path).open("rb") as source:
        return c.parse(source.read(c.MAX_JSON + 1))


def scan_directory(material_dir: Path, keys_dir: Path | None = None) -> dict:
    material_dir = Path(material_dir)
    if not material_dir.is_dir():
        raise c.missing("交接材料目录")
    materials = []
    for path in sorted(p for p in material_dir.rglob("*") if p.is_file()):
        if path.suffix != ".json":
            continue
        try:
            raw = _read_json(path)
        except c.Rejected as error:
            materials.append({"path": str(path.resolve()), "name": path.name,
                              "sha256": sha256_file(path), "classification": "invalid_json",
                              "signature_valid": False, "error": f"{error.code}: {error}",
                              "spans": [], "sequences": []})
            continue
        if type(raw) is not dict:
            materials.append({"path": str(path.resolve()), "name": path.name,
                              "sha256": sha256_file(path), "classification": "unrecognized_json",
                              "signature_valid": False, "error": "顶层不是 JSON 对象",
                              "spans": [], "sequences": []})
            continue
        if raw.get("campusguard") == "installed-state":
            materials.append({
                "path": str(path.resolve()), "name": path.name, "sha256": sha256_file(path),
                "classification": "installed_state", "gateway": raw.get("gateway"),
                "signature_valid": True, "role": "gateway_export", "kind": "installed-state",
                "generation": raw.get("generation"), "digest": raw.get("installed_digest"),
                "spans": [[raw["stream_head"], raw["stream_head"]]] if raw.get("stream_head") else [],
                "sequences": [raw["stream_head"]] if raw.get("stream_head") else [],
                "detail": {"acknowledged": raw.get("acknowledged"), "hold": raw.get("hold")},
                "error": None,
            })
            continue
        if raw.get("kind") == "control_handover_decision":
            materials.append({"path": str(path.resolve()), "name": path.name,
                              "sha256": sha256_file(path), "classification": "decision_record",
                              "gateway": None, "signature_valid": True, "error": None,
                              "spans": [], "sequences": []})
            continue
        if raw.get("kind") == "recovery_scan":
            materials.append({"path": str(path.resolve()), "name": path.name,
                              "sha256": sha256_file(path), "classification": "scan_record",
                              "gateway": None, "signature_valid": True, "error": None,
                              "spans": [], "sequences": []})
            continue
        if isinstance(raw.get("packets"), list):
            materials.append(_scan_batch(path, raw, keys_dir))
            continue
        if isinstance(raw, list):
            # control upload 形式的裸信封列表
            batch = {"gateway": raw[0]["payload"].get("gateway") if raw and isinstance(raw[0], dict) else None,
                     "packets": raw}
            materials.append(_scan_batch(path, batch, keys_dir))
            continue
        if set(raw) >= {"format", "payload", "tag"} and isinstance(raw.get("payload"), dict):
            materials.append(_scan_envelope(path, raw, keys_dir))
            continue
        materials.append({"path": str(path.resolve()), "name": path.name,
                          "sha256": sha256_file(path), "classification": "unrecognized_json",
                          "gateway": raw.get("gateway") if isinstance(raw.get("gateway"), str) else None,
                          "signature_valid": False, "error": "无法识别的交接 JSON",
                          "spans": [], "sequences": []})
    return {"kind": "recovery_scan", "scanned_at": None, "material_dir": str(material_dir.resolve()),
            "materials": materials}


# ---------------------------------------------------------------------------
# 决定
# ---------------------------------------------------------------------------

def _receipt_sequences(tx: Tx, code: str) -> list[int]:
    return [r["sequence"] for r in tx.rows(
        "SELECT sequence FROM receipt WHERE gateway=? ORDER BY sequence", (code,))]


def _parent_chain(arch_gw: dict, dep: dict) -> list[dict]:
    by_gen = {d["generation"]: d for d in arch_gw["deployments"]}
    chain = []
    current = dep
    seen = set()
    while current is not None:
        gen = current["generation"]
        if gen in seen:
            break
        seen.add(gen)
        chain.append({"generation": gen, "parent": current["parent"], "release": current["release"],
                      "digest": current["digest"], "archive_state": current["state"]})
        if current["parent"] == 0:
            break
        current = by_gen.get(current["parent"])
        if current is None:
            chain.append({"generation": None, "parent": None, "release": None, "digest": None,
                          "archive_state": "missing_parent:" + str(dep["parent"])})
            break
    chain.reverse()
    return chain


def _latest_checkup(tx: Tx, code: str):
    return tx.one(
        "SELECT * FROM checkup WHERE gateway=? AND replied_at IS NOT NULL "
        "ORDER BY rowid DESC LIMIT 1", (code,))


def decide(tx: Tx, *, archive_path: Path, scan: dict | None, output_path: Path,
           operator: str, evidence_dir: Path | None = None) -> dict:
    arch = archive_summary(Path(archive_path))
    scan = scan or {"materials": []}
    materials = scan.get("materials", [])
    by_gateway: dict[str, list[dict]] = {}
    for item in materials:
        if item.get("gateway"):
            by_gateway.setdefault(item["gateway"], []).append(item)

    if evidence_dir is not None:
        evidence_dir = Path(evidence_dir)
        evidence_dir.mkdir(parents=True, exist_ok=True)

    verdicts: dict[str, dict] = {}
    gaps: list[dict] = []
    for arch_gw in arch["gateways"]:
        code = arch_gw["code"]
        gw = inventory.gateway_record(tx, code)
        checkup_row = _latest_checkup(tx, code)
        if checkup_row is None:
            raise c.Rejected("checkup_required",
                              f"网关 {code} 尚无已验证的新发现场核对，请先完成 checkup 请求-答复-核验")
        field = unpack(checkup_row["assessment"])
        field_gen = field["reported_generation"]
        field_digest = field.get("reported_digest")
        arch_dep = next((d for d in arch_gw["deployments"] if d["generation"] == field_gen), None)
        gw_materials = by_gateway.get(code, [])
        plan_match = next((m for m in gw_materials
                           if m.get("classification") == "plan_manifest" and m.get("signature_valid")
                           and m.get("generation") == field_gen and m.get("digest") == field_digest), None)
        installed = next((m for m in gw_materials if m.get("classification") == "installed_state"), None)
        installed_consistent = bool(installed and installed.get("digest") == field_digest
                                    and installed.get("generation") == field_gen)

        if field_gen == 0:
            policy_status = "no_policy"
            basis = "gateway_reports_generation_zero"
            chain = []
            unverifiable = False
        elif arch_dep is not None and arch_dep["digest"] == field_digest:
            chain = _parent_chain(arch_gw, arch_dep)
            working_dep = releases.deployment(tx, code, field_gen)
            ack_real = bool(working_dep and working_dep["state"] == "applied"
                             and working_dep["receipt_sequence"] is not None)
            if arch_dep["state"] == "applied":
                policy_status = "recovered_archive_applied"
                basis = "存档已记录该代际应用且摘要一致"
            else:
                policy_status = "recovered_archive_pending_accepted"
                basis = ("存档持有该策略完整正文、父代际与复核链；现场签名核对证明网关已运行该代际"
                         + ("；真实签收报文已合法补交" if ack_real else "；真实签收仍需补交或已随区间缺失"))
            unverifiable = False
        elif plan_match is not None:
            chain = [{"generation": field_gen, "parent": plan_match["detail"].get("parent"),
                      "release": plan_match["detail"].get("release"), "digest": field_digest,
                      "archive_state": "absent_in_archive_but_signed_plan"}]
            policy_status = "recovered_from_signed_handover_plan"
            basis = "交接目录中的控制器签名策略与现场代际摘要一致"
            unverifiable = False
        else:
            chain = []
            policy_status = "unverifiable_policy"
            basis = "现场运行代际在存档策略账本和可信签名材料中均无匹配；仅能由核对证明与网关导出件佐证"
            unverifiable = True

        receipts = _receipt_sequences(tx, code)
        receipt_set = set(receipts)
        real_head = gw["stream_head"]
        archive_head = arch_gw["stream_head"]
        field_head = field["gateway_head"]
        field_ack = field["gateway_confirmed"]
        upper = max(field_head, real_head)
        missing = []
        span_start = None
        for seq in range(1, upper + 1):
            if seq in receipt_set:
                if span_start is not None:
                    missing.append([span_start, seq - 1])
                    span_start = None
            elif span_start is None:
                span_start = seq
        if span_start is not None:
            missing.append([span_start, upper])

        surviving_seqs = set()
        for item in gw_materials:
            if item.get("signature_valid") and item.get("classification") in ("gateway_batch",):
                surviving_seqs.update(item.get("sequences", []))

        interval_records = []
        for lo, hi in missing:
            if unverifiable:
                reason = "unverified_lineage"
                finding_code = "unverified_policy_config"
                attestation = f"checkup:{checkup_row['challenge']}"
                detail = {
                    "gateway": code, "first": lo, "last": hi,
                    "field_generation": field_gen, "field_digest": field_digest,
                    "checkup_nonce": checkup_row["challenge"],
                    "note": "该区间属于存档无法核实的策略谱系；报文可能仍以转包材料存留，须待核对结清",
                }
            elif field_ack >= hi:
                reason = "confirmed_lost"
                finding_code = "evidence_interval_missing"
                attestation = f"checkup:{checkup_row['challenge']}"
                detail = {
                    "gateway": code, "first": lo, "last": hi,
                    "field_head": field_head, "field_acknowledged": field_ack,
                    "checkup_nonce": checkup_row["challenge"],
                    "note": "网关承认该序号区间已收到控制端收录证明并清理本地报文；控制端存档与补交材料均无法找回，"
                            "不得计为无异常，须按缺失证据区间处置并补采后续报文",
                }
            elif all(s in surviving_seqs for s in range(lo, hi + 1)):
                reason = "material_pending"
                finding_code = "evidence_interval_missing"
                attestation = "handover_material"
                detail = {"gateway": code, "first": lo, "last": hi,
                          "note": "真实报文仍在可信交接转包中，应经正常收录通道连续补交"}
            else:
                reason = "boundary_skip"
                finding_code = "evidence_interval_missing"
                attestation = f"checkup:{checkup_row['challenge']}"
                detail = {"gateway": code, "first": lo, "last": hi,
                          "note": "收录边界存在无法解释的跳号，按缺失区间登记"}
            finding_id = tx.run(
                "INSERT INTO finding(gateway,sequence,epoch,observed,segment,endpoint,code,detail) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (code, hi, field_gen or None, field["checked_at"], None, None,
                 finding_code, c.dump(detail)),
            ).lastrowid
            gap_id = tx.run(
                "INSERT INTO recovery_gap(decision_id,gateway,first_sequence,last_sequence,reason,"
                "attestation,detail,finding_id,state,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                ("PENDING", code, lo, hi, reason, attestation, c.dump(detail), finding_id,
                 "open", tx.now),
            ).lastrowid
            interval_records.append({"id": gap_id, "finding_id": finding_id, "first": lo, "last": hi,
                                     "reason": reason, "attestation": attestation})
            gaps.append({"gateway": code, **interval_records[-1]})

        continued_head = max(real_head, field_ack)
        boundary = {
            "archive_head": archive_head, "real_head": real_head,
            "receipt_sequences": receipts, "receipt_spans": _spans(receipts),
            "field_head": field_head, "field_acknowledged": field_ack,
            "continued_head": continued_head,
            "missing_intervals": interval_records,
            "confirmation_redelivery": field_ack < real_head,
        }

        material_links = []
        for item in gw_materials:
            disposition = _material_disposition(item, interval_records, receipts, unverifiable)
            destination = item["path"]
            if evidence_dir is not None and item.get("classification") not in ("decision_record", "scan_record"):
                target = Path(evidence_dir) / item["name"]
                if not target.exists():
                    shutil.copy2(item["path"], target)
                destination = str(target.resolve())
            material_links.append({
                "source": item["path"], "destination": destination, "name": item["name"],
                "sha256": item["sha256"], "classification": item["classification"],
                "signature_valid": item.get("signature_valid", False),
                "spans": item.get("spans", []), "disposition": disposition,
                "error": item.get("error"),
            })

        if unverifiable:
            tx.run("UPDATE gateway SET reconcile=1 WHERE code=?", (code,))
            tx.run(
                "INSERT INTO recovery_anchor(gateway,decision_id,field_generation,field_digest,"
                "source_checkup,evidence_path,status,created_at) VALUES (?,?,?,?,?,?,?,?) "
                "ON CONFLICT(gateway) DO UPDATE SET decision_id=excluded.decision_id,"
                "field_generation=excluded.field_generation,field_digest=excluded.field_digest,"
                "source_checkup=excluded.source_checkup,evidence_path=excluded.evidence_path,"
                "status='unverified',cleared_at=NULL,clearance=NULL",
                (code, "PENDING", field_gen, field_digest or "", checkup_row["challenge"],
                 installed["path"] if installed else (plan_match["path"] if plan_match else None),
                 "unverified", tx.now),
            )

        verdict = {
            "site": arch_gw["site"], "label": arch_gw["label"],
            "archive_state": {"active_generation": arch_gw["active_plan"] or 0,
                              "stream_head": archive_head,
                              "pending_deployments": [
                                  {"generation": d["generation"], "parent": d["parent"], "release": d["release"],
                                   "digest": d["digest"], "state": d["state"]}
                                  for d in arch_gw["deployments"] if d["state"] == "pending"],
                              "deployments": [
                                  {"generation": d["generation"], "parent": d["parent"], "release": d["release"],
                                   "digest": d["digest"], "state": d["state"]}
                                  for d in arch_gw["deployments"]]},
            "field_checkup": {k: field.get(k) for k in (
                "checked_at", "policy_status", "stream_status", "expected_generation",
                "reported_generation", "reported_digest", "controller_head", "gateway_head",
                "gateway_confirmed", "gateway_hold", "replayed")},
            "policy_verdict": policy_status, "policy_basis": basis,
            "parent_chain": chain,
            "installed_evidence_consistent": installed_consistent,
            "collection": boundary,
            "materials": material_links,
            "next_acceptance": "blocked" if unverifiable else "eligible",
            "checkup_challenge": checkup_row["challenge"],
        }
        verdicts[code] = verdict

    decision_id = "handover-" + str(tx.now) + "-" + c.digest(
        arch["sha256"] + "".join(sorted(verdicts)))[:12]
    doc = {
        "kind": "control_handover_decision",
        "schema": 1,
        "decision_id": decision_id,
        "created_at": tx.now,
        "operator": c.text(60)(operator),
        "archive": {"path": arch["path"], "sha256": arch["sha256"], "inspect": arch["inspect"]},
        "scan": {"material_dir": scan.get("material_dir"), "materials": len(materials),
                 "trusted": sum(1 for m in materials if m.get("signature_valid"))},
        "takeover_epoch": handover.FIRST_TAKEOVER_EPOCH,
        "evidence_dir": str(Path(evidence_dir).resolve()) if evidence_dir is not None else None,
        "gateways": verdicts,
        "unrecoverable_periods": gaps,
        "materials": [m for code in sorted(verdicts) for m in verdicts[code]["materials"]],
        "fence": {"status": "proposed", "epoch": handover.FIRST_TAKEOVER_EPOCH, "certificates": {}},
        "next_acceptance": {code: v["next_acceptance"] for code, v in verdicts.items()},
    }
    doc["decision_digest"] = c.digest({k: v for k, v in doc.items() if k != "decision_digest"})
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(c.dump(doc) + "\n", encoding="utf-8")

    tx.run("INSERT INTO recovery_decision(decision_id,created_at,operator,archive_path,archive_sha256,"
           "archive_summary,status,epoch,document) VALUES (?,?,?,?,?,?, 'proposed',NULL,?) "
           "ON CONFLICT(decision_id) DO UPDATE SET document=excluded.document",
           (decision_id, tx.now, doc["operator"], arch["path"], arch["sha256"],
            c.dump({"gateways": {k: {"policy": v["policy_verdict"],
                                     "next_acceptance": v["next_acceptance"]}
                                 for k, v in verdicts.items()}}), c.dump(doc)))
    tx.run("UPDATE recovery_gap SET decision_id=? WHERE decision_id='PENDING'", (decision_id,))
    tx.run("UPDATE recovery_anchor SET decision_id=? WHERE decision_id='PENDING'", (decision_id,))
    from .control import ledger
    ledger.write(tx, "recovery_decision_proposed", decision_id,
                 {"decision_id": decision_id, "gateways": list(verdicts),
                  "gaps": len(gaps), "blocked": [k for k, v in verdicts.items()
                                                 if v["next_acceptance"] == "blocked"]})
    return {"decision": str(output_path.resolve()), "decision_id": decision_id,
            "decision_digest": doc["decision_digest"],
            "gateways": {code: {"policy": v["policy_verdict"],
                                "collection_gaps": len(v["collection"]["missing_intervals"]),
                                "next_acceptance": v["next_acceptance"]}
                         for code, v in verdicts.items()},
            "unrecoverable_periods": gaps}


def _material_disposition(item: dict, intervals: list[dict], receipts: list[int], unverifiable: bool) -> str:
    cls = item.get("classification")
    if cls == "plan_manifest":
        return "策略签名原件：与存档/核对代际互证，作为发布链证据留存"
    if cls == "confirmation":
        return "收录凭证：可用于网关侧幂等同步，不改变控制端收录边界"
    if cls == "checkup_response":
        return "新发现场状态证明：交接判定的字段状态依据"
    if cls == "checkup_request":
        return "状态核对请求原件"
    if cls == "installed_state":
        return "网关安装策略导出件：待核对站的可用证据"
    if cls == "gateway_batch":
        seqs = set(item.get("sequences", []))
        if not item.get("signature_valid"):
            return "签名无效：隔离保存，不得作为真实报文补交"
        if seqs and seqs <= set(receipts):
            return "真实报文已通过正常收录通道合法补交，获得相同收录凭证"
        if unverifiable:
            return "真实报文存留但策略谱系无法核实：原样保全于证据目录，待核对结清后处置"
        return "真实报文转包：应经 take-reports/control upload 连续补交"
    if cls in ("decision_record", "scan_record"):
        return "恢复流程记录"
    if not item.get("signature_valid"):
        return "未通过签名核验：不得作为签收或策略依据"
    return "已核验材料，归档备查"


# ---------------------------------------------------------------------------
# 激活接管与围栏
# ---------------------------------------------------------------------------

def _load_decision(path: Path) -> dict:
    doc = _read_json(Path(path))
    if doc.get("kind") != "control_handover_decision":
        raise c.bad("不是控制权交接决定文档")
    expected = c.digest({k: v for k, v in doc.items() if k != "decision_digest"})
    if not hmac_compare(expected, doc.get("decision_digest")):
        raise c.Rejected("decision_tampered", "交接决定摘要不一致，拒绝激活")
    return doc


def hmac_compare(left: str, right: object) -> bool:
    import hmac
    return isinstance(right, str) and hmac.compare_digest(left, right)


def activate(tx: Tx, *, decision_path: Path, output_path: Path, cert_dir: Path,
             keys_dir: Path, reviewer: str, rationale: str) -> dict:
    doc = _load_decision(Path(decision_path))
    decision_id = doc["decision_id"]
    row = tx.one("SELECT * FROM recovery_decision WHERE decision_id=?", (decision_id,))
    if row is None:
        raise c.missing("交接决定登记")
    existing = tx.rows("SELECT gateway,epoch,fingerprint FROM takeover ORDER BY gateway")
    if existing:
        return {"replayed": True, "decision_id": decision_id,
                "epoch": existing[0]["epoch"],
                "certificates": {r["gateway"]: {"fingerprint": r["fingerprint"]} for r in existing}}
    epoch = handover.FIRST_TAKEOVER_EPOCH
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(parents=True, exist_ok=True)
    certificates = {}
    from . import exchange
    for code, verdict in doc["gateways"].items():
        key = wire.read_key(Path(keys_dir) / (code + ".secret"))
        envelope = handover.build_certificate(
            gateway=code, epoch=epoch, decision_id=decision_id,
            decision_digest=doc["decision_digest"], archive_sha256=doc["archive"]["sha256"],
            issued_at=tx.now, reviewer=reviewer, key=key)
        name = f"takeover.{code}.json"
        saved = exchange.atomic_put(cert_dir, name, envelope)
        fp = handover.fingerprint(envelope)
        tx.run("INSERT INTO takeover(gateway,epoch,certificate,fingerprint,decision_id,"
               "decision_digest,issued_at,activated_at) VALUES (?,?,?,?,?,?,?,?)",
               (code, epoch, c.dump(envelope), fp, decision_id, doc["decision_digest"],
                tx.now, tx.now))
        certificates[code] = {"path": saved["path"], "fingerprint": fp}
        boundary = verdict["collection"]
        spans_json = c.dump(boundary["missing_intervals"])
        tx.run(
            "INSERT INTO recovery_boundary(gateway,decision_id,archive_head,real_head,field_head,"
            "field_acknowledged,continued_head,missing_spans,recorded_at) VALUES (?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(gateway) DO UPDATE SET decision_id=excluded.decision_id,"
            "continued_head=excluded.continued_head,missing_spans=excluded.missing_spans,recorded_at=excluded.recorded_at",
            (code, decision_id, boundary["archive_head"], boundary["real_head"],
             boundary["field_head"], boundary["field_acknowledged"], boundary["continued_head"],
             spans_json, tx.now))
        tx.run("UPDATE gateway SET stream_head=? WHERE code=?", (boundary["continued_head"], code))
        from .control import ledger
        ledger.write(tx, "recovery_takeover_activated", code,
                     {"epoch": epoch, "continued_head": boundary["continued_head"],
                      "missing": len(boundary["missing_intervals"])})
    doc["fence"] = {"status": "activated", "epoch": epoch, "certificates": certificates}
    doc["activation"] = {"activated_at": tx.now, "epoch": epoch,
                          "reviewer": c.text(60)(reviewer), "rationale": c.text(180)(rationale)}
    doc["decision_digest"] = c.digest({k: v for k, v in doc.items() if k != "decision_digest"})
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(c.dump(doc) + "\n", encoding="utf-8")
    tx.run("UPDATE recovery_decision SET status='activated',epoch=?,document=? WHERE decision_id=?",
           (epoch, c.dump(doc), decision_id))
    return {"replayed": False, "decision_id": decision_id, "epoch": epoch,
            "cert_dir": str(cert_dir.resolve()), "certificates": certificates,
            "output": str(output_path.resolve())}


# ---------------------------------------------------------------------------
# 待核对站的安全收窄发布（锚定现场实际代际，不走虚构的控制端历史）
# ---------------------------------------------------------------------------

def narrow(tx: Tx, *, raw: object, decision_path: Path, reviewer: str, rationale: str) -> dict:
    doc = _load_decision(Path(decision_path))
    if doc.get("fence", {}).get("status") != "activated":
        raise c.Rejected("decision_not_activated", "请先激活交接决定并交付围栏证书")
    from . import policy
    item = policy.training_request(raw)
    if len(item["targets"]) != 1:
        raise c.bad("安全收窄发布只能针对一个待核对网关")
    code = item["targets"][0]
    if code not in doc["gateways"]:
        raise c.Rejected("outside_decision", "网关不在交接决定范围")
    anchor = tx.one("SELECT * FROM recovery_anchor WHERE gateway=?", (code,))
    if anchor is None:
        raise c.Rejected("no_anchor", "该网关没有存档无法核实的策略锚点，应走正常发布流程")
    if anchor["status"] == "cleared":
        raise c.Rejected("anchor_cleared", "待核对锚点已结清，请使用正常发布流程")
    frozen = releases.draft(tx, raw)
    name = frozen["release"]
    release_row = releases.release_record(tx, name)
    spec = unpack(release_row["spec"])
    bundle = spec["gateways"][code]
    generation = anchor["field_generation"] + 1
    if releases.deployment(tx, code, generation) is not None:
        raise c.Rejected("generation_conflict", "锚点后继代际已存在发布记录")
    review_id = tx.one("SELECT coalesce(max(id),0)+1 AS n FROM review WHERE release=? AND gateway=?",
                       (name, code))["n"]
    baseline = anchor["field_generation"]
    proof = review.data_digest(release_row, spec, code, baseline)
    tx.run("INSERT INTO review(release,gateway,id,baseline,plan_digest,reviewer,rationale,approved_at,revoked_at) "
           "VALUES (?,?,?,?,?,?,?,?,NULL)",
           (name, code, review_id, baseline, proof, c.text(60)(reviewer),
            c.text(180)(rationale), tx.now))
    manifest = policy.manifest({
        "gateway": code, "release": name, "generation": generation,
        "parent": anchor["field_generation"], "created_at": tx.now,
        "from": spec["from"], "until": spec["until"], **bundle,
        "fence": handover.current_fence(tx, code),
    })
    digest = c.digest(manifest)
    tx.run("INSERT INTO deployment(gateway,generation,parent,release,planned_at,body,digest,review_id,state) "
           "VALUES (?,?,?,?,?,?,?,?, 'pending')",
           (code, generation, anchor["field_generation"], name, tx.now, c.dump(manifest), digest, review_id))
    tx.run("UPDATE recovery_anchor SET status='narrowed' WHERE gateway=?", (code,))
    from .control import ledger
    ledger.write(tx, "recovery_narrow_scheduled", code,
                 {"release": name, "generation": generation, "parent": anchor["field_generation"],
                  "anchor_generation": anchor["field_generation"], "digest": digest})
    return releases.plan_view(releases.deployment(tx, code, generation))


# ---------------------------------------------------------------------------
# 谱系核对与待核对结清
# ---------------------------------------------------------------------------

def lineage(tx: Tx, *, decision_path: Path | None = None) -> dict:
    takeover_rows = tx.rows("SELECT gateway,epoch,fingerprint,decision_id FROM takeover ORDER BY gateway")
    decisions = tx.rows("SELECT decision_id,status,epoch,created_at FROM recovery_decision ORDER BY rowid")
    deployments = tx.rows(
        "SELECT gateway,generation,parent,release,state,digest FROM deployment "
        "ORDER BY gateway,generation")
    heads = tx.rows("SELECT code,active_plan,stream_head,reconcile FROM gateway ORDER BY code")
    report = {
        "takeover": [dict(r) for r in takeover_rows],
        "decisions": [dict(r) for r in decisions],
        "gateways": [dict(r) for r in heads],
        "deployments": [dict(r) for r in deployments],
        "classification": "no_takeover_record",
    }
    if decision_path is not None:
        doc = _load_decision(Path(decision_path))
        wanted = {code: cert["fingerprint"] for code, cert in doc.get("fence", {}).get("certificates", {}).items()}
        actual = {r["gateway"]: r["fingerprint"] for r in takeover_rows}
        if wanted and all(actual.get(code) == fp for code, fp in wanted.items()):
            report["classification"] = "successor_control_lineage"
            report["decision_id"] = doc["decision_id"]
        elif takeover_rows:
            report["classification"] = "divergent_fence"
            report["matched"] = {code: actual.get(code) == fp for code, fp in wanted.items()}
        else:
            report["classification"] = "pre_takeover_lineage"
            report["decision_id"] = doc["decision_id"]
    return report


def clear_check(tx: Tx, *, gateway: str, evidence_db: Path, reviewer: str, rationale: str) -> dict:
    anchor = tx.one("SELECT * FROM recovery_anchor WHERE gateway=?", (gateway,))
    if anchor is None:
        raise c.missing("待核对锚点")
    evidence_db = Path(evidence_db)
    if not evidence_db.is_file():
        raise c.missing("旧控制端证据库")
    with closing(_ro_connect(evidence_db)) as source:
        version = source.execute("PRAGMA user_version").fetchone()[0]
        if version != VERSIONS["control"]:
            raise c.Rejected("wrong_database", "证据库不是受支持的控制端数据库")
        match = source.execute(
            "SELECT * FROM deployment WHERE gateway=? AND generation=? AND digest=?",
            (gateway, anchor["field_generation"], anchor["field_digest"])).fetchone()
        if match is None:
            raise c.Rejected("evidence_not_found",
                             "旧控制端库中找不到与现场代际/摘要一致的策略，不能结清待核对")
        release_row = source.execute("SELECT code,recorded_at,digest,note FROM release WHERE code=?",
                                      (match["release"],)).fetchone()
        review_row = source.execute(
            "SELECT reviewer,rationale,approved_at,revoked_at FROM review WHERE release=? AND gateway=? AND id=?",
            (match["release"], gateway, match["review_id"])).fetchone()
    clearance = {
        "gateway": gateway, "cleared_at": tx.now,
        "anchor_generation": anchor["field_generation"], "anchor_digest": anchor["field_digest"],
        "evidence_db": str(evidence_db.resolve()), "evidence_sha256": sha256_file(evidence_db),
        "matched_release": match["release"], "matched_parent": match["parent"],
        "matched_state_in_old_lineage": match["state"],
        "release": dict(release_row) if release_row else None,
        "old_review": dict(review_row) if review_row else None,
        "reviewer": c.text(60)(reviewer), "rationale": c.text(180)(rationale),
        "meaning": "现场未核实策略已在恢复上线的旧控制谱系库中找到完整发布与复核证据；"
                   "该旧谱系的写入权仍由交接围栏排除，此处仅作证据结清",
    }
    tx.run("UPDATE recovery_anchor SET status='cleared',cleared_at=?,clearance=? WHERE gateway=?",
           (tx.now, c.dump(clearance), gateway))
    tx.run("UPDATE gateway SET reconcile=0 WHERE code=?", (gateway,))
    from .control import ledger
    ledger.write(tx, "recovery_check_cleared", gateway,
                 {"release": match["release"], "generation": match["generation"], "reviewer": reviewer})
    return clearance
