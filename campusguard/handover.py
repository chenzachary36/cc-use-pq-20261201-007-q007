from __future__ import annotations

import hmac

from . import codec as c, wire

# 原始控制谱系的代际为 1；一次控制权交接激活后，新控制谱系的围栏代际从 2 起。
ORIGINAL_EPOCH = 1
FIRST_TAKEOVER_EPOCH = 2

TAKEOVER_KIND = "takeover"
FENCE_KIND = "handover_fence"


def epoch_value(value):
    return c.integer(FIRST_TAKEOVER_EPOCH, c.MAX_INT)(value)


def fence_value(value):
    return c.object_of(value, {"epoch": epoch_value, "cert": c.hexdigest})


def takeover_payload(value: object) -> dict:
    result = c.object_of(value, {
        "kind": c.choice(TAKEOVER_KIND),
        "gateway": c.identifier,
        "epoch": epoch_value,
        "decision_id": c.identifier,
        "decision_digest": c.hexdigest,
        "archive_sha256": c.hexdigest,
        "issued_at": c.stamp,
        "reviewer": c.text(60),
    })
    return result


def build_certificate(*, gateway: str, epoch: int, decision_id: str, decision_digest: str,
                      archive_sha256: str, issued_at: int, reviewer: str, key: bytes) -> dict:
    payload = takeover_payload({
        "kind": TAKEOVER_KIND, "gateway": gateway, "epoch": epoch,
        "decision_id": decision_id, "decision_digest": decision_digest,
        "archive_sha256": archive_sha256, "issued_at": issued_at, "reviewer": reviewer,
    })
    return wire.send(payload, "controller", key)


def read_certificate(message: object, key: bytes) -> dict:
    payload = wire.receive(message, "controller", key)
    certificate = takeover_payload(payload)
    if c.canonical(certificate) != c.canonical(payload):
        raise c.Rejected("takeover_format", "交接证书正文须使用规范格式")
    return certificate


def fingerprint(envelope: dict) -> str:
    return c.digest(envelope)


def current_fence(tx, gateway: str) -> dict | None:
    """Return the manifest fence marker for a gateway under an active takeover."""
    row = tx.one("SELECT epoch,fingerprint FROM takeover WHERE gateway=?", (gateway,))
    if row is None:
        return None
    return {"epoch": row["epoch"], "cert": row["fingerprint"]}


def enforce_manifest_fence(tx, gateway: str, body: dict) -> None:
    row = tx.one("SELECT epoch,fingerprint FROM takeover WHERE gateway=?", (gateway,))
    if row is None:
        return
    fence = body.get("fence")
    valid = (
        isinstance(fence, dict)
        and type(fence.get("epoch")) is int
        and fence["epoch"] == row["epoch"]
        and isinstance(fence.get("cert"), str)
        and hmac.compare_digest(fence["cert"], row["fingerprint"])
    )
    if not valid:
        raise c.Rejected(
            "takeover_fence",
            "该网关已接受控制权交接围栏：策略必须携带本次交接的代际与证书凭证，"
            "旧控制谱系的发布不得对已接管设备生效",
        )
