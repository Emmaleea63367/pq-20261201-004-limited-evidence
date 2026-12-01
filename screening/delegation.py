"""向节目组之外的安全复核人委托限定范围的判断，并留存其意见。"""

import json
import re
import secrets

from . import catalog, detect, package, policy, release
from .input import (
    choose,
    digest,
    encode,
    fields,
    hash_record,
    identifier,
    integer,
    need,
    sequence,
    text,
)


MAX_DELEGATION = 30 * 86400
CONFIRMS = "confirms"
DISPUTES = "disputes"
NOT_COVERED = "本委托仅覆盖所列构建、启用能力和已指明路径；节目其他组件、未公开素材、其他渠道及未授权节目不在复核范围。"
STATEMENT = "本证据只说明委托范围内该构建为何命中公告，不表示同包其他部分已获准复核。"
TOKEN_SHAPE = re.compile(r"[0-9a-f]{32}")


def _token(value, field="证据标识"):
    need(isinstance(value, str) and TOKEN_SHAPE.fullmatch(value), "format", f"{field}应为不透明证据标识")
    return value


def _new_token():
    return secrets.token_hex(16)


def _owner(desk, scan):
    record, _ = package.load(desk, scan["package"], scan["package_revision"])
    return desk.find("SELECT * FROM members WHERE id=?", (record["owner"],), "素材维护人")


def _scope(desk, scan, finding):
    _, bundle = package.load(desk, scan["package"], scan["package_revision"])
    component = bundle["components"][finding["subject"]]
    evidence = finding["evidence"]
    notice = desk.find(
        "SELECT body FROM advisories WHERE id=? AND revision=?",
        (evidence["advisory"], evidence["notice_revision"]),
        "公告版次",
    )
    return {
        "component": component,
        "trail": list(evidence["trail"]),
        "notice": json.loads(notice["body"]),
    }


def _document(*, id_value, reviewer, issued_at, expires, reference, scan, scope):
    component = scope["component"]
    notice = scope["notice"]
    trail = scope["trail"]
    tokens = [_new_token() for _ in trail]
    path = list(tokens)

    return {
        "version": 1,
        "delegation": id_value,
        "reviewer": reviewer,
        "issued_at": issued_at,
        "expires": expires,
        "reference": reference,
        "conditions": {
            "checked_at": scan["checked_at"],
            "policy_revision": scan["policy_revision"],
            "catalogue_sequence": scan["catalog_sequence"],
        },
        "advisory": {
            "id": notice["id"],
            "revision": notice["revision"],
            "product": notice["product"],
            "family": notice["family"],
            "severity": notice["severity"],
            "status": notice["status"],
            "title": notice["title"],
            "ranges": notice["ranges"],
            "roles": notice["roles"],
            "features": notice["features"],
            "backports": notice["backports"],
        },
        "component": {
            "token": tokens[-1],
            "product": component["product"],
            "version": component["version"],
            "build": component["build"],
            "role": component["role"],
            "features": component["features"],
        },
        "path": path,
        "commitments": {
            "scan": _new_token(),
            "package": _new_token(),
            "policy": _new_token(),
            "catalogue": _new_token(),
            "finding": _new_token(),
            "authorization": _new_token(),
        },
        "not_covered": NOT_COVERED,
        "statement": STATEMENT,
    }


def delegate(desk, actor, at, body):
    fields(body, ("id", "scan", "finding", "reviewer", "expires"), ("reference",))
    id_value = identifier(body["id"], "委托编号")
    scan = detect.details(desk, actor, body["scan"])
    finding = detect.finding(desk, scan, body["finding"])
    need(finding["category"] == "component-advisory", "decision", "只委托组件命中公告的判断")
    reviewer_id = identifier(body["reviewer"], "外部复核人")
    reviewer = desk.find("SELECT * FROM members WHERE id=?", (reviewer_id,), "外部复核人")
    need(reviewer["enabled"] and reviewer["role"] == "external", "permissions", "复核人需为启用的外部角色")
    need(reviewer["id"] != actor.id, "permissions", "经办不能委托自身复核")
    owner = _owner(desk, scan)
    need(reviewer["organization"] not in {actor.organization, owner["organization"]},
         "independence", "复核人须独立于经办与素材组织")
    expires = integer(body["expires"], "委托到期")
    need(at < expires <= at + MAX_DELEGATION, "time", "委托到期须在本次委托后的限定时段内")
    reference = text(body.get("reference") or f"delegation-{id_value}", "外部案号", 160)
    scope = _scope(desk, scan, finding)
    internal = {
        "component": scope["component"]["id"],
        "features": scope["component"]["features"],
        "trail": scope["trail"],
        "advisory": scope["notice"]["id"],
        "notice_revision": scope["notice"]["revision"],
    }
    previous = desk.row("SELECT * FROM delegations WHERE id=?", id_value)
    if previous:
        need(
            (previous["scan"], previous["finding"], previous["reviewer"], previous["expires"],
             json.loads(previous["scope"]))
            == (scan["id"], finding["id"], reviewer_id, expires, internal),
            "conflict",
            "委托编号已绑定其他范围",
        )
        document = json.loads(previous["review_scope"])
        return {"id": id_value, "scan": scan["id"], "finding": finding["id"],
                "reviewer": reviewer_id, "expires": expires,
                "evidence": hash_record(document), "replayed": True}
    document = _document(
        id_value=id_value, reviewer=reviewer_id, issued_at=at, expires=expires,
        reference=reference, scan=scan, scope=scope,
    )
    desk.change(
        "INSERT INTO delegations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,NULL)",
        id_value, scan["id"], scan["channel"], scan["package"], scan["package_revision"],
        json.loads(scan["result"])["package_digest"], scan["policy_revision"],
        json.loads(scan["result"])["policy_digest"], scan["catalog_sequence"],
        json.loads(scan["result"])["catalogue_digest"], finding["id"], reviewer_id,
        encode(internal), encode(document), NOT_COVERED, expires, actor.id, at,
    )
    desk.event(actor, at, "delegate-review", id_value, scan=scan["id"], finding=finding["id"],
               reviewer=reviewer_id, expires=expires, evidence=hash_record(document))
    return {"id": id_value, "scan": scan["id"], "finding": finding["id"], "reviewer": reviewer_id,
            "expires": expires, "evidence": hash_record(document), "replayed": False}


def _delegation_row(desk, raw):
    return desk.find("SELECT * FROM delegations WHERE id=?", (identifier(raw, "委托编号"),), "委托")


def evidence(desk, actor, at, body):
    fields(body, ("id",))
    row = _delegation_row(desk, body["id"])
    need(row["reviewer"] == actor.id, "permissions", "只有受托复核人可以使用该委托")
    need(row["revoked_at"] is None, "state", "委托已撤回，停止进一步取证")
    need(at < row["expires"], "state", "委托已到期，停止进一步取证")
    document = json.loads(row["review_scope"])
    return {"id": row["id"], "digest": hash_record(document), "evidence": document}


def submit_opinion(desk, actor, at, body):
    fields(body, ("id", "delegation", "evidence", "component", "path", "stance", "rationale"))
    id_value = identifier(body["id"], "意见编号")
    row = _delegation_row(desk, body["delegation"])
    need(row["reviewer"] == actor.id, "permissions", "只有受托复核人可以提交意见")
    need(row["revoked_at"] is None, "state", "委托已撤回，停止进一步取证")
    need(at < row["expires"], "state", "委托已到期，停止进一步取证")
    document = json.loads(row["review_scope"])
    need(digest(body["evidence"], "证据摘要") == hash_record(document),
         "integrity", "意见没有对应本委托的证据")
    need(_token(body["component"], "构建标识") == document["component"]["token"],
         "scope", "意见没有覆盖被委托的构建")
    path = [_token(item, "路径标识") for item in sequence(body["path"], "复核路径", minimum=1, limit=50)]
    need(path == document["path"], "scope", "意见没有覆盖被委托的启用路径")
    stance = choose(body["stance"], (CONFIRMS, DISPUTES), "复核结论")
    rationale = text(body["rationale"], "复核说明", 1500)
    content = {
        "delegation": row["id"],
        "evidence": body["evidence"],
        "component": body["component"],
        "path": path,
        "stance": stance,
        "rationale": rationale,
    }
    previous = desk.row("SELECT * FROM opinions WHERE id=?", id_value)
    if previous:
        need(previous["submitted_by"] == actor.id and json.loads(previous["body"]) == content,
             "conflict", "意见编号已绑定其他内容")
        return {"id": id_value, "digest": previous["digest"], "stance": stance, "replayed": True}
    checksum = hash_record(content)
    need(not desk.scalar("SELECT 1 FROM opinions WHERE digest=?", checksum), "conflict", "相同意见已经提交")
    desk.change("INSERT INTO opinions VALUES (?,?,?,?,?,?,?,?)",
                id_value, row["id"], document["reference"], stance, encode(content), checksum, actor.id, at)
    desk.event(actor, at, "submit-opinion", id_value, delegation=row["id"], stance=stance)
    return {"id": id_value, "digest": checksum, "stance": stance, "replayed": False}


def revoke(desk, actor, at, body):
    fields(body, ("id", "reason"))
    id_value = identifier(body["id"], "委托编号")
    row = desk.find("SELECT * FROM delegations WHERE id=?", (id_value,), "委托")
    actor.require_scope(row["channel"])
    reason = text(body["reason"], "撤回依据")
    if row["revoked_at"] is not None:
        need(row["revoke_reason"] == reason, "conflict", "委托已按其他依据撤回")
        return {"id": id_value, "revoked_at": row["revoked_at"], "replayed": True}
    need(at >= row["issued_at"], "time", "撤回时间早于委托")
    desk.change("UPDATE delegations SET revoked_by=?,revoked_at=?,revoke_reason=? WHERE id=?",
                actor.id, at, reason, id_value)
    desk.event(actor, at, "revoke-delegation", id_value, scan=row["scan"])
    return {"id": id_value, "revoked_at": at, "replayed": False}


def _current(desk, row, scan, at):
    if not _bound(desk, row, scan):
        return False
    if row["revoked_at"] is not None or row["expires"] <= at:
        return False
    return _conditions_hold(desk, row)


def _bound(desk, row, scan):
    """委托是否确实绑定到这次扫描和这个构建，而不受时点影响。"""
    if scan["id"] != row["scan"] or scan["package"] != row["package"] \
            or scan["package_revision"] != row["package_revision"]:
        return False
    _, bundle = package.load(desk, scan["package"], scan["package_revision"])
    if hash_record(bundle) != row["package_digest"]:
        return False
    internal = json.loads(row["scope"])
    component = bundle["components"].get(internal["component"])
    return (component is not None
            and component["features"] == internal["features"]
            and package.reachability(bundle, row["channel"]).get(internal["component"]) == internal["trail"])


def valid_record(desk, row):
    """可复算地核对存档的委托与意见，而不是相信摘要。"""
    try:
        internal = json.loads(row["scope"])
        document = json.loads(row["review_scope"])
        _, bundle = package.load(desk, row["package"], row["package_revision"])
        component = bundle["components"][internal["component"]]
        notice = json.loads(desk.find(
            "SELECT body FROM advisories WHERE id=? AND revision=?",
            (internal["advisory"], internal["notice_revision"]), "公告版次",
        )["body"])
        need(document["delegation"] == row["id"] and document["reviewer"] == row["reviewer"],
             "integrity", "委托证据的编号或复核人不符")
        need(document["path"][-1] == document["component"]["token"], "integrity", "委托路径未指向构建")
        need(len(document["path"]) == len(internal["trail"]), "integrity", "委托路径长度与扫描不符")
        need(document["component"]["product"] == component["product"]
             and document["component"]["version"] == component["version"]
             and document["component"]["build"] == component["build"]
             and document["component"]["features"] == component["features"],
             "integrity", "委托构建与登记发行包不符")
        need(document["advisory"] == notice, "integrity", "委托公告与公告版次不符")
        for opinion in desk.rows("SELECT * FROM opinions WHERE delegation=? ORDER BY id", row["id"]):
            content = json.loads(opinion["body"])
            need(hash_record(content) == opinion["digest"], "integrity", "外部意见摘要不符")
            need(content["delegation"] == row["id"] and content["evidence"] == hash_record(document)
                 and content["component"] == document["component"]["token"]
                 and content["path"] == document["path"],
                 "integrity", "外部意见没有覆盖委托证据")
        return True
    except (ValueError, KeyError, TypeError, IndexError):
        return False


def _conditions_hold(desk, row):
    """复核人检查时所依据的策略版本、公告批次和公告版次是否仍未变化。"""
    rule = policy.read(desk, row["channel"])
    if rule["revision"] != row["policy_revision"] or hash_record(rule) != row["policy_digest"]:
        return False
    feed = catalog.head(desk)
    if feed is None or feed["sequence"] != row["catalog_sequence"] or feed["digest"] != row["catalogue_digest"]:
        return False
    internal = json.loads(row["scope"])
    latest = desk.row("SELECT body FROM advisories WHERE id=? ORDER BY revision DESC LIMIT 1",
                      internal["advisory"])
    if latest is None:
        return False
    notice = json.loads(latest["body"])
    return notice["revision"] == internal["notice_revision"] and notice["status"] == "active"


def current_adoption(desk, scan, finding, at):
    finding_id = finding["id"] if isinstance(finding, dict) else finding
    for row in desk.rows("""
        SELECT a.*,o.stance,o.submitted_at,o.reference,o.digest AS opinion_digest,d.*
        FROM adoptions AS a
        JOIN opinions AS o ON o.id=a.opinion
        JOIN delegations AS d ON d.id=a.delegation
        WHERE a.scan=? AND a.finding=? ORDER BY a.adopted_at,a.id
    """, scan["id"], finding_id):
        if row["stance"] != CONFIRMS or row["submitted_at"] > at:
            continue
        if not _current(desk, row, scan, at):
            continue
        return {"adoption": row["id"], "opinion": row["opinion"], "opinion_digest": row["opinion_digest"],
                "delegation": row["delegation"], "reference": row["reference"]}
    return None


def adopt(desk, actor, at, body):
    fields(body, ("id", "opinion", "scan", "finding", "note"))
    id_value = identifier(body["id"], "采纳编号")
    scan = detect.details(desk, actor, body["scan"])
    finding = detect.finding(desk, scan, body["finding"])
    opinion = desk.find("SELECT * FROM opinions WHERE id=?",
                        (identifier(body["opinion"], "意见编号"),), "外部意见")
    delegation = desk.find("SELECT * FROM delegations WHERE id=?", (opinion["delegation"],), "委托")
    need(delegation["scan"] == scan["id"] and delegation["finding"] == finding["id"],
         "scope", "外部意见对应的委托不覆盖本次检查")
    need(delegation["revoked_at"] is None, "state", "委托已撤回，不能作为当前放行依据")
    need(opinion["stance"] == CONFIRMS, "decision", "只有确认命中的意见可供采纳")
    need(opinion["submitted_at"] <= at, "time", "采纳早于意见提交")
    need(opinion["submitted_at"] < delegation["expires"], "state", "意见提交时委托已结束")
    need(at < delegation["expires"], "state", "委托已到期，不能再作为当前放行依据")
    need(actor.role != "editor", "independence", "素材维护方不能自行采纳外部意见")
    owner = _owner(desk, scan)
    actor.require_independent(owner["organization"])
    need(actor.id != delegation["reviewer"], "independence", "采纳须由复核人之外的组织判断")
    need(finding["blocking"] and finding["waivable"], "decision", "该发现不能由外部意见收口")
    need(_conditions_hold(desk, delegation), "stale", "意见检查过的适用条件已变化，不能作为当前放行依据")
    need(_bound(desk, delegation, scan) and at < delegation["expires"],
         "state", "委托已不再适用于本次检查")
    note = text(body["note"], "采纳依据", 1500)
    basis = hash_record({
        "delegation": delegation["id"], "opinion": opinion["id"], "scan": scan["id"],
        "finding": finding["id"], "package": delegation["package_digest"],
        "policy": delegation["policy_digest"], "catalogue": delegation["catalogue_digest"],
        "notice": json.loads(delegation["scope"])["notice_revision"],
    })
    previous = desk.row("SELECT * FROM adoptions WHERE id=?", id_value)
    if previous:
        need(
            (previous["opinion"], previous["delegation"], previous["scan"], previous["finding"],
             previous["note"], previous["basis"])
            == (opinion["id"], delegation["id"], scan["id"], finding["id"], note, basis),
            "conflict",
            "采纳编号已绑定其他判断",
        )
        return {"id": id_value, "opinion": opinion["id"], "state": "adopted", "replayed": True}
    held = desk.row("SELECT * FROM adoptions WHERE scan=? AND finding=?", scan["id"], finding["id"])
    need(held is None, "conflict", "该发现已经有采纳的外部意见")
    desk.change("INSERT INTO adoptions VALUES (?,?,?,?,?,?,?,?,?)",
                id_value, opinion["id"], delegation["id"], scan["id"], finding["id"], actor.id, at, note, basis)
    desk.event(actor, at, "adopt-opinion", id_value, scan=scan["id"], finding=finding["id"],
               opinion=opinion["id"])
    return {"id": id_value, "opinion": opinion["id"], "state": "adopted", "replayed": False}


def _opinion_state(desk, delegation, opinion, at):
    adoption = desk.row("SELECT * FROM adoptions WHERE opinion=?", opinion["id"])
    if adoption is not None:
        scan = desk.find("SELECT * FROM scans WHERE id=?", (delegation["scan"],), "审查编号")
        if _current(desk, delegation, scan, at):
            return "adopted-current", adoption
        return "adopted-historical", adoption
    if delegation["revoked_at"] is not None:
        return "historical", None
    if delegation["expires"] <= at:
        return "expired", None
    return "available", None


def status(desk, actor, at, body):
    fields(body, ("id",))
    row = desk.find("SELECT * FROM delegations WHERE id=?",
                    (identifier(body["id"], "委托编号"),), "委托")
    if actor.role == "external":
        need(row["reviewer"] == actor.id, "permissions", "外部复核人只能查看自己的委托")
    else:
        actor.require_scope(row["channel"])
    opinions = desk.rows("SELECT * FROM opinions WHERE delegation=? ORDER BY id", row["id"])
    items = []
    for opinion in opinions:
        state, adoption = _opinion_state(desk, row, opinion, at)
        items.append({
            "id": opinion["id"], "reference": opinion["reference"], "stance": opinion["stance"],
            "submitted_at": opinion["submitted_at"], "state": state,
            "adoption": adoption["id"] if adoption else None,
        })
    if actor.role == "external":
        # 外部复核人只看到自己的委托与意见，不接触节目、渠道或扫描标识。
        return {
            "id": row["id"], "reviewer": row["reviewer"], "expires": row["expires"],
            "revoked_at": row["revoked_at"], "revoked_reason": row["revoke_reason"],
            "evidence": hash_record(json.loads(row["review_scope"])), "opinions": items,
        }
    return {
        "id": row["id"], "scan": row["scan"], "finding": row["finding"], "channel": row["channel"],
        "package": row["package"], "revision": row["package_revision"], "reviewer": row["reviewer"],
        "expires": row["expires"], "revoked_at": row["revoked_at"], "revoked_reason": row["revoke_reason"],
        "scope": json.loads(row["scope"]), "evidence": hash_record(json.loads(row["review_scope"])),
        "opinions": items,
    }


def coverage(desk, actor, at, body):
    fields(body, ("scan",))
    scan = detect.details(desk, actor, body["scan"])
    result = {"scan": scan["id"], "channel": scan["channel"], "delegations": [],
              "adopted_current": [], "adopted_historical": [], "historical": []}
    for row in desk.rows("SELECT * FROM delegations WHERE scan=? ORDER BY id", scan["id"]):
        entry = {
            "id": row["id"], "finding": row["finding"], "reviewer": row["reviewer"],
            "expires": row["expires"], "revoked_at": row["revoked_at"], "opinions": [],
        }
        for opinion in desk.rows("SELECT * FROM opinions WHERE delegation=? ORDER BY id", row["id"]):
            state, adoption = _opinion_state(desk, row, opinion, at)
            entry["opinions"].append({
                "id": opinion["id"], "reference": opinion["reference"], "stance": opinion["stance"],
                "submitted_at": opinion["submitted_at"], "state": state,
                "adoption": adoption["id"] if adoption else None,
            })
            if state == "adopted-current":
                result["adopted_current"].append(opinion["id"])
            elif state == "adopted-historical":
                result["adopted_historical"].append(opinion["id"])
            elif state in {"historical", "expired"}:
                result["historical"].append(opinion["id"])
        result["delegations"].append(entry)
    states = {item["finding"]: item["state"]
              for item in release.assess(desk, scan, at)["decisions"]}
    result["findings"] = states
    result["uncovered"] = sorted(key for key, value in states.items() if not release.waived(value))
    return result


def verify(body):
    fields(body, ("envelope", "expected"))
    fields(body["envelope"], ("digest", "evidence"))
    wanted = digest(body["expected"], "独立获得的委托证据摘要")
    document = fields(body["envelope"]["evidence"], (
        "version", "delegation", "reviewer", "issued_at", "expires", "reference", "conditions",
        "advisory", "component", "path", "commitments", "not_covered", "statement",
    ))
    need(type(document["version"]) is int and document["version"] == 1, "format", "委托证据版本不受支持")
    identifier(document["delegation"], "委托编号")
    identifier(document["reviewer"], "外部复核人")
    integer(document["issued_at"], "委托时刻")
    integer(document["expires"], "委托到期")
    need(document["issued_at"] < document["expires"], "format", "委托到期应晚于委托时刻")
    text(document["reference"], "外部案号", 160)
    need(digest(body["envelope"]["digest"], "证据摘要") == hash_record(document),
         "integrity", "委托证据摘要与独立记录不一致")
    need(wanted == digest(body["envelope"]["digest"], "证据摘要"), "integrity", "证据摘要与独立记录不一致")
    conditions = fields(document["conditions"], ("checked_at", "policy_revision", "catalogue_sequence"))
    integer(conditions["checked_at"], "扫描时刻")
    integer(conditions["policy_revision"], "策略版次", 1)
    integer(conditions["catalogue_sequence"], "公告批次", 1)
    advisory = fields(document["advisory"], (
        "id", "revision", "product", "family", "severity", "status", "title",
        "ranges", "roles", "features", "backports",
    ))
    notice = catalog.normalize_notice(advisory)
    component = fields(document["component"], ("token", "product", "version", "build", "role", "features"))
    _token(component["token"], "构建标识")
    identifier(component["product"], "组件产品")
    package.version(component["version"])
    digest(component["build"], "组件构建摘要")
    choose(component["role"], package.COMPONENT_ROLES, "组件用途")
    features = [identifier(item, "启用能力") for item in sequence(component["features"], "启用能力", limit=32)]
    path = [_token(item, "路径标识") for item in sequence(document["path"], "复核路径", minimum=1, limit=50)]
    need(path[-1] == component["token"], "scope", "复核路径没有指向被委托的构建")
    need(not (set(notice["features"]) - set(features)), "scope", "所列构建并未启用公告要求的能力")
    need(not notice["roles"] or component["role"] in notice["roles"], "scope", "所列构建的用途不在公告范围")
    current = package.version(component["version"])
    need(any(package.version(row["start"]) <= current < package.version(row["end"])
             for row in notice["ranges"]), "scope", "所列构建版本不在公告受影响范围内")
    commitments = fields(document["commitments"], (
        "scan", "package", "policy", "catalogue", "finding", "authorization",
    ))
    for key, value in commitments.items():
        _token(value, f"委托承诺 {key}")
    text(document["not_covered"], "不覆盖范围", 400)
    text(document["statement"], "证据说明", 400)
    return {
        "digest": wanted,
        "delegation": document["delegation"],
        "component": {"product": component["product"], "version": component["version"],
                      "build": component["build"], "features": features},
        "advisory": {"id": notice["id"], "revision": notice["revision"]},
        "path_length": len(path),
        "expires": document["expires"],
    }
