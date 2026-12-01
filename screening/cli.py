"""发行审查台的本地操作入口。"""

import argparse
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

from . import audit, catalog, containment, delegation, detect, inspection, intake, package, planning, policy, release, repair, reporting, review
from .input import Rejected, encode, fields, read_json
from .state import ROLE_NAMES, Desk, add_member, disable_member


# 外部复核人只走委托命令，不使用节目组内部的读写命令。
INTERNAL_ROLES = ROLE_NAMES

WRITE_COMMANDS = {
    "add-member": ({"security"}, add_member),
    "disable-member": ({"security"}, disable_member),
    "install-policy": ({"security"}, policy.install),
    "publish-feed": ({"security"}, catalog.publish_feed),
    "register-package": ({"editor"}, package.register),
    "submit-package": ({"editor"}, intake.submit),
    "scan-package": ({"analyst", "security"}, detect.scan),
    "review-finding": ({"analyst"}, review.review_finding),
    "request-exception": ({"editor"}, review.request_exception),
    "approve-exception": ({"security"}, review.approve_exception),
    "revoke-exception": ({"security"}, review.revoke_exception),
    "open-repair": ({"analyst", "security"}, repair.create),
    "submit-repair": ({"editor"}, repair.submit),
    "confirm-repair": ({"analyst"}, repair.confirm),
    "drop-repair": ({"security", "analyst"}, repair.drop),
    "issue-release": ({"publisher"}, release.issue),
    "withdraw-affected": ({"security"}, containment.withdraw),
    "revoke-release": ({"publisher", "security"}, release.revoke),
    "delegate-review": ({"security", "analyst"}, delegation.delegate),
    "revoke-delegation": ({"security", "analyst"}, delegation.revoke),
    "submit-opinion": ({"external"}, delegation.submit_opinion),
    "adopt-opinion": ({"analyst", "security"}, delegation.adopt),
}

READ_COMMANDS = {
    "policy": (INTERNAL_ROLES, policy.show),
    "notice-history": ({"auditor", "security"}, catalog.history),
    "show-scan": (INTERNAL_ROLES, detect.show),
    "submission": (INTERNAL_ROLES, intake.show),
    "review-summary": (INTERNAL_ROLES, review.summary),
    "release-status": (INTERNAL_ROLES, release.status),
    "preview-withdrawal": ({"security"}, containment.preview),
    "withdrawal-status": ({"security", "auditor", "publisher"}, containment.status),
    "withdrawals": ({"security", "auditor", "publisher"}, containment.page),
    "check-release": (INTERNAL_ROLES, release.check),
    "export-release": ({"publisher"}, release.export),
    "compare-scans": (INTERNAL_ROLES, inspection.compare),
    "trace-finding": ({"analyst", "security", "auditor"}, inspection.trace),
    "inspect-candidate": ({"analyst", "editor", "security"}, planning.inspect_candidate),
    "advisory-routes": ({"analyst", "auditor", "security"}, planning.advisory_routes),
    "affected-builds": ({"analyst", "auditor", "security"}, planning.affected_builds),
    "package-surface": (INTERNAL_ROLES, inspection.package_surface),
    "catalogue-impact": ({"security", "analyst", "auditor"}, inspection.catalogue_impact),
    "repair": (INTERNAL_ROLES, repair.show),
    "repairs": (INTERNAL_ROLES, repair.search),
    "review-queue": (INTERNAL_ROLES, reporting.review_queue),
    "finding-queue": (INTERNAL_ROLES, reporting.finding_queue),
    "release-history": (INTERNAL_ROLES, reporting.release_history),
    "package-history": (INTERNAL_ROLES, reporting.series),
    "audit-segment": ({"auditor", "security"}, audit.segment),
    "inspect-sources": ({"auditor", "security"}, audit.inspect_sources),
    "release-basis": ({"auditor", "security"}, audit.release_basis),
    "reconcile": ({"auditor", "security"}, audit.reconcile),
    "delegation-evidence": ({"external"}, delegation.evidence),
    "delegation-status": ({"security", "analyst", "auditor", "external"}, delegation.status),
    "external-coverage": ({"security", "analyst", "auditor"}, delegation.coverage),
}


def operation(desk, actor_id, name, body, at):
    mutates = name in WRITE_COMMANDS
    roles, func = (WRITE_COMMANDS if mutates else READ_COMMANDS)[name]
    with desk.transaction(mutates):
        actor = desk.actor(actor_id, roles)
        return func(desk, actor, at, body)


def _envelope(body):
    fields(body, ("envelope", "expected"), ("channel",))
    return release.verify(body["envelope"], expected=body["expected"], channel=body.get("channel"))


def parser():
    arguments = argparse.ArgumentParser(description="本地纪录片发行包安全审查")
    arguments.add_argument("command", choices=sorted(set(WRITE_COMMANDS) | set(READ_COMMANDS)
                                                       | {"init", "verify-release", "verify-segment",
                                                          "verify-delegation"}))
    arguments.add_argument("--root", type=Path, help="审查数据库的私有工作目录")
    arguments.add_argument("--actor", help="登记的经办标识")
    arguments.add_argument("--input", type=Path, help="UTF-8 JSON 输入")
    arguments.add_argument("--output", type=Path, help="结果应写入尚不存在的私有文件")
    return arguments


def _dispatch(args):
    body = read_json(args.input) if args.input is not None else {}
    if args.command == "verify-release":
        return _envelope(body)
    if args.command == "verify-segment":
        return audit.verify_segment(body)
    if args.command == "verify-delegation":
        return delegation.verify(body)
    if args.root is None:
        raise Rejected("format", "本次操作需要指定工作目录")
    at = int(time.time())
    if args.command == "init":
        return Desk.create(args.root, body, at)
    if args.actor is None:
        raise Rejected("format", "本次操作需要指定经办")
    with Desk(args.root) as desk:
        return operation(desk, args.actor, args.command, body, at)


def main(argv=None):
    args = parser().parse_args(argv)
    if args.output is not None and args.command not in READ_COMMANDS and args.command not in {
            "verify-release", "verify-segment", "verify-delegation"}:
        parser().error("写入状态的操作只通过标准输出返回结果")
    try:
        result = encode(_dispatch(args)) + "\n"
        if args.output is None:
            sys.stdout.write(result)
        else:
            fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(result)
        return 0
    except Rejected as error:
        code, message = error.code, str(error)
    except FileExistsError:
        code, message = "exists", "工作目录或结果文件已存在"
    except (OSError, sqlite3.Error):
        code, message = "storage", "无法读取或访问本地审查数据"
    except (ValueError, RecursionError):
        code, message = "format", "来件或持久化数据格式不受支持"
    sys.stderr.write(json.dumps({"error": code, "message": message}, ensure_ascii=False) + "\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
