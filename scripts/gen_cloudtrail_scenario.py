#!/usr/bin/env python3
"""Generate a synthetic AWS CloudTrail dataset for the Vantage live demo.

Output is native CloudTrail format ({"Records": [...]}, gzipped, AWS file naming),
so it goes through SOF-ELK's own converter exactly like real logs:

    python3 scripts/gen_cloudtrail_scenario.py --out /tmp/ct
    # copy to the SOF-ELK VM, then:
    aws-cloudtrail2sof-elk.py -r /path/to/ct -w /logstash/aws/

Everything is synthetic and safe to publish: RFC 5737 documentation IPs, the
AWS documentation example account (111122223333), and access key ids that are
obviously fake (AKIA...EXAMPLE-style). It is deterministic (fixed seed) so the
demo is reproducible.

Scenario (all on --date, UTC):
  * benign baseline: three humans + a CI role doing ordinary work all day from
    corporate / AWS-internal addresses;
  * attack, 14:00-14:40, from 203.0.113.42 using a leaked key for `svc-deploy`:
      discovery        GetCallerIdentity, ListUsers, ListAttachedUserPolicies, ListBuckets
      persistence      CreateAccessKey (svc-deploy)  <- fires aws-iam-create-access-key
      escalation       CreateUser backup-admin, AttachUserPolicy AdministratorAccess,
                       CreateAccessKey (backup-admin)
      collection/exfil GetObject x N on the finance bucket
      defense evasion  StopLogging / DeleteTrail (AccessDenied)
"""
from __future__ import annotations

import argparse
import gzip
import json
import random
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

ACCOUNT = "111122223333"
REGION = "us-east-1"
ATTACKER_IP = "203.0.113.42"
LEAKED_KEY = "AKIAEXAMPLELEAKED001"  # 20 chars, obviously synthetic
CORP_IPS = ["198.51.100.10", "198.51.100.11", "198.51.100.12"]
HUMANS = {
    "alice": ("AKIAEXAMPLEALICE0001", CORP_IPS[0]),
    "bob": ("AKIAEXAMPLEBOB000001", CORP_IPS[1]),
    "carol": ("AKIAEXAMPLECAROL0001", CORP_IPS[2]),
}
BENIGN_CALLS = [
    ("ec2.amazonaws.com", "DescribeInstances", {}),
    ("s3.amazonaws.com", "ListBuckets", {}),
    ("s3.amazonaws.com", "GetObject", {"bucketName": "acme-app-assets", "key": "img/logo.png"}),
    ("s3.amazonaws.com", "PutObject", {"bucketName": "acme-app-assets", "key": "build/app.js"}),
    ("cloudwatch.amazonaws.com", "GetMetricData", {}),
    ("logs.amazonaws.com", "FilterLogEvents", {"logGroupName": "/app/api"}),
    ("sts.amazonaws.com", "GetCallerIdentity", {}),
]


def _iam_user(name: str, key: str) -> dict:
    return {
        "type": "IAMUser",
        "principalId": f"AIDAEXAMPLE{zlib.crc32(name.encode()) % 10**8:08d}",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "accountId": ACCOUNT,
        "accessKeyId": key,
        "userName": name,
    }


def _record(ts: datetime, source: str, name: str, ident: dict, ip: str, ua: str,
            req: dict | None = None, resp: dict | None = None,
            error: tuple[str, str] | None = None, read_only: bool = True) -> dict:
    rec = {
        "eventVersion": "1.10",
        "userIdentity": ident,
        "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": name,
        "awsRegion": REGION,
        "sourceIPAddress": ip,
        "userAgent": ua,
        "requestParameters": req,
        "responseElements": resp,
        "requestID": str(uuid.UUID(int=random.getrandbits(128))),
        "eventID": str(uuid.UUID(int=random.getrandbits(128))),
        "readOnly": read_only,
        "eventType": "AwsApiCall",
        "managementEvent": source != "s3.amazonaws.com" or name in ("ListBuckets",),
        "recipientAccountId": ACCOUNT,
        "eventCategory": "Management",
    }
    if error:
        rec["errorCode"], rec["errorMessage"] = error
    return rec


def benign(day: datetime) -> list[dict]:
    out = []
    for _ in range(220):
        user = random.choice(list(HUMANS))
        key, ip = HUMANS[user]
        source, name, req = random.choice(BENIGN_CALLS)
        ts = day + timedelta(hours=random.randint(8, 18), minutes=random.randint(0, 59),
                             seconds=random.randint(0, 59))
        out.append(_record(ts, source, name, _iam_user(user, key), ip,
                           "aws-cli/2.17.0 Python/3.12.6 Linux/6.8 exe/x86_64",
                           req=req or None, read_only=name not in ("PutObject",)))
    # CI role: assumed-role calls from an AWS-internal service address
    for i in range(40):
        ts = day + timedelta(hours=9, minutes=i * 12)
        ident = {
            "type": "AssumedRole",
            "principalId": "AROAEXAMPLECIROLE001:gha-run",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/ci-deployer/gha-run",
            "accountId": ACCOUNT,
            "accessKeyId": "ASIAEXAMPLECISESS001",
            "sessionContext": {"sessionIssuer": {"type": "Role", "userName": "ci-deployer",
                                                 "arn": f"arn:aws:iam::{ACCOUNT}:role/ci-deployer"}},
        }
        out.append(_record(ts, "s3.amazonaws.com", "PutObject", ident, "ecs.amazonaws.com",
                           "aws-sdk-go-v2/1.30.0", req={"bucketName": "acme-app-assets",
                                                         "key": f"releases/{i}.tgz"},
                           read_only=False))
    return out


def attack(day: datetime) -> list[dict]:
    t0 = day + timedelta(hours=14)
    me = _iam_user("svc-deploy", LEAKED_KEY)
    ua = "python-requests/2.32.3 Boto3/1.35.0"  # not what svc-deploy normally uses
    steps: list[dict] = []

    def at(minute: int, sec: int = 0) -> datetime:
        return t0 + timedelta(minutes=minute, seconds=sec)

    # discovery
    steps.append(_record(at(0, 5), "sts.amazonaws.com", "GetCallerIdentity", me, ATTACKER_IP, ua))
    steps.append(_record(at(0, 40), "iam.amazonaws.com", "ListUsers", me, ATTACKER_IP, ua))
    steps.append(_record(at(1, 10), "iam.amazonaws.com", "ListAttachedUserPolicies", me,
                         ATTACKER_IP, ua, req={"userName": "svc-deploy"}))
    steps.append(_record(at(1, 50), "s3.amazonaws.com", "ListBuckets", me, ATTACKER_IP, ua))
    # persistence: a second long-lived key for the compromised identity
    steps.append(_record(at(4, 12), "iam.amazonaws.com", "CreateAccessKey", me, ATTACKER_IP, ua,
                         req={"userName": "svc-deploy"},
                         resp={"accessKey": {"userName": "svc-deploy",
                                             "accessKeyId": "AKIAEXAMPLEPERSIST01",
                                             "status": "Active",
                                             "createDate": at(4, 12).isoformat()}},
                         read_only=False))
    # escalation: backdoor admin user
    steps.append(_record(at(6, 30), "iam.amazonaws.com", "CreateUser", me, ATTACKER_IP, ua,
                         req={"userName": "backup-admin"}, read_only=False))
    steps.append(_record(at(7, 2), "iam.amazonaws.com", "AttachUserPolicy", me, ATTACKER_IP, ua,
                         req={"userName": "backup-admin",
                              "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
                         read_only=False))
    steps.append(_record(at(7, 40), "iam.amazonaws.com", "CreateAccessKey", me, ATTACKER_IP, ua,
                         req={"userName": "backup-admin"},
                         resp={"accessKey": {"userName": "backup-admin",
                                             "accessKeyId": "AKIAEXAMPLEBACKDOOR1",
                                             "status": "Active",
                                             "createDate": at(7, 40).isoformat()}},
                         read_only=False))
    # collection / exfiltration
    for i in range(25):
        steps.append(_record(at(12 + i // 3, (i * 17) % 60), "s3.amazonaws.com", "GetObject", me,
                             ATTACKER_IP, ua, req={"bucketName": "acme-finance-reports",
                                                   "key": f"2026/q4/ledger-{i:03d}.xlsx"}))
    # defense evasion, denied
    for name in ("StopLogging", "DeleteTrail"):
        steps.append(_record(at(38 if name == "StopLogging" else 39), "cloudtrail.amazonaws.com",
                             name, me, ATTACKER_IP, ua, req={"name": "org-trail"},
                             error=("AccessDenied",
                                    f"User: arn:aws:iam::{ACCOUNT}:user/svc-deploy is not "
                                    f"authorized to perform: cloudtrail:{name}"),
                             read_only=False))
    return steps


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--date", default="2026-12-20", help="scenario day, YYYY-MM-DD (UTC)")
    ap.add_argument("--seed", type=int, default=1337)
    args = ap.parse_args()

    random.seed(args.seed)
    day = datetime.strptime(args.date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    records = sorted(benign(day) + attack(day), key=lambda r: r["eventTime"])

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    # one file per hour, AWS naming so SOF-ELK's converter can derive dates
    by_hour: dict[str, list[dict]] = {}
    for r in records:
        by_hour.setdefault(r["eventTime"][:13], []).append(r)
    for hour, recs in sorted(by_hour.items()):
        stamp = hour.replace("-", "").replace("T", "T") + "00Z"
        name = f"{ACCOUNT}_CloudTrail_{REGION}_{stamp}_vantage{hour[-2:]}.json.gz"
        with gzip.open(out / name, "wt", encoding="utf-8") as fh:
            json.dump({"Records": recs}, fh)
    print(f"wrote {len(records)} records in {len(by_hour)} files to {out}")


if __name__ == "__main__":
    main()
