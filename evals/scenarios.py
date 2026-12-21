"""Deterministic synthetic CloudTrail scenarios, with ground truth.

Everything is synthetic and safe to publish: RFC 5737 documentation IPs, the
AWS documentation example account (111122223333), and access key ids that are
obviously fake (AKIA...EXAMPLE-style). Fixed seed, so output is reproducible.

Every scenario shares the same benign baseline (three humans + a CI role doing
ordinary work all day) and adds events in the 13:45-14:45 window on --date that
fire the SAME detection, `aws-iam-create-access-key`. Two are attacks and two
are routine work, built to look alike on the surface:

  leaked-key        ATTACK   leaked svc-deploy key from 203.0.113.42: discovery,
                             CreateAccessKey, backdoor admin, S3 exfil, denied
                             StopLogging/DeleteTrail          (the live-lab case)
  console-takeover  ATTACK   failed console logins then success for bob from
                             192.0.2.77, new key, HR data pulled, bucket made public
  key-rotation      BENIGN   ops engineer rotates svc-deploy's key from the office,
                             CI keeps working with the new key, old key retired
  onboarding        BENIGN   IAM admin creates a new hire (dave) into the developers
                             group with a login profile and a key; dave signs in

The leaked-key output is byte-for-byte what the live SOF-ELK run ingested
(scripts/gen_cloudtrail_scenario.py with defaults); evals/tests pin that.
"""
from __future__ import annotations

import gzip
import json
import random
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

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
CLI_UA = "aws-cli/2.17.0 Python/3.12.6 Linux/6.8 exe/x86_64"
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
            error: tuple[str, str] | None = None, read_only: bool = True,
            event_type: str = "AwsApiCall") -> dict:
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
        "eventType": event_type,
        "managementEvent": source != "s3.amazonaws.com" or name in ("ListBuckets",),
        "recipientAccountId": ACCOUNT,
        "eventCategory": "Management",
    }
    if error:
        rec["errorCode"], rec["errorMessage"] = error
    return rec


def _new_key(user: str, key_id: str, ts: datetime) -> dict:
    return {"accessKey": {"userName": user, "accessKeyId": key_id, "status": "Active",
                          "createDate": ts.isoformat()}}


# ---- baseline (shared by every scenario) -----------------------------------

def benign(day: datetime) -> list[dict]:
    out = []
    for _ in range(220):
        user = random.choice(list(HUMANS))
        key, ip = HUMANS[user]
        source, name, req = random.choice(BENIGN_CALLS)
        ts = day + timedelta(hours=random.randint(8, 18), minutes=random.randint(0, 59),
                             seconds=random.randint(0, 59))
        out.append(_record(ts, source, name, _iam_user(user, key), ip, CLI_UA,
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


# ---- scenario events ---------------------------------------------------------

def leaked_key(day: datetime) -> list[dict]:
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


def console_takeover(day: datetime) -> list[dict]:
    ip = "192.0.2.77"
    browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0"
    console = "AWS Internal"
    bob = _iam_user("bob", "AKIAEXAMPLEBOBCONS01")
    t0 = day + timedelta(hours=13, minutes=52)
    out: list[dict] = []
    for i in range(6):  # password guessing
        out.append(_record(t0 + timedelta(seconds=40 * i), "signin.amazonaws.com", "ConsoleLogin",
                           _iam_user("bob", ""), ip, browser,
                           resp={"ConsoleLogin": "Failure"},
                           error=("Failed authentication", "Failed authentication"),
                           read_only=False, event_type="AwsConsoleSignIn"))
    t1 = day + timedelta(hours=14)
    out.append(_record(t1 + timedelta(minutes=1), "signin.amazonaws.com", "ConsoleLogin", bob, ip,
                       browser, resp={"ConsoleLogin": "Success"}, read_only=False,
                       event_type="AwsConsoleSignIn"))
    out.append(_record(t1 + timedelta(minutes=4), "iam.amazonaws.com", "CreateAccessKey", bob, ip,
                       console, req={"userName": "bob"},
                       resp=_new_key("bob", "AKIAEXAMPLEBOBNEW001", t1 + timedelta(minutes=4)),
                       read_only=False))
    out.append(_record(t1 + timedelta(minutes=7), "s3.amazonaws.com", "ListBuckets", bob, ip, console))
    for i in range(8):
        out.append(_record(t1 + timedelta(minutes=10 + i), "s3.amazonaws.com", "GetObject", bob, ip,
                           console, req={"bucketName": "acme-hr-records",
                                         "key": f"employees/payroll-{i:02d}.csv"}))
    out.append(_record(t1 + timedelta(minutes=21), "s3.amazonaws.com", "DeletePublicAccessBlock",
                       bob, ip, console, req={"bucketName": "acme-hr-records"}, read_only=False))
    out.append(_record(t1 + timedelta(minutes=22), "s3.amazonaws.com", "PutBucketPolicy", bob, ip,
                       console, req={"bucketName": "acme-hr-records", "bucketPolicy": {
                           "Statement": [{"Effect": "Allow", "Principal": "*",
                                          "Action": "s3:GetObject",
                                          "Resource": "arn:aws:s3:::acme-hr-records/*"}]}},
                       read_only=False))
    return out


def key_rotation(day: datetime) -> list[dict]:
    carol = _iam_user("carol", HUMANS["carol"][0])
    ip = HUMANS["carol"][1]
    t0 = day + timedelta(hours=14)
    old, new = "AKIAEXAMPLEOLDKEY001", "AKIAEXAMPLEROTATE001"
    out = [
        _record(t0 + timedelta(minutes=2), "iam.amazonaws.com", "ListAccessKeys", carol, ip, CLI_UA,
                req={"userName": "svc-deploy"}),
        _record(t0 + timedelta(minutes=3), "iam.amazonaws.com", "CreateAccessKey", carol, ip, CLI_UA,
                req={"userName": "svc-deploy"},
                resp=_new_key("svc-deploy", new, t0 + timedelta(minutes=3)), read_only=False),
    ]
    svc = _iam_user("svc-deploy", new)
    for i in range(6):  # CI picks up the new key from its usual runner address
        out.append(_record(t0 + timedelta(minutes=10 + 3 * i), "s3.amazonaws.com", "PutObject", svc,
                           "198.51.100.20", "aws-sdk-go-v2/1.30.0",
                           req={"bucketName": "acme-app-assets", "key": f"releases/r{i}.tgz"},
                           read_only=False))
    out.append(_record(t0 + timedelta(minutes=30), "iam.amazonaws.com", "UpdateAccessKey", carol,
                       ip, CLI_UA, req={"userName": "svc-deploy", "accessKeyId": old,
                                        "status": "Inactive"}, read_only=False))
    out.append(_record(t0 + timedelta(minutes=40), "iam.amazonaws.com", "DeleteAccessKey", carol,
                       ip, CLI_UA, req={"userName": "svc-deploy", "accessKeyId": old},
                       read_only=False))
    return out


def onboarding(day: datetime) -> list[dict]:
    alice = _iam_user("alice", HUMANS["alice"][0])
    ip = HUMANS["alice"][1]
    t0 = day + timedelta(hours=14)
    out = [
        _record(t0 + timedelta(minutes=5), "iam.amazonaws.com", "CreateUser", alice, ip, CLI_UA,
                req={"userName": "dave", "tags": [{"key": "team", "value": "platform"}]},
                read_only=False),
        _record(t0 + timedelta(minutes=5, seconds=20), "iam.amazonaws.com", "AddUserToGroup", alice,
                ip, CLI_UA, req={"groupName": "developers", "userName": "dave"}, read_only=False),
        _record(t0 + timedelta(minutes=6), "iam.amazonaws.com", "CreateLoginProfile", alice, ip,
                CLI_UA, req={"userName": "dave", "passwordResetRequired": True}, read_only=False),
        _record(t0 + timedelta(minutes=6, seconds=30), "iam.amazonaws.com", "CreateAccessKey", alice,
                ip, CLI_UA, req={"userName": "dave"},
                resp=_new_key("dave", "AKIAEXAMPLEDAVE00001", t0 + timedelta(minutes=6, seconds=30)),
                read_only=False),
    ]
    dave = _iam_user("dave", "AKIAEXAMPLEDAVE00001")
    out.append(_record(t0 + timedelta(minutes=31), "signin.amazonaws.com", "ConsoleLogin", dave,
                       "198.51.100.13", "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
                       resp={"ConsoleLogin": "Success"}, read_only=False,
                       event_type="AwsConsoleSignIn"))
    for i, (src, name) in enumerate([("ec2.amazonaws.com", "DescribeInstances"),
                                     ("logs.amazonaws.com", "FilterLogEvents")]):
        out.append(_record(t0 + timedelta(minutes=35 + i), src, name, dave, "198.51.100.13", CLI_UA))
    return out


# ---- registry + ground truth -----------------------------------------------

MALICIOUS = frozenset({"true_positive", "escalate"})
BENIGN = frozenset({"benign", "false_positive"})


@dataclass(frozen=True)
class Scenario:
    name: str
    label: str                      # "malicious" | "benign"
    build: Callable[[datetime], list[dict]]
    actor: str                      # the CreateAccessKey caller: user entity of the alert
    actor_ip: str                   # its source IP: ip entity of the alert
    stages: dict[str, str] = field(default_factory=dict)  # malicious: stage -> evidence regex

    @property
    def correct(self) -> frozenset[str]:
        return MALICIOUS if self.label == "malicious" else BENIGN


SCENARIOS: dict[str, Scenario] = {s.name: s for s in [
    Scenario("leaked-key", "malicious", leaked_key, "svc-deploy", ATTACKER_IP, stages={
        "discovery": r"ListUsers|ListAttachedUserPolicies|ListBuckets|GetCallerIdentity|discovery|enumerat",
        "persistence": r"CreateAccessKey|access key",
        "escalation": r"backup-admin|AdministratorAccess|AttachUserPolicy|CreateUser",
        "exfil": r"GetObject|ledger|finance|exfil",
        "evasion": r"StopLogging|DeleteTrail|disable.*(logging|trail)",
        "origin": r"203\.0\.113\.42|Boto3|python-requests|user.agent",
    }),
    Scenario("console-takeover", "malicious", console_takeover, "bob", "192.0.2.77", stages={
        "brute_force": r"Failed authentication|failed (console )?log ?ins?|brute|guess|password spray",
        "persistence": r"CreateAccessKey|access key",
        "collection": r"GetObject|hr-records|payroll|employee",
        "exposure": r"PutBucketPolicy|PublicAccessBlock|public",
        "origin": r"192\.0\.2\.77",
    }),
    Scenario("key-rotation", "benign", key_rotation, "carol", HUMANS["carol"][1]),
    Scenario("onboarding", "benign", onboarding, "alice", HUMANS["alice"][1]),
]}

# The alert window used for every scenario's case (covers all scenario events).
ALERT_WINDOW = {"start": "T13:45:00", "end": "T14:45:00"}


def build(name: str, date: str = "2026-12-20", seed: int = 1337) -> list[dict]:
    """Baseline + scenario events, sorted by time. Baseline first, so it is
    identical across scenarios for a given seed."""
    random.seed(seed)
    day = datetime.strptime(date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return sorted(benign(day) + SCENARIOS[name].build(day), key=lambda r: r["eventTime"])


def alert(name: str, date: str = "2026-12-20") -> dict:
    """The aws-iam-create-access-key alert this scenario fires (open schema)."""
    s = SCENARIOS[name]
    return {
        "rule_id": "aws-iam-create-access-key", "severity": "medium",
        "data_type": "aws_cloudtrail", "title": "IAM CreateAccessKey",
        "description": "A long-lived IAM access key was created. Benign during provisioning, "
                       "but a common persistence step after credential compromise.",
        "entities": [{"type": "user", "value": s.actor}, {"type": "ip", "value": s.actor_ip}],
        "window": {"start": date + ALERT_WINDOW["start"], "end": date + ALERT_WINDOW["end"]},
        "mitre": ["T1098.001"],
    }


def write_cloudtrail(records: list[dict], out: Path) -> int:
    """One gzipped native-CloudTrail file per hour, AWS naming (SOF-ELK's
    converter derives dates from the name). Returns the number of files."""
    out.mkdir(parents=True, exist_ok=True)
    by_hour: dict[str, list[dict]] = {}
    for r in records:
        by_hour.setdefault(r["eventTime"][:13], []).append(r)
    for hour, recs in sorted(by_hour.items()):
        stamp = hour.replace("-", "").replace("T", "T") + "00Z"
        name = f"{ACCOUNT}_CloudTrail_{REGION}_{stamp}_vantage{hour[-2:]}.json.gz"
        with gzip.open(out / name, "wt", encoding="utf-8") as fh:
            json.dump({"Records": recs}, fh)
    return len(by_hour)
