"""Boto3 discovery of the designated AegisTwin lab resources only (allowlist from Terraform outputs)."""
from __future__ import annotations

import json
import urllib.parse

from botocore.exceptions import BotoCoreError, ClientError

from ..core.lab_model import IDENTITY_IDS, RESOURCE_IDS, RESOURCE_META, LabMap, services, utcnow
from ..core.permissions import unsupported_policy_warnings
from ..schemas import AccessKey, Environment, Identity, Policy, Resource


class DiscoveryError(RuntimeError):
    pass


def _doc(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return json.loads(urllib.parse.unquote(raw))


def _tags(tag_list) -> dict:
    return {t["Key"]: t["Value"] for t in tag_list or []}


class AwsDiscovery:
    def __init__(self, session, lab: LabMap, designated_keys: dict[str, str]):
        self.session = session
        self.lab = lab
        self.designated_keys = designated_keys

    def _client(self, name):
        # Bounded timeouts: a stalled connection fails in seconds (reported as a discovery error) instead of hanging
        # for minutes under botocore's defaults (60 s connect + 60 s read, legacy retries).
        from botocore.config import Config

        return self.session.client(name, config=Config(connect_timeout=10, read_timeout=30,
                                                        retries={"max_attempts": 3, "mode": "standard"}))

    def discover(self) -> Environment:
        try:
            return self._discover()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            raise DiscoveryError(f"AWS discovery failed ({code}): {exc.response.get('Error', {}).get('Message', '')}") from exc
        except BotoCoreError as exc:
            raise DiscoveryError(f"AWS discovery failed: {type(exc).__name__}: {exc}") from exc

    def _managed(self, iam, attached) -> list[Policy]:
        out = []
        for a in attached:
            pol = iam.get_policy(PolicyArn=a["PolicyArn"])["Policy"]
            ver = iam.get_policy_version(PolicyArn=a["PolicyArn"], VersionId=pol["DefaultVersionId"])["PolicyVersion"]
            out.append(Policy(name=a["PolicyName"], document=_doc(ver["Document"]), kind="managed", arn=a["PolicyArn"]))
        return out

    def _boundary(self, iam, entity: dict) -> Policy | None:
        """Fetch the permissions boundary document (managed policy) if one is attached."""
        pb = entity.get("PermissionsBoundary")
        if not pb:
            return None
        arn = pb["PermissionsBoundaryArn"]
        pol = iam.get_policy(PolicyArn=arn)["Policy"]
        ver = iam.get_policy_version(PolicyArn=arn, VersionId=pol["DefaultVersionId"])["PolicyVersion"]
        return Policy(name=pol["PolicyName"], document=_doc(ver["Document"]), kind="managed", arn=arn)

    def _discover(self) -> Environment:
        iam = self._client("iam")
        warnings: list[str] = []
        identities = []
        for logical in IDENTITY_IDS:
            name = self.lab.names[logical]
            if logical.endswith("-user"):
                user = iam.get_user(UserName=name)["User"]
                tags = _tags(iam.list_user_tags(UserName=name).get("Tags"))
                policies = [Policy(name=p, document=_doc(iam.get_user_policy(UserName=name, PolicyName=p)["PolicyDocument"]))
                            for p in iam.list_user_policies(UserName=name)["PolicyNames"]]
                policies += self._managed(iam, iam.list_attached_user_policies(UserName=name)["AttachedPolicies"])
                keys = [AccessKey(access_key_id=k["AccessKeyId"], status=k["Status"],
                                  designated=k["AccessKeyId"] == self.designated_keys.get(logical))
                        for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]]
                ident = Identity(id=logical, name=name, type="IAM_USER", arn=user["Arn"], policies=policies, access_keys=keys, tags=tags,
                                 permissions_boundary=self._boundary(iam, user))
            else:
                role = iam.get_role(RoleName=name)["Role"]
                policies = [Policy(name=p, document=_doc(iam.get_role_policy(RoleName=name, PolicyName=p)["PolicyDocument"]))
                            for p in iam.list_role_policies(RoleName=name)["PolicyNames"]]
                policies += self._managed(iam, iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"])
                ident = Identity(permissions_boundary=self._boundary(iam, role),
                                 id=logical, name=name, type="IAM_ROLE", arn=role["Arn"], policies=policies,
                                 trust_policy=_doc(role["AssumeRolePolicyDocument"]), tags=_tags(role.get("Tags")),
                                 protected=logical == "lab-lambda-role",
                                 last_used=(role.get("RoleLastUsed") or {}).get("LastUsedDate"))
            if ident.arn != self.lab.arn(logical):
                raise DiscoveryError(f"{logical}: discovered ARN {ident.arn} does not match expected {self.lab.arn(logical)}")
            warnings += unsupported_policy_warnings(ident, self.lab.account_id)
            identities.append(ident)

        s3 = self._client("s3")
        resources = []
        for logical in RESOURCE_IDS:
            meta = RESOURCE_META[logical]
            name = self.lab.names[logical]
            r = Resource(id=logical, name=name, type=meta["type"], arn=self.lab.arn(logical), criticality=meta["criticality"],
                         critical=meta["critical"], protected=meta.get("protected", False), monitoring=meta.get("monitoring", False))
            if meta["type"] == "S3_BUCKET":
                try:
                    r.tags = _tags(s3.get_bucket_tagging(Bucket=name).get("TagSet"))
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "NoSuchTagSet":
                        raise
                prefix = {"aegis-sensitive-data": "documents/", "aegis-report-assets": "reports/"}.get(logical)
                if prefix:
                    r.objects = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=name, Prefix=prefix).get("Contents", []))
                try:
                    r.resource_policy = _doc(s3.get_bucket_policy(Bucket=name)["Policy"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
                        raise
            elif meta["type"] == "DYNAMODB_TABLE":
                ddb = self._client("dynamodb")
                table = ddb.describe_table(TableName=name)["Table"]
                r.arn = table["TableArn"]
                r.tags = _tags(ddb.list_tags_of_resource(ResourceArn=table["TableArn"]).get("Tags"))
            else:
                lam = self._client("lambda")
                fn = lam.get_function(FunctionName=name)
                cfg = fn["Configuration"]
                r.arn = cfg["FunctionArn"]
                r.tags = fn.get("Tags") or {}
                r.execution_role = self.lab.logical_for_arn(cfg["Role"]) or cfg["Role"]
                r.returns_data_from = [
                    {"resource": "aegis-sensitive-data", "action": "s3:GetObject", "object_prefix": "documents/"},
                    {"resource": "aegis-customers", "action": "dynamodb:GetItem"},
                ]
                try:
                    r.resource_policy = _doc(lam.get_policy(FunctionName=name)["Policy"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
            if r.arn != self.lab.arn(logical):
                raise DiscoveryError(f"{logical}: discovered ARN {r.arn} does not match expected {self.lab.arn(logical)}")
            resources.append(r)

        scps, scp_advisory, visibility = self._scps()
        return Environment(mode="aws", account_id=self.lab.account_id, region=self.lab.region, discovered_at=utcnow(),
                           identities=identities, resources=resources, services=services(), scps=scps, warnings=warnings,
                           discovery_complete=True, guardrail_visibility=visibility,
                           advisories=[scp_advisory] if scp_advisory else [])

    def _scps(self) -> tuple[list[Policy], str | None, str]:
        """Service control policies attached directly to the lab account (if it is in an Organization).

        Only directly attached SCPs are read (OU-inherited ones need management-account access); absence of
        permission is reported as a warning, never as "no SCPs".
        """
        org = self._client("organizations")
        try:
            out = []
            pages = org.get_paginator("list_policies_for_target").paginate(TargetId=self.lab.account_id, Filter="SERVICE_CONTROL_POLICY")
            for page in pages:
                for p in page.get("Policies", []):
                    content = org.describe_policy(PolicyId=p["Id"])["Policy"]["Content"]
                    out.append(Policy(name=f"scp:{p['Name']}", document=_doc(content), kind="managed", arn=p.get("Arn")))
            return out, ("Only account-attached SCPs were inspected; root and organizational-unit policies were not read, "
                         "so effective organizational guardrails remain unknown."), "observed_only"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "AWSOrganizationsNotInUseException":
                return [], None, "not_in_organization"
            # Expected for an Organizations member account: an advisory about guardrail visibility, not a discovery
            # failure. It is NOT evidence that no SCPs apply.
            return [], (f"Organization SCPs could not be read ({code}); guardrails are not fully modelled, so reachability "
                        "may be over-estimated (an SCP can only deny more). Resource discovery is unaffected."), "unavailable"
        except BotoCoreError as exc:
            return [], f"Organization SCPs could not be read ({type(exc).__name__}); guardrails are not fully modelled", "unavailable"
