"""Boto3 discovery of the designated AegisTwin lab resources only (allowlist from Terraform outputs)."""
from __future__ import annotations

import json
import urllib.parse

from botocore.exceptions import BotoCoreError, ClientError

from ..core.lab_model import IDENTITY_IDS, RESOURCE_IDS, RESOURCE_META, LabMap, services, utcnow
from ..core.permissions import unsupported_policy_warnings
from ..schemas import AccessKey, Environment, Identity, OrganizationalLevel, Policy, Resource



def policy_type_status(roots: list[dict], policy_type: str) -> bool | None:
    """Status of an Organizations policy type from ``ListRoots`` ``PolicyTypes``.

    True: ENABLED on a root. False: confirmed disabled (listed as DISABLED, or absent from every returned root).
    None: unknown (no roots returned, or PENDING_ENABLE / PENDING_DISABLE)."""
    if not roots:
        return None
    statuses = [pt.get("Status") for r in roots for pt in (r.get("PolicyTypes") or []) if pt.get("Type") == policy_type]
    if any(st == "ENABLED" for st in statuses):
        return True
    if any(st and st.startswith("PENDING") for st in statuses):
        return None
    return False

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


def _paginate(client, method_name: str, key: str, **params) -> list:
    out = []
    paginator = client.get_paginator(method_name)
    for page in paginator.paginate(**params):
        out.extend(page.get(key, []))
    return out


class AwsDiscovery:
    def __init__(self, session, lab: LabMap, designated_keys: dict[str, str], *, org_session=None,
                 expected_org_id: str | None = None):
        self.session = session
        self.lab = lab
        self.designated_keys = designated_keys
        self.org_session = org_session
        self.expected_org_id = expected_org_id

    def _client(self, name, sess=None):
        # Bounded timeouts: a stalled connection fails in seconds (reported as a discovery error) instead of hanging
        # for minutes under botocore's defaults (60 s connect + 60 s read, legacy retries).
        from botocore.config import Config

        target_session = sess or self.session
        return target_session.client(name, config=Config(connect_timeout=10, read_timeout=30,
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
                inline_names = _paginate(iam, "list_user_policies", "PolicyNames", UserName=name)
                policies = [Policy(name=p, document=_doc(iam.get_user_policy(UserName=name, PolicyName=p)["PolicyDocument"]))
                            for p in inline_names]
                attached_u = _paginate(iam, "list_attached_user_policies", "AttachedPolicies", UserName=name)
                policies += self._managed(iam, attached_u)
                ak_meta = _paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=name)
                keys = [AccessKey(access_key_id=k["AccessKeyId"], status=k["Status"],
                                  designated=k["AccessKeyId"] == self.designated_keys.get(logical))
                        for k in ak_meta]
                ident = Identity(id=logical, name=name, type="IAM_USER", arn=user["Arn"], policies=policies, access_keys=keys, tags=tags,
                                 permissions_boundary=self._boundary(iam, user))
            else:
                role = iam.get_role(RoleName=name)["Role"]
                inline_r = _paginate(iam, "list_role_policies", "PolicyNames", RoleName=name)
                policies = [Policy(name=p, document=_doc(iam.get_role_policy(RoleName=name, PolicyName=p)["PolicyDocument"]))
                            for p in inline_r]
                attached_r = _paginate(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name)
                policies += self._managed(iam, attached_r)
                ident = Identity(permissions_boundary=self._boundary(iam, role),
                                 id=logical, name=name, type="IAM_ROLE", arn=role["Arn"], policies=policies,
                                 trust_policy=_doc(role["AssumeRolePolicyDocument"]), tags=_tags(role.get("Tags")),
                                 protected=logical == "lab-lambda-role",
                                 service_linked_role=":role/aws-service-role/" in role["Arn"],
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
                         critical=meta["critical"], protected=meta.get("protected", False), monitoring=meta.get("monitoring", False),
                         owner_account_id=self.lab.account_id)
            if meta["type"] == "S3_BUCKET":
                try:
                    r.tags = _tags(s3.get_bucket_tagging(Bucket=name).get("TagSet"))
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "NoSuchTagSet":
                        raise
                prefix = {"aegis-sensitive-data": "documents/", "aegis-report-assets": "reports/"}.get(logical)
                if prefix:
                    objs = _paginate(s3, "list_objects_v2", "Contents", Bucket=name, Prefix=prefix)
                    r.objects = sorted(o["Key"] for o in objs)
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

        guard = self._organizational_guardrails()
        return Environment(
            mode="aws",
            account_id=self.lab.account_id,
            region=self.lab.region,
            discovered_at=utcnow(),
            identities=identities,
            resources=resources,
            services=services(),
            scps=guard["scps"],
            rcps=guard["rcps"],
            org_levels=guard["org_levels"],
            resource_org_levels=guard["org_levels"],
            org_id=guard["org_id"],
            management_account_id=guard["management_account_id"],
            is_management_account=guard["is_management_account"],
            scp_enabled=guard["scp_enabled"],
            rcp_enabled=guard["rcp_enabled"],
            warnings=warnings,
            discovery_complete=True,
            guardrail_visibility=guard["visibility"],
            advisories=[guard["advisory"]] if guard["advisory"] else [],
        )

    def _policies_for(self, org, target_id: str, policy_filter: str) -> tuple[list[Policy], bool]:
        try:
            out = []
            for p in _paginate(org, "list_policies_for_target", "Policies", TargetId=target_id, Filter=policy_filter):
                content = org.describe_policy(PolicyId=p["Id"])["Policy"]["Content"]
                prefix = "scp" if policy_filter == "SERVICE_CONTROL_POLICY" else "rcp"
                out.append(Policy(name=f"{prefix}:{p['Name']}", document=_doc(content), kind="managed", arn=p.get("Arn")))
            return out, True
        except (ClientError, BotoCoreError):
            return [], False

    def _scps(self, sess=None) -> tuple[list[Policy], str | None, str]:
        """Read paginated SCPs attached directly to the lab account (account-level baseline check)."""
        org = self._client("organizations", sess=sess if sess is not None else self.org_session)
        try:
            acct_scps: list[Policy] = []
            for p in _paginate(org, "list_policies_for_target", "Policies", TargetId=self.lab.account_id, Filter="SERVICE_CONTROL_POLICY"):
                content = org.describe_policy(PolicyId=p["Id"])["Policy"]["Content"]
                acct_scps.append(Policy(name=f"scp:{p['Name']}", document=_doc(content), kind="managed", arn=p.get("Arn")))
            return (
                acct_scps,
                "Organization SCPs were read at account level only; inherited organizational-unit and root guardrails remain unknown.",
                "observed_only",
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "AWSOrganizationsNotInUseException":
                return [], None, "not_in_organization"
            return (
                [],
                f"Organization SCPs could not be read ({code}); guardrails are not fully modelled, so reachability may be over-estimated (an SCP can only deny more). Resource discovery is unaffected.",
                "unavailable",
            )
        except BotoCoreError as exc:
            return [], f"Organization SCPs could not be read ({type(exc).__name__}); guardrails are not fully modelled.", "unavailable"

    def _organizational_guardrails(self) -> dict:
        """Inspect hierarchical Root -> OU(s) -> Account SCPs and RCPs, validating optional org_read_profile."""
        empty = {
            "scps": [], "rcps": [], "org_levels": [], "org_id": None,
            "management_account_id": None, "is_management_account": None,
            "scp_enabled": None, "rcp_enabled": None,
            "visibility": "unavailable", "advisory": None,
        }
        org = self._client("organizations", sess=self.org_session)

        # If separate org_read_profile is supplied, validate it belongs to the actual org & can inspect lab account
        if self.org_session is not None:
            try:
                org_meta = org.describe_organization()["Organization"]
                org_id = org_meta.get("Id")
                mgmt_id = org_meta.get("MasterAccountId")
                expected_org = self.expected_org_id
                if expected_org and org_id != expected_org:
                    return {**empty, "advisory": (
                        f"AEGIS_ORG_READ_PROFILE belongs to organization {org_id}, not the authorized organization "
                        f"{expected_org}; its guardrail data is not used.")}
                # DescribeAccount only succeeds for accounts inside the caller's organization, so a successful,
                # ACTIVE answer proves the lab account belongs to the read profile's organization. The read
                # profile itself may live in the management account or a delegated-administrator account: its
                # own account ID is deliberately NOT required to equal the lab account.
                acct_meta = org.describe_account(AccountId=self.lab.account_id)["Account"]
                if acct_meta.get("Id") != self.lab.account_id or acct_meta.get("Status") not in (None, "ACTIVE"):
                    return {**empty, "advisory": "AEGIS_ORG_READ_PROFILE resolved unexpected account metadata."}
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == "AWSOrganizationsNotInUseException":
                    return {**empty, "visibility": "not_in_organization"}
                return {**empty, "advisory": f"AEGIS_ORG_READ_PROFILE could not validate organization/account ({code})."}
            except BotoCoreError as exc:
                return {**empty, "advisory": f"AEGIS_ORG_READ_PROFILE validation failed ({type(exc).__name__})."}
        else:
            org_id, mgmt_id = None, None

        # Step 1: Account-level SCP query first (keeps compatibility with member accounts & existing botocore Stubber tests)
        acct_scps, acct_advisory, acct_vis = self._scps(sess=self.org_session)
        if acct_vis in ("not_in_organization", "unavailable"):
            return {**empty, "visibility": acct_vis, "advisory": acct_advisory}

        # Step 2: Inspect organization metadata, enabled policy types, and walk ancestor hierarchy Root -> OU -> Account
        try:
            if org_id is None:
                org_meta = org.describe_organization()["Organization"]
                org_id = org_meta.get("Id")
                mgmt_id = org_meta.get("MasterAccountId")
            roots = org.list_roots().get("Roots", [])
            # organizations:ListRoots returns each root's PolicyTypes (there is no ListEnabledPolicyTypes API).
            scp_enabled = policy_type_status(roots, "SERVICE_CONTROL_POLICY")
            rcp_enabled = policy_type_status(roots, "RESOURCE_CONTROL_POLICY")
        except (ClientError, BotoCoreError):
            acct_lvl = OrganizationalLevel(
                level_type="account", target_id=self.lab.account_id,
                policies=acct_scps, rcp_policies=[], scp_readable=True, rcp_readable=False, ancestry_complete=False,
            )
            return {
                **empty,
                "scps": acct_scps,
                "org_levels": [acct_lvl],
                "org_id": org_id,
                "management_account_id": mgmt_id,
                "is_management_account": (self.lab.account_id == mgmt_id) if mgmt_id else None,
                "visibility": "observed_only",
                "advisory": "Only account-attached SCPs were inspected; root, organizational-unit ancestry, and enabled policy types remain unknown.",
            }

        # Walk upward cleanly: child -> direct parent chain up to Root
        ancestors: list[tuple[str, str]] = []  # (level_type, target_id) bottom-up excluding account
        cur_id = self.lab.account_id
        seen = {cur_id}
        ancestry_complete = True
        for _ in range(16):
            try:
                parents = org.list_parents(ChildId=cur_id).get("Parents", [])
            except (ClientError, BotoCoreError):
                ancestry_complete = False
                break
            if not parents:
                ancestry_complete = False
                break
            p = parents[0]
            pid = p["Id"]
            ptype = "root" if p.get("Type") == "ROOT" else "ou"
            if pid in seen:
                break
            seen.add(pid)
            ancestors.append((ptype, pid))
            if ptype == "root":
                break
            cur_id = pid
        if not ancestors or ancestors[-1][0] != "root":
            ancestry_complete = False

        # Build levels top-down: Root -> OU(s) -> Account
        ordered_targets = list(reversed(ancestors)) + [("account", self.lab.account_id)]
        levels: list[OrganizationalLevel] = []
        all_scps: list[Policy] = []
        all_rcps: list[Policy] = []
        any_unreadable = not ancestry_complete

        # Tri-state policy types: True = ENABLED, False = confirmed disabled (absent/DISABLED on every root: never
        # blocks execution on its own), None = unknown (PENDING_* or unreadable: guardrails stay uncertain).
        if scp_enabled is None or rcp_enabled is None:
            any_unreadable = True
        for ltype, tid in ordered_targets:
            if tid == self.lab.account_id:
                s_pols, s_ok = acct_scps, True
            elif scp_enabled is True:
                s_pols, s_ok = self._policies_for(org, tid, "SERVICE_CONTROL_POLICY")
            elif scp_enabled is False:
                s_pols, s_ok = [], True
            else:
                s_pols, s_ok = [], False
            if rcp_enabled is True:
                r_pols, r_ok = self._policies_for(org, tid, "RESOURCE_CONTROL_POLICY")
            elif rcp_enabled is False:
                r_pols, r_ok = [], True
            else:
                r_pols, r_ok = [], False
            if not s_ok or not r_ok:
                any_unreadable = True
            all_scps.extend(s_pols)
            all_rcps.extend(r_pols)
            levels.append(OrganizationalLevel(
                level_type=ltype, target_id=tid, policies=s_pols, rcp_policies=r_pols,
                scp_readable=s_ok, rcp_readable=r_ok, ancestry_complete=ancestry_complete,
            ))

        visibility = "complete" if (ancestry_complete and not any_unreadable) else "observed_only"
        advisory = None if visibility == "complete" else (
            "Partial organizational guardrail visibility: some parent OU, Root, or RCP policies could not be inspected"
            + ("" if (scp_enabled is not None and rcp_enabled is not None) else " (a policy type is pending or its status is unknown)")
            + "."
        )
        return {
            "scps": all_scps,
            "rcps": all_rcps,
            "org_levels": levels,
            "org_id": org_id,
            "management_account_id": mgmt_id,
            "is_management_account": (self.lab.account_id == mgmt_id) if mgmt_id else None,
            "scp_enabled": scp_enabled,
            "rcp_enabled": rcp_enabled,
            "visibility": visibility,
            "advisory": advisory,
        }
