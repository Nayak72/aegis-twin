"""Import Terraform outputs into .env for AWS mode (does NOT switch mode or disable dry-run).

Usage:
  cd terraform && terraform output -json > ../data/runtime/tf_outputs.json && cd ..
  python scripts/configure_aws.py data/runtime/tf_outputs.json [--verify]

--verify calls STS GetCallerIdentity with the configured operator profile and checks the account.
No credentials are read, printed or written by this script.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAPPING = {
    "account_id": "AEGIS_ALLOWED_ACCOUNT_ID", "region": "AWS_REGION",
    "reports_user_name": "REPORTS_USER_NAME", "document_user_name": "DOCUMENT_USER_NAME",
    "analytics_role_name": "ANALYTICS_ROLE_NAME", "lambda_role_name": "LAMBDA_ROLE_NAME",
    "operator_user_name": "OPERATOR_USER_NAME", "sensitive_bucket_name": "SENSITIVE_BUCKET_NAME",
    "report_bucket_name": "REPORT_BUCKET_NAME", "cloudtrail_bucket_name": "CLOUDTRAIL_BUCKET_NAME",
    "dynamodb_table_name": "DYNAMODB_TABLE_NAME", "lambda_function_name": "LAMBDA_FUNCTION_NAME",
    "sqs_queue_url": "SQS_QUEUE_URL", "cloudtrail_name": "CLOUDTRAIL_NAME", "eventbridge_rules": "EVENTBRIDGE_RULE_NAMES",
}


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    raw = Path(sys.argv[1]).read_bytes()
    # Windows PowerShell writes UTF-8 with a BOM (Out-File) or UTF-16 (the > operator); accept all of them.
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig")
    outputs = json.loads(text)
    values = {env: ",".join(outputs[k]["value"]) if isinstance(outputs[k]["value"], list) else str(outputs[k]["value"])
              for k, env in MAPPING.items() if k in outputs}
    env_path = ROOT / ".env"
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else \
        (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    seen = set()
    for i, line in enumerate(lines):
        key = line.split("=", 1)[0].strip()
        if key in values:
            lines[i] = f"{key}={values[key]}"
            seen.add(key)
    lines += [f"{k}={v}" for k, v in values.items() if k not in seen]
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"updated {len(values)} values in .env (AEGIS_MODE and AEGIS_DRY_RUN unchanged)")
    if "--verify" in sys.argv:
        import boto3
        from dotenv import dotenv_values

        cfg = dotenv_values(env_path)
        acct = boto3.Session(profile_name=cfg.get("AWS_PROFILE") or None).client("sts").get_caller_identity()["Account"]
        ok = acct == values.get("AEGIS_ALLOWED_ACCOUNT_ID")
        print(f"operator profile account {acct}: {'MATCHES' if ok else 'DOES NOT MATCH'} allowed lab account")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
