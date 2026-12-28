#!/usr/bin/env bash
# Build an image, bring up terraform/envs/dev with fleetd and one node, enroll
# the node with its TPM, save the results and delete everything again.
#
# usage: aws-run.sh <folder with the Linux programs> <UEFI variables> <output folder>
# This creates billed AWS resources for about half an hour (well under $1).
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=$1 UEFI=$2 OUT=$3
NODE=aws-dev-node-01
mkdir -p "$OUT" out/aws
STATE=$PWD/out/aws/terraform.tfstate
VARS=$PWD/out/aws/run.tfvars.json
BUCKET=fleetprovision-run-$(openssl rand -hex 6)
say() { echo "== $(date -u +%H:%M:%S) $*"; }

# Terraform cannot use `aws login` itself, so hand it short-lived keys.
tf() {
  local command=$1; shift
  (
    eval "$(aws configure export-credentials --format env)"
    unset AWS_PROFILE
    terraform -chdir=terraform/envs/dev "$command" -state="$STATE" -var-file="$VARS" \
      -input=false -no-color -auto-approve "$@"
  )
}
cleanup() {
  local code=$?
  set +e
  say "delete everything (exit code $code)"
  if [[ -n ${IMAGE_JOB:-} ]] && kill "$IMAGE_JOB" 2>/dev/null; then wait "$IMAGE_JOB"; fi
  if [[ -f $STATE ]]; then
    tf destroy >"$OUT/destroy.log" 2>&1 || tf destroy >>"$OUT/destroy.log" 2>&1
    grep "Destroy complete\|Error" "$OUT/destroy.log"
  fi
  for id in $(aws ec2 describe-instances --filters Name=tag:Name,Values=fleetprovision-node-builder \
    Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId' --output text); do
    aws ec2 terminate-instances --instance-ids "$id" >/dev/null
  done
  for id in $(aws ec2 describe-images --owners self --filters Name=tag:Project,Values=FleetProvision --query 'Images[].ImageId' --output text); do
    aws ec2 deregister-image --image-id "$id" >/dev/null
  done
  for id in $(aws ec2 describe-snapshots --owner-ids self --filters Name=tag:Project,Values=FleetProvision --query 'Snapshots[].SnapshotId' --output text); do
    aws ec2 delete-snapshot --snapshot-id "$id"
  done
  aws s3 rb "s3://$BUCKET" --force >/dev/null
  say "left over:"
  aws ec2 describe-instances --filters Name=tag:Project,Values=FleetProvision \
    Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId' --output text
  aws ec2 describe-nat-gateways --filter Name=state,Values=pending,available --query 'NatGateways[].NatGatewayId' --output text
  aws ec2 describe-addresses --query 'Addresses[].AllocationId' --output text
  exit "$code"
}
trap cleanup EXIT

# Run commands on the control plane through Systems Manager.
remote() {
  local id
  id=$(aws ssm send-command --instance-ids "$FLEETD" --document-name AWS-RunShellScript \
    --parameters "$(python3 -c 'import json,sys; print(json.dumps({"commands": ["export HOME=/root; set -e", sys.argv[1]]}))' "$1")" \
    --query Command.CommandId --output text) || return 1
  local status=Pending
  while [[ $status == Pending || $status == InProgress || $status == Delayed ]]; do
    sleep 2
    status=$(aws ssm get-command-invocation --command-id "$id" --instance-id "$FLEETD" --query Status --output text 2>/dev/null || echo Pending)
  done
  aws ssm get-command-invocation --command-id "$id" --instance-id "$FLEETD" --query StandardOutputContent --output text
  if [[ $status != Success ]]; then
    aws ssm get-command-invocation --command-id "$id" --instance-id "$FLEETD" --query StandardErrorContent --output text >&2
    return 1
  fi
}
CTL="fleetctl --state-dir /var/lib/fleetd"
new_token() {
  remote "$CTL login --idp http://127.0.0.1:8080 --group fleet-admin >/dev/null
    $CTL token create --site aws-dev --node-id $NODE --ttl 1800 --out /root/token >/dev/null; cat /root/token"
}
variables() { # node count, image, token
  python3 - "$@" "$RELEASE_URL" "$OUT/trust-bundle.pem" >"$VARS" <<'PY'
import json, os, sys
count, image, token, release, bundle = sys.argv[1:]
print(json.dumps({
    "aws_access_key": None, "aws_secret_key": None,
    "node_count": int(count), "node_ami": image, "node_instance_type": "t3.small",
    "bootstrap_tokens": {"aws-dev-node-01": token},
    "trust_bundle": open(bundle).read() if os.path.exists(bundle) else "",
    "fleetd_release_url": release,
}))
PY
}
wait_audit() { # action, how many
  for _ in $(seq 60); do
    count=$(remote "grep -c '\"action\":\"$1\"' /var/lib/fleetd/audit.jsonl || true" 2>/dev/null || true)
    if ((${count:-0} >= $2)); then return 0; fi
    sleep 5
  done
  say "no $1 record"
  aws ec2 get-console-output --latest --query Output --output text --instance-id \
    "$(terraform -chdir=terraform/envs/dev output -state="$STATE" -json node_instance_ids | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])')" | tail -60
  return 1
}

say "upload the programs"
stage=$(mktemp -d)
chmod 755 "$stage"
cp "$BIN"/{fleetd,fleetctl,fleet-sim} "$stage/"
cp policy/tpm.yaml "$stage/policy.yaml"
chmod 755 "$stage"/fleet*
tar czf out/aws/release.tgz -C "$stage" .
mkdir "$stage/setup"
cp -R ansible provisioning "$stage/setup/"
install -m 755 "$BIN/fleet-agent" "$stage/setup/"
tar czf out/aws/setup.tgz -C "$stage/setup" .
aws s3 mb "s3://$BUCKET" >/dev/null
aws s3 cp --quiet out/aws/release.tgz "s3://$BUCKET/"
aws s3 cp --quiet out/aws/setup.tgz "s3://$BUCKET/"
RELEASE_URL=$(aws s3 presign "s3://$BUCKET/release.tgz" --expires-in 3600)

say "image, network and control plane"
SECONDS=0
rm -f "$OUT/trust-bundle.pem"
variables 0 ami-unused unused
scripts/aws-image.sh "$(aws s3 presign "s3://$BUCKET/setup.tgz" --expires-in 3600)" "$UEFI" >out/aws/image 2>"$OUT/image.log" &
IMAGE_JOB=$!
tf apply >"$OUT/apply-network.log" 2>&1 || { tail -30 "$OUT/apply-network.log"; exit 1; }
grep "Apply complete" "$OUT/apply-network.log"
FLEETD=$(terraform -chdir=terraform/envs/dev output -state="$STATE" -raw control_plane_instance_id)
wait $IMAGE_JOB || { cat "$OUT/image.log"; exit 1; }
IMAGE=$(tail -1 out/aws/image)
say "image $IMAGE after ${SECONDS} s"
for try in $(seq 60); do
  remote "systemctl is-active fleetd fleet-idp" 2>/dev/null && break
  [[ $try != 60 ]] || { say "fleetd did not start"; exit 1; }
  sleep 5
done
remote "cat /var/lib/fleetd/trust-bundle.pem" >"$OUT/trust-bundle.pem"

say "first node: not approved yet, so it must be quarantined"
TOKEN=$(new_token)
variables 1 "$IMAGE" "$TOKEN"
tf apply >"$OUT/apply-first.log" 2>&1 || { tail -30 "$OUT/apply-first.log"; exit 1; }
wait_audit policy_failure 1

say "approve what it measured, replace the node"
remote "$CTL attest approve --evidence /var/lib/fleetd/attestations/$NODE.json --policy /var/lib/fleetd/policy.yaml --ca-bundle /var/lib/fleetd/trust-bundle.pem
  systemctl restart fleetd; sleep 2; systemctl is-active fleetd"
TOKEN=$(new_token)
variables 1 "$IMAGE" "$TOKEN"
tf apply >"$OUT/apply-second.log" 2>&1 || { tail -30 "$OUT/apply-second.log"; exit 1; }
wait_audit enroll 1

say "save the results"
INSTANCE=$(terraform -chdir=terraform/envs/dev output -state="$STATE" -json node_instance_ids | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])')
aws ec2 describe-instances --instance-ids "$INSTANCE" --output json \
  --query 'Reservations[0].Instances[0].{type:InstanceType,launched:LaunchTime,tpm:TpmSupport,boot:CurrentInstanceBootMode}' >"$OUT/node.json"
remote "cat /var/lib/fleetd/audit.jsonl" >"$OUT/audit.jsonl"
remote "$CTL audit verify" | tee "$OUT/audit-verify.txt"
remote "cat /var/lib/fleetd/policy.yaml" >"$OUT/policy.yaml"
remote "python3 -c \"
import json
e = json.load(open('/var/lib/fleetd/attestations/$NODE.json'))
s = e['secure_boot']
print(json.dumps({'firmware': e['firmware'], 'pcrs': e['quote']['pcr_values'], 'event_log_entries': len(e['event_log']),
  'secure_boot': s['secure_boot'], 'setup_mode': s['setup_mode'], 'dbx_entries': len(s['dbx'])}))\"" >"$OUT/measured.json"
cat "$OUT/measured.json" "$OUT/node.json"
