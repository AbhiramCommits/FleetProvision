#!/usr/bin/env bash
# Build the EC2 image: Ubuntu plus the fleet_node role, registered with a TPM
# and Secure Boot. Prints the image id on the last line.
#
# usage: aws-image.sh <download link of setup.tgz> <file with the UEFI variables>
set -euo pipefail
SETUP_URL=$1 UEFI=$2
NAME=fleetprovision-node
TAGS="Tags=[{Key=Project,Value=FleetProvision},{Key=Name,Value=$NAME-builder}]"
BASE=$(aws ssm get-parameter --query Parameter.Value --output text \
  --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id)
USERDATA=$(mktemp)
cat >"$USERDATA" <<EOF
#!/bin/bash
set -euxo pipefail
exec >/dev/console 2>&1
curl -fsS -o /tmp/setup.tgz '$SETUP_URL'
mkdir /tmp/setup && tar xzf /tmp/setup.tgz -C /tmp/setup
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ansible-core >/dev/null
cd /tmp/setup/ansible
ansible-playbook -i localhost, -c local playbooks/fleet_node.yml \
  -e fleet_node_agent_source=/tmp/setup/fleet-agent -e fleet_node_manage_services=false
apt-get purge -y -qq ansible-core >/dev/null
rm -rf /tmp/setup /tmp/setup.tgz
cloud-init clean --logs --seed
truncate -s 0 /etc/machine-id
echo IMAGE READY
poweroff
EOF
INSTANCE=$(aws ec2 run-instances --image-id "$BASE" --instance-type t3.small \
  --user-data "file://$USERDATA" --metadata-options HttpTokens=required \
  --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=8,VolumeType=gp3,DeleteOnTermination=true}' \
  --tag-specifications "ResourceType=instance,$TAGS" "ResourceType=volume,$TAGS" \
  --query 'Instances[0].InstanceId' --output text)
trap 'aws ec2 terminate-instances --instance-ids "$INSTANCE" >/dev/null' EXIT
echo "builder $INSTANCE" >&2
for _ in $(seq 60); do
  state=$(aws ec2 describe-instances --instance-ids "$INSTANCE" --query 'Reservations[0].Instances[0].State.Name' --output text)
  [[ $state == stopped ]] && break
  sleep 10
done
if [[ $state != stopped ]]; then
  aws ec2 get-console-output --latest --instance-id "$INSTANCE" --query Output --output text | tail -60 >&2
  exit 1
fi
VOLUME=$(aws ec2 describe-instances --instance-ids "$INSTANCE" --output text \
  --query 'Reservations[0].Instances[0].BlockDeviceMappings[0].Ebs.VolumeId')
SNAPSHOT=$(aws ec2 create-snapshot --volume-id "$VOLUME" --description $NAME \
  --tag-specifications "ResourceType=snapshot,$TAGS" --query SnapshotId --output text)
echo "snapshot $SNAPSHOT" >&2
until [[ $(aws ec2 describe-snapshots --snapshot-ids "$SNAPSHOT" --query 'Snapshots[0].State' --output text) == completed ]]; do sleep 5; done
aws ec2 register-image --name "$NAME-$(date +%s)" --architecture x86_64 --virtualization-type hvm \
  --ena-support --root-device-name /dev/sda1 --boot-mode uefi --tpm-support v2.0 --imds-support v2.0 \
  --uefi-data "$(cat "$UEFI")" --tag-specifications "ResourceType=image,$TAGS" \
  --block-device-mappings "DeviceName=/dev/sda1,Ebs={SnapshotId=$SNAPSHOT,VolumeType=gp3,DeleteOnTermination=true}" \
  --query ImageId --output text
