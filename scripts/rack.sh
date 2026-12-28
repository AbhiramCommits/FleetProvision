#!/usr/bin/env bash
# Boot the libvirt rack from the network and enroll it with real TPM quotes.
#
# Run as root on a throwaway Linux machine with KVM. It needs the image from
# packer/ubuntu in packer/ubuntu/out, release binaries in target/release and
# the unpacked iPXE release in $IPXE.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=/srv/rack
POOL=/var/lib/libvirt/images/fleet
IPXE=${IPXE:?folder with the signed iPXE files}
IMAGE=packer/ubuntu/out
BIN=$PWD/target/release
NODES="1 2 3"
mkdir -p $ROOT/{logs,pxe/images/ubuntu,tftp,state,tokens}
chmod 755 $ROOT
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

now() { date +%s.%3N; }
ctl() { "$BIN/fleetctl" --state-dir $ROOT/state "$@"; }
say() { echo "== $*"; }

say "network"
ip link add br-pxe type bridge
ip addr add 192.168.50.2/24 dev br-pxe
ip link set br-pxe up
echo "192.168.50.2 fleetd.fleet.internal" >>/etc/hosts
sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null || true

say "certificates and control plane"
ctl ca init >/dev/null
ctl ca issue --node-id provision --usage server >/dev/null
cp policy/tpm.yaml $ROOT/policy.yaml
"$BIN/fleet-sim" idp --listen 127.0.0.1:8080 >$ROOT/logs/idp.log 2>&1 &
start_fleetd() {
  "$BIN/fleetd" --state-dir $ROOT/state --policy $ROOT/policy.yaml \
    --listen 192.168.50.2:8443 --enroll-listen 192.168.50.2:8444 \
    --public-url https://fleetd.fleet.internal:8443 >>$ROOT/logs/fleetd.log 2>&1 &
  FLEETD=$!
  sleep 2
  kill -0 $FLEETD
}
start_fleetd
ctl login --idp http://127.0.0.1:8080 --group fleet-admin >/dev/null

say "boot server"
bootloader() { # node, name of the iPXE build
  local dir=$ROOT/tftp/52-54-00-5f-6c-0$1
  rm -rf "$dir"
  mkdir -p "$dir"
  # ipxe-shim.efi loads ipxe.efi, whichever build that is.
  cp "$IPXE/ipxe-shim.efi" "$dir/"
  cp "$IPXE/$2.efi" "$dir/ipxe.efi"
  cp provisioning/ipxe/boot.ipxe "$dir/autoexec.ipxe"
}
for n in $NODES; do bootloader "$n" ipxe; done
cp $IMAGE/vmlinuz $IMAGE/shimx64.efi $ROOT/pxe/images/ubuntu/
cp $IMAGE/initrd.img $ROOT/pxe/images/ubuntu/initrd
sed "s|ROOT|$ROOT|g" provisioning/rack/dnsmasq.conf >$ROOT/dnsmasq.conf
sed "s|ROOT|$ROOT|g" provisioning/rack/nginx.conf >$ROOT/nginx.conf
dnsmasq --keep-in-foreground --user=root --conf-file=$ROOT/dnsmasq.conf --log-facility=- 2>&1 \
  | ts '%.s' >$ROOT/logs/dnsmasq.log &

prepare() { # a new token and new boot files for the given nodes
  for n in $NODES; do
    ctl token create --node-id "rack-a-node-$n" --ttl 3600 --out "$ROOT/tokens/rack-a-node-$n.token" >/dev/null
  done
  "$BIN/fleet-sim" render-ipxe --inventory provisioning/rack/fleet.yaml --out $ROOT/pxe \
    --token-dir $ROOT/tokens --ca-bundle $ROOT/state/trust-bundle.pem >/dev/null
  chmod -R a+rX $ROOT/pxe $ROOT/tftp
}
prepare
sed -i '1i user root;' $ROOT/nginx.conf
nginx -c $ROOT/nginx.conf

last_enrolled() { # the last N results must all be enrollments
  (($(grep -E '"action":"(enroll|policy_failure)"' $ROOT/state/audit.jsonl | tail -n "$1" | grep -c '"action":"enroll"') == $1)) && return
  say "a node was not enrolled"
  return 1
}
results() { grep -cE '"action":"(enroll|policy_failure)"' $ROOT/state/audit.jsonl || true; }
wait_results() { # how many more results to wait for, seconds
  local want=$(($1 + BEFORE)) end=$((SECONDS + $2))
  while (($(results) < want)); do
    ((SECONDS < end)) || { say "timed out"; return 1; }
    sleep 1
  done
}
boot() { # label, nodes...
  local label=$1; shift
  BEFORE=$(results)
  for n in "$@"; do
    echo "$(now) $label rack-a-node-$n" >>$ROOT/logs/boots.log
    virsh -q start "rack-a-node-$n"
  done
}
stop() { for n in "$@"; do virsh -q destroy "rack-a-node-$n" 2>/dev/null || true; done; }

say "terraform apply"
export TF_IN_AUTOMATION=1
terraform -chdir=terraform/envs/onprem init -input=false -no-color >/dev/null
BEFORE=$(results)
for n in $NODES; do echo "$(now) terraform rack-a-node-$n" >>$ROOT/logs/boots.log; done
terraform -chdir=terraform/envs/onprem apply -auto-approve -input=false -no-color \
  -var image_path="$PWD/$IMAGE/ubuntu-2404.qcow2" -var memory_mb=2048 -var vcpu=2 | tee $ROOT/logs/terraform.log

say "first boot: nothing is approved yet, so every node must be quarantined"
wait_results 3 300
stop $NODES
cp $ROOT/state/attestations/rack-a-node-1.json $ROOT/logs/evidence-first-boot.json

# Ubuntu updates the firmware's list of revoked bootloaders during the first
# boot, so PCR 7 has its lasting value from the second boot on.
say "second boot: approve what node 1 measured"
prepare; boot approve $NODES; wait_results 3 300; stop $NODES
cp $ROOT/state/attestations/rack-a-node-1.json $ROOT/logs/evidence-node-1.json
ctl attest approve --evidence $ROOT/state/attestations/rack-a-node-1.json \
  --policy $ROOT/policy.yaml --ca-bundle $ROOT/state/trust-bundle.pem
kill $FLEETD; wait $FLEETD || true
start_fleetd

for round in 1 2 3; do
  say "one node alone, round $round"
  prepare; boot alone 1; wait_results 1 240; last_enrolled 1; stop 1
done
for round in 1 2 3; do
  say "three nodes at once, round $round"
  prepare; boot together $NODES; wait_results 3 300; last_enrolled 3; stop $NODES
done

say "node 2 without Secure Boot keys, node 3 with another signed iPXE build"
prepare
cp $POOL/rack-a-node-2_VARS.fd $ROOT/node-2_VARS.fd
cp /usr/share/OVMF/OVMF_VARS_4M.fd $POOL/rack-a-node-2_VARS.fd
bootloader 3 snponly
chmod -R a+rX $ROOT/tftp
boot secure-boot-off 2; wait_results 1 240 || true; stop 2
boot other-bootloader 3; wait_results 1 240 || true; stop 3
cp $ROOT/node-2_VARS.fd $POOL/rack-a-node-2_VARS.fd

say "node 1 with an iPXE file that has one byte changed"
printf '\x01' | dd of=$ROOT/tftp/52-54-00-5f-6c-01/ipxe.efi bs=1 seek=200000 conv=notrunc status=none
cmp "$IPXE/ipxe.efi" $ROOT/tftp/52-54-00-5f-6c-01/ipxe.efi && exit 1
boot changed-ipxe 1; wait_results 1 90 && exit 1; stop 1
bootloader 1 ipxe

say "made-up measurements with a valid token"
prepare
echo "$(now) made-up rack-a-node-1" >>$ROOT/logs/boots.log
"$BIN/fleet-agent" enroll --enroll-url https://fleetd.fleet.internal:8444 --node-id rack-a-node-1 \
  --token "$(cat $ROOT/tokens/rack-a-node-1.token)" --state-dir /tmp/fake-node \
  --ca-bundle $ROOT/state/trust-bundle.pem --simulated-tpm 2>&1 | tee $ROOT/logs/made-up.log || true

say "a last good boot, then the audit log"
prepare; boot final 1 2; wait_results 2 300; last_enrolled 2; stop $NODES
ctl audit verify | tee $ROOT/logs/audit-verify.txt
"$BIN/fleet-sim" e2e --nodes 1 --out $ROOT/sim-1
"$BIN/fleet-sim" e2e --nodes 3 --out $ROOT/sim-3
mkdir -p $ROOT/consoles && mv $POOL/*.console $ROOT/consoles/
rm -f $POOL/*_VARS.fd
terraform -chdir=terraform/envs/onprem destroy -auto-approve -input=false -no-color \
  -var image_path="$PWD/$IMAGE/ubuntu-2404.qcow2" | tail -3 | tee -a $ROOT/logs/terraform.log
