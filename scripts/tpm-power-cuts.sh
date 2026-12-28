#!/usr/bin/env bash
# Cut the power of a software TPM right after it signed, twelve times. The
# signing key must keep working. Needs swtpm and tpm2-tools.
set -euo pipefail
create=$(sed -n 's/.*"\(tpm2_createprimary .*\)",*$/\1/p' "$(dirname "$0")/../crates/fleet-attest/src/device.rs")
[[ -n $create ]]
cd "$(mktemp -d)"
mkdir state
export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321
echo data >csr.tbs
for _ in $(seq 12); do
  swtpm socket --tpm2 --tpmstate dir=state --flags not-need-init,startup-clear \
    --server type=tcp,port=2321 --ctrl type=tcp,port=2322 &
  sleep 0.5
  $create
  tpm2_flushcontext -t
  tpm2_hash -C o -g sha256 -t csr.ticket -o csr.digest csr.tbs
  tpm2_sign -c ak.ctx -g sha256 -s ecdsa -f plain -d -t csr.ticket -o csr.sig csr.digest
  tpm2_flushcontext -t
  tpm2_quote -c ak.ctx -l sha256:0,7 -q 0011 -g sha256 -f plain -m quote.msg -s quote.sig >/dev/null
  openssl dgst -sha256 -verify ak.pem -signature quote.sig quote.msg
  kill -9 $!
  wait $! 2>/dev/null || true
  sha256sum ak.pem
done | tee result
test "$(sort -u result | wc -l)" = 2
echo "12 power cuts, same key, every signature good"
