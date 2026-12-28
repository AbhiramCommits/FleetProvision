# FleetProvision

FleetProvision takes a bare server from power-on to a machine identity: network
boot, unattended setup, a signed TPM report of what booted, and a certificate
only if that report matches the policy. It is a Rust control plane, agent and
CLI, plus the Terraform, Packer and Ansible code for a libvirt rack and AWS.

The rack ran on a GitHub runner with KVM, the cloud part on two `t3.small`
servers, and the benchmarks on a MacBook Air (M3, 16 GB).

## Results

### Virtual rack

Three VMs with UEFI Secure Boot and a virtual TPM 2.0 boot over the network from
the Packer-built Ubuntu image and enroll with fleetd
([rack.json](results/rack.json)).

| Power-on to certificate | Boots | Median | Range |
| --- | --- | --- | --- |
| One node | 3 of 3 | 25 s | 24.4–25.1 s |
| Three nodes at once | 9 of 9 | 30 s | 28.5–31.0 s |
| Simulator, for comparison | | under 0.1 s | |

The simulator runs the same protocol without firmware, a kernel or an operating
system, so its timings say nothing about real boots.

| Changed on purpose | What happened |
| --- | --- |
| Nothing approved yet | Quarantined: unknown measurements |
| Secure Boot off | Quarantined: `secure_boot_disabled`, `setup_mode_enabled` |
| Another signed iPXE build | Quarantined: PCR 4 not in the allowlist |
| One byte of iPXE changed | Did not boot: the signed shim refused it |
| Made-up measurements, valid token | Quarantined: `no_tpm_quote` |

The image build took 8 minutes. The audit log of the run has 80 records and an
intact hash chain.

### AWS

Terraform created the network, a fleetd server and one node, 29 resources in
all, and destroyed them afterwards ([aws.json](results/aws.json)). The node runs
with Secure Boot and Amazon's virtual TPM. The first node was quarantined
because its measurements were unknown. After approval, its replacement
had a certificate 36 seconds after launch. The audit log is in
[aws-audit.jsonl](results/aws-audit.jsonl).

### Simulator and benchmarks

From `make bench` ([metrics.json](results/metrics.json)):

| Measurement | Result |
| --- | --- |
| Certificates issued | 7,664 per second |
| mTLS handshake, p50 / p99 | 0.30 / 0.53 ms |
| Revoked certificates refused | 100 of 100 |
| Policy check, p50 / p99 | 0.26 / 0.35 ms |
| 100 simulated nodes enrolling at once | 100 of 100 in 1.4 s |
| Injected failures that were refused | 6 of 6 |

## What is validated and what is not

| Part | Status |
| --- | --- |
| Ubuntu image, libvirt rack, network boot | Ran on a KVM host |
| TPM quotes, event log, Secure Boot state | Ran on virtual TPMs, not on a physical one |
| AWS network, control plane, node | Applied once in us-east-1, then destroyed |
| Fedora image and Kickstart | Template check only, never built |
| 802.1X and VLANs | Simulated: JSON messages over TCP, no switch |
| Operator sign-in | OIDC against a mock identity provider; SAML from files |

## How it works

```mermaid
flowchart LR
    PXE[DHCP and TFTP<br/>signed shim + iPXE] --> BOOT[kernel over HTTP<br/>cloud-init]
    BOOT --> AGENT[fleet-agent<br/>TPM quote + event log]
    AGENT -->|one-time token| FD[fleetd<br/>replay and policy]
    FD -->|pass| CA[certificate, 90 days]
    FD -->|fail| Q[quarantine]
    FD --> AUDIT[hash-chained audit log]
```

| Path | What is in it |
| --- | --- |
| `crates/fleetd`, `fleetctl` | Control plane, `fleet-agent`, operator CLI |
| `crates/fleet-attest`, `fleet-pki` | TPM evidence and policy, certificates and CRLs |
| `crates/fleet-sim` | Simulated network and nodes, mock identity provider |
| `terraform/`, `packer/`, `ansible/` | AWS and libvirt, images, node setup |
| `provisioning/`, `scripts/` | Boot files, rack and AWS runs |
| `policy/` | `tpm.yaml` for real TPMs, `boot-integrity.yaml` for the simulator |

[ARCHITECTURE.md](docs/ARCHITECTURE.md) covers the trust model and
[RUNBOOK.md](docs/RUNBOOK.md) the operations.

## How to run

```bash
make test            # 122 tests
make e2e             # simulated nodes, no root needed
make bench
make iac-validate    # Terraform, Packer and Ansible without credentials
```

The rack needs Linux with KVM and root. The simplest way is the `virtual rack`
workflow, which builds the image and runs `scripts/rack.sh`:

```bash
gh workflow run rack.yml
```

The AWS run creates servers that cost money and deletes them at the end. See
[envs/dev](terraform/envs/dev/README.md).

## Limitations

* The TPM's own vendor certificate is not checked. A stolen one-time token can
  therefore enroll another machine that boots approved software.
* The policy does not check the initrd or the kernel command line (PCR 9).
* An update to the firmware's revocation list changes PCR 7, and nodes need a
  new approval. Ubuntu does this during the first boot.
* fleetd is a single instance with its state in files.
* Fedora 40 no longer gets updates.

## What I learned

* TODO
* TODO
* TODO
