# envs/dev

AWS development estate: one VPC (`modules/aws_vpc`) and N EC2 nodes
(`modules/aws_node`) built from an image with a TPM and Secure Boot.

## Offline validation

The provider accepts dummy credentials and disables credential, account, and
metadata lookups, so this works with no AWS account:

```bash
terraform init -backend=false
terraform validate
terraform plan -var-file=dummy.tfvars
```

`dummy.tfvars` is not committed (see `.gitignore`); `make iac-validate`
generates it under `out/`.

## On a real account

`scripts/aws-run.sh` does a complete run and deletes everything afterwards, also
when a step fails:

```bash
scripts/aws-run.sh <folder with Linux binaries> <UEFI variables> out/aws-run
```

1. `scripts/aws-image.sh` runs the `fleet_node` Ansible role on Ubuntu 24.04 and
   registers the image with a TPM and Microsoft's Secure Boot keys.
2. Terraform creates the network and `modules/aws_control_plane`: fleetd on a
   private address, found by the nodes as `fleetd.fleet.internal`.
3. One node boots and is quarantined, its measurements are approved, and a new
   node takes its place and enrolls.

The UEFI variables file holds the PK, KEK, db and dbx in the format of
`aws ec2 register-image --uefi-data`. I converted Ubuntu's `OVMF_VARS_4M.ms.fd`
with [python-uefivars](https://github.com/awslabs/python-uefivars).

To apply it by hand, set `aws_access_key` and `aws_secret_key` to `null` to use
your own sign-in, and pass one token per node in `bootstrap_tokens`.

**This costs money**: the servers and the NAT gateway are billed by the hour.
