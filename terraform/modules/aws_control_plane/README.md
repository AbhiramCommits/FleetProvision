# aws_control_plane

One private EC2 instance that runs fleetd, plus a private DNS zone so that nodes
find it as `fleetd.fleet.internal`. The CA is created on its first boot and
stays on its encrypted disk. There is no SSH key: use Systems Manager.

The sign-in service is the mock one from `fleet-sim`. It only listens on the
instance itself. Replace it before using this for more than a test.

## Inputs

| Name | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | Instance name and role prefix |
| `ami` | string | `""` | Ubuntu 24.04 image; empty selects Canonical's current one |
| `instance_type` | string | `t3.small` | EC2 size |
| `vpc_id` | string | required | VPC of the DNS zone |
| `subnet_id` | string | required | Private subnet |
| `security_group_ids` | list(string) | required | Security groups |
| `release_url` | string, sensitive | required | Download link of the programs |
| `domain` | string | `fleet.internal` | Private DNS zone |
| `site` | string | required | Fleet site |
| `tags` | map(string) | `{}` | Extra tags |

## Outputs

| Name | Description |
| --- | --- |
| `instance_id` | EC2 instance ID |
| `private_ip` | Private IPv4 address |
