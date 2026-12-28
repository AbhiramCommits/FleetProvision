module "vpc" {
  source = "../../modules/aws_vpc"

  name               = "fleet-${var.environment}"
  cidr_block         = "10.42.0.0/16"
  availability_zones = var.availability_zones
  enable_nat         = var.enable_nat
  bastion_cidr       = var.bastion_cidr
  fleetd_port        = 8443
  tags = {
    Site = var.site
  }
}

module "control_plane" {
  source = "../../modules/aws_control_plane"
  count  = nonsensitive(var.fleetd_release_url == "") ? 0 : 1

  name               = "aws-${var.environment}-fleetd"
  vpc_id             = module.vpc.vpc_id
  subnet_id          = module.vpc.private_subnet_ids[0]
  security_group_ids = [module.vpc.fleetd_security_group_id]
  release_url        = var.fleetd_release_url
  site               = var.site

  depends_on = [module.vpc]
}

module "node" {
  source = "../../modules/aws_node"
  count  = var.node_count

  name               = "aws-${var.environment}-node-${format("%02d", count.index + 1)}"
  ami                = var.node_ami
  instance_type      = var.node_instance_type
  subnet_id          = module.vpc.private_subnet_ids[count.index % 2]
  security_group_ids = [module.vpc.fleetd_security_group_id]
  site               = var.site
  fleetd_url         = var.fleetd_url
  enroll_url         = var.enroll_url
  bootstrap_token    = var.bootstrap_tokens["aws-${var.environment}-node-${format("%02d", count.index + 1)}"]
  simulated_tpm      = var.simulated_tpm
  ntp_server         = var.ntp_server
  trust_bundle       = var.trust_bundle
  distro             = "ubuntu"
  tags = {
    Site = var.site
    Role = "worker"
  }
}
