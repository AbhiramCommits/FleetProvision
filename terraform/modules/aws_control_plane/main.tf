locals {
  tags = merge(var.tags, { Name = var.name, ManagedBy = "terraform", Module = "aws_control_plane" })
}

data "aws_partition" "current" {}

data "aws_ssm_parameter" "ubuntu" {
  count = var.ami == "" ? 1 : 0
  name  = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

resource "aws_iam_role" "this" {
  name_prefix = "${var.name}-"
  description = "fleetd host: SSM only"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.this.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "this" {
  name_prefix = "${var.name}-"
  role        = aws_iam_role.this.name
  tags        = local.tags
}

resource "aws_instance" "this" {
  ami                    = var.ami != "" ? var.ami : nonsensitive(data.aws_ssm_parameter.ubuntu[0].value)
  instance_type          = var.instance_type
  subnet_id              = var.subnet_id
  vpc_security_group_ids = var.security_group_ids
  iam_instance_profile   = aws_iam_instance_profile.this.name
  user_data = templatefile("${path.module}/user-data.sh.tftpl", {
    release_url = var.release_url
    domain      = var.domain
    site        = var.site
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 10
    encrypted             = true
    delete_on_termination = true
  }

  tags = local.tags

  # A new download link must not replace a running control plane and its CA.
  lifecycle {
    ignore_changes = [ami, user_data]
  }
}

resource "aws_route53_zone" "this" {
  name          = var.domain
  comment       = "Private names of the fleet"
  force_destroy = true
  vpc {
    vpc_id = var.vpc_id
  }
  tags = local.tags
}

resource "aws_route53_record" "fleetd" {
  zone_id = aws_route53_zone.this.zone_id
  name    = "fleetd.${var.domain}"
  type    = "A"
  ttl     = 60
  records = [aws_instance.this.private_ip]
}
