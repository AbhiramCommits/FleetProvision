variable "name" {
  description = "Name of the instance and prefix of its role."
  type        = string
}

variable "ami" {
  description = "Ubuntu 24.04 image. Empty selects the current one from Canonical."
  type        = string
  default     = ""
}

variable "instance_type" {
  description = "EC2 instance type."
  type        = string
  default     = "t3.small"
}

variable "vpc_id" {
  description = "VPC that can resolve the private names."
  type        = string
}

variable "subnet_id" {
  description = "Private subnet of the instance."
  type        = string
}

variable "security_group_ids" {
  description = "Security groups of the instance."
  type        = list(string)
}

variable "release_url" {
  description = "Download link of a tar.gz with fleetd, fleetctl, fleet-sim and policy.yaml."
  type        = string
  sensitive   = true
}

variable "domain" {
  description = "Private DNS zone."
  type        = string
  default     = "fleet.internal"
}

variable "site" {
  description = "Fleet site label."
  type        = string
}

variable "tags" {
  description = "Additional tags."
  type        = map(string)
  default     = {}
}
