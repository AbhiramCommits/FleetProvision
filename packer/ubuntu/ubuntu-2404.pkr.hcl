packer {
  required_version = ">= 1.10.0"

  required_plugins {
    qemu = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/qemu"
    }
    ansible = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/ansible"
    }
  }
}

variable "output_dir" {
  type    = string
  default = "out"
}

variable "serial_log" {
  type    = string
  default = "/dev/null"
}

variable "fleet_site" {
  type    = string
  default = "dc1"
}

variable "fleet_trust_bundle" {
  type      = string
  default   = ""
  sensitive = true
}

variable "fleet_agent_binary" {
  type    = string
  default = "../../target/release/fleet-agent"
}

source "qemu" "ubuntu_2404" {
  iso_url          = "https://releases.ubuntu.com/24.04/ubuntu-24.04.5-live-server-amd64.iso"
  iso_checksum     = "sha256:97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8"
  vm_name          = "ubuntu-2404.qcow2"
  output_directory = var.output_dir

  http_directory = "../../provisioning"
  http_port_min  = 8100
  http_port_max  = 8199

  memory      = 2048
  cpus        = 2
  disk_size   = "20480"
  format      = "qcow2"
  accelerator = "kvm"
  headless    = true

  # UEFI, like the machines the image runs on.
  efi_boot          = true
  efi_firmware_code = "/usr/share/OVMF/OVMF_CODE_4M.fd"
  efi_firmware_vars = "/usr/share/OVMF/OVMF_VARS_4M.fd"
  qemuargs          = [["-serial", "file:${var.serial_log}"]]
  net_device  = "virtio-net"

  boot_wait = "15s"
  boot_command = [
    "e<wait2>",
    "<down><down><down><end>",
    " console=ttyS0 autoinstall ds=nocloud-net\\;s=http://{{ .HTTPIP }}:{{ .HTTPPort }}/cloud-init/ <wait>",
    "<f10>"
  ]

  ssh_username = "ubuntu"
  ssh_password = "ubuntu"
  ssh_timeout  = "40m"
  # The installer refuses this login until the machine has rebooted.
  ssh_handshake_attempts = 1000

  shutdown_command = "sudo sh -c 'passwd -l ubuntu; rm -f /etc/sudoers.d/90-packer; shutdown -P now'"
}

build {
  name    = "ubuntu-2404"
  sources = ["source.qemu.ubuntu_2404"]

  provisioner "file" {
    source      = var.fleet_agent_binary
    destination = "/tmp/fleet-agent"
  }

  provisioner "ansible" {
    playbook_file = "../../ansible/playbooks/fleet_node.yml"
    groups        = ["fleet_nodes"]
    use_proxy     = false
    user          = "ubuntu"
    ansible_env_vars = ["ANSIBLE_CONFIG=../../ansible/ansible.cfg"]
    extra_arguments = [
      "--extra-vars",
      "ansible_user=ubuntu ansible_password=ubuntu",
      "--extra-vars",
      "fleet_node_agent_source=/tmp/fleet-agent fleet_node_site=${var.fleet_site} fleet_node_trust_bundle=${var.fleet_trust_bundle} fleet_node_manage_services=false"
    ]
  }

  provisioner "shell" {
    inline = [
      "sudo systemctl enable fleet-agent-renew.timer || true",
      "sudo rm -f /tmp/fleet-agent",
      # The installer switches cloud-init off and fixes the network card name.
      "cd /etc/cloud/cloud.cfg.d && sudo rm -f 99-installer.cfg 90-installer-network.cfg curtin-preserve-sources.cfg subiquity-disable-cloudinit-networking.cfg",
      "sudo rm -f /etc/cloud/cloud-init.disabled /etc/netplan/*.yaml",
      "mkdir /tmp/boot && sudo install -m 0644 /boot/vmlinuz /boot/initrd.img /boot/efi/EFI/ubuntu/shimx64.efi /tmp/boot/",
      "sudo cloud-init clean --logs --seed || true",
      "sudo truncate -s 0 /etc/machine-id"
    ]
  }

  # iPXE loads these over the network.
  provisioner "file" {
    direction   = "download"
    sources     = ["/tmp/boot/vmlinuz", "/tmp/boot/initrd.img", "/tmp/boot/shimx64.efi"]
    destination = "${var.output_dir}/"
  }

  post-processor "manifest" {
    output     = "${var.output_dir}/ubuntu-2404-manifest.json"
    strip_path = true
  }

  post-processor "shell-local" {
    inline = [
      "mkdir -p ${var.output_dir}",
      "if command -v sha256sum >/dev/null 2>&1; then sha256sum ${var.output_dir}/ubuntu-2404.qcow2 > ${var.output_dir}/ubuntu-2404.qcow2.sha256; else shasum -a 256 ${var.output_dir}/ubuntu-2404.qcow2 > ${var.output_dir}/ubuntu-2404.qcow2.sha256; fi"
    ]
  }
}
