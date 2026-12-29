terraform {
  required_version = ">= 1.9.0"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0.0"
    }
  }
}

provider "oci" {
  tenancy_ocid = var.tenancy_ocid
  region       = var.region
}

variable "tenancy_ocid" {
  description = "Tenancy OCID. Only needed for a real plan or apply."
  type        = string

  validation {
    condition     = startswith(var.tenancy_ocid, "ocid1.tenancy.")
    error_message = "the tenancy OCID must start with ocid1.tenancy."
  }
}

variable "region" {
  description = "Region identifier, for example ap-mumbai-1."
  type        = string
}

variable "compartment_id" {
  description = "Compartment for the vault, the key and the secret."
  type        = string

  validation {
    condition     = startswith(var.compartment_id, "ocid1.")
    error_message = "the compartment id must look like an OCID."
  }
}

variable "vault_name" {
  description = "Display name of the vault."
  type        = string
  default     = "app-vault"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,40}$", var.vault_name))
    error_message = "the vault name is lower case letters, digits and dashes."
  }
}

variable "key_name" {
  description = "Display name of the master key."
  type        = string
  default     = "orders-master"
}

variable "protection_mode" {
  description = "HSM, SOFTWARE or EXTERNAL."
  type        = string
  default     = "HSM"

  validation {
    condition     = contains(["HSM", "SOFTWARE", "EXTERNAL"], var.protection_mode)
    error_message = "the protection mode is HSM, SOFTWARE or EXTERNAL."
  }
}

variable "key_length" {
  description = "Key length in bits."
  type        = number
  default     = 256

  validation {
    condition     = contains([128, 192, 256, 384, 512], var.key_length)
    error_message = "an AES key is 128, 192, 256, 384 or 512 bits."
  }
}

variable "rotation_interval_days" {
  description = "Days between rotations. The audit refuses anything over 365."
  type        = number
  default     = 90

  validation {
    condition     = var.rotation_interval_days >= 1 && var.rotation_interval_days <= 365
    error_message = "the rotation interval is between 1 and 365 days."
  }
}

variable "secret_name" {
  description = "Name of the secret the applications read."
  type        = string
  default     = "db-password"
}

variable "secret_rotation_interval" {
  description = "Rotation interval for the secret, as an ISO 8601 duration."
  type        = string
  default     = "P30D"

  validation {
    condition     = can(regex("^P[1-9][0-9]?D$", var.secret_rotation_interval))
    error_message = "the secret rotation interval is P<n>D, between one and ninety-nine days."
  }
}

variable "rotation_function_id" {
  description = "Function that rotates the secret."
  type        = string

  validation {
    condition     = startswith(var.rotation_function_id, "ocid1.fnfunc.")
    error_message = "the rotation target is a function OCID."
  }
}

variable "secret_content" {
  description = "Initial secret value. Supplied out of band, never committed."
  type        = string
  sensitive   = true
  default     = "change-me-before-use"

  validation {
    condition     = length(var.secret_content) >= 12
    error_message = "the initial secret content is at least 12 characters."
  }
}

resource "oci_kms_vault" "this" {
  compartment_id = var.compartment_id
  display_name   = var.vault_name
  vault_type     = "DEFAULT"

  freeform_tags = {
    managed_by = "vault-key-rotation-audit"
  }
}

# Automatic rotation is the finding ROT001 reports, so the key this plan creates
# always carries an interval inside the year the audit allows.
resource "oci_kms_key" "this" {
  compartment_id           = var.compartment_id
  display_name             = var.key_name
  management_endpoint      = oci_kms_vault.this.management_endpoint
  protection_mode          = var.protection_mode
  is_auto_rotation_enabled = true

  key_shape {
    algorithm = "AES"
    length    = var.key_length
  }

  auto_key_rotation_details {
    rotation_interval_in_days = var.rotation_interval_days
  }

  freeform_tags = {
    managed_by = "vault-key-rotation-audit"
  }
}

resource "oci_vault_secret" "this" {
  compartment_id = var.compartment_id
  secret_name    = var.secret_name
  vault_id       = oci_kms_vault.this.id
  key_id         = oci_kms_key.this.id
  description    = "Read by the application pool"

  secret_content {
    content_type = "BASE64"
    content      = base64encode(var.secret_content)
    stage        = "CURRENT"
  }

  rotation_config {
    is_scheduled_rotation_enabled = true
    rotation_interval             = var.secret_rotation_interval

    target_system_details {
      target_system_type = "FUNCTION"
      function_id        = var.rotation_function_id
    }
  }

  freeform_tags = {
    managed_by = "vault-key-rotation-audit"
  }
}

output "vault_id" {
  description = "OCID of the vault."
  value       = oci_kms_vault.this.id
}

output "key_id" {
  description = "OCID of the master key."
  value       = oci_kms_key.this.id
}

output "key_rotation_days" {
  description = "Rotation interval in force on the key."
  value       = var.rotation_interval_days
}

output "secret_rotation_interval" {
  description = "Rotation interval in force on the secret."
  value       = var.secret_rotation_interval
}

output "auto_rotation_enabled" {
  description = "Whether the key rotates on its own."
  value       = oci_kms_key.this.is_auto_rotation_enabled
}
