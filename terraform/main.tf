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
  description = "Compartment that owns the log group and the saved search."
  type        = string

  validation {
    condition     = startswith(var.compartment_id, "ocid1.")
    error_message = "the compartment id must look like an OCID."
  }
}

variable "vcn_id" {
  description = "VCN whose flow log is collected."
  type        = string

  validation {
    condition     = startswith(var.vcn_id, "ocid1.")
    error_message = "the VCN id must look like an OCID."
  }
}

variable "log_group_name" {
  description = "Display name of the logging log group."
  type        = string
  default     = "platform-logs"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,40}$", var.log_group_name))
    error_message = "the log group name is lower case letters, digits and dashes."
  }
}

variable "retention_days" {
  description = "How long the service logs are kept."
  type        = number
  default     = 90

  validation {
    condition     = var.retention_days >= 30 && var.retention_days <= 365
    error_message = "retention is between 30 and 365 days."
  }
}

variable "log_analytics_namespace" {
  description = "Log Analytics namespace of the tenancy, usually the tenancy name."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]{2,40}$", var.log_analytics_namespace))
    error_message = "the namespace is lower case letters, digits and underscores."
  }
}

variable "onboard_log_analytics" {
  description = "Whether this plan should onboard the namespace. Set false when it already is."
  type        = bool
  default     = true
}

variable "saved_search_query" {
  description = "The query the saved search keeps."
  type        = string
  default     = "'Log Source' = 'OCI VCN Flow Logs' and 'Action' = 'REJECT' | stats count() as rejected by 'Destination IP' | sort -rejected | head 25"

  validation {
    condition     = length(trimspace(var.saved_search_query)) > 0
    error_message = "a saved search needs a query."
  }
}

# One log group holds every service log this stack collects, so retention and
# access are decided in one place.
resource "oci_logging_log_group" "platform" {
  compartment_id = var.compartment_id
  display_name   = var.log_group_name
  description    = "Service logs collected for Log Analytics."

  freeform_tags = {
    managed_by = "logging-analytics-query"
  }
}

# VCN flow logs are the source most of the saved queries read.
resource "oci_logging_log" "flowlogs" {
  log_group_id       = oci_logging_log_group.platform.id
  display_name       = "vcn-flow-logs"
  log_type           = "SERVICE"
  is_enabled         = true
  retention_duration = var.retention_days

  configuration {
    source {
      category    = "all"
      resource    = var.vcn_id
      service     = "flowlogs"
      source_type = "OCISERVICE"
    }
  }

  freeform_tags = {
    managed_by = "logging-analytics-query"
  }
}

# Audit logs come from the tenancy itself, which is why the resource here is
# the tenancy OCID and not a compartment resource.
resource "oci_logging_log" "audit" {
  log_group_id       = oci_logging_log_group.platform.id
  display_name       = "audit-logs"
  log_type           = "SERVICE"
  is_enabled         = true
  retention_duration = var.retention_days

  configuration {
    source {
      category    = "all"
      resource    = var.tenancy_ocid
      service     = "audit"
      source_type = "OCISERVICE"
    }
  }

  freeform_tags = {
    managed_by = "logging-analytics-query"
  }
}

resource "oci_log_analytics_namespace" "this" {
  compartment_id = var.compartment_id
  namespace      = var.log_analytics_namespace
  is_onboarded   = var.onboard_log_analytics
}

resource "oci_log_analytics_log_analytics_log_group" "platform" {
  compartment_id = var.compartment_id
  namespace      = oci_log_analytics_namespace.this.namespace
  display_name   = var.log_group_name
  description    = "Log Analytics group for the collected service logs."

  freeform_tags = {
    managed_by = "logging-analytics-query"
  }
}

resource "oci_logging_log_saved_search" "rejects" {
  compartment_id = var.compartment_id
  name           = "rejected-destinations"
  description    = "Destinations that keep rejecting traffic, bounded to a day."
  query          = var.saved_search_query
}

output "log_group_id" {
  description = "OCID of the log group that holds the service logs."
  value       = oci_logging_log_group.platform.id
}

output "log_ids" {
  description = "OCIDs of the enabled service logs, keyed by display name."
  value = {
    (oci_logging_log.flowlogs.display_name) = oci_logging_log.flowlogs.id
    (oci_logging_log.audit.display_name)    = oci_logging_log.audit.id
  }
}

output "log_count" {
  description = "How many service logs the plan enables."
  value       = 2
}

output "retention_days" {
  description = "Retention applied to every log in the group."
  value       = var.retention_days
}

output "log_analytics_namespace" {
  description = "Namespace the log group lives in."
  value       = oci_log_analytics_namespace.this.namespace
}

output "saved_search_id" {
  description = "OCID of the saved search the dashboards read."
  value       = oci_logging_log_saved_search.rejects.id
}
