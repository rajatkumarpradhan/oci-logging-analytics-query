# The provider is mocked, so the plan runs without credentials or a tenancy.
mock_provider "oci" {}

variables {
  tenancy_ocid            = "ocid1.tenancy.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  region                  = "ap-mumbai-1"
  compartment_id          = "ocid1.compartment.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  vcn_id                  = "ocid1.vcn.oc1.ap-mumbai-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  log_analytics_namespace = "exampletenancy"
}

run "plans_two_logs_in_one_group" {
  command = plan

  assert {
    condition     = output.log_count == 2
    error_message = "the plan enables the flow log and the audit log."
  }

  assert {
    condition     = oci_logging_log.flowlogs.log_type == "SERVICE"
    error_message = "both logs are service logs, not custom logs."
  }

  assert {
    condition     = oci_logging_log.flowlogs.configuration[0].source[0].service == "flowlogs"
    error_message = "the first log reads the VCN flow log source."
  }

  assert {
    condition     = oci_logging_log.audit.configuration[0].source[0].resource == var.tenancy_ocid
    error_message = "audit logs hang off the tenancy."
  }
}

run "applies_the_retention_setting_to_every_log" {
  command = plan

  variables {
    retention_days = 180
  }

  assert {
    condition     = oci_logging_log.flowlogs.retention_duration == 180 && oci_logging_log.audit.retention_duration == 180
    error_message = "both logs follow the retention variable."
  }

  assert {
    condition     = output.retention_days == 180
    error_message = "the output reports the retention in force."
  }
}

run "the_saved_search_keeps_its_query" {
  command = plan

  variables {
    saved_search_query = "'Log Source' = 'OCI Audit Logs' | stats count() as n by 'Principal Name'"
  }

  assert {
    condition     = oci_logging_log_saved_search.rejects.query == "'Log Source' = 'OCI Audit Logs' | stats count() as n by 'Principal Name'"
    error_message = "the saved search stores the query it is given."
  }
}

run "can_skip_onboarding_a_namespace_that_exists" {
  command = plan

  variables {
    onboard_log_analytics = false
  }

  assert {
    condition     = oci_log_analytics_namespace.this.is_onboarded == false
    error_message = "onboarding follows the variable."
  }
}

run "rejects_a_short_retention" {
  command = plan

  variables {
    retention_days = 7
  }

  expect_failures = [var.retention_days]
}

run "rejects_a_retention_beyond_a_year" {
  command = plan

  variables {
    retention_days = 400
  }

  expect_failures = [var.retention_days]
}

run "rejects_a_log_group_name_with_capitals" {
  command = plan

  variables {
    log_group_name = "Platform-Logs"
  }

  expect_failures = [var.log_group_name]
}

run "rejects_an_empty_saved_search_query" {
  command = plan

  variables {
    saved_search_query = "   "
  }

  expect_failures = [var.saved_search_query]
}

run "rejects_a_namespace_with_a_dash" {
  command = plan

  variables {
    log_analytics_namespace = "example-tenancy"
  }

  expect_failures = [var.log_analytics_namespace]
}

run "rejects_a_compartment_that_is_not_an_ocid" {
  command = plan

  variables {
    compartment_id = "my-compartment"
  }

  expect_failures = [var.compartment_id]
}

run "rejects_a_vcn_that_is_not_an_ocid" {
  command = plan

  variables {
    vcn_id = "my-vcn"
  }

  expect_failures = [var.vcn_id]
}
