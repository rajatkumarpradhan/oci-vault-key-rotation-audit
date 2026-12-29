# The provider is mocked, so the plan runs without credentials or a tenancy.
mock_provider "oci" {}

variables {
  tenancy_ocid         = "ocid1.tenancy.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  region               = "ap-mumbai-1"
  compartment_id       = "ocid1.compartment.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  rotation_function_id = "ocid1.fnfunc.oc1.ap-mumbai-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

run "plans_a_rotating_key_and_secret" {
  command = plan

  assert {
    condition     = oci_kms_key.this.display_name == "orders-master"
    error_message = "the key keeps the default name."
  }

  assert {
    condition     = output.auto_rotation_enabled == true
    error_message = "the key rotates on its own."
  }

  assert {
    condition     = output.key_rotation_days == 90
    error_message = "the default rotation interval is 90 days."
  }

  assert {
    condition     = output.secret_rotation_interval == "P30D"
    error_message = "the secret rotates every thirty days."
  }
}

run "a_shorter_interval_is_carried_through" {
  command = plan

  variables {
    rotation_interval_days   = 30
    secret_rotation_interval = "P7D"
  }

  assert {
    condition     = output.key_rotation_days == 30
    error_message = "the key takes the interval it was given."
  }

  assert {
    condition     = output.secret_rotation_interval == "P7D"
    error_message = "the secret takes the interval it was given."
  }
}

run "a_vault_name_with_capitals_is_refused" {
  command = plan

  variables {
    vault_name = "App-Vault"
  }

  expect_failures = [var.vault_name]
}

run "an_unknown_protection_mode_is_refused" {
  command = plan

  variables {
    protection_mode = "MAGIC"
  }

  expect_failures = [var.protection_mode]
}

run "an_aes_key_of_the_wrong_length_is_refused" {
  command = plan

  variables {
    key_length = 200
  }

  expect_failures = [var.key_length]
}

run "a_rotation_interval_over_a_year_is_refused" {
  command = plan

  variables {
    rotation_interval_days = 366
  }

  expect_failures = [var.rotation_interval_days]
}

run "a_secret_interval_written_as_days_is_refused" {
  command = plan

  variables {
    secret_rotation_interval = "30 days"
  }

  expect_failures = [var.secret_rotation_interval]
}

run "a_rotation_function_that_is_not_a_function_is_refused" {
  command = plan

  variables {
    rotation_function_id = "ocid1.vaultsecret.oc1.ap-mumbai-1.aaaaaaaa"
  }

  expect_failures = [var.rotation_function_id]
}

run "a_compartment_that_is_not_an_ocid_is_refused" {
  command = plan

  variables {
    compartment_id = "security"
  }

  expect_failures = [var.compartment_id]
}
