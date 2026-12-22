# Run with `terraform test`. These need no AWS account: the provider is a stand-in, and
# nothing is created.
mock_provider "aws" {
  mock_data "aws_ec2_instance_type_offerings" {
    defaults = { locations = ["ap-south-1a"] }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
}

variables {
  domain      = "chat.example.org"
  relay_image = "ghcr.io/example/relay@sha256:0000000000000000000000000000000000000000000000000000000000000000"
}

# Root reads the image name from a file that the shell runs.
run "an_image_name_cannot_carry_a_command" {
  command = plan
  variables {
    relay_image = "relay$(id>&2)@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  }
  expect_failures = [var.relay_image]
}

run "an_image_without_a_digest_is_refused" {
  command = plan
  variables {
    relay_image = "ghcr.io/example/relay:latest"
  }
  expect_failures = [var.relay_image]
}

run "the_first_boot_script_cannot_carry_a_command" {
  command = plan
  variables {
    compose_version = "5.5.1$(id>&2)"
    compose_sha256  = { aarch64 = "$(id>&2)", x86_64 = "$(id>&2)" }
  }
  expect_failures = [var.compose_version, var.compose_sha256]
}

run "the_server_reads_only_its_own_parameters" {
  command = plan
  assert {
    condition = anytrue([
      for s in data.aws_iam_policy_document.relay.statement :
      s.effect == "Deny" && length(setsubtract(["ssm:GetParameter", "ssm:GetParameters"], s.actions)) == 0 &&
      s.not_resources == toset(["arn:aws:ssm:ap-south-1:123456789012:parameter/secure-chat/*"])
    ])
    error_message = "AmazonSSMManagedInstanceCore lets the role read every parameter in the account."
  }
}
