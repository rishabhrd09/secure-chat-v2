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
  alert_email = "operator@example.org"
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

run "a_stopped_server_sends_an_email" {
  command = plan
  assert {
    condition     = aws_cloudwatch_metric_alarm.server_down[0].treat_missing_data == "breaching"
    error_message = "A stopped instance reports nothing, so missing data must raise the alarm."
  }
  assert {
    condition     = aws_sns_topic_subscription.operator[0].endpoint == "operator@example.org"
    error_message = "Nobody is subscribed to the alerts."
  }
}

run "the_server_gets_every_script_and_unit" {
  command = plan
  assert {
    condition = length(setsubtract([
      "Caddyfile", "compose.yaml", "postgres/initdb/10-roles.sh",
      "bin/secure-chat-admin", "bin/secure-chat-backup", "bin/secure-chat-deploy",
      "bin/secure-chat-restore", "bin/secure-chat-secrets",
      "systemd/secure-chat.service", "systemd/secure-chat-alert@.service",
      "systemd/secure-chat-backup.service", "systemd/secure-chat-backup.timer",
    ], local.stack_files)) == 0
    error_message = "A file that the server needs is not uploaded."
  }
}
