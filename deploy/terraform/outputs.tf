output "elastic_ip" {
  description = "Point the domain (DuckDNS) at this address."
  value       = aws_eip.relay.public_ip
}

output "url" {
  value = "https://${var.domain}"
}

output "ecr_repository_url" {
  description = "Push the relay image here (if create_ecr_repository is true)."
  value       = var.create_ecr_repository ? aws_ecr_repository.relay[0].repository_url : null
}

output "bucket" {
  description = "Stack config (config/) and database backups (backups/)."
  value       = aws_s3_bucket.relay.id
}

output "instance_id" {
  value = local.launch ? aws_instance.relay[0].id : null
}

output "invite_token_command" {
  description = "Prints the invite token (generated on the instance at first boot)."
  value       = "aws ssm get-parameter --region ${var.region} --name ${local.ssm_prefix}/invite_token --with-decryption --query Parameter.Value --output text"
}

output "deploy_command" {
  description = "Applies new stack files or a new relay_image after `terraform apply`."
  value = local.launch ? join(" ", [
    "aws ssm send-command --region ${var.region}",
    "--instance-ids ${aws_instance.relay[0].id}",
    "--document-name AWS-RunShellScript",
    "--comment 'secure-chat deploy'",
    "--parameters 'commands=[\"/usr/local/bin/secure-chat-deploy\"]'",
  ]) : null
}

output "shell_command" {
  description = "Opens a root-capable shell on the host through Session Manager (no SSH)."
  value       = local.launch ? "aws ssm start-session --region ${var.region} --target ${aws_instance.relay[0].id}" : null
}

output "next_step" {
  value = local.launch ? "Wait 3-5 minutes, then run: python scripts/smoke_test.py --url https://${var.domain}" : "Set ${var.domain} to ${aws_eip.relay.public_ip} in DuckDNS, push the image, then apply again with relay_image set."
}
