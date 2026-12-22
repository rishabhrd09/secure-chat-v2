# What the operator hears about by email: a server that stopped, a backup or a start-up
# that failed, and a bill that grows. Without alert_email nobody is told.

# Not encrypted with the stack's key: a message says only which unit failed, and leaves as
# ordinary email. CloudWatch would need the right to use the key that protects the backups.
#trivy:ignore:AWS-0095
resource "aws_sns_topic" "alerts" {
  name = "${var.name}-alerts"
}

# AWS first sends a mail with a confirmation link. Nothing else arrives until it is clicked.
resource "aws_sns_topic_subscription" "operator" {
  count = var.alert_email != "" ? 1 : 0

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# EC2 checks the machine and its network every minute. A stopped instance reports nothing,
# so missing data counts as a failure too.
resource "aws_cloudwatch_metric_alarm" "server_down" {
  count = local.launch ? 1 : 0

  alarm_name          = "${var.name}-server-down"
  alarm_description   = "The server failed its status checks, or reported nothing, for 5 minutes."
  namespace           = "AWS/EC2"
  metric_name         = "StatusCheckFailed"
  dimensions          = { InstanceId = aws_instance.relay[0].id }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 1
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}

resource "aws_budgets_budget" "monthly" {
  count = var.alert_email != "" ? 1 : 0

  name         = "${var.name}-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}
