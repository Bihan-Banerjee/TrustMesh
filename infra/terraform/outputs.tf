output "alice_user_arn" {
  description = "The low-privilege user that can self-attach an admin policy."
  value       = aws_iam_user.alice.arn
}

output "ci_deployer_role_arn" {
  description = "The CI role with iam:PassRole plus lambda:CreateFunction."
  value       = aws_iam_role.ci_deployer.arn
}

output "admin_role_arn" {
  description = "The admin role that is the escalation target."
  value       = aws_iam_role.admin.arn
}

output "partner_access_role_arn" {
  description = "The externally assumable cross-account role."
  value       = aws_iam_role.partner_access.arn
}

output "data_lake_bucket" {
  description = "The PII bucket with the over-broad resource policy."
  value       = aws_s3_bucket.data_lake.bucket
}
