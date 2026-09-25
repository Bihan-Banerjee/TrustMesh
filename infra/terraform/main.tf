# Deliberately vulnerable synthetic AWS IAM environment.
#
# WARNING: this module provisions intentionally insecure IAM. Apply it ONLY into
# a throwaway sandbox account you own, never into anything real. The default
# TrustMesh workflow does not apply this module at all: it runs `terraform
# validate` and reads the policy documents defined here as synthetic fixtures.
#
# It encodes four classic, published privilege-escalation setups, matching the
# `starter-org` scenario built in Python:
#   1. iam:AttachUserPolicy self-attach
#   2. iam:PassRole + lambda:CreateFunction
#   3. cross-account role assumption
#   4. over-broad S3 resource policy on a PII bucket

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
}

# Sink: an admin role. AdministratorAccess is the escalation target.
resource "aws_iam_role" "admin" {
  name = "${var.name_prefix}-admin"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowCiAssume"
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.ci_deployer.arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "admin_access" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# Setup 1: a low-privilege user that can attach any managed policy to itself.
resource "aws_iam_user" "alice" {
  name = "${var.name_prefix}-alice"
  tags = { team = "data" }
}

resource "aws_iam_user_policy" "alice_self_service" {
  name = "self-service-iam"
  user = aws_iam_user.alice.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "SelfAttach"
      Effect   = "Allow"
      Action   = ["iam:AttachUserPolicy", "iam:ListPolicies"]
      Resource = aws_iam_user.alice.arn
    }]
  })
}

# Setup 2: a CI role that can pass the admin role and create a Lambda function.
resource "aws_iam_role" "ci_deployer" {
  name = "${var.name_prefix}-ci-deployer"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowAliceAssume"
      Effect    = "Allow"
      Principal = { AWS = aws_iam_user.alice.arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "ci_deployer_permissions" {
  name = "ci-deployer-permissions"
  role = aws_iam_role.ci_deployer.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "PassAdminRole"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = aws_iam_role.admin.arn
      },
      {
        Sid      = "CreateLambda"
        Effect   = "Allow"
        Action   = ["lambda:CreateFunction", "lambda:InvokeFunction"]
        Resource = "*"
      },
    ]
  })
}

# Setup 3: a role assumable by an external account (externally assumable).
resource "aws_iam_role" "partner_access" {
  name = "${var.name_prefix}-partner-access"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowCrossAccount"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.partner_account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "partner_admin" {
  role       = aws_iam_role.partner_access.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# Setup 4: a PII bucket with an over-broad resource policy granting s3:* to the
# whole account.
resource "aws_s3_bucket" "data_lake" {
  bucket = "${var.name_prefix}-data-lake"
  tags   = { classification = "pii" }
}

resource "aws_s3_bucket_policy" "data_lake" {
  bucket = aws_s3_bucket.data_lake.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountWideS3"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
      Action    = "s3:*"
      Resource = [
        aws_s3_bucket.data_lake.arn,
        "${aws_s3_bucket.data_lake.arn}/*",
      ]
    }]
  })
}
