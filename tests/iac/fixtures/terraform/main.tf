data "aws_caller_identity" "current" {}

resource "aws_iam_user" "dev" {
  name = "dev"
}

data "aws_iam_policy_document" "assume_deployer" {
  statement {
    sid       = "AssumeDeployer"
    actions   = ["sts:AssumeRole"]
    resources = [module.iam.deployer_arn]
  }
}

resource "aws_iam_user_policy" "dev" {
  name   = "assume-deployer"
  user   = aws_iam_user.dev.name
  policy = data.aws_iam_policy_document.assume_deployer.json
}

resource "aws_s3_bucket" "data" {
  bucket = "acme-pii"
  tags = {
    sensitivity = "pii"
  }
}

resource "aws_iam_policy" "passrole" {
  name   = "ci-passrole"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }] })
}

resource "aws_iam_role" "ci" {
  name               = "ci"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "codebuild.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}

resource "aws_iam_role_policy_attachment" "ci_passrole" {
  role       = aws_iam_role.ci.name
  policy_arn = aws_iam_policy.passrole.arn
}

resource "aws_iam_role_policy_attachment" "ci_readonly" {
  role       = aws_iam_role.ci.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "ci_bucket" {
  name   = "bucket"
  role   = aws_iam_role.ci.name
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "${aws_s3_bucket.data.arn}/*" }] })
}

module "iam" {
  source = "./modules/iam"
}
