terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

# Region is only used when this module is actually applied into a sandbox
# account. The synthetic-first workflow never applies it: `terraform validate`
# and the JSON policy documents are enough to feed TrustMesh.
provider "aws" {
  region = var.region
}
