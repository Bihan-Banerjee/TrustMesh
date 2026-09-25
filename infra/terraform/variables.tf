variable "region" {
  description = "AWS region used only when the module is applied into a sandbox account."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix applied to all resource names to keep the sandbox namespaced."
  type        = string
  default     = "trustmesh-demo"
}

variable "partner_account_id" {
  description = "External account id trusted by the deliberately weak cross-account role."
  type        = string
  default     = "999988887777"
}
