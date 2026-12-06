terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
  # State is kept locally for this capstone. It contains the generated API key,
  # so it is git-ignored. A team would use an encrypted S3 backend with locking.
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      project    = "parcelpoint"
      managed_by = "terraform"
    }
  }
}
