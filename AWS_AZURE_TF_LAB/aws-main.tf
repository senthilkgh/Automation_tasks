terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# Exercise 1 — S3 bucket lifecycle
resource "aws_s3_bucket" "training" {
  bucket = "senthil-localstack-training"
}

# Exercise 2 — DynamoDB table + item
resource "aws_dynamodb_table" "servers" {
  name         = "servers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "hostname"

  attribute {
    name = "hostname"
    type = "S"
  }
}

# Run with:
#   cd examples/aws
#   tflocal init
#   tflocal apply -auto-approve
#   awslocal s3 ls
#   awslocal dynamodb list-tables
#   tflocal destroy -auto-approve
