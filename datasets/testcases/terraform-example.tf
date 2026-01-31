# Terraform Example - Vulnerable Configuration
# This file contains intentional security issues for testing

provider "aws" {
  region = "us-east-1"
}

# Overly permissive security group
resource "aws_security_group" "web" {
  name        = "web-sg"
  description = "Web server security group"

  # Allow HTTP from anywhere
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # CRITICAL: Open to world
  }

  # Allow HTTPS from anywhere
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # CRITICAL: Open to world
  }

  # Allow SSH from anywhere (bad practice)
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # CRITICAL: SSH open to world
  }
}

# Publicly accessible RDS instance
resource "aws_db_instance" "database" {
  identifier           = "production-db"
  allocated_storage    = 100
  engine              = "postgres"
  engine_version      = "13.7"
  instance_class      = "db.t3.medium"
  db_name             = "production"
  username            = "admin"
  password            = "hardcoded_password_123"  # CRITICAL: Hardcoded password
  publicly_accessible = true                       # CRITICAL: Publicly accessible
  storage_encrypted   = false                      # HIGH: Not encrypted
  skip_final_snapshot = true
}

# S3 bucket with public access
resource "aws_s3_bucket" "data" {
  bucket = "company-sensitive-data"
  acl    = "public-read"  # HIGH: Publicly readable
}

# EC2 instance without IAM role
resource "aws_instance" "web" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.medium"
  
  # No IAM instance profile attached
  # This means the instance cannot use AWS services securely
}

# Unpinned module version
module "vpc" {
  source = "terraform-aws-modules/vpc/aws"
  # No version specified - will use latest
  
  name = "production-vpc"
  cidr = "10.0.0.0/16"
}
