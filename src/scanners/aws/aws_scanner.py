"""Main AWS scanner orchestrator"""

import boto3
from typing import List, Dict, Any, Optional
from botocore.exceptions import ClientError, NoCredentialsError
import logging

from ...core.scanner import BaseScanner, ScanResult, Finding
from .s3_scanner import S3Scanner
from .iam_scanner import IAMScanner
from .ec2_scanner import EC2Scanner
from .vpc_scanner import VPCScanner
from .cost_scanner import CostOptimizationScanner

logger = logging.getLogger(__name__)


class AWSScanner(BaseScanner):
    """Main AWS security scanner"""

    def __init__(
        self,
        region: str = 'us-east-1',
        profile_name: Optional[str] = None,
        access_key: Optional[str] = None,
        secret_key: Optional[str] = None
    ):
        super().__init__('aws', region)
        self.profile_name = profile_name
        self.access_key = access_key
        self.secret_key = secret_key
        self.session = None
        self.account_id = None

        # Sub-scanners
        self.s3_scanner = None
        self.iam_scanner = None
        self.ec2_scanner = None
        self.vpc_scanner = None
        self.cost_scanner = None

    def authenticate(self) -> bool:
        """Authenticate with AWS"""
        try:
            if self.access_key and self.secret_key:
                self.session = boto3.Session(
                    aws_access_key_id=self.access_key,
                    aws_secret_access_key=self.secret_key,
                    region_name=self.region
                )
            elif self.profile_name:
                self.session = boto3.Session(
                    profile_name=self.profile_name,
                    region_name=self.region
                )
            else:
                self.session = boto3.Session(region_name=self.region)

            # Get account ID
            sts = self.session.client('sts')
            identity = sts.get_caller_identity()
            self.account_id = identity['Account']

            # Initialize sub-scanners
            self.s3_scanner = S3Scanner(self.session, self.region)
            self.iam_scanner = IAMScanner(self.session, self.region)
            self.ec2_scanner = EC2Scanner(self.session, self.region)
            self.vpc_scanner = VPCScanner(self.session, self.region)
            self.cost_scanner = CostOptimizationScanner(self.session, self.region)

            logger.info(f"Successfully authenticated with AWS account: {self.account_id}")
            return True

        except NoCredentialsError:
            logger.error("No AWS credentials found")
            return False
        except Exception as e:
            logger.error(f"AWS authentication failed: {str(e)}")
            return False

    def scan(self, services: List[str] = None) -> ScanResult:
        """Execute comprehensive AWS security scan"""
        if not self.session:
            if not self.authenticate():
                raise Exception("Authentication failed")

        result = ScanResult(
            cloud_provider='aws',
            account_id=self.account_id,
            region=self.region,
            scan_type='comprehensive'
        )

        # Default to all services if none specified
        if not services:
            services = ['s3', 'iam', 'ec2', 'vpc', 'cost']

        logger.info(f"Starting AWS scan for services: {services}")

        # Scan S3
        if 's3' in services:
            logger.info("Scanning S3 buckets...")
            s3_findings = self.s3_scanner.scan()
            for finding in s3_findings:
                result.add_finding(finding)

        # Scan IAM
        if 'iam' in services:
            logger.info("Scanning IAM...")
            iam_findings = self.iam_scanner.scan()
            for finding in iam_findings:
                result.add_finding(finding)

        # Scan EC2
        if 'ec2' in services:
            logger.info("Scanning EC2 instances...")
            ec2_findings = self.ec2_scanner.scan()
            for finding in ec2_findings:
                result.add_finding(finding)

        # Scan VPC
        if 'vpc' in services:
            logger.info("Scanning VPC and security groups...")
            vpc_findings = self.vpc_scanner.scan()
            for finding in vpc_findings:
                result.add_finding(finding)

        # Cost optimization
        if 'cost' in services:
            logger.info("Analyzing cost optimization opportunities...")
            cost_findings = self.cost_scanner.scan()
            for finding in cost_findings:
                result.add_finding(finding)

        self.add_result(result)
        logger.info(f"AWS scan complete. Found {len(result.findings)} findings.")

        return result

    def get_resources(self) -> List[Dict[str, Any]]:
        """Get all AWS resources"""
        resources = []

        if self.s3_scanner:
            resources.extend(self.s3_scanner.get_resources())
        if self.iam_scanner:
            resources.extend(self.iam_scanner.get_resources())
        if self.ec2_scanner:
            resources.extend(self.ec2_scanner.get_resources())
        if self.vpc_scanner:
            resources.extend(self.vpc_scanner.get_resources())

        return resources
