"""S3 bucket security scanner"""

import boto3
from typing import List, Dict, Any
from botocore.exceptions import ClientError
import logging

from ...core.scanner import Finding, Severity, Status

logger = logging.getLogger(__name__)


class S3Scanner:
    """Scanner for S3 bucket security"""

    def __init__(self, session: boto3.Session, region: str):
        self.session = session
        self.region = region
        self.s3_client = session.client('s3')

    def scan(self) -> List[Finding]:
        """Scan all S3 buckets for security issues"""
        findings = []

        try:
            buckets = self.s3_client.list_buckets()['Buckets']
            logger.info(f"Found {len(buckets)} S3 buckets to scan")

            for bucket in buckets:
                bucket_name = bucket['Name']
                logger.debug(f"Scanning bucket: {bucket_name}")

                # Check public access
                findings.extend(self._check_public_access(bucket_name))

                # Check encryption
                findings.extend(self._check_encryption(bucket_name))

                # Check versioning
                findings.extend(self._check_versioning(bucket_name))

                # Check logging
                findings.extend(self._check_logging(bucket_name))

                # Check lifecycle policies
                findings.extend(self._check_lifecycle(bucket_name))

        except Exception as e:
            logger.error(f"Error scanning S3 buckets: {str(e)}")

        return findings

    def _check_public_access(self, bucket_name: str) -> List[Finding]:
        """Check if bucket has public access"""
        findings = []

        try:
            # Check public access block
            try:
                block_config = self.s3_client.get_public_access_block(
                    Bucket=bucket_name
                )['PublicAccessBlockConfiguration']

                if not all([
                    block_config.get('BlockPublicAcls', False),
                    block_config.get('IgnorePublicAcls', False),
                    block_config.get('BlockPublicPolicy', False),
                    block_config.get('RestrictPublicBuckets', False)
                ]):
                    findings.append(Finding(
                        resource_id=bucket_name,
                        resource_type='s3:bucket',
                        severity=Severity.CRITICAL,
                        status=Status.FAIL,
                        title='S3 Bucket Public Access Not Fully Blocked',
                        description=f'Bucket {bucket_name} does not have all public access blocks enabled',
                        recommendation='Enable all public access block settings for the S3 bucket',
                        compliance_standards=['CIS AWS 2.1.5'],
                        remediation_available=True,
                        metadata={'bucket_name': bucket_name, 'config': block_config}
                    ))
            except ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                    findings.append(Finding(
                        resource_id=bucket_name,
                        resource_type='s3:bucket',
                        severity=Severity.CRITICAL,
                        status=Status.FAIL,
                        title='S3 Bucket Missing Public Access Block',
                        description=f'Bucket {bucket_name} has no public access block configuration',
                        recommendation='Configure public access block for the S3 bucket',
                        compliance_standards=['CIS AWS 2.1.5'],
                        remediation_available=True,
                        metadata={'bucket_name': bucket_name}
                    ))

            # Check bucket ACL
            acl = self.s3_client.get_bucket_acl(Bucket=bucket_name)
            for grant in acl.get('Grants', []):
                grantee = grant.get('Grantee', {})
                if grantee.get('Type') == 'Group' and 'AllUsers' in grantee.get('URI', ''):
                    findings.append(Finding(
                        resource_id=bucket_name,
                        resource_type='s3:bucket',
                        severity=Severity.CRITICAL,
                        status=Status.FAIL,
                        title='S3 Bucket Publicly Accessible via ACL',
                        description=f'Bucket {bucket_name} is publicly accessible through ACL',
                        recommendation='Remove public access grants from bucket ACL',
                        compliance_standards=['CIS AWS 2.1.5'],
                        remediation_available=True,
                        metadata={'bucket_name': bucket_name}
                    ))

        except Exception as e:
            logger.error(f"Error checking public access for {bucket_name}: {str(e)}")

        return findings

    def _check_encryption(self, bucket_name: str) -> List[Finding]:
        """Check if bucket has encryption enabled"""
        findings = []

        try:
            try:
                self.s3_client.get_bucket_encryption(Bucket=bucket_name)
            except ClientError as e:
                if e.response['Error']['Code'] == 'ServerSideEncryptionConfigurationNotFoundError':
                    findings.append(Finding(
                        resource_id=bucket_name,
                        resource_type='s3:bucket',
                        severity=Severity.HIGH,
                        status=Status.FAIL,
                        title='S3 Bucket Encryption Not Enabled',
                        description=f'Bucket {bucket_name} does not have default encryption enabled',
                        recommendation='Enable default encryption (AES-256 or KMS) for the S3 bucket',
                        compliance_standards=['CIS AWS 2.1.1'],
                        remediation_available=True,
                        metadata={'bucket_name': bucket_name}
                    ))
        except Exception as e:
            logger.error(f"Error checking encryption for {bucket_name}: {str(e)}")

        return findings

    def _check_versioning(self, bucket_name: str) -> List[Finding]:
        """Check if bucket has versioning enabled"""
        findings = []

        try:
            versioning = self.s3_client.get_bucket_versioning(Bucket=bucket_name)
            if versioning.get('Status') != 'Enabled':
                findings.append(Finding(
                    resource_id=bucket_name,
                    resource_type='s3:bucket',
                    severity=Severity.MEDIUM,
                    status=Status.FAIL,
                    title='S3 Bucket Versioning Not Enabled',
                    description=f'Bucket {bucket_name} does not have versioning enabled',
                    recommendation='Enable versioning for the S3 bucket to protect against accidental deletion',
                    compliance_standards=['CIS AWS 2.1.3'],
                    remediation_available=True,
                    metadata={'bucket_name': bucket_name}
                ))
        except Exception as e:
            logger.error(f"Error checking versioning for {bucket_name}: {str(e)}")

        return findings

    def _check_logging(self, bucket_name: str) -> List[Finding]:
        """Check if bucket has logging enabled"""
        findings = []

        try:
            try:
                logging_config = self.s3_client.get_bucket_logging(Bucket=bucket_name)
                if 'LoggingEnabled' not in logging_config:
                    findings.append(Finding(
                        resource_id=bucket_name,
                        resource_type='s3:bucket',
                        severity=Severity.LOW,
                        status=Status.FAIL,
                        title='S3 Bucket Logging Not Enabled',
                        description=f'Bucket {bucket_name} does not have access logging enabled',
                        recommendation='Enable access logging for the S3 bucket',
                        compliance_standards=['CIS AWS 2.1.3'],
                        remediation_available=False,
                        metadata={'bucket_name': bucket_name}
                    ))
            except Exception:
                pass
        except Exception as e:
            logger.error(f"Error checking logging for {bucket_name}: {str(e)}")

        return findings

    def _check_lifecycle(self, bucket_name: str) -> List[Finding]:
        """Check if bucket has lifecycle policies for cost optimization"""
        findings = []

        try:
            try:
                self.s3_client.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            except ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchLifecycleConfiguration':
                    findings.append(Finding(
                        resource_id=bucket_name,
                        resource_type='s3:bucket',
                        severity=Severity.INFO,
                        status=Status.WARNING,
                        title='S3 Bucket Missing Lifecycle Policy',
                        description=f'Bucket {bucket_name} does not have lifecycle policies configured',
                        recommendation='Configure lifecycle policies to transition old data to cheaper storage classes',
                        compliance_standards=[],
                        remediation_available=False,
                        metadata={'bucket_name': bucket_name},
                        cost_impact=0.0
                    ))
        except Exception as e:
            logger.error(f"Error checking lifecycle for {bucket_name}: {str(e)}")

        return findings

    def get_resources(self) -> List[Dict[str, Any]]:
        """Get all S3 buckets"""
        try:
            buckets = self.s3_client.list_buckets()['Buckets']
            return [{'type': 's3:bucket', 'id': b['Name']} for b in buckets]
        except Exception as e:
            logger.error(f"Error getting S3 resources: {str(e)}")
            return []
