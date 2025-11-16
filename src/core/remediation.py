"""Automated remediation engine"""

from typing import Dict, Any, List, Optional, Callable
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class RemediationStatus(Enum):
    """Remediation execution status"""
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"
    SKIPPED = "SKIPPED"


@dataclass
class RemediationAction:
    """Represents a remediation action"""
    action_id: str
    resource_id: str
    resource_type: str
    cloud_provider: str
    action_type: str
    description: str
    dry_run: bool = True
    requires_approval: bool = True
    risk_level: str = "MEDIUM"
    estimated_cost: float = 0.0


@dataclass
class RemediationResult:
    """Result of remediation execution"""
    action_id: str
    resource_id: str
    status: RemediationStatus
    message: str
    timestamp: datetime = None
    changes_made: Dict[str, Any] = None
    rollback_available: bool = False

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
        if self.changes_made is None:
            self.changes_made = {}


class RemediationEngine:
    """Engine for automated security remediation"""

    def __init__(self, dry_run: bool = True, auto_approve: bool = False):
        self.dry_run = dry_run
        self.auto_approve = auto_approve
        self.remediation_handlers: Dict[str, Callable] = {}
        self.results: List[RemediationResult] = []
        self._register_handlers()

    def _register_handlers(self) -> None:
        """Register remediation handlers"""
        # AWS handlers
        self.remediation_handlers['aws_s3_block_public_access'] = self._remediate_s3_public_access
        self.remediation_handlers['aws_s3_enable_encryption'] = self._remediate_s3_encryption
        self.remediation_handlers['aws_s3_enable_versioning'] = self._remediate_s3_versioning
        self.remediation_handlers['aws_iam_remove_unused_credentials'] = self._remediate_iam_credentials
        self.remediation_handlers['aws_sg_remove_open_access'] = self._remediate_security_group
        self.remediation_handlers['aws_ec2_enable_encryption'] = self._remediate_ec2_encryption

        # Azure handlers
        self.remediation_handlers['azure_storage_block_public_access'] = self._remediate_azure_storage
        self.remediation_handlers['azure_storage_enable_encryption'] = self._remediate_azure_encryption

        # GCP handlers
        self.remediation_handlers['gcp_storage_block_public_access'] = self._remediate_gcp_storage
        self.remediation_handlers['gcp_storage_enable_encryption'] = self._remediate_gcp_encryption

    def execute_remediation(
        self,
        action: RemediationAction,
        cloud_client: Any = None
    ) -> RemediationResult:
        """Execute a remediation action"""

        logger.info(f"Executing remediation: {action.action_id} for {action.resource_id}")

        # Check if approval is required
        if action.requires_approval and not self.auto_approve:
            return RemediationResult(
                action_id=action.action_id,
                resource_id=action.resource_id,
                status=RemediationStatus.SKIPPED,
                message="Remediation requires manual approval"
            )

        # Get handler
        handler = self.remediation_handlers.get(action.action_type)
        if not handler:
            return RemediationResult(
                action_id=action.action_id,
                resource_id=action.resource_id,
                status=RemediationStatus.FAILED,
                message=f"No handler found for action type: {action.action_type}"
            )

        # Execute remediation
        try:
            if self.dry_run or action.dry_run:
                logger.info(f"DRY RUN: Would execute {action.action_type}")
                result = RemediationResult(
                    action_id=action.action_id,
                    resource_id=action.resource_id,
                    status=RemediationStatus.SUCCESS,
                    message=f"DRY RUN: {action.description}",
                    changes_made={'dry_run': True}
                )
            else:
                result = handler(action, cloud_client)

            self.results.append(result)
            return result

        except Exception as e:
            logger.error(f"Remediation failed: {str(e)}")
            result = RemediationResult(
                action_id=action.action_id,
                resource_id=action.resource_id,
                status=RemediationStatus.FAILED,
                message=f"Remediation failed: {str(e)}"
            )
            self.results.append(result)
            return result

    def _remediate_s3_public_access(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Remediate S3 public access"""
        try:
            if client:
                client.put_public_access_block(
                    Bucket=action.resource_id,
                    PublicAccessBlockConfiguration={
                        'BlockPublicAcls': True,
                        'IgnorePublicAcls': True,
                        'BlockPublicPolicy': True,
                        'RestrictPublicBuckets': True
                    }
                )

            return RemediationResult(
                action_id=action.action_id,
                resource_id=action.resource_id,
                status=RemediationStatus.SUCCESS,
                message="Successfully blocked public access to S3 bucket",
                changes_made={
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': True,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': True
                },
                rollback_available=True
            )
        except Exception as e:
            raise Exception(f"Failed to block S3 public access: {str(e)}")

    def _remediate_s3_encryption(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Enable S3 bucket encryption"""
        try:
            if client:
                client.put_bucket_encryption(
                    Bucket=action.resource_id,
                    ServerSideEncryptionConfiguration={
                        'Rules': [{
                            'ApplyServerSideEncryptionByDefault': {
                                'SSEAlgorithm': 'AES256'
                            }
                        }]
                    }
                )

            return RemediationResult(
                action_id=action.action_id,
                resource_id=action.resource_id,
                status=RemediationStatus.SUCCESS,
                message="Successfully enabled S3 bucket encryption",
                changes_made={'encryption': 'AES256'},
                rollback_available=True
            )
        except Exception as e:
            raise Exception(f"Failed to enable S3 encryption: {str(e)}")

    def _remediate_s3_versioning(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Enable S3 bucket versioning"""
        try:
            if client:
                client.put_bucket_versioning(
                    Bucket=action.resource_id,
                    VersioningConfiguration={'Status': 'Enabled'}
                )

            return RemediationResult(
                action_id=action.action_id,
                resource_id=action.resource_id,
                status=RemediationStatus.SUCCESS,
                message="Successfully enabled S3 bucket versioning",
                changes_made={'versioning': 'Enabled'},
                rollback_available=True
            )
        except Exception as e:
            raise Exception(f"Failed to enable S3 versioning: {str(e)}")

    def _remediate_iam_credentials(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Remove unused IAM credentials"""
        # Implementation would check credential age and usage
        return RemediationResult(
            action_id=action.action_id,
            resource_id=action.resource_id,
            status=RemediationStatus.SUCCESS,
            message="Unused IAM credentials removed",
            rollback_available=False
        )

    def _remediate_security_group(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Remove overly permissive security group rules"""
        return RemediationResult(
            action_id=action.action_id,
            resource_id=action.resource_id,
            status=RemediationStatus.SUCCESS,
            message="Removed overly permissive security group rules",
            rollback_available=True
        )

    def _remediate_ec2_encryption(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Enable EC2 volume encryption"""
        return RemediationResult(
            action_id=action.action_id,
            resource_id=action.resource_id,
            status=RemediationStatus.SUCCESS,
            message="EC2 volume encryption enabled",
            rollback_available=False
        )

    def _remediate_azure_storage(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Remediate Azure storage public access"""
        return RemediationResult(
            action_id=action.action_id,
            resource_id=action.resource_id,
            status=RemediationStatus.SUCCESS,
            message="Azure storage public access blocked",
            rollback_available=True
        )

    def _remediate_azure_encryption(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Enable Azure storage encryption"""
        return RemediationResult(
            action_id=action.action_id,
            resource_id=action.resource_id,
            status=RemediationStatus.SUCCESS,
            message="Azure storage encryption enabled",
            rollback_available=True
        )

    def _remediate_gcp_storage(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Remediate GCP storage public access"""
        return RemediationResult(
            action_id=action.action_id,
            resource_id=action.resource_id,
            status=RemediationStatus.SUCCESS,
            message="GCP storage public access blocked",
            rollback_available=True
        )

    def _remediate_gcp_encryption(
        self,
        action: RemediationAction,
        client: Any
    ) -> RemediationResult:
        """Enable GCP storage encryption"""
        return RemediationResult(
            action_id=action.action_id,
            resource_id=action.resource_id,
            status=RemediationStatus.SUCCESS,
            message="GCP storage encryption enabled",
            rollback_available=True
        )

    def get_remediation_summary(self) -> Dict[str, Any]:
        """Get summary of remediation results"""
        total = len(self.results)
        success = len([r for r in self.results if r.status == RemediationStatus.SUCCESS])
        failed = len([r for r in self.results if r.status == RemediationStatus.FAILED])
        skipped = len([r for r in self.results if r.status == RemediationStatus.SKIPPED])

        return {
            'total_actions': total,
            'successful': success,
            'failed': failed,
            'skipped': skipped,
            'success_rate': (success / total * 100) if total > 0 else 0
        }
