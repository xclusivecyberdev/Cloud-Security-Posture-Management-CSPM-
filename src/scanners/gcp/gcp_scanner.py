"""Main GCP scanner"""

from google.cloud import storage
from google.cloud import compute_v1
from google.oauth2 import service_account
import google.auth
from typing import List, Dict, Any, Optional
import logging

from ...core.scanner import BaseScanner, ScanResult, Finding, Severity, Status

logger = logging.getLogger(__name__)


class GCPScanner(BaseScanner):
    """Main GCP security scanner"""

    def __init__(
        self,
        project_id: str,
        credentials_path: Optional[str] = None,
        region: str = 'us-central1'
    ):
        super().__init__('gcp', region)
        self.project_id = project_id
        self.credentials_path = credentials_path
        self.credentials = None

        # Clients
        self.storage_client = None
        self.compute_client = None

    def authenticate(self) -> bool:
        """Authenticate with GCP"""
        try:
            if self.credentials_path:
                self.credentials = service_account.Credentials.from_service_account_file(
                    self.credentials_path
                )
            else:
                self.credentials, _ = google.auth.default()

            # Initialize clients
            self.storage_client = storage.Client(
                project=self.project_id,
                credentials=self.credentials
            )
            self.compute_client = compute_v1.InstancesClient(credentials=self.credentials)

            logger.info(f"Successfully authenticated with GCP project: {self.project_id}")
            return True

        except Exception as e:
            logger.error(f"GCP authentication failed: {str(e)}")
            return False

    def scan(self, services: List[str] = None) -> ScanResult:
        """Execute comprehensive GCP security scan"""
        if not self.credentials:
            if not self.authenticate():
                raise Exception("Authentication failed")

        result = ScanResult(
            cloud_provider='gcp',
            account_id=self.project_id,
            region=self.region,
            scan_type='comprehensive'
        )

        if not services:
            services = ['storage', 'compute', 'iam']

        logger.info(f"Starting GCP scan for services: {services}")

        # Scan Cloud Storage
        if 'storage' in services:
            logger.info("Scanning Cloud Storage buckets...")
            storage_findings = self._scan_storage_buckets()
            for finding in storage_findings:
                result.add_finding(finding)

        # Scan Compute instances
        if 'compute' in services:
            logger.info("Scanning Compute Engine instances...")
            compute_findings = self._scan_compute_instances()
            for finding in compute_findings:
                result.add_finding(finding)

        # Scan IAM
        if 'iam' in services:
            logger.info("Scanning IAM policies...")
            iam_findings = self._scan_iam_policies()
            for finding in iam_findings:
                result.add_finding(finding)

        self.add_result(result)
        logger.info(f"GCP scan complete. Found {len(result.findings)} findings.")

        return result

    def _scan_storage_buckets(self) -> List[Finding]:
        """Scan GCP Cloud Storage buckets"""
        findings = []

        try:
            buckets = list(self.storage_client.list_buckets())
            logger.info(f"Found {len(buckets)} Cloud Storage buckets to scan")

            for bucket in buckets:
                bucket_name = bucket.name

                # Check public access
                policy = bucket.get_iam_policy()
                is_public = False

                for binding in policy.bindings:
                    for member in binding.get('members', []):
                        if member in ['allUsers', 'allAuthenticatedUsers']:
                            is_public = True
                            findings.append(Finding(
                                resource_id=bucket_name,
                                resource_type='gcp:storage-bucket',
                                severity=Severity.CRITICAL,
                                status=Status.FAIL,
                                title='Cloud Storage Bucket Publicly Accessible',
                                description=f'Bucket {bucket_name} has public access',
                                recommendation='Remove public access from Cloud Storage bucket',
                                compliance_standards=['CIS GCP 5.1'],
                                remediation_available=True,
                                metadata={
                                    'bucket_name': bucket_name,
                                    'member': member
                                }
                            ))

                # Check uniform bucket-level access
                if not bucket.iam_configuration.uniform_bucket_level_access_enabled:
                    findings.append(Finding(
                        resource_id=bucket_name,
                        resource_type='gcp:storage-bucket',
                        severity=Severity.MEDIUM,
                        status=Status.WARNING,
                        title='Uniform Bucket-Level Access Not Enabled',
                        description=f'Bucket {bucket_name} does not have uniform bucket-level access enabled',
                        recommendation='Enable uniform bucket-level access for better access control',
                        compliance_standards=['CIS GCP 5.2'],
                        remediation_available=True,
                        metadata={'bucket_name': bucket_name}
                    ))

                # Check versioning
                if not bucket.versioning_enabled:
                    findings.append(Finding(
                        resource_id=bucket_name,
                        resource_type='gcp:storage-bucket',
                        severity=Severity.MEDIUM,
                        status=Status.WARNING,
                        title='Cloud Storage Bucket Versioning Not Enabled',
                        description=f'Bucket {bucket_name} does not have versioning enabled',
                        recommendation='Enable versioning to protect against accidental deletion',
                        compliance_standards=[],
                        remediation_available=True,
                        metadata={'bucket_name': bucket_name}
                    ))

                # Check logging
                if not bucket.logging:
                    findings.append(Finding(
                        resource_id=bucket_name,
                        resource_type='gcp:storage-bucket',
                        severity=Severity.LOW,
                        status=Status.WARNING,
                        title='Cloud Storage Bucket Logging Not Enabled',
                        description=f'Bucket {bucket_name} does not have access logging enabled',
                        recommendation='Enable access logging for audit trail',
                        compliance_standards=[],
                        remediation_available=False,
                        metadata={'bucket_name': bucket_name}
                    ))

        except Exception as e:
            logger.error(f"Error scanning Cloud Storage buckets: {str(e)}")

        return findings

    def _scan_compute_instances(self) -> List[Finding]:
        """Scan GCP Compute Engine instances"""
        findings = []

        try:
            zones = ['us-central1-a', 'us-central1-b', 'us-east1-b', 'us-west1-a']

            for zone in zones:
                try:
                    request = compute_v1.ListInstancesRequest(
                        project=self.project_id,
                        zone=zone
                    )
                    instances = list(self.compute_client.list(request=request))

                    for instance in instances:
                        instance_name = instance.name

                        # Check for public IP
                        has_public_ip = False
                        if instance.network_interfaces:
                            for interface in instance.network_interfaces:
                                if interface.access_configs:
                                    has_public_ip = True
                                    findings.append(Finding(
                                        resource_id=instance_name,
                                        resource_type='gcp:compute-instance',
                                        severity=Severity.MEDIUM,
                                        status=Status.WARNING,
                                        title='Compute Instance Has External IP',
                                        description=f'Instance {instance_name} has an external IP address',
                                        recommendation='Review if external IP is necessary',
                                        compliance_standards=['CIS GCP 4.9'],
                                        remediation_available=False,
                                        metadata={
                                            'instance_name': instance_name,
                                            'zone': zone
                                        }
                                    ))

                        # Check disk encryption
                        if instance.disks:
                            for disk in instance.disks:
                                if disk.boot:
                                    # GCP encrypts all disks by default, but check for customer-managed keys
                                    if not hasattr(disk, 'disk_encryption_key') or not disk.disk_encryption_key:
                                        findings.append(Finding(
                                            resource_id=instance_name,
                                            resource_type='gcp:compute-instance',
                                            severity=Severity.INFO,
                                            status=Status.WARNING,
                                            title='Compute Instance Not Using Customer-Managed Encryption Keys',
                                            description=f'Instance {instance_name} uses Google-managed encryption keys',
                                            recommendation='Consider using customer-managed encryption keys for additional control',
                                            compliance_standards=[],
                                            remediation_available=False,
                                            metadata={'instance_name': instance_name}
                                        ))

                        # Check for serial port access
                        if instance.metadata and instance.metadata.items:
                            for item in instance.metadata.items:
                                if item.key == 'serial-port-enable' and item.value == 'true':
                                    findings.append(Finding(
                                        resource_id=instance_name,
                                        resource_type='gcp:compute-instance',
                                        severity=Severity.MEDIUM,
                                        status=Status.FAIL,
                                        title='Serial Port Access Enabled',
                                        description=f'Instance {instance_name} has serial port access enabled',
                                        recommendation='Disable serial port access unless required',
                                        compliance_standards=['CIS GCP 4.5'],
                                        remediation_available=True,
                                        metadata={'instance_name': instance_name}
                                    ))

                except Exception as e:
                    logger.debug(f"Error scanning zone {zone}: {str(e)}")

        except Exception as e:
            logger.error(f"Error scanning Compute instances: {str(e)}")

        return findings

    def _scan_iam_policies(self) -> List[Finding]:
        """Scan GCP IAM policies"""
        findings = []

        try:
            # This is a simplified check
            # In production, you'd use google.cloud.iam to check project-level policies

            # Check for service accounts
            from google.cloud import iam_admin_v1

            try:
                iam_client = iam_admin_v1.IAMClient(credentials=self.credentials)

                project_name = f"projects/{self.project_id}"
                request = iam_admin_v1.ListServiceAccountsRequest(name=project_name)

                service_accounts = list(iam_client.list_service_accounts(request=request))

                for sa in service_accounts:
                    sa_email = sa.email

                    # Check for user-managed keys
                    keys_request = iam_admin_v1.ListServiceAccountKeysRequest(
                        name=sa.name,
                        key_types=[iam_admin_v1.ListServiceAccountKeysRequest.KeyType.USER_MANAGED]
                    )
                    keys = list(iam_client.list_service_account_keys(request=keys_request))

                    if len(keys) > 1:
                        findings.append(Finding(
                            resource_id=sa_email,
                            resource_type='gcp:service-account',
                            severity=Severity.MEDIUM,
                            status=Status.WARNING,
                            title='Service Account Has Multiple Keys',
                            description=f'Service account {sa_email} has {len(keys)} user-managed keys',
                            recommendation='Limit service account keys and rotate regularly',
                            compliance_standards=['CIS GCP 1.4'],
                            remediation_available=False,
                            metadata={
                                'service_account': sa_email,
                                'key_count': len(keys)
                            }
                        ))

            except Exception as e:
                logger.debug(f"Error scanning IAM: {str(e)}")

        except Exception as e:
            logger.error(f"Error in IAM scan: {str(e)}")

        return findings

    def get_resources(self) -> List[Dict[str, Any]]:
        """Get all GCP resources"""
        resources = []

        try:
            if self.storage_client:
                buckets = list(self.storage_client.list_buckets())
                resources.extend([
                    {'type': 'gcp:storage-bucket', 'id': b.name}
                    for b in buckets
                ])

        except Exception as e:
            logger.error(f"Error getting GCP resources: {str(e)}")

        return resources
