"""Main Azure scanner"""

from azure.identity import DefaultAzureCredential, ClientSecretCredential
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.resource import ResourceManagementClient
from typing import List, Dict, Any, Optional
import logging

from ...core.scanner import BaseScanner, ScanResult, Finding, Severity, Status

logger = logging.getLogger(__name__)


class AzureScanner(BaseScanner):
    """Main Azure security scanner"""

    def __init__(
        self,
        subscription_id: str,
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        region: str = 'eastus'
    ):
        super().__init__('azure', region)
        self.subscription_id = subscription_id
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.credential = None

        # Clients
        self.storage_client = None
        self.compute_client = None
        self.network_client = None
        self.auth_client = None
        self.resource_client = None

    def authenticate(self) -> bool:
        """Authenticate with Azure"""
        try:
            if self.tenant_id and self.client_id and self.client_secret:
                self.credential = ClientSecretCredential(
                    tenant_id=self.tenant_id,
                    client_id=self.client_id,
                    client_secret=self.client_secret
                )
            else:
                self.credential = DefaultAzureCredential()

            # Initialize clients
            self.storage_client = StorageManagementClient(
                self.credential, self.subscription_id
            )
            self.compute_client = ComputeManagementClient(
                self.credential, self.subscription_id
            )
            self.network_client = NetworkManagementClient(
                self.credential, self.subscription_id
            )
            self.auth_client = AuthorizationManagementClient(
                self.credential, self.subscription_id
            )
            self.resource_client = ResourceManagementClient(
                self.credential, self.subscription_id
            )

            logger.info(f"Successfully authenticated with Azure subscription: {self.subscription_id}")
            return True

        except Exception as e:
            logger.error(f"Azure authentication failed: {str(e)}")
            return False

    def scan(self, services: List[str] = None) -> ScanResult:
        """Execute comprehensive Azure security scan"""
        if not self.credential:
            if not self.authenticate():
                raise Exception("Authentication failed")

        result = ScanResult(
            cloud_provider='azure',
            account_id=self.subscription_id,
            region=self.region,
            scan_type='comprehensive'
        )

        if not services:
            services = ['storage', 'compute', 'network', 'iam']

        logger.info(f"Starting Azure scan for services: {services}")

        # Scan Storage Accounts
        if 'storage' in services:
            logger.info("Scanning storage accounts...")
            storage_findings = self._scan_storage_accounts()
            for finding in storage_findings:
                result.add_finding(finding)

        # Scan Virtual Machines
        if 'compute' in services:
            logger.info("Scanning virtual machines...")
            compute_findings = self._scan_virtual_machines()
            for finding in compute_findings:
                result.add_finding(finding)

        # Scan Network Security Groups
        if 'network' in services:
            logger.info("Scanning network security groups...")
            network_findings = self._scan_network_security_groups()
            for finding in network_findings:
                result.add_finding(finding)

        # Scan IAM (RBAC)
        if 'iam' in services:
            logger.info("Scanning IAM/RBAC...")
            iam_findings = self._scan_rbac()
            for finding in finding:
                result.add_finding(finding)

        self.add_result(result)
        logger.info(f"Azure scan complete. Found {len(result.findings)} findings.")

        return result

    def _scan_storage_accounts(self) -> List[Finding]:
        """Scan Azure storage accounts"""
        findings = []

        try:
            storage_accounts = list(self.storage_client.storage_accounts.list())
            logger.info(f"Found {len(storage_accounts)} storage accounts to scan")

            for account in storage_accounts:
                account_name = account.name
                resource_group = account.id.split('/')[4]

                # Check public access
                if account.allow_blob_public_access:
                    findings.append(Finding(
                        resource_id=account_name,
                        resource_type='azure:storage-account',
                        severity=Severity.CRITICAL,
                        status=Status.FAIL,
                        title='Storage Account Allows Public Blob Access',
                        description=f'Storage account {account_name} allows public blob access',
                        recommendation='Disable public blob access on storage account',
                        compliance_standards=['CIS Azure 3.7'],
                        remediation_available=True,
                        metadata={
                            'account_name': account_name,
                            'resource_group': resource_group
                        }
                    ))

                # Check encryption
                if not account.encryption or not account.encryption.services:
                    findings.append(Finding(
                        resource_id=account_name,
                        resource_type='azure:storage-account',
                        severity=Severity.HIGH,
                        status=Status.FAIL,
                        title='Storage Account Encryption Not Enabled',
                        description=f'Storage account {account_name} does not have encryption enabled',
                        recommendation='Enable encryption for all storage services',
                        compliance_standards=['CIS Azure 3.1'],
                        remediation_available=True,
                        metadata={'account_name': account_name}
                    ))

                # Check HTTPS only
                if not account.enable_https_traffic_only:
                    findings.append(Finding(
                        resource_id=account_name,
                        resource_type='azure:storage-account',
                        severity=Severity.MEDIUM,
                        status=Status.FAIL,
                        title='Storage Account Allows HTTP Traffic',
                        description=f'Storage account {account_name} allows HTTP traffic',
                        recommendation='Enable "Secure transfer required" to enforce HTTPS',
                        compliance_standards=['CIS Azure 3.1'],
                        remediation_available=True,
                        metadata={'account_name': account_name}
                    ))

                # Check minimum TLS version
                if hasattr(account, 'minimum_tls_version') and account.minimum_tls_version != 'TLS1_2':
                    findings.append(Finding(
                        resource_id=account_name,
                        resource_type='azure:storage-account',
                        severity=Severity.MEDIUM,
                        status=Status.FAIL,
                        title='Storage Account Not Using TLS 1.2',
                        description=f'Storage account {account_name} is not enforcing TLS 1.2',
                        recommendation='Set minimum TLS version to 1.2',
                        compliance_standards=['CIS Azure 3.1'],
                        remediation_available=True,
                        metadata={'account_name': account_name}
                    ))

        except Exception as e:
            logger.error(f"Error scanning storage accounts: {str(e)}")

        return findings

    def _scan_virtual_machines(self) -> List[Finding]:
        """Scan Azure virtual machines"""
        findings = []

        try:
            vms = list(self.compute_client.virtual_machines.list_all())
            logger.info(f"Found {len(vms)} virtual machines to scan")

            for vm in vms:
                vm_name = vm.name
                resource_group = vm.id.split('/')[4]

                # Check disk encryption
                if vm.storage_profile and vm.storage_profile.os_disk:
                    os_disk = vm.storage_profile.os_disk
                    if not os_disk.encryption_settings or not os_disk.encryption_settings.enabled:
                        findings.append(Finding(
                            resource_id=vm_name,
                            resource_type='azure:vm',
                            severity=Severity.HIGH,
                            status=Status.FAIL,
                            title='VM OS Disk Not Encrypted',
                            description=f'Virtual machine {vm_name} OS disk is not encrypted',
                            recommendation='Enable disk encryption for VM',
                            compliance_standards=['CIS Azure 7.1'],
                            remediation_available=False,
                            metadata={
                                'vm_name': vm_name,
                                'resource_group': resource_group
                            }
                        ))

                # Check managed disks
                if vm.storage_profile and vm.storage_profile.os_disk:
                    if not vm.storage_profile.os_disk.managed_disk:
                        findings.append(Finding(
                            resource_id=vm_name,
                            resource_type='azure:vm',
                            severity=Severity.MEDIUM,
                            status=Status.WARNING,
                            title='VM Not Using Managed Disks',
                            description=f'Virtual machine {vm_name} is not using managed disks',
                            recommendation='Migrate to managed disks for better reliability and management',
                            compliance_standards=[],
                            remediation_available=False,
                            metadata={'vm_name': vm_name}
                        ))

        except Exception as e:
            logger.error(f"Error scanning virtual machines: {str(e)}")

        return findings

    def _scan_network_security_groups(self) -> List[Finding]:
        """Scan Azure network security groups"""
        findings = []

        try:
            nsgs = list(self.network_client.network_security_groups.list_all())
            logger.info(f"Found {len(nsgs)} network security groups to scan")

            for nsg in nsgs:
                nsg_name = nsg.name
                resource_group = nsg.id.split('/')[4]

                # Check security rules
                if nsg.security_rules:
                    for rule in nsg.security_rules:
                        # Check for unrestricted access
                        if (rule.direction == 'Inbound' and
                            rule.access == 'Allow' and
                            (rule.source_address_prefix == '*' or
                             rule.source_address_prefix == 'Internet' or
                             rule.source_address_prefix == '0.0.0.0/0')):

                            severity = Severity.HIGH

                            # Check for critical ports
                            if rule.destination_port_range:
                                critical_ports = ['22', '3389', '1433', '3306', '5432']
                                if any(port in str(rule.destination_port_range) for port in critical_ports):
                                    severity = Severity.CRITICAL

                            findings.append(Finding(
                                resource_id=nsg_name,
                                resource_type='azure:nsg',
                                severity=severity,
                                status=Status.FAIL,
                                title='NSG Allows Unrestricted Inbound Access',
                                description=f'NSG {nsg_name} rule {rule.name} allows unrestricted inbound access',
                                recommendation='Restrict NSG rules to specific IP addresses',
                                compliance_standards=['CIS Azure 6.1-6.6'],
                                remediation_available=True,
                                metadata={
                                    'nsg_name': nsg_name,
                                    'rule_name': rule.name,
                                    'destination_port': rule.destination_port_range
                                }
                            ))

        except Exception as e:
            logger.error(f"Error scanning network security groups: {str(e)}")

        return findings

    def _scan_rbac(self) -> List[Finding]:
        """Scan Azure RBAC assignments"""
        findings = []

        try:
            # Check for overly permissive role assignments
            role_assignments = list(self.auth_client.role_assignments.list())

            owner_role_id = '/subscriptions/{}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'.format(
                self.subscription_id
            )

            owner_count = 0
            for assignment in role_assignments:
                if assignment.role_definition_id.lower() == owner_role_id.lower():
                    owner_count += 1

            if owner_count > 3:
                findings.append(Finding(
                    resource_id='subscription-rbac',
                    resource_type='azure:rbac',
                    severity=Severity.MEDIUM,
                    status=Status.WARNING,
                    title='Too Many Subscription Owners',
                    description=f'Subscription has {owner_count} Owner role assignments',
                    recommendation='Limit Owner role assignments to maximum 3 users',
                    compliance_standards=['CIS Azure 1.1'],
                    remediation_available=False,
                    metadata={'owner_count': owner_count}
                ))

        except Exception as e:
            logger.error(f"Error scanning RBAC: {str(e)}")

        return findings

    def get_resources(self) -> List[Dict[str, Any]]:
        """Get all Azure resources"""
        resources = []

        try:
            if self.storage_client:
                accounts = list(self.storage_client.storage_accounts.list())
                resources.extend([
                    {'type': 'azure:storage-account', 'id': a.name}
                    for a in accounts
                ])

            if self.compute_client:
                vms = list(self.compute_client.virtual_machines.list_all())
                resources.extend([
                    {'type': 'azure:vm', 'id': vm.name}
                    for vm in vms
                ])

        except Exception as e:
            logger.error(f"Error getting Azure resources: {str(e)}")

        return resources
