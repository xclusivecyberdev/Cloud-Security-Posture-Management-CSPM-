"""VPC and network security scanner"""

import boto3
from typing import List, Dict, Any
from botocore.exceptions import ClientError
import logging

from ...core.scanner import Finding, Severity, Status

logger = logging.getLogger(__name__)


class VPCScanner:
    """Scanner for VPC and network security"""

    def __init__(self, session: boto3.Session, region: str):
        self.session = session
        self.region = region
        self.ec2_client = session.client('ec2', region_name=region)

    def scan(self) -> List[Finding]:
        """Scan VPC resources for security issues"""
        findings = []

        try:
            # Check security groups
            findings.extend(self._check_security_groups())

            # Check network ACLs
            findings.extend(self._check_network_acls())

            # Check VPC flow logs
            findings.extend(self._check_vpc_flow_logs())

            # Check default VPCs
            findings.extend(self._check_default_vpcs())

        except Exception as e:
            logger.error(f"Error scanning VPC: {str(e)}")

        return findings

    def _check_security_groups(self) -> List[Finding]:
        """Check security groups for overly permissive rules"""
        findings = []

        try:
            security_groups = self.ec2_client.describe_security_groups()['SecurityGroups']
            logger.info(f"Found {len(security_groups)} security groups to scan")

            for sg in security_groups:
                sg_id = sg['GroupId']
                sg_name = sg['GroupName']

                # Check ingress rules
                for rule in sg.get('IpPermissions', []):
                    # Check for 0.0.0.0/0 access
                    for ip_range in rule.get('IpRanges', []):
                        if ip_range.get('CidrIp') == '0.0.0.0/0':
                            from_port = rule.get('FromPort', 'all')
                            to_port = rule.get('ToPort', 'all')
                            protocol = rule.get('IpProtocol', 'all')

                            # Critical ports
                            critical_ports = [22, 3389, 1433, 3306, 5432, 5984, 6379, 7000, 7001, 8020, 8888, 9042, 9160, 9200, 9300, 11211, 27017, 27018, 50070]

                            severity = Severity.CRITICAL
                            title = 'Security Group Allows Unrestricted Access'

                            if from_port in critical_ports or to_port in critical_ports:
                                severity = Severity.CRITICAL
                                title = f'Security Group Allows Unrestricted Access to Critical Port {from_port}'
                            elif protocol == '-1' or (from_port == 0 and to_port == 65535):
                                severity = Severity.CRITICAL
                                title = 'Security Group Allows Unrestricted Access to All Ports'
                            else:
                                severity = Severity.HIGH

                            findings.append(Finding(
                                resource_id=sg_id,
                                resource_type='ec2:security-group',
                                severity=severity,
                                status=Status.FAIL,
                                title=title,
                                description=f'Security group {sg_name} ({sg_id}) allows ingress from 0.0.0.0/0',
                                recommendation='Restrict security group rules to specific IP addresses or ranges',
                                compliance_standards=['CIS AWS 5.1', 'CIS AWS 5.2'],
                                remediation_available=True,
                                metadata={
                                    'sg_id': sg_id,
                                    'sg_name': sg_name,
                                    'from_port': from_port,
                                    'to_port': to_port,
                                    'protocol': protocol
                                }
                            ))

                    # Check for ::/0 (IPv6)
                    for ipv6_range in rule.get('Ipv6Ranges', []):
                        if ipv6_range.get('CidrIpv6') == '::/0':
                            findings.append(Finding(
                                resource_id=sg_id,
                                resource_type='ec2:security-group',
                                severity=Severity.HIGH,
                                status=Status.FAIL,
                                title='Security Group Allows Unrestricted IPv6 Access',
                                description=f'Security group {sg_name} ({sg_id}) allows ingress from ::/0',
                                recommendation='Restrict security group rules to specific IPv6 addresses',
                                compliance_standards=['CIS AWS 5.1'],
                                remediation_available=True,
                                metadata={
                                    'sg_id': sg_id,
                                    'sg_name': sg_name
                                }
                            ))

                # Check for unused security groups
                # This is a simplified check - in production, you'd cross-reference with attached resources
                if not sg.get('IpPermissions') and not sg.get('IpPermissionsEgress'):
                    if sg_name != 'default':
                        findings.append(Finding(
                            resource_id=sg_id,
                            resource_type='ec2:security-group',
                            severity=Severity.INFO,
                            status=Status.WARNING,
                            title='Unused Security Group',
                            description=f'Security group {sg_name} ({sg_id}) appears to be unused',
                            recommendation='Remove unused security groups',
                            compliance_standards=[],
                            remediation_available=False,
                            metadata={'sg_id': sg_id, 'sg_name': sg_name}
                        ))

        except Exception as e:
            logger.error(f"Error checking security groups: {str(e)}")

        return findings

    def _check_network_acls(self) -> List[Finding]:
        """Check network ACLs for overly permissive rules"""
        findings = []

        try:
            nacls = self.ec2_client.describe_network_acls()['NetworkAcls']
            logger.info(f"Found {len(nacls)} network ACLs to scan")

            for nacl in nacls:
                nacl_id = nacl['NetworkAclId']

                # Check for overly permissive ingress rules
                for entry in nacl.get('Entries', []):
                    if not entry.get('Egress', True) and entry.get('RuleAction') == 'allow':
                        cidr = entry.get('CidrBlock', entry.get('Ipv6CidrBlock', ''))
                        if cidr == '0.0.0.0/0' or cidr == '::/0':
                            from_port = entry.get('PortRange', {}).get('From', 'all')
                            to_port = entry.get('PortRange', {}).get('To', 'all')

                            if from_port == 'all' or (from_port == 0 and to_port == 65535):
                                findings.append(Finding(
                                    resource_id=nacl_id,
                                    resource_type='ec2:network-acl',
                                    severity=Severity.MEDIUM,
                                    status=Status.WARNING,
                                    title='Network ACL Allows Unrestricted Access',
                                    description=f'Network ACL {nacl_id} allows unrestricted ingress',
                                    recommendation='Review and restrict network ACL rules',
                                    compliance_standards=[],
                                    remediation_available=False,
                                    metadata={'nacl_id': nacl_id}
                                ))

        except Exception as e:
            logger.error(f"Error checking network ACLs: {str(e)}")

        return findings

    def _check_vpc_flow_logs(self) -> List[Finding]:
        """Check if VPCs have flow logs enabled"""
        findings = []

        try:
            vpcs = self.ec2_client.describe_vpcs()['Vpcs']
            flow_logs = self.ec2_client.describe_flow_logs()['FlowLogs']

            # Create set of VPCs with flow logs
            vpcs_with_logs = set(fl['ResourceId'] for fl in flow_logs if fl.get('ResourceId', '').startswith('vpc-'))

            for vpc in vpcs:
                vpc_id = vpc['VpcId']

                if vpc_id not in vpcs_with_logs:
                    findings.append(Finding(
                        resource_id=vpc_id,
                        resource_type='ec2:vpc',
                        severity=Severity.MEDIUM,
                        status=Status.FAIL,
                        title='VPC Flow Logs Not Enabled',
                        description=f'VPC {vpc_id} does not have flow logs enabled',
                        recommendation='Enable VPC flow logs for network traffic monitoring',
                        compliance_standards=['CIS AWS 3.9'],
                        remediation_available=True,
                        metadata={'vpc_id': vpc_id}
                    ))

        except Exception as e:
            logger.error(f"Error checking VPC flow logs: {str(e)}")

        return findings

    def _check_default_vpcs(self) -> List[Finding]:
        """Check for default VPCs"""
        findings = []

        try:
            vpcs = self.ec2_client.describe_vpcs()['Vpcs']

            for vpc in vpcs:
                if vpc.get('IsDefault', False):
                    vpc_id = vpc['VpcId']
                    findings.append(Finding(
                        resource_id=vpc_id,
                        resource_type='ec2:vpc',
                        severity=Severity.LOW,
                        status=Status.WARNING,
                        title='Default VPC In Use',
                        description=f'Default VPC {vpc_id} exists in region {self.region}',
                        recommendation='Use custom VPCs instead of default VPC for better security control',
                        compliance_standards=['CIS AWS 5.1'],
                        remediation_available=False,
                        metadata={'vpc_id': vpc_id}
                    ))

        except Exception as e:
            logger.error(f"Error checking default VPCs: {str(e)}")

        return findings

    def get_resources(self) -> List[Dict[str, Any]]:
        """Get all VPC resources"""
        resources = []

        try:
            # Get security groups
            sgs = self.ec2_client.describe_security_groups()['SecurityGroups']
            resources.extend([
                {'type': 'ec2:security-group', 'id': sg['GroupId']}
                for sg in sgs
            ])

            # Get VPCs
            vpcs = self.ec2_client.describe_vpcs()['Vpcs']
            resources.extend([
                {'type': 'ec2:vpc', 'id': vpc['VpcId']}
                for vpc in vpcs
            ])

        except Exception as e:
            logger.error(f"Error getting VPC resources: {str(e)}")

        return resources
