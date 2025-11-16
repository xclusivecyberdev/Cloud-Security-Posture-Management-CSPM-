"""EC2 instance security scanner"""

import boto3
from typing import List, Dict, Any
from botocore.exceptions import ClientError
import logging

from ...core.scanner import Finding, Severity, Status

logger = logging.getLogger(__name__)


class EC2Scanner:
    """Scanner for EC2 instance security"""

    def __init__(self, session: boto3.Session, region: str):
        self.session = session
        self.region = region
        self.ec2_client = session.client('ec2', region_name=region)

    def scan(self) -> List[Finding]:
        """Scan EC2 instances for security issues"""
        findings = []

        try:
            # Check instances
            findings.extend(self._check_instances())

            # Check EBS volumes
            findings.extend(self._check_ebs_volumes())

            # Check snapshots
            findings.extend(self._check_snapshots())

            # Check AMIs
            findings.extend(self._check_amis())

        except Exception as e:
            logger.error(f"Error scanning EC2: {str(e)}")

        return findings

    def _check_instances(self) -> List[Finding]:
        """Check EC2 instances for security issues"""
        findings = []

        try:
            response = self.ec2_client.describe_instances()
            instances = []

            for reservation in response['Reservations']:
                instances.extend(reservation['Instances'])

            logger.info(f"Found {len(instances)} EC2 instances to scan")

            for instance in instances:
                instance_id = instance['InstanceId']

                # Skip terminated instances
                if instance['State']['Name'] == 'terminated':
                    continue

                # Check for public IP
                if 'PublicIpAddress' in instance:
                    findings.append(Finding(
                        resource_id=instance_id,
                        resource_type='ec2:instance',
                        severity=Severity.MEDIUM,
                        status=Status.WARNING,
                        title='EC2 Instance Has Public IP',
                        description=f'Instance {instance_id} has a public IP address',
                        recommendation='Review if public IP is necessary. Use VPN or bastion hosts for access',
                        compliance_standards=['CIS AWS 5.1'],
                        remediation_available=False,
                        metadata={
                            'instance_id': instance_id,
                            'public_ip': instance.get('PublicIpAddress')
                        }
                    ))

                # Check for detailed monitoring
                if not instance.get('Monitoring', {}).get('State') == 'enabled':
                    findings.append(Finding(
                        resource_id=instance_id,
                        resource_type='ec2:instance',
                        severity=Severity.LOW,
                        status=Status.WARNING,
                        title='EC2 Detailed Monitoring Not Enabled',
                        description=f'Instance {instance_id} does not have detailed monitoring enabled',
                        recommendation='Enable detailed monitoring for better visibility',
                        compliance_standards=[],
                        remediation_available=True,
                        metadata={'instance_id': instance_id}
                    ))

                # Check for IMDSv2
                metadata_options = instance.get('MetadataOptions', {})
                if metadata_options.get('HttpTokens') != 'required':
                    findings.append(Finding(
                        resource_id=instance_id,
                        resource_type='ec2:instance',
                        severity=Severity.MEDIUM,
                        status=Status.FAIL,
                        title='EC2 Instance Not Using IMDSv2',
                        description=f'Instance {instance_id} is not enforcing IMDSv2',
                        recommendation='Enable IMDSv2 (require tokens) for enhanced security',
                        compliance_standards=['CIS AWS 5.6'],
                        remediation_available=True,
                        metadata={'instance_id': instance_id}
                    ))

        except Exception as e:
            logger.error(f"Error checking EC2 instances: {str(e)}")

        return findings

    def _check_ebs_volumes(self) -> List[Finding]:
        """Check EBS volumes for encryption"""
        findings = []

        try:
            volumes = self.ec2_client.describe_volumes()['Volumes']
            logger.info(f"Found {len(volumes)} EBS volumes to scan")

            for volume in volumes:
                volume_id = volume['VolumeId']

                # Check encryption
                if not volume.get('Encrypted', False):
                    findings.append(Finding(
                        resource_id=volume_id,
                        resource_type='ec2:volume',
                        severity=Severity.HIGH,
                        status=Status.FAIL,
                        title='EBS Volume Not Encrypted',
                        description=f'Volume {volume_id} is not encrypted',
                        recommendation='Enable encryption for all EBS volumes',
                        compliance_standards=['CIS AWS 2.2.1'],
                        remediation_available=False,
                        metadata={
                            'volume_id': volume_id,
                            'size': volume.get('Size'),
                            'state': volume.get('State')
                        }
                    ))

        except Exception as e:
            logger.error(f"Error checking EBS volumes: {str(e)}")

        return findings

    def _check_snapshots(self) -> List[Finding]:
        """Check EBS snapshots for public access"""
        findings = []

        try:
            snapshots = self.ec2_client.describe_snapshots(OwnerIds=['self'])['Snapshots']
            logger.info(f"Found {len(snapshots)} snapshots to scan")

            for snapshot in snapshots:
                snapshot_id = snapshot['SnapshotId']

                # Check if snapshot is public
                try:
                    attrs = self.ec2_client.describe_snapshot_attribute(
                        SnapshotId=snapshot_id,
                        Attribute='createVolumePermission'
                    )

                    for permission in attrs.get('CreateVolumePermissions', []):
                        if permission.get('Group') == 'all':
                            findings.append(Finding(
                                resource_id=snapshot_id,
                                resource_type='ec2:snapshot',
                                severity=Severity.CRITICAL,
                                status=Status.FAIL,
                                title='EBS Snapshot Publicly Accessible',
                                description=f'Snapshot {snapshot_id} is publicly accessible',
                                recommendation='Remove public access from EBS snapshot immediately',
                                compliance_standards=['CIS AWS 2.2.1'],
                                remediation_available=True,
                                metadata={'snapshot_id': snapshot_id}
                            ))

                except Exception as e:
                    logger.debug(f"Error checking snapshot {snapshot_id}: {str(e)}")

        except Exception as e:
            logger.error(f"Error checking snapshots: {str(e)}")

        return findings

    def _check_amis(self) -> List[Finding]:
        """Check AMIs for public access"""
        findings = []

        try:
            amis = self.ec2_client.describe_images(Owners=['self'])['Images']
            logger.info(f"Found {len(amis)} AMIs to scan")

            for ami in amis:
                ami_id = ami['ImageId']

                # Check if AMI is public
                if ami.get('Public', False):
                    findings.append(Finding(
                        resource_id=ami_id,
                        resource_type='ec2:ami',
                        severity=Severity.HIGH,
                        status=Status.FAIL,
                        title='AMI Publicly Accessible',
                        description=f'AMI {ami_id} is publicly accessible',
                        recommendation='Make AMI private unless public sharing is intended',
                        compliance_standards=[],
                        remediation_available=True,
                        metadata={'ami_id': ami_id, 'name': ami.get('Name')}
                    ))

        except Exception as e:
            logger.error(f"Error checking AMIs: {str(e)}")

        return findings

    def get_resources(self) -> List[Dict[str, Any]]:
        """Get all EC2 resources"""
        resources = []

        try:
            # Get instances
            response = self.ec2_client.describe_instances()
            for reservation in response['Reservations']:
                for instance in reservation['Instances']:
                    resources.append({
                        'type': 'ec2:instance',
                        'id': instance['InstanceId']
                    })

            # Get volumes
            volumes = self.ec2_client.describe_volumes()['Volumes']
            resources.extend([
                {'type': 'ec2:volume', 'id': v['VolumeId']}
                for v in volumes
            ])

        except Exception as e:
            logger.error(f"Error getting EC2 resources: {str(e)}")

        return resources
