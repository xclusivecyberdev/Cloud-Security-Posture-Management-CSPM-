"""Cost optimization scanner"""

import boto3
from typing import List, Dict, Any
from datetime import datetime, timedelta
from botocore.exceptions import ClientError
import logging

from ...core.scanner import Finding, Severity, Status

logger = logging.getLogger(__name__)


class CostOptimizationScanner:
    """Scanner for cost optimization opportunities"""

    def __init__(self, session: boto3.Session, region: str):
        self.session = session
        self.region = region
        self.ec2_client = session.client('ec2', region_name=region)
        self.cloudwatch_client = session.client('cloudwatch', region_name=region)

    def scan(self) -> List[Finding]:
        """Scan for cost optimization opportunities"""
        findings = []

        try:
            # Check for idle EC2 instances
            findings.extend(self._check_idle_instances())

            # Check for unattached EBS volumes
            findings.extend(self._check_unattached_volumes())

            # Check for old snapshots
            findings.extend(self._check_old_snapshots())

            # Check for elastic IPs not in use
            findings.extend(self._check_unused_eips())

        except Exception as e:
            logger.error(f"Error in cost optimization scan: {str(e)}")

        return findings

    def _check_idle_instances(self) -> List[Finding]:
        """Check for idle or underutilized EC2 instances"""
        findings = []

        try:
            response = self.ec2_client.describe_instances(
                Filters=[{'Name': 'instance-state-name', 'Values': ['running']}]
            )

            for reservation in response['Reservations']:
                for instance in reservation['Instances']:
                    instance_id = instance['InstanceId']
                    instance_type = instance['InstanceType']

                    # Check CPU utilization
                    try:
                        end_time = datetime.utcnow()
                        start_time = end_time - timedelta(days=7)

                        cpu_metrics = self.cloudwatch_client.get_metric_statistics(
                            Namespace='AWS/EC2',
                            MetricName='CPUUtilization',
                            Dimensions=[{'Name': 'InstanceId', 'Value': instance_id}],
                            StartTime=start_time,
                            EndTime=end_time,
                            Period=3600,
                            Statistics=['Average']
                        )

                        if cpu_metrics['Datapoints']:
                            avg_cpu = sum(d['Average'] for d in cpu_metrics['Datapoints']) / len(cpu_metrics['Datapoints'])

                            if avg_cpu < 5:
                                # Estimate cost savings
                                estimated_monthly_cost = self._estimate_instance_cost(instance_type)

                                findings.append(Finding(
                                    resource_id=instance_id,
                                    resource_type='ec2:instance',
                                    severity=Severity.INFO,
                                    status=Status.WARNING,
                                    title='Idle EC2 Instance Detected',
                                    description=f'Instance {instance_id} has average CPU utilization of {avg_cpu:.2f}% over the last 7 days',
                                    recommendation=f'Consider stopping or terminating idle instance to save ~${estimated_monthly_cost:.2f}/month',
                                    compliance_standards=[],
                                    remediation_available=False,
                                    metadata={
                                        'instance_id': instance_id,
                                        'instance_type': instance_type,
                                        'avg_cpu': avg_cpu,
                                        'estimated_monthly_savings': estimated_monthly_cost
                                    },
                                    cost_impact=estimated_monthly_cost
                                ))

                    except Exception as e:
                        logger.debug(f"Error checking metrics for {instance_id}: {str(e)}")

        except Exception as e:
            logger.error(f"Error checking idle instances: {str(e)}")

        return findings

    def _check_unattached_volumes(self) -> List[Finding]:
        """Check for unattached EBS volumes"""
        findings = []

        try:
            volumes = self.ec2_client.describe_volumes(
                Filters=[{'Name': 'status', 'Values': ['available']}]
            )['Volumes']

            for volume in volumes:
                volume_id = volume['VolumeId']
                size_gb = volume['Size']
                volume_type = volume['VolumeType']

                # Estimate monthly cost
                cost_per_gb = {
                    'gp2': 0.10,
                    'gp3': 0.08,
                    'io1': 0.125,
                    'io2': 0.125,
                    'st1': 0.045,
                    'sc1': 0.015,
                    'standard': 0.05
                }

                monthly_cost = size_gb * cost_per_gb.get(volume_type, 0.10)

                findings.append(Finding(
                    resource_id=volume_id,
                    resource_type='ec2:volume',
                    severity=Severity.INFO,
                    status=Status.WARNING,
                    title='Unattached EBS Volume',
                    description=f'EBS volume {volume_id} ({size_gb} GB, {volume_type}) is not attached to any instance',
                    recommendation=f'Delete unattached volume to save ~${monthly_cost:.2f}/month or attach to instance',
                    compliance_standards=[],
                    remediation_available=True,
                    metadata={
                        'volume_id': volume_id,
                        'size_gb': size_gb,
                        'volume_type': volume_type,
                        'estimated_monthly_cost': monthly_cost
                    },
                    cost_impact=monthly_cost
                ))

        except Exception as e:
            logger.error(f"Error checking unattached volumes: {str(e)}")

        return findings

    def _check_old_snapshots(self) -> List[Finding]:
        """Check for old EBS snapshots"""
        findings = []

        try:
            snapshots = self.ec2_client.describe_snapshots(OwnerIds=['self'])['Snapshots']

            cutoff_date = datetime.now().replace(tzinfo=None) - timedelta(days=180)

            for snapshot in snapshots:
                snapshot_id = snapshot['SnapshotId']
                start_time = snapshot['StartTime'].replace(tzinfo=None)
                size_gb = snapshot['VolumeSize']

                if start_time < cutoff_date:
                    # Estimate storage cost ($0.05 per GB-month)
                    monthly_cost = size_gb * 0.05

                    findings.append(Finding(
                        resource_id=snapshot_id,
                        resource_type='ec2:snapshot',
                        severity=Severity.INFO,
                        status=Status.WARNING,
                        title='Old EBS Snapshot',
                        description=f'Snapshot {snapshot_id} is {(datetime.now().replace(tzinfo=None) - start_time).days} days old',
                        recommendation=f'Review and delete old snapshots to save ~${monthly_cost:.2f}/month',
                        compliance_standards=[],
                        remediation_available=True,
                        metadata={
                            'snapshot_id': snapshot_id,
                            'age_days': (datetime.now().replace(tzinfo=None) - start_time).days,
                            'size_gb': size_gb,
                            'estimated_monthly_cost': monthly_cost
                        },
                        cost_impact=monthly_cost
                    ))

        except Exception as e:
            logger.error(f"Error checking old snapshots: {str(e)}")

        return findings

    def _check_unused_eips(self) -> List[Finding]:
        """Check for elastic IPs not in use"""
        findings = []

        try:
            addresses = self.ec2_client.describe_addresses()['Addresses']

            for address in addresses:
                allocation_id = address.get('AllocationId', 'N/A')
                public_ip = address.get('PublicIp')

                # Check if EIP is not associated with an instance
                if 'AssociationId' not in address:
                    # EIPs cost $0.005 per hour when not in use (~$3.60/month)
                    monthly_cost = 3.60

                    findings.append(Finding(
                        resource_id=allocation_id,
                        resource_type='ec2:elastic-ip',
                        severity=Severity.INFO,
                        status=Status.WARNING,
                        title='Unused Elastic IP',
                        description=f'Elastic IP {public_ip} is not associated with any instance',
                        recommendation=f'Release unused Elastic IP to save ~${monthly_cost:.2f}/month',
                        compliance_standards=[],
                        remediation_available=True,
                        metadata={
                            'allocation_id': allocation_id,
                            'public_ip': public_ip,
                            'estimated_monthly_cost': monthly_cost
                        },
                        cost_impact=monthly_cost
                    ))

        except Exception as e:
            logger.error(f"Error checking unused EIPs: {str(e)}")

        return findings

    def _estimate_instance_cost(self, instance_type: str) -> float:
        """Estimate monthly cost for instance type (simplified)"""
        # Simplified pricing - in production, use AWS Price List API
        pricing = {
            't2.micro': 8.50,
            't2.small': 17.00,
            't2.medium': 34.00,
            't3.micro': 7.50,
            't3.small': 15.00,
            't3.medium': 30.00,
            'm5.large': 70.00,
            'm5.xlarge': 140.00,
            'c5.large': 62.00,
            'c5.xlarge': 124.00
        }

        return pricing.get(instance_type, 50.00)  # Default estimate

    def get_resources(self) -> List[Dict[str, Any]]:
        """Get resources for cost analysis"""
        return []
