"""IAM security scanner"""

import boto3
from typing import List, Dict, Any
from datetime import datetime, timedelta
from botocore.exceptions import ClientError
import logging

from ...core.scanner import Finding, Severity, Status

logger = logging.getLogger(__name__)


class IAMScanner:
    """Scanner for IAM security issues"""

    def __init__(self, session: boto3.Session, region: str):
        self.session = session
        self.region = region
        self.iam_client = session.client('iam')

    def scan(self) -> List[Finding]:
        """Scan IAM for security issues"""
        findings = []

        try:
            # Check users
            findings.extend(self._check_users())

            # Check password policy
            findings.extend(self._check_password_policy())

            # Check MFA
            findings.extend(self._check_root_mfa())

            # Check access keys
            findings.extend(self._check_access_keys())

            # Check policies
            findings.extend(self._check_overly_permissive_policies())

        except Exception as e:
            logger.error(f"Error scanning IAM: {str(e)}")

        return findings

    def _check_users(self) -> List[Finding]:
        """Check IAM users for security issues"""
        findings = []

        try:
            users = self.iam_client.list_users()['Users']
            logger.info(f"Found {len(users)} IAM users to scan")

            for user in users:
                username = user['UserName']

                # Check for users without MFA
                try:
                    mfa_devices = self.iam_client.list_mfa_devices(UserName=username)
                    if not mfa_devices['MFADevices']:
                        findings.append(Finding(
                            resource_id=username,
                            resource_type='iam:user',
                            severity=Severity.HIGH,
                            status=Status.FAIL,
                            title='IAM User Without MFA',
                            description=f'User {username} does not have MFA enabled',
                            recommendation='Enable MFA for all IAM users, especially those with console access',
                            compliance_standards=['CIS AWS 1.2', 'CIS AWS 1.3'],
                            remediation_available=False,
                            metadata={'username': username}
                        ))
                except Exception as e:
                    logger.debug(f"Error checking MFA for {username}: {str(e)}")

        except Exception as e:
            logger.error(f"Error checking IAM users: {str(e)}")

        return findings

    def _check_password_policy(self) -> List[Finding]:
        """Check IAM password policy"""
        findings = []

        try:
            try:
                policy = self.iam_client.get_account_password_policy()['PasswordPolicy']

                # Check minimum password length
                if policy.get('MinimumPasswordLength', 0) < 14:
                    findings.append(Finding(
                        resource_id='account-password-policy',
                        resource_type='iam:password-policy',
                        severity=Severity.MEDIUM,
                        status=Status.FAIL,
                        title='Weak Password Policy - Minimum Length',
                        description='Password policy requires less than 14 characters',
                        recommendation='Set minimum password length to 14 or more characters',
                        compliance_standards=['CIS AWS 1.8'],
                        remediation_available=True,
                        metadata={'current_length': policy.get('MinimumPasswordLength')}
                    ))

                # Check password complexity requirements
                required_settings = {
                    'RequireUppercaseCharacters': 'uppercase characters',
                    'RequireLowercaseCharacters': 'lowercase characters',
                    'RequireNumbers': 'numbers',
                    'RequireSymbols': 'symbols'
                }

                for setting, description in required_settings.items():
                    if not policy.get(setting, False):
                        findings.append(Finding(
                            resource_id='account-password-policy',
                            resource_type='iam:password-policy',
                            severity=Severity.MEDIUM,
                            status=Status.FAIL,
                            title=f'Password Policy Missing {description.title()} Requirement',
                            description=f'Password policy does not require {description}',
                            recommendation=f'Enable {description} requirement in password policy',
                            compliance_standards=['CIS AWS 1.5-1.7'],
                            remediation_available=True,
                            metadata={'setting': setting}
                        ))

                # Check password expiration
                if not policy.get('ExpirePasswords', False):
                    findings.append(Finding(
                        resource_id='account-password-policy',
                        resource_type='iam:password-policy',
                        severity=Severity.MEDIUM,
                        status=Status.FAIL,
                        title='Password Policy Missing Expiration',
                        description='Password policy does not enforce password expiration',
                        recommendation='Enable password expiration (90 days or less)',
                        compliance_standards=['CIS AWS 1.9'],
                        remediation_available=True,
                        metadata={'expire_passwords': False}
                    ))
                elif policy.get('MaxPasswordAge', 365) > 90:
                    findings.append(Finding(
                        resource_id='account-password-policy',
                        resource_type='iam:password-policy',
                        severity=Severity.LOW,
                        status=Status.FAIL,
                        title='Password Expiration Too Long',
                        description=f'Passwords expire after {policy.get("MaxPasswordAge")} days',
                        recommendation='Set password expiration to 90 days or less',
                        compliance_standards=['CIS AWS 1.9'],
                        remediation_available=True,
                        metadata={'max_password_age': policy.get('MaxPasswordAge')}
                    ))

            except ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchEntity':
                    findings.append(Finding(
                        resource_id='account-password-policy',
                        resource_type='iam:password-policy',
                        severity=Severity.HIGH,
                        status=Status.FAIL,
                        title='No Password Policy Configured',
                        description='Account does not have a password policy configured',
                        recommendation='Configure a strong password policy for the account',
                        compliance_standards=['CIS AWS 1.5-1.11'],
                        remediation_available=True,
                        metadata={'policy_exists': False}
                    ))

        except Exception as e:
            logger.error(f"Error checking password policy: {str(e)}")

        return findings

    def _check_root_mfa(self) -> List[Finding]:
        """Check if root account has MFA enabled"""
        findings = []

        try:
            summary = self.iam_client.get_account_summary()['SummaryMap']

            if summary.get('AccountMFAEnabled', 0) == 0:
                findings.append(Finding(
                    resource_id='root-account',
                    resource_type='iam:root',
                    severity=Severity.CRITICAL,
                    status=Status.FAIL,
                    title='Root Account MFA Not Enabled',
                    description='Root account does not have MFA enabled',
                    recommendation='Enable MFA for the root account immediately',
                    compliance_standards=['CIS AWS 1.4'],
                    remediation_available=False,
                    metadata={'mfa_enabled': False}
                ))

        except Exception as e:
            logger.error(f"Error checking root MFA: {str(e)}")

        return findings

    def _check_access_keys(self) -> List[Finding]:
        """Check for old or unused access keys"""
        findings = []

        try:
            users = self.iam_client.list_users()['Users']

            for user in users:
                username = user['UserName']
                try:
                    access_keys = self.iam_client.list_access_keys(UserName=username)

                    for key in access_keys['AccessKeyMetadata']:
                        key_id = key['AccessKeyId']
                        created_date = key['CreateDate'].replace(tzinfo=None)
                        key_age = (datetime.now() - created_date).days

                        # Check for old access keys (> 90 days)
                        if key_age > 90:
                            findings.append(Finding(
                                resource_id=key_id,
                                resource_type='iam:access-key',
                                severity=Severity.MEDIUM,
                                status=Status.FAIL,
                                title='Old IAM Access Key',
                                description=f'Access key {key_id} for user {username} is {key_age} days old',
                                recommendation='Rotate access keys every 90 days',
                                compliance_standards=['CIS AWS 1.12'],
                                remediation_available=True,
                                metadata={
                                    'username': username,
                                    'key_id': key_id,
                                    'age_days': key_age
                                }
                            ))

                        # Check last used
                        try:
                            last_used = self.iam_client.get_access_key_last_used(AccessKeyId=key_id)
                            if 'LastUsedDate' in last_used['AccessKeyLastUsed']:
                                last_used_date = last_used['AccessKeyLastUsed']['LastUsedDate'].replace(tzinfo=None)
                                days_since_use = (datetime.now() - last_used_date).days

                                if days_since_use > 90:
                                    findings.append(Finding(
                                        resource_id=key_id,
                                        resource_type='iam:access-key',
                                        severity=Severity.LOW,
                                        status=Status.WARNING,
                                        title='Unused IAM Access Key',
                                        description=f'Access key {key_id} has not been used in {days_since_use} days',
                                        recommendation='Remove unused access keys',
                                        compliance_standards=['CIS AWS 1.3'],
                                        remediation_available=True,
                                        metadata={
                                            'username': username,
                                            'key_id': key_id,
                                            'days_since_use': days_since_use
                                        }
                                    ))
                        except Exception:
                            pass

                except Exception as e:
                    logger.debug(f"Error checking access keys for {username}: {str(e)}")

        except Exception as e:
            logger.error(f"Error checking access keys: {str(e)}")

        return findings

    def _check_overly_permissive_policies(self) -> List[Finding]:
        """Check for overly permissive IAM policies"""
        findings = []

        try:
            # Check for policies with * actions
            policies = self.iam_client.list_policies(Scope='Local')['Policies']

            for policy in policies:
                try:
                    policy_version = self.iam_client.get_policy_version(
                        PolicyArn=policy['Arn'],
                        VersionId=policy['DefaultVersionId']
                    )

                    document = policy_version['PolicyVersion']['Document']
                    statements = document.get('Statement', [])

                    for statement in statements:
                        if isinstance(statement, dict):
                            action = statement.get('Action', [])
                            resource = statement.get('Resource', [])

                            # Check for wildcard permissions
                            if (action == '*' or action == ['*']) and (resource == '*' or resource == ['*']):
                                if statement.get('Effect') == 'Allow':
                                    findings.append(Finding(
                                        resource_id=policy['PolicyName'],
                                        resource_type='iam:policy',
                                        severity=Severity.HIGH,
                                        status=Status.FAIL,
                                        title='Overly Permissive IAM Policy',
                                        description=f'Policy {policy["PolicyName"]} grants full permissions (*:*)',
                                        recommendation='Follow principle of least privilege and restrict permissions',
                                        compliance_standards=['CIS AWS 1.16'],
                                        remediation_available=False,
                                        metadata={
                                            'policy_name': policy['PolicyName'],
                                            'policy_arn': policy['Arn']
                                        }
                                    ))

                except Exception as e:
                    logger.debug(f"Error checking policy {policy['PolicyName']}: {str(e)}")

        except Exception as e:
            logger.error(f"Error checking IAM policies: {str(e)}")

        return findings

    def get_resources(self) -> List[Dict[str, Any]]:
        """Get all IAM resources"""
        resources = []

        try:
            users = self.iam_client.list_users()['Users']
            resources.extend([{'type': 'iam:user', 'id': u['UserName']} for u in users])

            policies = self.iam_client.list_policies(Scope='Local')['Policies']
            resources.extend([{'type': 'iam:policy', 'id': p['PolicyName']} for p in policies])

        except Exception as e:
            logger.error(f"Error getting IAM resources: {str(e)}")

        return resources
