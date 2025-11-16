"""CIS Benchmark compliance checking"""

import json
import os
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from .scanner import Finding, Severity, Status


@dataclass
class ComplianceRule:
    """Represents a compliance rule"""
    rule_id: str
    title: str
    description: str
    severity: Severity
    cloud_provider: str
    service: str
    check_function: str
    remediation: str
    cis_control: Optional[str] = None
    nist_control: Optional[str] = None


class ComplianceChecker:
    """Checks resources against compliance standards"""

    def __init__(self, policies_dir: str = None):
        self.policies_dir = policies_dir or os.path.join(
            os.path.dirname(__file__), '..', 'policies'
        )
        self.rules: Dict[str, List[ComplianceRule]] = {
            'aws': [],
            'azure': [],
            'gcp': []
        }
        self.load_policies()

    def load_policies(self) -> None:
        """Load compliance policies from JSON files"""
        for provider in ['aws', 'azure', 'gcp']:
            policy_file = os.path.join(self.policies_dir, f'cis_{provider}.json')
            if os.path.exists(policy_file):
                with open(policy_file, 'r') as f:
                    data = json.load(f)
                    self.rules[provider] = [
                        ComplianceRule(**rule) for rule in data.get('rules', [])
                    ]

    def check_compliance(
        self,
        cloud_provider: str,
        resource_type: str,
        resource_config: Dict[str, Any]
    ) -> List[Finding]:
        """Check resource against compliance rules"""
        findings = []
        applicable_rules = [
            rule for rule in self.rules.get(cloud_provider, [])
            if rule.service == resource_type
        ]

        for rule in applicable_rules:
            # Execute compliance check
            is_compliant = self._execute_check(rule, resource_config)

            status = Status.PASS if is_compliant else Status.FAIL
            if not is_compliant:
                finding = Finding(
                    resource_id=resource_config.get('id', 'unknown'),
                    resource_type=resource_type,
                    severity=rule.severity,
                    status=status,
                    title=rule.title,
                    description=rule.description,
                    recommendation=rule.remediation,
                    compliance_standards=[
                        f"CIS {cloud_provider.upper()}: {rule.cis_control}" if rule.cis_control else ""
                    ],
                    metadata={
                        'rule_id': rule.rule_id,
                        'nist_control': rule.nist_control
                    },
                    remediation_available=True
                )
                findings.append(finding)

        return findings

    def _execute_check(self, rule: ComplianceRule, resource_config: Dict[str, Any]) -> bool:
        """Execute a compliance check"""
        # This is a simplified check - in production, you'd have more sophisticated logic
        check_func = rule.check_function

        # Example checks
        if check_func == 'check_encryption_enabled':
            return resource_config.get('encryption', {}).get('enabled', False)
        elif check_func == 'check_public_access_blocked':
            return not resource_config.get('public_access', True)
        elif check_func == 'check_mfa_enabled':
            return resource_config.get('mfa_enabled', False)
        elif check_func == 'check_logging_enabled':
            return resource_config.get('logging', {}).get('enabled', False)
        elif check_func == 'check_versioning_enabled':
            return resource_config.get('versioning', {}).get('enabled', False)

        # Default to pass if check function not implemented
        return True

    def get_compliance_report(
        self,
        cloud_provider: str,
        findings: List[Finding]
    ) -> Dict[str, Any]:
        """Generate compliance report"""
        total_rules = len(self.rules.get(cloud_provider, []))
        failed_rules = len([f for f in findings if f.status == Status.FAIL])
        passed_rules = total_rules - failed_rules

        compliance_percentage = (passed_rules / total_rules * 100) if total_rules > 0 else 0

        # Group by compliance standard
        by_standard = {}
        for finding in findings:
            for standard in finding.compliance_standards:
                if standard not in by_standard:
                    by_standard[standard] = []
                by_standard[standard].append(finding)

        return {
            'cloud_provider': cloud_provider,
            'total_rules': total_rules,
            'passed_rules': passed_rules,
            'failed_rules': failed_rules,
            'compliance_percentage': round(compliance_percentage, 2),
            'by_standard': {
                standard: len(findings)
                for standard, findings in by_standard.items()
            },
            'critical_failures': len([
                f for f in findings
                if f.status == Status.FAIL and f.severity == Severity.CRITICAL
            ]),
            'high_failures': len([
                f for f in findings
                if f.status == Status.FAIL and f.severity == Severity.HIGH
            ])
        }

    def export_compliance_matrix(
        self,
        cloud_provider: str,
        findings: List[Finding],
        output_file: str
    ) -> None:
        """Export compliance matrix to file"""
        report = self.get_compliance_report(cloud_provider, findings)

        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
