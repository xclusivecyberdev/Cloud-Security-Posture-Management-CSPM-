"""Base scanner classes for CSPM tool"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from datetime import datetime
from enum import Enum


class Severity(Enum):
    """Security finding severity levels"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Status(Enum):
    """Compliance status"""
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass
class Finding:
    """Represents a security finding"""
    resource_id: str
    resource_type: str
    severity: Severity
    status: Status
    title: str
    description: str
    recommendation: str
    compliance_standards: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.now)
    remediation_available: bool = False
    cost_impact: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary"""
        return {
            'resource_id': self.resource_id,
            'resource_type': self.resource_type,
            'severity': self.severity.value,
            'status': self.status.value,
            'title': self.title,
            'description': self.description,
            'recommendation': self.recommendation,
            'compliance_standards': self.compliance_standards,
            'metadata': self.metadata,
            'timestamp': self.timestamp.isoformat(),
            'remediation_available': self.remediation_available,
            'cost_impact': self.cost_impact
        }


@dataclass
class ScanResult:
    """Results from a security scan"""
    cloud_provider: str
    account_id: str
    region: str
    scan_type: str
    findings: List[Finding] = field(default_factory=list)
    scan_start: datetime = field(default_factory=datetime.now)
    scan_end: Optional[datetime] = None
    total_resources_scanned: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def add_finding(self, finding: Finding) -> None:
        """Add a finding to the results"""
        self.findings.append(finding)
        self.total_resources_scanned += 1

    def get_summary(self) -> Dict[str, Any]:
        """Get summary statistics"""
        severity_counts = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0,
            'INFO': 0
        }
        status_counts = {
            'PASS': 0,
            'FAIL': 0,
            'WARNING': 0
        }

        for finding in self.findings:
            severity_counts[finding.severity.value] += 1
            if finding.status != Status.NOT_APPLICABLE:
                status_counts[finding.status.value] += 1

        return {
            'cloud_provider': self.cloud_provider,
            'account_id': self.account_id,
            'region': self.region,
            'scan_type': self.scan_type,
            'total_findings': len(self.findings),
            'total_resources_scanned': self.total_resources_scanned,
            'severity_counts': severity_counts,
            'status_counts': status_counts,
            'scan_duration': str(self.scan_end - self.scan_start) if self.scan_end else None,
            'remediation_available': sum(1 for f in self.findings if f.remediation_available)
        }

    def to_dict(self) -> Dict[str, Any]:
        """Convert scan result to dictionary"""
        return {
            'cloud_provider': self.cloud_provider,
            'account_id': self.account_id,
            'region': self.region,
            'scan_type': self.scan_type,
            'findings': [f.to_dict() for f in self.findings],
            'scan_start': self.scan_start.isoformat(),
            'scan_end': self.scan_end.isoformat() if self.scan_end else None,
            'total_resources_scanned': self.total_resources_scanned,
            'metadata': self.metadata,
            'summary': self.get_summary()
        }


class BaseScanner(ABC):
    """Base class for all cloud security scanners"""

    def __init__(self, cloud_provider: str, region: str = None):
        self.cloud_provider = cloud_provider
        self.region = region
        self.results: List[ScanResult] = []

    @abstractmethod
    def authenticate(self) -> bool:
        """Authenticate with cloud provider"""
        pass

    @abstractmethod
    def scan(self) -> ScanResult:
        """Execute security scan"""
        pass

    @abstractmethod
    def get_resources(self) -> List[Dict[str, Any]]:
        """Get list of resources to scan"""
        pass

    def validate_credentials(self) -> bool:
        """Validate cloud credentials"""
        try:
            return self.authenticate()
        except Exception as e:
            print(f"Credential validation failed: {str(e)}")
            return False

    def add_result(self, result: ScanResult) -> None:
        """Add scan result"""
        result.scan_end = datetime.now()
        self.results.append(result)

    def get_all_results(self) -> List[ScanResult]:
        """Get all scan results"""
        return self.results

    def clear_results(self) -> None:
        """Clear all results"""
        self.results = []
