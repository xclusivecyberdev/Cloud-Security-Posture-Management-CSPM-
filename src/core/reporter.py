"""Reporting and visualization module"""

import json
from typing import List, Dict, Any
from datetime import datetime
import os
from .scanner import ScanResult, Finding, Severity, Status


class Reporter:
    """Generate reports from scan results"""

    def __init__(self, output_dir: str = "reports"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def generate_html_report(
        self,
        results: List[ScanResult],
        output_file: str = None
    ) -> str:
        """Generate HTML report"""
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = os.path.join(self.output_dir, f"cspm_report_{timestamp}.html")

        html_content = self._build_html_report(results)

        with open(output_file, 'w') as f:
            f.write(html_content)

        return output_file

    def generate_json_report(
        self,
        results: List[ScanResult],
        output_file: str = None
    ) -> str:
        """Generate JSON report"""
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = os.path.join(self.output_dir, f"cspm_report_{timestamp}.json")

        report_data = {
            'generated_at': datetime.now().isoformat(),
            'total_scans': len(results),
            'results': [result.to_dict() for result in results],
            'summary': self._generate_summary(results)
        }

        with open(output_file, 'w') as f:
            json.dump(report_data, f, indent=2)

        return output_file

    def generate_csv_report(
        self,
        results: List[ScanResult],
        output_file: str = None
    ) -> str:
        """Generate CSV report"""
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = os.path.join(self.output_dir, f"cspm_report_{timestamp}.csv")

        # Flatten findings for CSV
        rows = []
        for result in results:
            for finding in result.findings:
                rows.append({
                    'Cloud Provider': result.cloud_provider,
                    'Account ID': result.account_id,
                    'Region': result.region,
                    'Resource ID': finding.resource_id,
                    'Resource Type': finding.resource_type,
                    'Severity': finding.severity.value,
                    'Status': finding.status.value,
                    'Title': finding.title,
                    'Description': finding.description,
                    'Recommendation': finding.recommendation,
                    'Compliance Standards': ', '.join(finding.compliance_standards),
                    'Remediation Available': finding.remediation_available,
                    'Cost Impact': finding.cost_impact or 'N/A',
                    'Timestamp': finding.timestamp.isoformat()
                })

        if rows:
            import csv
            with open(output_file, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=rows[0].keys())
                writer.writeheader()
                writer.writerows(rows)

        return output_file

    def _generate_summary(self, results: List[ScanResult]) -> Dict[str, Any]:
        """Generate summary statistics"""
        total_findings = sum(len(r.findings) for r in results)
        total_resources = sum(r.total_resources_scanned for r in results)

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

        by_cloud = {}
        by_resource_type = {}

        for result in results:
            # Count by cloud provider
            if result.cloud_provider not in by_cloud:
                by_cloud[result.cloud_provider] = 0
            by_cloud[result.cloud_provider] += len(result.findings)

            for finding in result.findings:
                severity_counts[finding.severity.value] += 1
                if finding.status != Status.NOT_APPLICABLE:
                    status_counts[finding.status.value] += 1

                # Count by resource type
                if finding.resource_type not in by_resource_type:
                    by_resource_type[finding.resource_type] = 0
                by_resource_type[finding.resource_type] += 1

        return {
            'total_findings': total_findings,
            'total_resources_scanned': total_resources,
            'severity_distribution': severity_counts,
            'status_distribution': status_counts,
            'by_cloud_provider': by_cloud,
            'by_resource_type': by_resource_type,
            'risk_score': self._calculate_risk_score(severity_counts)
        }

    def _calculate_risk_score(self, severity_counts: Dict[str, int]) -> float:
        """Calculate overall risk score (0-100)"""
        weights = {
            'CRITICAL': 10,
            'HIGH': 5,
            'MEDIUM': 2,
            'LOW': 1,
            'INFO': 0
        }

        total_score = sum(
            severity_counts[severity] * weight
            for severity, weight in weights.items()
        )

        # Normalize to 0-100 scale (assuming 10 critical findings = 100 risk score)
        return min(100, total_score)

    def _build_html_report(self, results: List[ScanResult]) -> str:
        """Build HTML report content"""
        summary = self._generate_summary(results)

        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>CSPM Security Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background-color: #2c3e50;
            color: white;
            padding: 20px;
            border-radius: 5px;
        }}
        .summary {{
            background-color: white;
            padding: 20px;
            margin: 20px 0;
            border-radius: 5px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .metric {{
            display: inline-block;
            margin: 10px 20px;
            text-align: center;
        }}
        .metric-value {{
            font-size: 32px;
            font-weight: bold;
        }}
        .metric-label {{
            font-size: 14px;
            color: #666;
        }}
        .severity-critical {{ color: #e74c3c; }}
        .severity-high {{ color: #e67e22; }}
        .severity-medium {{ color: #f39c12; }}
        .severity-low {{ color: #3498db; }}
        .severity-info {{ color: #95a5a6; }}
        .findings-table {{
            width: 100%;
            background-color: white;
            border-collapse: collapse;
            margin: 20px 0;
            border-radius: 5px;
            overflow: hidden;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .findings-table th {{
            background-color: #34495e;
            color: white;
            padding: 12px;
            text-align: left;
        }}
        .findings-table td {{
            padding: 10px;
            border-bottom: 1px solid #ddd;
        }}
        .findings-table tr:hover {{
            background-color: #f9f9f9;
        }}
        .risk-score {{
            font-size: 48px;
            font-weight: bold;
            color: {self._get_risk_color(summary['risk_score'])};
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Cloud Security Posture Management Report</h1>
        <p>Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
    </div>

    <div class="summary">
        <h2>Executive Summary</h2>
        <div class="metric">
            <div class="metric-value risk-score">{summary['risk_score']:.1f}</div>
            <div class="metric-label">Risk Score</div>
        </div>
        <div class="metric">
            <div class="metric-value">{summary['total_findings']}</div>
            <div class="metric-label">Total Findings</div>
        </div>
        <div class="metric">
            <div class="metric-value">{summary['total_resources_scanned']}</div>
            <div class="metric-label">Resources Scanned</div>
        </div>
    </div>

    <div class="summary">
        <h2>Severity Distribution</h2>
        <div class="metric">
            <div class="metric-value severity-critical">{summary['severity_distribution']['CRITICAL']}</div>
            <div class="metric-label">Critical</div>
        </div>
        <div class="metric">
            <div class="metric-value severity-high">{summary['severity_distribution']['HIGH']}</div>
            <div class="metric-label">High</div>
        </div>
        <div class="metric">
            <div class="metric-value severity-medium">{summary['severity_distribution']['MEDIUM']}</div>
            <div class="metric-label">Medium</div>
        </div>
        <div class="metric">
            <div class="metric-value severity-low">{summary['severity_distribution']['LOW']}</div>
            <div class="metric-label">Low</div>
        </div>
    </div>

    <h2>Detailed Findings</h2>
    <table class="findings-table">
        <thead>
            <tr>
                <th>Cloud</th>
                <th>Resource</th>
                <th>Severity</th>
                <th>Title</th>
                <th>Recommendation</th>
                <th>Remediation</th>
            </tr>
        </thead>
        <tbody>
"""

        for result in results:
            for finding in result.findings:
                if finding.status == Status.FAIL:
                    html += f"""
            <tr>
                <td>{result.cloud_provider.upper()}</td>
                <td>{finding.resource_type}<br><small>{finding.resource_id}</small></td>
                <td><span class="severity-{finding.severity.value.lower()}">{finding.severity.value}</span></td>
                <td>{finding.title}</td>
                <td>{finding.recommendation}</td>
                <td>{'Available' if finding.remediation_available else 'Manual'}</td>
            </tr>
"""

        html += """
        </tbody>
    </table>
</body>
</html>
"""
        return html

    def _get_risk_color(self, risk_score: float) -> str:
        """Get color based on risk score"""
        if risk_score >= 75:
            return "#e74c3c"  # Red
        elif risk_score >= 50:
            return "#e67e22"  # Orange
        elif risk_score >= 25:
            return "#f39c12"  # Yellow
        else:
            return "#27ae60"  # Green

    def print_summary(self, results: List[ScanResult]) -> None:
        """Print summary to console"""
        summary = self._generate_summary(results)

        print("\n" + "="*60)
        print("CSPM SCAN SUMMARY")
        print("="*60)
        print(f"\nTotal Findings: {summary['total_findings']}")
        print(f"Resources Scanned: {summary['total_resources_scanned']}")
        print(f"Risk Score: {summary['risk_score']:.1f}/100")
        print(f"\nSeverity Distribution:")
        print(f"  Critical: {summary['severity_distribution']['CRITICAL']}")
        print(f"  High:     {summary['severity_distribution']['HIGH']}")
        print(f"  Medium:   {summary['severity_distribution']['MEDIUM']}")
        print(f"  Low:      {summary['severity_distribution']['LOW']}")
        print(f"\nStatus Distribution:")
        print(f"  Failed:   {summary['status_distribution']['FAIL']}")
        print(f"  Warning:  {summary['status_distribution']['WARNING']}")
        print(f"  Passed:   {summary['status_distribution']['PASS']}")
        print("\n" + "="*60 + "\n")
