#!/usr/bin/env python3
"""
CSPM CLI Tool - Cloud Security Posture Management Scanner
"""

import sys
import os
import argparse
import logging
from datetime import datetime
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.scanners import AWSScanner, AzureScanner, GCPScanner
from src.core.reporter import Reporter
from src.core.remediation import RemediationEngine, RemediationAction
from colorama import init, Fore, Style

# Initialize colorama
init()

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/cspm.log'),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)


def print_banner():
    """Print CSPM tool banner"""
    banner = f"""
{Fore.CYAN}{'='*70}
   _____ ____  _____  __  __
  / ____/ ___||  __ \\|  \\/  |
 | |    \\___ \\| |__) | \\  / |
 | |     ___) |  ___/| |\\/| |
 | |____\\___/| |    | |  | |
  \\_____|    |_|    |_|  |_|

  Cloud Security Posture Management Tool
  Multi-Cloud Security Assessment & Compliance
{'='*70}{Style.RESET_ALL}
"""
    print(banner)


def scan_aws(args):
    """Scan AWS environment"""
    print(f"\n{Fore.GREEN}[+] Starting AWS Security Scan...{Style.RESET_ALL}\n")

    try:
        scanner = AWSScanner(
            region=args.region,
            profile_name=args.profile
        )

        if not scanner.authenticate():
            print(f"{Fore.RED}[!] AWS authentication failed{Style.RESET_ALL}")
            return None

        services = args.services.split(',') if args.services else None
        result = scanner.scan(services=services)

        print(f"\n{Fore.GREEN}[+] AWS scan completed{Style.RESET_ALL}")
        return result

    except Exception as e:
        logger.error(f"AWS scan failed: {str(e)}")
        print(f"{Fore.RED}[!] AWS scan failed: {str(e)}{Style.RESET_ALL}")
        return None


def scan_azure(args):
    """Scan Azure environment"""
    print(f"\n{Fore.BLUE}[+] Starting Azure Security Scan...{Style.RESET_ALL}\n")

    try:
        scanner = AzureScanner(
            subscription_id=args.subscription_id,
            region=args.region
        )

        if not scanner.authenticate():
            print(f"{Fore.RED}[!] Azure authentication failed{Style.RESET_ALL}")
            return None

        services = args.services.split(',') if args.services else None
        result = scanner.scan(services=services)

        print(f"\n{Fore.BLUE}[+] Azure scan completed{Style.RESET_ALL}")
        return result

    except Exception as e:
        logger.error(f"Azure scan failed: {str(e)}")
        print(f"{Fore.RED}[!] Azure scan failed: {str(e)}{Style.RESET_ALL}")
        return None


def scan_gcp(args):
    """Scan GCP environment"""
    print(f"\n{Fore.YELLOW}[+] Starting GCP Security Scan...{Style.RESET_ALL}\n")

    try:
        scanner = GCPScanner(
            project_id=args.project_id,
            credentials_path=args.credentials,
            region=args.region
        )

        if not scanner.authenticate():
            print(f"{Fore.RED}[!] GCP authentication failed{Style.RESET_ALL}")
            return None

        services = args.services.split(',') if args.services else None
        result = scanner.scan(services=services)

        print(f"\n{Fore.YELLOW}[+] GCP scan completed{Style.RESET_ALL}")
        return result

    except Exception as e:
        logger.error(f"GCP scan failed: {str(e)}")
        print(f"{Fore.RED}[!] GCP scan failed: {str(e)}{Style.RESET_ALL}")
        return None


def generate_reports(results, args):
    """Generate scan reports"""
    if not results:
        print(f"{Fore.RED}[!] No results to report{Style.RESET_ALL}")
        return

    print(f"\n{Fore.CYAN}[+] Generating reports...{Style.RESET_ALL}")

    reporter = Reporter(output_dir=args.output_dir)

    # Generate reports
    if 'json' in args.formats:
        json_file = reporter.generate_json_report(results)
        print(f"  - JSON report: {json_file}")

    if 'html' in args.formats:
        html_file = reporter.generate_html_report(results)
        print(f"  - HTML report: {html_file}")

    if 'csv' in args.formats:
        csv_file = reporter.generate_csv_report(results)
        print(f"  - CSV report: {csv_file}")

    # Print summary
    reporter.print_summary(results)


def run_remediation(results, args):
    """Run automated remediation"""
    if not results:
        print(f"{Fore.RED}[!] No results for remediation{Style.RESET_ALL}")
        return

    print(f"\n{Fore.MAGENTA}[+] Starting automated remediation...{Style.RESET_ALL}")

    engine = RemediationEngine(
        dry_run=args.dry_run,
        auto_approve=args.auto_approve
    )

    remediation_count = 0

    for result in results:
        for finding in result.findings:
            if finding.remediation_available and finding.status.value == 'FAIL':
                # Create remediation action based on finding
                action = RemediationAction(
                    action_id=f"remediate_{finding.resource_id}",
                    resource_id=finding.resource_id,
                    resource_type=finding.resource_type,
                    cloud_provider=result.cloud_provider,
                    action_type=f"{result.cloud_provider}_remediate_{finding.resource_type.split(':')[1]}",
                    description=finding.recommendation,
                    dry_run=args.dry_run
                )

                result = engine.execute_remediation(action)
                remediation_count += 1

                if result.status.value == 'SUCCESS':
                    print(f"  {Fore.GREEN}✓{Style.RESET_ALL} {action.description}")
                else:
                    print(f"  {Fore.RED}✗{Style.RESET_ALL} {result.message}")

    summary = engine.get_remediation_summary()
    print(f"\n{Fore.MAGENTA}Remediation Summary:{Style.RESET_ALL}")
    print(f"  Total actions: {summary['total_actions']}")
    print(f"  Successful: {summary['successful']}")
    print(f"  Failed: {summary['failed']}")
    print(f"  Skipped: {summary['skipped']}")


def main():
    """Main CLI function"""
    parser = argparse.ArgumentParser(
        description='CSPM - Cloud Security Posture Management Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    subparsers = parser.add_subparsers(dest='command', help='Commands')

    # AWS scan command
    aws_parser = subparsers.add_parser('aws', help='Scan AWS environment')
    aws_parser.add_argument('--region', default='us-east-1', help='AWS region')
    aws_parser.add_argument('--profile', help='AWS CLI profile name')
    aws_parser.add_argument('--services', help='Comma-separated list of services (s3,iam,ec2,vpc,cost)')
    aws_parser.add_argument('--output-dir', default='reports', help='Output directory for reports')
    aws_parser.add_argument('--formats', default='json,html,csv', help='Report formats (json,html,csv)')
    aws_parser.add_argument('--remediate', action='store_true', help='Run automated remediation')
    aws_parser.add_argument('--dry-run', action='store_true', default=True, help='Dry run for remediation')
    aws_parser.add_argument('--auto-approve', action='store_true', help='Auto-approve remediation')

    # Azure scan command
    azure_parser = subparsers.add_parser('azure', help='Scan Azure environment')
    azure_parser.add_argument('--subscription-id', required=True, help='Azure subscription ID')
    azure_parser.add_argument('--region', default='eastus', help='Azure region')
    azure_parser.add_argument('--services', help='Comma-separated list of services')
    azure_parser.add_argument('--output-dir', default='reports', help='Output directory for reports')
    azure_parser.add_argument('--formats', default='json,html,csv', help='Report formats')
    azure_parser.add_argument('--remediate', action='store_true', help='Run automated remediation')
    azure_parser.add_argument('--dry-run', action='store_true', default=True, help='Dry run for remediation')
    azure_parser.add_argument('--auto-approve', action='store_true', help='Auto-approve remediation')

    # GCP scan command
    gcp_parser = subparsers.add_parser('gcp', help='Scan GCP environment')
    gcp_parser.add_argument('--project-id', required=True, help='GCP project ID')
    gcp_parser.add_argument('--credentials', help='Path to service account key file')
    gcp_parser.add_argument('--region', default='us-central1', help='GCP region')
    gcp_parser.add_argument('--services', help='Comma-separated list of services')
    gcp_parser.add_argument('--output-dir', default='reports', help='Output directory for reports')
    gcp_parser.add_argument('--formats', default='json,html,csv', help='Report formats')
    gcp_parser.add_argument('--remediate', action='store_true', help='Run automated remediation')
    gcp_parser.add_argument('--dry-run', action='store_true', default=True, help='Dry run for remediation')
    gcp_parser.add_argument('--auto-approve', action='store_true', help='Auto-approve remediation')

    # Dashboard command
    dashboard_parser = subparsers.add_parser('dashboard', help='Launch web dashboard')
    dashboard_parser.add_argument('--port', type=int, default=8050, help='Dashboard port')
    dashboard_parser.add_argument('--debug', action='store_true', help='Run in debug mode')

    args = parser.parse_args()

    # Create necessary directories
    os.makedirs('reports', exist_ok=True)
    os.makedirs('logs', exist_ok=True)

    print_banner()

    if args.command == 'aws':
        results = [scan_aws(args)]
        results = [r for r in results if r is not None]
        args.formats = args.formats.split(',')
        generate_reports(results, args)
        if args.remediate:
            run_remediation(results, args)

    elif args.command == 'azure':
        results = [scan_azure(args)]
        results = [r for r in results if r is not None]
        args.formats = args.formats.split(',')
        generate_reports(results, args)
        if args.remediate:
            run_remediation(results, args)

    elif args.command == 'gcp':
        results = [scan_gcp(args)]
        results = [r for r in results if r is not None]
        args.formats = args.formats.split(',')
        generate_reports(results, args)
        if args.remediate:
            run_remediation(results, args)

    elif args.command == 'dashboard':
        from src.dashboard.app import CSPMDashboard
        dashboard = CSPMDashboard(port=args.port)
        dashboard.run(debug=args.debug)

    else:
        parser.print_help()


if __name__ == '__main__':
    main()
