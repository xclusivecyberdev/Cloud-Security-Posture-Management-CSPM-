# Cloud Security Posture Management (CSPM) Tool

A comprehensive multi-cloud security assessment tool for AWS, Azure, and GCP that provides automated security configuration scanning, compliance checking against CIS benchmarks, misconfiguration detection, cost optimization recommendations, and automated remediation capabilities.

## Features

### 🔍 Security Scanning
- **Multi-Cloud Support**: AWS, Azure, and GCP
- **Comprehensive Checks**: S3 buckets, IAM, EC2, VPC, Storage Accounts, Virtual Machines, and more
- **Real-time Analysis**: Detect security misconfigurations in real-time

### 📋 Compliance Checking
- **CIS Benchmarks**: Automated checks against CIS AWS, Azure, and GCP Foundations Benchmarks
- **NIST Controls**: Mapped to NIST cybersecurity framework
- **Compliance Reporting**: Detailed compliance status and gap analysis

### 🚨 Misconfiguration Detection
- **Open S3 Buckets**: Detect publicly accessible storage
- **Overly Permissive IAM**: Identify excessive permissions
- **Network Security**: Flag insecure security group rules
- **Encryption**: Check for unencrypted resources
- **Access Keys**: Detect old or unused credentials

### 💰 Cost Optimization
- **Idle Resources**: Identify underutilized EC2 instances
- **Unattached Volumes**: Find unattached EBS volumes
- **Old Snapshots**: Detect outdated snapshots
- **Unused Resources**: Flag unused Elastic IPs and other resources
- **Cost Estimates**: Provide monthly savings estimates

### 🔧 Automated Remediation
- **Pre-built Scripts**: Common remediation actions
- **Dry-Run Mode**: Test remediations without applying changes
- **Manual Approval**: Option to review before applying
- **Rollback Support**: Undo changes when possible

### 📊 Reporting & Visualization
- **Multiple Formats**: JSON, HTML, CSV reports
- **Web Dashboard**: Interactive Dash-based dashboard
- **Risk Scoring**: Overall security posture score
- **Trend Analysis**: Track improvements over time

### ⏰ Scheduled Scanning
- **Cron-based Scheduling**: Flexible scan schedules
- **Multi-cloud Coordination**: Orchestrate scans across clouds
- **Automated Reporting**: Generate and distribute reports automatically

## Installation

### Prerequisites
- Python 3.8 or higher
- pip package manager
- Cloud provider credentials (AWS, Azure, or GCP)

### Setup

1. **Clone the repository**
```bash
git clone https://github.com/yourusername/Cloud-Security-Posture-Management-CSPM-.git
cd Cloud-Security-Posture-Management-CSPM-
```

2. **Create virtual environment**
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Configure credentials**
```bash
cp config/credentials.yaml.example config/credentials.yaml
# Edit config/credentials.yaml with your cloud credentials
```

5. **Create necessary directories**
```bash
mkdir -p logs reports
```

## Configuration

### AWS Credentials

**Option 1: AWS CLI Profile**
```yaml
aws:
  profile_name: default
  region: us-east-1
```

**Option 2: Access Keys**
```yaml
aws:
  access_key: YOUR_ACCESS_KEY
  secret_key: YOUR_SECRET_KEY
  region: us-east-1
```

### Azure Credentials
```yaml
azure:
  subscription_id: YOUR_SUBSCRIPTION_ID
  tenant_id: YOUR_TENANT_ID
  client_id: YOUR_CLIENT_ID
  client_secret: YOUR_CLIENT_SECRET
```

### GCP Credentials
```yaml
gcp:
  project_id: YOUR_PROJECT_ID
  credentials_file: /path/to/service-account-key.json
```

## Usage

### Command Line Interface

#### Scan AWS Environment
```bash
python scripts/scan.py aws --region us-east-1 --profile default
```

#### Scan Specific AWS Services
```bash
python scripts/scan.py aws --services s3,iam,ec2 --region us-east-1
```

#### Scan Azure Environment
```bash
python scripts/scan.py azure --subscription-id YOUR_SUB_ID
```

#### Scan GCP Environment
```bash
python scripts/scan.py gcp --project-id YOUR_PROJECT_ID --credentials /path/to/key.json
```

#### Run with Automated Remediation
```bash
# Dry run (recommended first)
python scripts/scan.py aws --remediate --dry-run

# Apply changes (use with caution)
python scripts/scan.py aws --remediate --auto-approve
```

#### Generate Specific Report Formats
```bash
python scripts/scan.py aws --formats json,html
```

### Web Dashboard

Launch the interactive web dashboard:
```bash
python scripts/scan.py dashboard --port 8050
```

Then open your browser to `http://localhost:8050`

Dashboard features:
- Real-time scan results visualization
- Severity distribution charts
- Compliance status tracking
- Findings table with filters
- Risk score calculation
- Multi-cloud comparison

### Scheduled Scanning

Start the scheduler for automated scans:
```bash
python scripts/schedule_scan.py
```

Configure schedules in `config/config.yaml`:
```yaml
scanning:
  schedules:
    aws_daily: "0 2 * * *"      # Daily at 2 AM
    azure_daily: "0 3 * * *"    # Daily at 3 AM
    gcp_daily: "0 4 * * *"      # Daily at 4 AM
    weekly_full: "0 2 * * 0"    # Weekly on Sunday
```

### Python API

```python
from src.scanners import AWSScanner
from src.core.reporter import Reporter

# Initialize scanner
scanner = AWSScanner(region='us-east-1', profile_name='default')

# Run scan
result = scanner.scan(services=['s3', 'iam', 'ec2'])

# Generate reports
reporter = Reporter()
reporter.generate_html_report([result])
reporter.print_summary([result])
```

## Security Checks

### AWS
- **S3 Buckets**
  - Public access configuration
  - Encryption at rest
  - Versioning
  - Access logging
  - Lifecycle policies

- **IAM**
  - Root account MFA
  - User MFA status
  - Password policy
  - Old/unused access keys
  - Overly permissive policies

- **EC2**
  - Public IP exposure
  - IMDSv2 configuration
  - Detailed monitoring
  - EBS encryption

- **VPC**
  - Security group rules (0.0.0.0/0)
  - VPC flow logs
  - Network ACLs
  - Default VPCs

- **Cost Optimization**
  - Idle instances
  - Unattached volumes
  - Old snapshots
  - Unused Elastic IPs

### Azure
- **Storage Accounts**
  - Public blob access
  - Encryption configuration
  - HTTPS enforcement
  - TLS version

- **Virtual Machines**
  - Disk encryption
  - Managed disks usage
  - Public IP exposure

- **Network Security Groups**
  - Unrestricted RDP access (port 3389)
  - Unrestricted SSH access (port 22)
  - Overly permissive rules

- **IAM/RBAC**
  - Excessive Owner assignments
  - Service principal configurations

### GCP
- **Cloud Storage**
  - Public bucket access (allUsers, allAuthenticatedUsers)
  - Uniform bucket-level access
  - Versioning
  - Access logging

- **Compute Engine**
  - External IP addresses
  - Serial port access
  - Customer-managed encryption keys
  - Shielded VM status

- **IAM**
  - Service account key management
  - Overly permissive policies

## CIS Benchmark Coverage

### AWS
- CIS AWS Foundations Benchmark v1.4.0
- 50+ automated checks
- IAM, Storage, Logging, Monitoring, Networking sections

### Azure
- CIS Microsoft Azure Foundations Benchmark v1.4.0
- 40+ automated checks
- Identity, Storage, Database, Logging, Networking sections

### GCP
- CIS Google Cloud Platform Foundation Benchmark v1.3.0
- 35+ automated checks
- IAM, Logging, Storage, Networking sections

## Remediation Workflows

### Supported Remediations

#### AWS
- Enable S3 bucket encryption
- Block S3 public access
- Enable S3 versioning
- Remove overly permissive security group rules
- Enable VPC flow logs
- Enable EC2 detailed monitoring

#### Azure
- Block storage account public access
- Enable storage encryption
- Enforce HTTPS on storage accounts
- Restrict NSG rules

#### GCP
- Remove public bucket access
- Enable uniform bucket-level access
- Disable serial port access

### Remediation Process

1. **Dry Run**: Test remediation without making changes
```bash
python scripts/scan.py aws --remediate --dry-run
```

2. **Review**: Check the proposed changes
```bash
# Reports will show remediation_available: true
```

3. **Execute**: Apply remediations
```bash
python scripts/scan.py aws --remediate --auto-approve
```

4. **Verify**: Run another scan to confirm fixes

## Report Examples

### JSON Report Structure
```json
{
  "generated_at": "2025-01-15T10:30:00",
  "total_scans": 1,
  "results": [
    {
      "cloud_provider": "aws",
      "account_id": "123456789012",
      "region": "us-east-1",
      "findings": [...]
    }
  ],
  "summary": {
    "total_findings": 45,
    "severity_distribution": {
      "CRITICAL": 5,
      "HIGH": 12,
      "MEDIUM": 18,
      "LOW": 10
    },
    "risk_score": 67.5
  }
}
```

### HTML Report
- Executive summary with risk score
- Severity distribution charts
- Detailed findings table
- Recommendations and remediation guidance

### CSV Report
- Flat file format for spreadsheet analysis
- All findings with metadata
- Compliance mappings

## Architecture

```
Cloud-Security-Posture-Management-CSPM-/
├── src/
│   ├── core/                 # Core framework
│   │   ├── scanner.py        # Base scanner classes
│   │   ├── compliance.py     # CIS compliance checker
│   │   ├── remediation.py    # Remediation engine
│   │   └── reporter.py       # Report generation
│   ├── scanners/             # Cloud provider scanners
│   │   ├── aws/              # AWS scanners
│   │   ├── azure/            # Azure scanners
│   │   └── gcp/              # GCP scanners
│   ├── policies/             # CIS benchmark policies
│   ├── dashboard/            # Web dashboard
│   └── scheduler.py          # Scan scheduler
├── scripts/
│   ├── scan.py               # CLI tool
│   └── schedule_scan.py      # Scheduler script
├── config/
│   ├── config.yaml           # Main configuration
│   └── credentials.yaml      # Cloud credentials
├── reports/                  # Generated reports
├── logs/                     # Application logs
└── requirements.txt          # Python dependencies
```

## Best Practices

1. **Start with Dry Run**: Always test remediations in dry-run mode first
2. **Incremental Scans**: Scan specific services to reduce runtime
3. **Regular Schedules**: Set up daily/weekly scans for continuous monitoring
4. **Review Reports**: Manually review critical findings before remediation
5. **Secure Credentials**: Never commit credentials to version control
6. **Use IAM Roles**: Prefer IAM roles over access keys when possible
7. **Monitor Logs**: Check logs regularly for errors or issues
8. **Update Policies**: Keep CIS benchmark policies up to date

## Troubleshooting

### Authentication Issues

**AWS**
```bash
# Verify AWS credentials
aws sts get-caller-identity

# Check AWS profile
export AWS_PROFILE=your-profile
```

**Azure**
```bash
# Login to Azure
az login

# Verify subscription
az account show
```

**GCP**
```bash
# Set application credentials
export GOOGLE_APPLICATION_CREDENTIALS=/path/to/key.json

# Verify authentication
gcloud auth application-default print-access-token
```

### Permission Issues

Ensure your credentials have the following permissions:

**AWS**: ReadOnlyAccess or SecurityAudit managed policy
**Azure**: Reader role on subscription
**GCP**: Viewer role on project

## Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

MIT License - see LICENSE file for details

## Security

This tool requires read access to your cloud environments. Always follow the principle of least privilege and use read-only credentials when possible.

**Never commit credentials to version control!**

## Support

For issues, questions, or feature requests, please open an issue on GitHub.

## Roadmap

- [ ] Support for additional cloud providers (Oracle Cloud, Alibaba Cloud)
- [ ] Integration with SIEM systems
- [ ] Slack/Teams notifications
- [ ] Custom policy creation
- [ ] Terraform remediation generation
- [ ] Advanced cost optimization with AWS Cost Explorer
- [ ] Container security scanning
- [ ] Kubernetes security posture

## Acknowledgments

- CIS Benchmarks for security standards
- AWS, Azure, and GCP documentation
- Open source security community

---

**⚠️ Disclaimer**: This tool is provided as-is. Always test in non-production environments first. The authors are not responsible for any changes made to your cloud infrastructure.
