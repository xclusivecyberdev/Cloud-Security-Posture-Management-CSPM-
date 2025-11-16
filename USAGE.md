# CSPM Tool - Usage Guide

## Quick Start

### 1. First Time Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Setup credentials
cp config/credentials.yaml.example config/credentials.yaml
# Edit credentials.yaml with your cloud credentials

# Create directories
mkdir -p logs reports
```

### 2. Run Your First Scan

```bash
# AWS scan
python scripts/scan.py aws --region us-east-1 --profile default

# Azure scan
python scripts/scan.py azure --subscription-id YOUR_SUB_ID

# GCP scan
python scripts/scan.py gcp --project-id YOUR_PROJECT --credentials key.json
```

### 3. View Results

Reports are saved in the `reports/` directory:
- `cspm_report_TIMESTAMP.json` - Machine-readable format
- `cspm_report_TIMESTAMP.html` - Human-readable format
- `cspm_report_TIMESTAMP.csv` - Spreadsheet format

## Common Use Cases

### Use Case 1: Daily Security Audit

```bash
# Run comprehensive AWS scan
python scripts/scan.py aws \
  --region us-east-1 \
  --services s3,iam,ec2,vpc \
  --formats json,html

# Check for critical findings
grep -i "CRITICAL" reports/cspm_report_*.json
```

### Use Case 2: Compliance Checking

```bash
# Scan with focus on CIS benchmarks
python scripts/scan.py aws --region us-east-1

# Generate compliance matrix
# Results will include CIS control mappings
```

### Use Case 3: Cost Optimization

```bash
# Scan for cost optimization opportunities
python scripts/scan.py aws --services cost --region us-east-1

# Review findings for:
# - Idle EC2 instances
# - Unattached EBS volumes
# - Old snapshots
# - Unused Elastic IPs
```

### Use Case 4: Automated Remediation

```bash
# Step 1: Dry run to see what would be fixed
python scripts/scan.py aws --remediate --dry-run

# Step 2: Review the dry run output

# Step 3: Apply fixes (use caution!)
python scripts/scan.py aws --remediate --auto-approve

# Step 4: Verify fixes
python scripts/scan.py aws
```

### Use Case 5: Multi-Cloud Monitoring

```bash
# Scan all clouds
python scripts/scan.py aws --region us-east-1
python scripts/scan.py azure --subscription-id YOUR_ID
python scripts/scan.py gcp --project-id YOUR_PROJECT

# View consolidated dashboard
python scripts/scan.py dashboard
```

### Use Case 6: Scheduled Scanning

```bash
# Edit config/config.yaml with your cloud credentials
# Then start the scheduler
python scripts/schedule_scan.py

# Scheduler will run scans according to cron schedules:
# - AWS: Daily at 2 AM
# - Azure: Daily at 3 AM
# - GCP: Daily at 4 AM
# - Multi-cloud: Weekly on Sunday
```

## Advanced Usage

### Scanning Specific Resources

#### AWS S3 Buckets Only
```bash
python scripts/scan.py aws --services s3 --region us-east-1
```

#### AWS IAM Only (Global)
```bash
python scripts/scan.py aws --services iam --region us-east-1
```

#### Multiple Services
```bash
python scripts/scan.py aws --services s3,ec2,vpc --region us-east-1
```

### Custom Report Formats

#### JSON Only (for automation)
```bash
python scripts/scan.py aws --formats json
```

#### HTML Only (for sharing)
```bash
python scripts/scan.py aws --formats html
```

#### All Formats
```bash
python scripts/scan.py aws --formats json,html,csv
```

### Multi-Region Scanning

```bash
# Scan multiple AWS regions
for region in us-east-1 us-west-2 eu-west-1; do
  python scripts/scan.py aws --region $region
done
```

### Dashboard Features

```bash
# Launch dashboard
python scripts/scan.py dashboard --port 8050

# Access at http://localhost:8050

# Dashboard shows:
# - Total findings count
# - Critical/High severity counts
# - Risk score (0-100)
# - Severity distribution chart
# - Cloud provider breakdown
# - Compliance status
# - Resource type distribution
# - Detailed findings table
```

## Integration Examples

### CI/CD Pipeline Integration

```yaml
# .github/workflows/security-scan.yml
name: Security Scan
on:
  schedule:
    - cron: '0 0 * * *'  # Daily
  workflow_dispatch:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Setup Python
        uses: actions/setup-python@v2
        with:
          python-version: '3.9'
      - name: Install dependencies
        run: pip install -r requirements.txt
      - name: Run AWS scan
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
        run: |
          python scripts/scan.py aws --region us-east-1
      - name: Upload reports
        uses: actions/upload-artifact@v2
        with:
          name: security-reports
          path: reports/
```

### Slack Notifications

```python
# custom_scan.py
import requests
from src.scanners import AWSScanner
from src.core.reporter import Reporter

# Run scan
scanner = AWSScanner(region='us-east-1')
result = scanner.scan()

# Check for critical findings
critical = [f for f in result.findings if f.severity.value == 'CRITICAL']

if critical:
    # Send Slack notification
    webhook_url = 'YOUR_SLACK_WEBHOOK'
    message = {
        'text': f'🚨 {len(critical)} critical security findings detected!'
    }
    requests.post(webhook_url, json=message)

# Generate reports
reporter = Reporter()
reporter.generate_html_report([result])
```

### Jira Integration

```python
# create_jira_tickets.py
from jira import JIRA
from src.scanners import AWSScanner

# Run scan
scanner = AWSScanner(region='us-east-1')
result = scanner.scan()

# Connect to Jira
jira = JIRA('https://your-domain.atlassian.net',
            basic_auth=('email', 'api-token'))

# Create tickets for critical findings
for finding in result.findings:
    if finding.severity.value == 'CRITICAL':
        issue = jira.create_issue(
            project='SEC',
            summary=finding.title,
            description=finding.description,
            issuetype={'name': 'Bug'},
            priority={'name': 'Critical'}
        )
        print(f'Created ticket: {issue.key}')
```

## Troubleshooting Common Issues

### Issue: Authentication Failed

**Solution:**
```bash
# AWS
aws configure
aws sts get-caller-identity

# Azure
az login
az account show

# GCP
gcloud auth application-default login
gcloud config set project YOUR_PROJECT
```

### Issue: Permission Denied

**Solution:**
Ensure your credentials have read permissions:

**AWS:**
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketEncryption",
      "iam:ListUsers",
      "ec2:DescribeInstances",
      ...
    ],
    "Resource": "*"
  }]
}
```

### Issue: Timeout or Rate Limiting

**Solution:**
```bash
# Scan fewer services at once
python scripts/scan.py aws --services s3

# Scan specific regions
python scripts/scan.py aws --region us-east-1

# Add delays between scans
```

### Issue: Dashboard Not Loading

**Solution:**
```bash
# Check if port is available
netstat -an | grep 8050

# Try different port
python scripts/scan.py dashboard --port 8080

# Check firewall settings
```

## Performance Tips

1. **Scan specific services** instead of all services
2. **Use multiple regions** strategically (some resources are global)
3. **Schedule scans** during off-peak hours
4. **Cache credentials** when running multiple scans
5. **Filter findings** to focus on high-severity issues

## Security Tips

1. **Use read-only credentials** whenever possible
2. **Never commit credentials** to version control
3. **Use IAM roles** in AWS instead of access keys
4. **Enable MFA** on accounts used for scanning
5. **Rotate credentials** regularly
6. **Review remediation actions** before applying
7. **Test in non-production** first
8. **Keep tool updated** with latest security checks

## Getting Help

- Check logs in `logs/cspm.log`
- Enable debug mode: `--log-level DEBUG`
- Review documentation in README.md
- Open an issue on GitHub

## Example Workflows

### Weekly Security Review

```bash
#!/bin/bash
# weekly_review.sh

echo "Starting weekly security review..."

# Run scans
python scripts/scan.py aws --region us-east-1 > /dev/null
python scripts/scan.py azure --subscription-id $AZURE_SUB > /dev/null

# Get latest report
LATEST_REPORT=$(ls -t reports/*.html | head -1)

# Email report
mail -s "Weekly Security Report" \
     -a "$LATEST_REPORT" \
     security-team@example.com < /dev/null

echo "Security review complete. Report emailed."
```

### Continuous Compliance Monitoring

```bash
#!/bin/bash
# compliance_check.sh

# Run scan
python scripts/scan.py aws --region us-east-1

# Parse results
CRITICAL=$(grep -c "CRITICAL" reports/cspm_report_*.json | tail -1)
HIGH=$(grep -c "HIGH" reports/cspm_report_*.json | tail -1)

# Alert if critical findings
if [ $CRITICAL -gt 0 ]; then
  echo "❌ $CRITICAL critical findings detected!"
  exit 1
fi

if [ $HIGH -gt 5 ]; then
  echo "⚠️  $HIGH high severity findings detected!"
  exit 1
fi

echo "✅ Compliance check passed"
exit 0
```

---

For more information, see the main README.md file.
