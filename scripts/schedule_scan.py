#!/usr/bin/env python3
"""
Schedule automated CSPM scans
"""

import sys
import os
import yaml
import logging
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.scheduler import ScanScheduler

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/scheduler.log'),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)


def main():
    """Main function to start scheduled scans"""
    print("\n" + "="*60)
    print("CSPM Scan Scheduler")
    print("="*60 + "\n")

    # Load configuration
    config_file = 'config/config.yaml'
    if not os.path.exists(config_file):
        logger.error(f"Configuration file not found: {config_file}")
        return

    with open(config_file, 'r') as f:
        config = yaml.safe_load(f)

    # Initialize scheduler
    scheduler = ScanScheduler(config_file)

    # Schedule scans based on configuration
    schedules = config.get('scanning', {}).get('schedules', {})

    if 'aws' in config:
        aws_schedule = schedules.get('aws_daily', '0 2 * * *')
        scheduler.schedule_aws_scan(
            schedule=aws_schedule,
            **config['aws']
        )
        print(f"✓ AWS scan scheduled: {aws_schedule}")

    if 'azure' in config:
        azure_schedule = schedules.get('azure_daily', '0 3 * * *')
        scheduler.schedule_azure_scan(
            schedule=azure_schedule,
            **config['azure']
        )
        print(f"✓ Azure scan scheduled: {azure_schedule}")

    if 'gcp' in config:
        gcp_schedule = schedules.get('gcp_daily', '0 4 * * *')
        scheduler.schedule_gcp_scan(
            schedule=gcp_schedule,
            **config['gcp']
        )
        print(f"✓ GCP scan scheduled: {gcp_schedule}")

    # Schedule multi-cloud scan
    multi_cloud_schedule = schedules.get('weekly_full', '0 2 * * 0')
    scheduler.schedule_multi_cloud_scan(
        schedule=multi_cloud_schedule
    )
    print(f"✓ Multi-cloud scan scheduled: {multi_cloud_schedule}")

    # Start scheduler
    scheduler.start()

    print("\n" + "="*60)
    print("Scheduler started. Press Ctrl+C to stop.")
    print("="*60 + "\n")

    # List scheduled jobs
    print("Scheduled jobs:")
    for job in scheduler.list_jobs():
        print(f"  - {job['id']}: Next run at {job['next_run']}")

    # Keep running
    try:
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping scheduler...")
        scheduler.stop()
        print("Scheduler stopped.")


if __name__ == '__main__':
    main()
