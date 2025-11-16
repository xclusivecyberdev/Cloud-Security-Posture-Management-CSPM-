"""Scheduled scanning system"""

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from datetime import datetime
import logging
import json
import os
from typing import Dict, Any, List, Optional

from .scanners import AWSScanner, AzureScanner, GCPScanner
from .core.reporter import Reporter

logger = logging.getLogger(__name__)


class ScanScheduler:
    """Manages scheduled security scans"""

    def __init__(self, config_file: str = "config/config.yaml"):
        self.scheduler = BackgroundScheduler()
        self.config_file = config_file
        self.config = {}
        self.reporter = Reporter()
        self.load_config()

    def load_config(self) -> None:
        """Load configuration from file"""
        if os.path.exists(self.config_file):
            import yaml
            with open(self.config_file, 'r') as f:
                self.config = yaml.safe_load(f)
        else:
            logger.warning(f"Config file {self.config_file} not found")

    def schedule_aws_scan(
        self,
        schedule: str = "0 2 * * *",  # Daily at 2 AM
        job_id: str = "aws_daily_scan",
        **aws_config
    ) -> None:
        """Schedule AWS security scan"""
        def run_aws_scan():
            logger.info("Starting scheduled AWS scan")
            try:
                scanner = AWSScanner(**aws_config)
                result = scanner.scan()

                # Generate reports
                self.reporter.generate_json_report([result])
                self.reporter.generate_html_report([result])
                self.reporter.print_summary([result])

                logger.info("AWS scan completed successfully")
            except Exception as e:
                logger.error(f"AWS scan failed: {str(e)}")

        self.scheduler.add_job(
            run_aws_scan,
            CronTrigger.from_crontab(schedule),
            id=job_id,
            replace_existing=True
        )
        logger.info(f"Scheduled AWS scan: {schedule}")

    def schedule_azure_scan(
        self,
        schedule: str = "0 3 * * *",  # Daily at 3 AM
        job_id: str = "azure_daily_scan",
        **azure_config
    ) -> None:
        """Schedule Azure security scan"""
        def run_azure_scan():
            logger.info("Starting scheduled Azure scan")
            try:
                scanner = AzureScanner(**azure_config)
                result = scanner.scan()

                # Generate reports
                self.reporter.generate_json_report([result])
                self.reporter.generate_html_report([result])
                self.reporter.print_summary([result])

                logger.info("Azure scan completed successfully")
            except Exception as e:
                logger.error(f"Azure scan failed: {str(e)}")

        self.scheduler.add_job(
            run_azure_scan,
            CronTrigger.from_crontab(schedule),
            id=job_id,
            replace_existing=True
        )
        logger.info(f"Scheduled Azure scan: {schedule}")

    def schedule_gcp_scan(
        self,
        schedule: str = "0 4 * * *",  # Daily at 4 AM
        job_id: str = "gcp_daily_scan",
        **gcp_config
    ) -> None:
        """Schedule GCP security scan"""
        def run_gcp_scan():
            logger.info("Starting scheduled GCP scan")
            try:
                scanner = GCPScanner(**gcp_config)
                result = scanner.scan()

                # Generate reports
                self.reporter.generate_json_report([result])
                self.reporter.generate_html_report([result])
                self.reporter.print_summary([result])

                logger.info("GCP scan completed successfully")
            except Exception as e:
                logger.error(f"GCP scan failed: {str(e)}")

        self.scheduler.add_job(
            run_gcp_scan,
            CronTrigger.from_crontab(schedule),
            id=job_id,
            replace_existing=True
        )
        logger.info(f"Scheduled GCP scan: {schedule}")

    def schedule_multi_cloud_scan(
        self,
        schedule: str = "0 2 * * 0",  # Weekly on Sunday at 2 AM
        job_id: str = "multi_cloud_weekly_scan"
    ) -> None:
        """Schedule multi-cloud comprehensive scan"""
        def run_multi_cloud_scan():
            logger.info("Starting scheduled multi-cloud scan")
            results = []

            # AWS
            if 'aws' in self.config:
                try:
                    scanner = AWSScanner(**self.config['aws'])
                    result = scanner.scan()
                    results.append(result)
                except Exception as e:
                    logger.error(f"AWS scan failed: {str(e)}")

            # Azure
            if 'azure' in self.config:
                try:
                    scanner = AzureScanner(**self.config['azure'])
                    result = scanner.scan()
                    results.append(result)
                except Exception as e:
                    logger.error(f"Azure scan failed: {str(e)}")

            # GCP
            if 'gcp' in self.config:
                try:
                    scanner = GCPScanner(**self.config['gcp'])
                    result = scanner.scan()
                    results.append(result)
                except Exception as e:
                    logger.error(f"GCP scan failed: {str(e)}")

            # Generate consolidated reports
            if results:
                self.reporter.generate_json_report(results)
                self.reporter.generate_html_report(results)
                self.reporter.generate_csv_report(results)
                self.reporter.print_summary(results)

            logger.info("Multi-cloud scan completed")

        self.scheduler.add_job(
            run_multi_cloud_scan,
            CronTrigger.from_crontab(schedule),
            id=job_id,
            replace_existing=True
        )
        logger.info(f"Scheduled multi-cloud scan: {schedule}")

    def start(self) -> None:
        """Start the scheduler"""
        if not self.scheduler.running:
            self.scheduler.start()
            logger.info("Scheduler started")

    def stop(self) -> None:
        """Stop the scheduler"""
        if self.scheduler.running:
            self.scheduler.shutdown()
            logger.info("Scheduler stopped")

    def list_jobs(self) -> List[Dict[str, Any]]:
        """List all scheduled jobs"""
        jobs = []
        for job in self.scheduler.get_jobs():
            jobs.append({
                'id': job.id,
                'name': job.name,
                'next_run': job.next_run_time.isoformat() if job.next_run_time else None,
                'trigger': str(job.trigger)
            })
        return jobs

    def remove_job(self, job_id: str) -> bool:
        """Remove a scheduled job"""
        try:
            self.scheduler.remove_job(job_id)
            logger.info(f"Removed job: {job_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to remove job {job_id}: {str(e)}")
            return False
