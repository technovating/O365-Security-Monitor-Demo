import datetime
import logging

from config import companies
from sign_in_mapper import run_for_company


logging.basicConfig(
    filename="security_monitor.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

print("O365 Security Monitor is starting...")

current_time = datetime.datetime.now()

logging.info("Security monitor started")

print("Started at:", current_time)

print("\nMonitoring companies:")

for company in companies:
    print("-", company)

for company, settings in companies.items():
    run_for_company(company, settings)