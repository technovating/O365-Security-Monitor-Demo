# O365 Security Monitor

A Python application that monitors Microsoft 365 tenants for suspicious Entra ID sign-in activity, sends alerts and shows the results on a web dashboard.

This is a demo copy of a tool used with real clients. Company names, addresses and credentials have been removed.

## Features

- Multi-tenant monitoring through Microsoft Graph
- Detection of failed-login bursts, impossible travel, legacy authentication, high-volume sign-ins and late-night sign-ins
- Location analysis, with travel exceptions for users working out of town
- Daily breach exposure checks through XposedOrNot
- Alert severity rating
- SMS alerts (Twilio) and HTML email alerts
- Dashboard with login, alert list, alert map and tenant views

## Setup

```bash
pip install -r requirements.txt -r dashboard/requirements.txt
cp .env.example .env                      # monitor settings
cp dashboard/.env.example dashboard/.env  # dashboard settings
python main.py                            # run the monitor
uvicorn dashboard.app:app                 # run the dashboard
```

The monitor runs once per launch. In production it is scheduled on a virtual machine every 5 minutes.

## Development

Built with AI assistance.
