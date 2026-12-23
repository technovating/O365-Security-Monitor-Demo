def save_alert(company, alert, event):

    with open("security_report.txt", "a") as file:
        file.write("\n====================\n")
        file.write(f"Customer: {company}\n")
        file.write(f"Alert Type: {alert['type']}\n")
        file.write(f"Severity: {alert['severity']}\n")
        file.write(f"Reason: {alert['reason']}\n")
        file.write(event.display())
        file.write("\n")