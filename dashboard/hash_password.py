"""One-off CLI to generate a DASHBOARD_PASSWORD_HASH value for dashboard/.env.

Usage: .venv\\Scripts\\python.exe hash_password.py
Paste the printed hash as DASHBOARD_PASSWORD_HASH= in dashboard/.env.
The plaintext password is never written anywhere -- only the hash is.
"""

import getpass

import bcrypt


def main() -> None:
    password = getpass.getpass("New dashboard password: ")
    confirm = getpass.getpass("Confirm: ")
    if password != confirm:
        print("Passwords did not match.")
        return

    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    print("\nDASHBOARD_PASSWORD_HASH=" + hashed)


if __name__ == "__main__":
    main()
