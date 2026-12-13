import os

# ruleid: generic-hardcoded-password
db_password = "example-not-real-pass"

# ok: generic-hardcoded-password
runtime_password = os.environ.get("DB_PASSWORD", "")
