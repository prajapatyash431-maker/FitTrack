import os
import mysql.connector

def get_db_connection():
    config = {
        "host": os.environ.get("DB_HOST", "localhost"),
        "user": os.environ.get("DB_USER", "root"),
        "password": os.environ.get("DB_PASSWORD", ""),
        "database": os.environ.get("DB_NAME", "fittrack_db"),
        "port": int(os.environ.get("DB_PORT", 3306))
    }

    if config["host"] != "localhost":
        config.update({
            "ssl_ca": "/etc/ssl/certs/ca-certificates.crt",
            "ssl_verify_cert": True,
            "ssl_verify_identity": True
        })

    return mysql.connector.connect(**config)