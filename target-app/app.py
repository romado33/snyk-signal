"""
Intentionally vulnerable Flask app — used as the scan target for the demo.
DO NOT deploy this to production. Every vuln here is deliberate.
"""
import os
import pickle
import subprocess
import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)
SECRET_KEY = "hardcoded-secret-do-not-use-abc123"
DB_PATH = "users.db"


@app.route("/search")
def search():
    # SQL Injection — user input goes directly into query
    q = request.args.get("q", "")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = '{q}'")
    return jsonify(cursor.fetchall())


@app.route("/run")
def run_command():
    # Command Injection — user input passed to shell
    cmd = request.args.get("cmd", "echo hello")
    result = subprocess.check_output(cmd, shell=True)
    return result


@app.route("/load", methods=["POST"])
def load_data():
    # Insecure Deserialization — pickle from untrusted input
    data = request.get_data()
    obj = pickle.loads(data)
    return jsonify({"loaded": str(obj)})


@app.route("/user/<user_id>")
def get_user(user_id):
    # Path Traversal — reading arbitrary files
    base = "/var/data/users/"
    path = os.path.join(base, user_id)
    with open(path, "r") as f:
        return f.read()


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
