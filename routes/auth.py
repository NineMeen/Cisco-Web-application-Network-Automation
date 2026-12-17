from flask import Blueprint, redirect, render_template, request, session, url_for

from db import (
    authenticate_user,
    count_devices_by_category,
    list_logs_paginated,
    log_event,
)
from security import login_required

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/")
def index():
    if session.get("logged_in"):
        return redirect(url_for("auth.main"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("auth.main"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if authenticate_user(username, password):
            session["logged_in"] = True
            session["username"] = username
            log_event("Login successful", username)
            return redirect(url_for("auth.main"))

        return render_template("login.html", error="Invalid username or password")

    return render_template("login.html")


@auth_bp.route("/logout", methods=["GET", "POST"])
def logout():
    username = session.get("username")
    session.clear()
    if username:
        log_event("Logout", username)
    return redirect(url_for("auth.login"))


@auth_bp.route("/main")
@login_required
def main():
    device_counts = count_devices_by_category()
    return render_template("dashboard.html", device_counts=device_counts)


@auth_bp.route("/logs", defaults={"page": 1})
@auth_bp.route("/logs/<int:page>")
@login_required
def show_logs(page):
    page = max(1, page)
    per_page = 20
    logs, total_pages = list_logs_paginated(page, per_page=per_page)
    return render_template(
        "logs.html",
        logs=logs,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
    )
