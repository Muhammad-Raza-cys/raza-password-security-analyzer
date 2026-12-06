
from flask import Flask, render_template, request
from password_analyzer import analyze_password

app = Flask(__name__)


@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/", methods=["GET", "POST"])
def home():

    checks = None

    if request.method == "POST":

        password = request.form.get("password", "")

        if password and len(password) <= 128:
            checks = analyze_password(password)

        elif len(password) > 128:
            checks = {
                "error": "Password must not exceed 128 characters."
            }

    return render_template("index.html", checks=checks)


if __name__ == "__main__":
    app.run(debug=False)
