"""SENTINEL X - lightweight threat detection web application."""

from __future__ import annotations

import os

from flask import Flask, jsonify, render_template, request

import database
import detection
import network_analysis
import url_analysis

MAX_CSV_BYTES = 2 * 1024 * 1024

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_CSV_BYTES

database.init_db()


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'"
    )
    return response


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/stats")
def api_stats():
    return jsonify(
        stats=database.get_stats(),
        recent=database.get_recent(8),
    )


@app.post("/api/analyze/message")
def api_analyze_message():
    payload = request.get_json(silent=True) or {}
    text = payload.get("message")
    if not isinstance(text, str):
        return jsonify(error="Enter a message to analyse."), 400

    try:
        result = detection.analyze_message(text)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    database.record_analysis("message", text, result)
    return jsonify(result=result)


@app.post("/api/analyze/url")
def api_analyze_url():
    payload = request.get_json(silent=True) or {}
    url = payload.get("url")
    if not isinstance(url, str):
        return jsonify(error="Enter a URL to analyse."), 400

    try:
        result = url_analysis.analyze_url(url)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    database.record_analysis("url", url, result)
    return jsonify(result=result)


@app.post("/api/analyze/network/sample")
def api_analyze_network_sample():
    sample_path = os.path.join(app.root_path, "sample_data", "network_logs.csv")
    try:
        with open(sample_path, "rb") as handle:
            content = handle.read()
    except OSError:
        return jsonify(error="The demonstration log could not be loaded."), 500

    try:
        result = network_analysis.analyze_csv(content)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    database.record_analysis("network", "Synthetic demonstration network log", result)
    result["source_name"] = "network_logs.csv (demo)"
    return jsonify(result=result)


@app.post("/api/analyze/network")
def api_analyze_network():
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return jsonify(error="Choose a CSV network log to upload."), 400

    filename = os.path.basename(upload.filename)
    if not filename.lower().endswith(".csv"):
        return jsonify(error="Only .csv files are accepted."), 400

    content = upload.read(MAX_CSV_BYTES + 1)
    if not content:
        return jsonify(error="The uploaded CSV file is empty."), 400
    if len(content) > MAX_CSV_BYTES:
        return jsonify(error="CSV file is too large. The maximum size is 2 MB."), 400

    try:
        result = network_analysis.analyze_csv(content)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    database.record_analysis("network", f"Uploaded CSV: {filename}", result)
    result["source_name"] = filename
    return jsonify(result=result)


@app.errorhandler(413)
def too_large(_error):
    return jsonify(error="Upload is too large. The maximum CSV size is 2 MB."), 413


@app.errorhandler(404)
def not_found(_error):
    return jsonify(error="Not found."), 404


@app.errorhandler(405)
def method_not_allowed(_error):
    return jsonify(error="Method not allowed."), 405


@app.errorhandler(500)
def server_error(_error):
    return jsonify(error="Something went wrong while analysing the request."), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
