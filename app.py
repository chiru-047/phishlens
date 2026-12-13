"""Flask server for PhishLens: serves the web app and a JSON API."""
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from analyzer import analyze

ROOT = Path(__file__).parent
app = Flask(__name__)


@app.get("/")
def index():
    # The page runs the same rules in the browser (analyzer.js), so it also works on GitHub Pages.
    return send_from_directory(ROOT, "index.html")


@app.post("/api/scan")
def scan():
    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()
    if not text:
        return jsonify({"error": "Paste a link or message first"}), 400
    if len(text) > 5000:
        return jsonify({"error": "Text is too long (max 5000 characters)"}), 400
    return jsonify(analyze(text))


if __name__ == "__main__":
    app.run(debug=False, port=5000)
