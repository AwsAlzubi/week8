from flask import Flask, redirect, render_template, url_for, request, jsonify
from flask_socketio import SocketIO, emit
from sqlalchemy import insert, select, desc
from datetime import datetime
from db import engine
from model import metadata, logs
from log_parser import parse_log

app = Flask(__name__)
app.config["SECRET_KEY"] = "securewatch-secret"
socketio = SocketIO(app, cors_allowed_origins="*")

# Create tables
metadata.create_all(engine)

# ── PAGES ──
@app.route("/")
def index():
    return redirect(url_for("dashboard_page"))

@app.route("/dashboard")
def dashboard_page():
    return render_template("dashboard.html")

# ── WEBSOCKET ──
@socketio.on("connect", namespace="/logs")
def handle_connect():
    print("Client connected")
    emit("status", {"message": "Connected to SecureWatch"})

@socketio.on("disconnect", namespace="/logs")
def handle_disconnect():
    print("Client disconnected")

# ── POST /api/ingest/log ──
@app.route("/api/ingest/log", methods=["POST"])
def ingest_log():
    data = request.get_json()

    if not data or "message" not in data:
        return jsonify({"error": "No message provided"}), 400

    parsed = parse_log(data["message"])

    with engine.connect() as conn:
        conn.execute(insert(logs).values(
            timestamp      = parsed["timestamp"],
            source_ip      = parsed["source_ip"],
            destination_ip = parsed["destination_ip"],
            event_type     = parsed["event_type"],
            severity       = parsed["severity"],
            raw_message    = parsed["raw_message"],
            parsed_data    = parsed["parsed_data"],
            created_at     = datetime.utcnow()
        ))
        conn.commit()

    socketio.emit("new_log", {
        "timestamp":      str(parsed["timestamp"]),
        "source_ip":      parsed["source_ip"],
        "destination_ip": parsed["destination_ip"],
        "event_type":     parsed["event_type"],
        "severity":       parsed["severity"],
        "raw_message":    parsed["raw_message"],
    }, namespace="/logs")

    return jsonify({"status": "ok"}), 201


# ── GET /api/logs/recent ──
@app.route("/api/logs/recent", methods=["GET"])
def get_recent_logs():
    with engine.connect() as conn:
        result = conn.execute(
            select(logs).order_by(desc(logs.c.created_at)).limit(100)
        )
        rows = result.fetchall()

    log_list = []
    for row in rows:
        log_list.append({
            "id":             row.id,
            "timestamp":      str(row.timestamp),
            "source_ip":      row.source_ip,
            "destination_ip": row.destination_ip,
            "event_type":     row.event_type,
            "severity":       row.severity,
            "raw_message":    row.raw_message,
        })

    return jsonify(log_list), 200


if __name__ == "__main__":
    socketio.run(app, debug=True)