from sqlalchemy import (
    MetaData, Table, Column,
    Integer, String, Text, Float,
    Boolean, DateTime, JSON, ForeignKey
)
from datetime import datetime

metadata = MetaData()

logs = Table("logs", metadata,
    Column("id",             Integer,  primary_key=True),
    Column("timestamp",      DateTime, default=datetime.utcnow),
    Column("source_ip",      String(45)),
    Column("destination_ip", String(45)),
    Column("event_type",     String(50)),
    Column("severity",       String(20)),
    Column("raw_message",    Text),
    Column("parsed_data",    JSON),
    Column("created_at",     DateTime, default=datetime.utcnow),
)

threat_alerts = Table("threat_alerts", metadata,
    Column("id",           Integer,  primary_key=True),
    Column("log_id",       Integer,  ForeignKey("logs.id")),
    Column("threat_type",  String(100)),
    Column("threat_score", Float),
    Column("description",  Text),
    Column("is_resolved",  Boolean,  default=False),
    Column("created_at",   DateTime, default=datetime.utcnow),
)