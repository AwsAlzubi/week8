from sqlalchemy import create_engine

DATABASE_URL = "postgresql://monitor_user:hammam100@localhost/monitoring"

engine = create_engine(DATABASE_URL, echo=False)