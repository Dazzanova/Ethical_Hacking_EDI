import os
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

def resolve_database_url() -> str:
    """
    Resolve the database URL.

    Priority:
    1. DATABASE_URL environment variable (deployment / tests override).
    2. database.url from config.yaml.
    3. SQLite local default.
    """
    env_url = os.getenv("DATABASE_URL")
    if env_url:
        return env_url
    try:
        from app.core.config import get_settings

        return get_settings().database.url
    except Exception:
        return "sqlite:///./caira.db"


# Default to local SQLite database for zero-config immediate run, with PostgreSQL fallback
DATABASE_URL = resolve_database_url()

connect_args = (
    {"check_same_thread": False, "timeout": 30}
    if DATABASE_URL.startswith("sqlite")
    else {}
)

engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
