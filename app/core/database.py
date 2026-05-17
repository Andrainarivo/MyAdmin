import os

from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True, # This option checks the connection before using it, which helps to avoid "MySQL has gone away" errors.
    pool_recycle=3600, # This option recycles connections after a certain number of seconds (3600 seconds = 1 hour). This can help to prevent "MySQL has gone away" errors by ensuring that connections are not left open for too long.
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()