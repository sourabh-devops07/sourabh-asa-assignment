from sqlalchemy import create_engine, or_
from sqlalchemy.orm import declarative_base, sessionmaker

from config import DATABASE_URL

_connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=_connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def search_scans_by_query(db, query: str, owner_id: int) -> list:
    """Search the caller's own scans by title, description or CVE ID.

    Uses the ORM so the search term is always a bound parameter. LIKE
    wildcards in the user's input are escaped so '%' and '_' match literally.
    """
    from models import ScanResult  # local import avoids a circular import

    escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped}%"
    rows = (
        db.query(ScanResult)
        .filter(ScanResult.owner_id == owner_id)
        .filter(or_(
            ScanResult.title.like(pattern, escape="\\"),
            ScanResult.description.like(pattern, escape="\\"),
            ScanResult.cve_id.like(pattern, escape="\\"),
        ))
        .limit(100)
        .all()
    )
    return [
        {
            "id": r.id, "title": r.title, "description": r.description,
            "severity": r.severity, "status": r.status, "cve_id": r.cve_id,
            "affected_component": r.affected_component, "owner_id": r.owner_id,
            "created_at": r.created_at,
        }
        for r in rows
    ]
