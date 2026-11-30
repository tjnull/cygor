"""Exercise startup and data preservation in a disposable database."""

import argparse
import asyncio
from datetime import datetime, timezone
import os
from pathlib import Path

from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlmodel import select

from cygor.webapp import db, models


SEEN = datetime(2026, 6, 21, 12, 30)
ADDRESS = "192.0.2.20"


async def seed(session, seen):
    host = models.Host(address=ADDRESS, first_seen=seen, last_seen=seen, scan_count=1)
    session.add(host)
    await session.flush()
    session.add(models.Note(title="Compatibility note", content="Retained", host_id=host.id, hosts=[host]))
    session.add(models.ScheduledTask(
        name="Compatibility schedule", task_type="module_scan",
        config={"module": "lockon"}, schedule_type="interval",
        schedule_config={"hours": 1}, is_active=False,
    ))
    await session.commit()


async def verify():
    async with db.SessionLocal() as session:
        host = (await session.execute(select(models.Host).where(models.Host.address == ADDRESS))).scalar_one()
        assert host.first_seen == SEEN.replace(tzinfo=timezone.utc)
        assert host.last_seen == host.first_seen
        notes = (await session.execute(select(models.Note).where(models.Note.host_id == host.id))).scalars().all()
        assert len(notes) == 1 and notes[0].content == "Retained"
        assert await session.scalar(text("SELECT COUNT(*) FROM note_host_link")) == 1
        schedule = (await session.execute(select(models.ScheduledTask))).scalar_one()
        assert schedule.name == "Compatibility schedule" and schedule.schedule_config == {"hours": 1}
        assert await session.scalar(text("SELECT version_num FROM alembic_version"))
        host.scan_count += 1
        await session.commit()
    async with db.SessionLocal() as session:
        assert await session.scalar(select(models.Host.scan_count).where(models.Host.address == ADDRESS)) == 2


async def run(mode: str):
    db.init_engine(os.environ["CYGOR_DB_URL"])
    try:
        if mode != "upgrade":
            # Never write this fixture into an existing database.
            async with db.engine.connect() as conn:
                tables = await conn.run_sync(lambda bind: inspect(bind).get_table_names())
                if tables:
                    raise RuntimeError("Compatibility fixture requires an empty database")
        else:
            async with db.SessionLocal() as session:
                fixture = await session.scalar(select(models.Note.id).where(
                    models.Note.title == "Compatibility note", models.Note.content == "Retained"
                ))
                if fixture is None:
                    raise RuntimeError("Upgrade check requires a seeded compatibility fixture")
        if mode == "seed":
            # Use the installed historical models and stamp that release's head.
            async with db.engine.begin() as conn:
                await conn.run_sync(models.SQLModel.metadata.create_all)
                scripts = ScriptDirectory(str(Path(db.__file__).with_name("alembic")))
                await conn.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32) PRIMARY KEY)"))
                await conn.execute(text("INSERT INTO alembic_version VALUES (:revision)"),
                                   {"revision": scripts.get_current_head()})
            async with db.SessionLocal() as session:
                await seed(session, SEEN)
        else:
            await db.init_db()
            if mode == "fresh":
                async with db.SessionLocal() as session:
                    await seed(session, SEEN.replace(tzinfo=timezone.utc))
            await verify()
        print(f"{db.engine.dialect.name}: {mode} passed")
    finally:
        await db.engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("seed", "upgrade", "fresh"))
    asyncio.run(run(parser.parse_args().mode))
