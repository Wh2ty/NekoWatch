"""Persistence and workflow operations for analyst incident cases."""
from __future__ import annotations
from datetime import datetime, timezone
from sqlalchemy import delete, func, select
from db.models import Alert, CasebookActivity, CasebookIncident, CasebookIncidentAlert
from db.session import Database
from domain.casebook import IncidentCreate, IncidentUpdate


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _dt(value: str | None):
    return datetime.fromisoformat(value) if value else None

class CasebookService:
    def __init__(self, database: Database) -> None:
        self.db = database

    @staticmethod
    def _out(row: CasebookIncident, alert_count: int = 0) -> dict:
        return dict(id=row.id, title=row.title, description=row.description, status=row.status,
                    severity=row.severity, analyst=row.analyst, created_at=_dt(row.created_at),
                    updated_at=_dt(row.updated_at), closed_at=_dt(row.closed_at), alert_count=alert_count)

    async def list(self) -> list[dict]:
        async with self.db.session() as s:
            rows = (await s.scalars(select(CasebookIncident).order_by(CasebookIncident.updated_at.desc()).limit(200))).all()
            counts = dict((await s.execute(select(CasebookIncidentAlert.incident_id, func.count())
                .group_by(CasebookIncidentAlert.incident_id))).all())
            return [self._out(r, int(counts.get(r.id, 0))) for r in rows]

    async def create(self, data: IncidentCreate) -> dict:
        now = _now()
        async with self.db.session() as s:
            row = CasebookIncident(title=data.title, description=data.description, status="open",
                severity=data.severity, analyst=data.analyst, created_at=now, updated_at=now)
            s.add(row); await s.flush()
            if data.alert_seqs:
                existing = set((await s.scalars(select(Alert.seq).where(Alert.seq.in_(data.alert_seqs)))).all())
                missing = sorted(set(data.alert_seqs) - existing)
                if missing:
                    raise ValueError(f"alerts_not_found:{','.join(map(str, missing[:10]))}")
                for seq in sorted(set(data.alert_seqs)):
                    s.add(CasebookIncidentAlert(incident_id=row.id, seq=seq, added_at=now))
            s.add(CasebookActivity(incident_id=row.id, kind="created", body="Расследование создано", analyst=data.analyst, created_at=now))
            await s.flush()
            return self._out(row, len(set(data.alert_seqs)))

    async def detail(self, incident_id: int) -> dict | None:
        async with self.db.session() as s:
            row = await s.get(CasebookIncident, incident_id)
            if row is None: return None
            linked = (await s.execute(select(CasebookIncidentAlert, Alert)
                .join(Alert, Alert.seq == CasebookIncidentAlert.seq)
                .where(CasebookIncidentAlert.incident_id == incident_id)
                .order_by(Alert.ts_epoch.asc()))).all()
            alerts = [dict(seq=a.seq, timestamp=datetime.fromtimestamp(a.ts_epoch, tz=timezone.utc),
                severity=a.severity, rule_id=a.rule_id, rule_description=a.rule_description,
                src_ip=a.src_ip, user_name=a.user_name, message=a.message, added_at=_dt(link.added_at))
                for link, a in linked]
            acts = (await s.scalars(select(CasebookActivity).where(CasebookActivity.incident_id == incident_id)
                .order_by(CasebookActivity.created_at.asc()))).all()
            return {**self._out(row, len(alerts)), "alerts": alerts,
                "activity": [dict(id=x.id, kind=x.kind, body=x.body, analyst=x.analyst, created_at=_dt(x.created_at)) for x in acts]}

    async def update(self, incident_id: int, data: IncidentUpdate) -> dict | None:
        changes = data.model_dump(exclude_unset=True)
        async with self.db.session() as s:
            row = await s.get(CasebookIncident, incident_id)
            if row is None: return None
            old_status = row.status
            for key, value in changes.items():
                if value is not None: setattr(row, key, value)
            row.updated_at = _now()
            if row.status == "closed": row.closed_at = row.closed_at or row.updated_at
            else: row.closed_at = None
            if row.status != old_status:
                s.add(CasebookActivity(incident_id=incident_id, kind="status", body=f"Статус: {old_status} → {row.status}", analyst=row.analyst, created_at=row.updated_at))
            await s.flush()
            count = int(await s.scalar(select(func.count()).select_from(CasebookIncidentAlert).where(CasebookIncidentAlert.incident_id == incident_id)) or 0)
            return self._out(row, count)

    async def add_alert(self, incident_id: int, seq: int) -> bool:
        now = _now()
        async with self.db.session() as s:
            case = await s.get(CasebookIncident, incident_id)
            if case is None: return False
            if await s.get(Alert, seq) is None: raise ValueError(f"alert_not_found:{seq}")
            exists = await s.scalar(select(CasebookIncidentAlert.id).where(CasebookIncidentAlert.incident_id == incident_id, CasebookIncidentAlert.seq == seq))
            if exists: return True
            s.add(CasebookIncidentAlert(incident_id=incident_id, seq=seq, added_at=now))
            case.updated_at = now
            s.add(CasebookActivity(incident_id=incident_id, kind="alert", body=f"Добавлено событие #{seq}", analyst=case.analyst, created_at=now))
            return True

    async def remove_alert(self, incident_id: int, seq: int) -> bool:
        async with self.db.session() as s:
            result = await s.execute(delete(CasebookIncidentAlert).where(CasebookIncidentAlert.incident_id == incident_id, CasebookIncidentAlert.seq == seq))
            if result.rowcount:
                case = await s.get(CasebookIncident, incident_id)
                now = _now()
                if case:
                    case.updated_at = now
                    s.add(CasebookActivity(incident_id=incident_id, kind="alert", body=f"Откреплено событие #{seq}", analyst=case.analyst, created_at=now))
            return bool(result.rowcount)

    async def comment(self, incident_id: int, body: str, analyst: str | None) -> bool:
        async with self.db.session() as s:
            case = await s.get(CasebookIncident, incident_id)
            if case is None: return False
            now = _now(); case.updated_at = now
            s.add(CasebookActivity(incident_id=incident_id, kind="comment", body=body.strip(), analyst=analyst, created_at=now))
            return True
