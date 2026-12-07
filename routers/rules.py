"""CRUD + catalogue API for user-defined correlation rules."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from domain.rules import (
    CorrelationRuleCreate,
    CorrelationRuleListResponse,
    CorrelationRuleOut,
    CorrelationRuleUpdate,
    RuleHitOut,
    RuleSimulationResponse,
)
from routers.dependencies import ContainerDep

router = APIRouter(prefix="/api/v1/rules", tags=["rules"])


@router.get("", response_model=CorrelationRuleListResponse, summary="List rules")
async def list_rules(container: ContainerDep) -> CorrelationRuleListResponse:
    """All rules plus dropdown catalogue for the constructor UI."""
    return await container.rules.list_rules()


@router.get("/hits", response_model=list[RuleHitOut], summary="Recent rule hits")
async def recent_hits(container: ContainerDep) -> list[RuleHitOut]:
    """In-memory recent firings (this process)."""
    return container.rules.recent_hits()


@router.get("/{rule_id}", response_model=CorrelationRuleOut, summary="Get one rule")
async def get_rule(rule_id: int, container: ContainerDep) -> CorrelationRuleOut:
    rule = await container.rules.get_rule(rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="rule_not_found")
    return rule


@router.post(
    "",
    response_model=CorrelationRuleOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create rule",
)
async def create_rule(
    body: CorrelationRuleCreate, container: ContainerDep
) -> CorrelationRuleOut:
    try:
        return await container.rules.create_rule(body)
    except Exception as exc:  # noqa: BLE001 - surface unique name clashes
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc


@router.patch("/{rule_id}", response_model=CorrelationRuleOut, summary="Update rule")
async def update_rule(
    rule_id: int, body: CorrelationRuleUpdate, container: ContainerDep
) -> CorrelationRuleOut:
    updated = await container.rules.update_rule(rule_id, body)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="rule_not_found")
    return updated


@router.post(
    "/{rule_id}/enable",
    response_model=CorrelationRuleOut,
    summary="Enable rule",
)
async def enable_rule(rule_id: int, container: ContainerDep) -> CorrelationRuleOut:
    updated = await container.rules.set_enabled(rule_id, True)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="rule_not_found")
    return updated


@router.post(
    "/{rule_id}/disable",
    response_model=CorrelationRuleOut,
    summary="Disable rule",
)
async def disable_rule(rule_id: int, container: ContainerDep) -> CorrelationRuleOut:
    updated = await container.rules.set_enabled(rule_id, False)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="rule_not_found")
    return updated


@router.delete(
    "/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete rule",
)
async def delete_rule(rule_id: int, container: ContainerDep) -> None:
    if not await container.rules.delete_rule(rule_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="rule_not_found")


@router.post("/simulate", response_model=RuleSimulationResponse, summary="Simulate a rule against stored events")
async def simulate_rule(
    body: CorrelationRuleCreate, container: ContainerDep
) -> RuleSimulationResponse:
    """Replay up to 10,000 historical alerts; does not save or activate the rule."""
    from collections import defaultdict, deque
    from datetime import datetime, timezone
    from domain.queries import LogFilter
    from domain.rules import CorrelationRuleOut
    from services.rule_engine import condition_matches

    rule = CorrelationRuleOut(
        id=0, name=body.name, description=body.description, enabled=body.enabled,
        field=body.field, operator=body.operator, value=body.value,
        window_seconds=body.window_seconds, threshold=body.threshold,
        group_by=body.group_by, severity=body.severity,
        cooldown_seconds=body.cooldown_seconds, hit_count=0,
        last_fired_at=None, created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    buckets: dict[str, deque[float]] = defaultdict(deque)
    last_fire: dict[str, float] = {}
    scanned = matched = potential_fires = 0
    triggered: set[str] = set()
    samples: list[dict[str, object]] = []
    truncated = False
    async for record in container.repository.iter_records(
        LogFilter(), chunk_size=1_000, max_rows=10_001, ascending=True
    ):
        # Read one extra row to distinguish exactly 10,000 stored events from
        # a result that was actually cut off by the simulator safety limit.
        if scanned >= 10_000:
            truncated = True
            break
        scanned += 1
        if not condition_matches(record, rule):
            continue
        matched += 1
        group = "*" if body.group_by.value == "none" else str(getattr(record, body.group_by.value, None) or "_")
        timestamp = record.timestamp.timestamp()
        bucket = buckets[group]
        bucket.append(timestamp)
        cutoff = timestamp - body.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if (
            len(bucket) >= body.threshold
            and timestamp - last_fire.get(group, float("-inf")) >= body.cooldown_seconds
        ):
            potential_fires += 1
            triggered.add(group)
            last_fire[group] = timestamp
        if len(samples) < 30:
            samples.append(
                {
                    "seq": record.seq,
                    "timestamp": record.timestamp.isoformat(),
                    "severity": record.severity.value,
                    "src_ip": record.src_ip,
                    "user_name": record.user_name,
                    "message": (record.message or record.rule_description or "")[:240],
                }
            )
    return RuleSimulationResponse(
        scanned=scanned,
        matched=matched,
        potential_fires=potential_fires,
        groups_triggered=len(triggered),
        sample_events=samples,
        truncated=truncated,
    )
