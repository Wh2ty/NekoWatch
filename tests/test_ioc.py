"""IOC enrichment unit tests; no database or live provider calls required."""
import pytest

from services.ioc import IOCEnrichmentService, IOCProviderResult


@pytest.mark.asyncio
async def test_ioc_rejects_invalid_ip(settings) -> None:
    service = IOCEnrichmentService(settings)
    with pytest.raises(ValueError, match="Некорректный IP"):
        await service.enrich("not-an-ip")


@pytest.mark.asyncio
async def test_ioc_never_sends_private_ip_to_providers(settings) -> None:
    service = IOCEnrichmentService(settings)
    result = await service.enrich("192.168.1.10")
    assert result.scope == "non_public"
    assert result.risk == "unknown"
    assert result.providers == []


@pytest.mark.asyncio
async def test_ioc_public_ip_reports_unconfigured_providers(settings) -> None:
    service = IOCEnrichmentService(settings)
    result = await service.enrich("8.8.8.8")
    assert result.scope == "public"
    assert result.risk == "unknown"
    assert {item.status for item in result.providers} == {"not_configured"}


@pytest.mark.asyncio
async def test_ioc_service_cache_is_used(settings) -> None:
    service = IOCEnrichmentService(settings, ttl_seconds=60)
    first = await service.enrich("8.8.4.4")
    second = await service.enrich("8.8.4.4")
    assert first.cached is False
    assert second.cached is True


def test_ioc_risk_scoring() -> None:
    assert IOCEnrichmentService._risk([
        IOCProviderResult(provider="AbuseIPDB", status="ok", details={"abuse_confidence_score": 80})
    ]) == "high"
    assert IOCEnrichmentService._risk([
        IOCProviderResult(provider="VirusTotal", status="ok", details={"malicious": 0, "suspicious": 2})
    ]) == "medium"
    assert IOCEnrichmentService._risk([
        IOCProviderResult(provider="AbuseIPDB", status="ok", details={"abuse_confidence_score": 0})
    ]) == "low"


@pytest.mark.asyncio
async def test_ioc_api_route_returns_result(settings) -> None:
    from types import SimpleNamespace
    import httpx
    from app import create_app

    app = create_app(settings)
    app.state.container = SimpleNamespace(ioc=IOCEnrichmentService(settings))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/v1/ioc/enrich", json={"ip": "192.168.1.5"})
    assert response.status_code == 200
    assert response.json()["scope"] == "non_public"
