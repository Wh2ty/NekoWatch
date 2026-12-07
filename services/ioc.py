"""IP IOC enrichment using VirusTotal and AbuseIPDB.

Only globally routable IP addresses are sent to external providers. Results are
cached in-process for a short TTL; API keys are read from environment settings.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field

from core.config import Settings

logger = logging.getLogger("nekowatch.ioc")


class IOCProviderResult(BaseModel):
    model_config = ConfigDict(extra="ignore")
    provider: str
    status: str
    details: dict[str, Any] = Field(default_factory=dict)


class IOCEnrichmentResult(BaseModel):
    ip: str
    scope: str
    risk: str
    summary: str
    providers: list[IOCProviderResult] = Field(default_factory=list)
    cached: bool = False


class IOCEnrichmentService:
    """Fetch IP reputation from configured threat-intelligence providers."""

    def __init__(self, settings: Settings, ttl_seconds: int = 900) -> None:
        self.settings = settings
        self.ttl_seconds = ttl_seconds
        self._cache: dict[str, tuple[float, IOCEnrichmentResult]] = {}
        self._lock = asyncio.Lock()

    async def enrich(self, raw_ip: str) -> IOCEnrichmentResult:
        try:
            address = ipaddress.ip_address(raw_ip.strip())
        except ValueError as exc:
            raise ValueError("Некорректный IP-адрес") from exc

        ip = str(address)
        # Never disclose private, loopback, link-local, multicast or reserved IPs.
        if not address.is_global:
            return IOCEnrichmentResult(
                ip=ip,
                scope="non_public",
                risk="unknown",
                summary="Частный, локальный или зарезервированный адрес. Внешняя проверка не выполнялась.",
            )

        now = time.monotonic()
        async with self._lock:
            cached = self._cache.get(ip)
            if cached and now - cached[0] < self.ttl_seconds:
                return cached[1].model_copy(update={"cached": True})

        providers: list[IOCProviderResult] = []
        tasks: list[tuple[str, Any]] = []
        if self.settings.virustotal_api_key:
            tasks.append(("VirusTotal", self._virustotal(ip)))
        else:
            providers.append(IOCProviderResult(
                provider="VirusTotal", status="not_configured",
                details={"message": "Добавьте NEKOWATCH_VIRUSTOTAL_API_KEY в .env"},
            ))
        if self.settings.abuseipdb_api_key:
            tasks.append(("AbuseIPDB", self._abuseipdb(ip)))
        else:
            providers.append(IOCProviderResult(
                provider="AbuseIPDB", status="not_configured",
                details={"message": "Добавьте NEKOWATCH_ABUSEIPDB_API_KEY в .env"},
            ))

        if tasks:
            results = await asyncio.gather(*(task for _, task in tasks), return_exceptions=True)
            for (provider_name, _), result in zip(tasks, results):
                if isinstance(result, Exception):
                    logger.warning("ioc_provider_failed (%s): %s", provider_name, result)
                    providers.append(IOCProviderResult(
                        provider=provider_name, status="error",
                        details={"message": "Провайдер временно недоступен или отклонил запрос"},
                    ))
                else:
                    providers.append(result)

        risk = self._risk(providers)
        configured = [p for p in providers if p.status not in {"not_configured", "error"}]
        if not configured:
            summary = "Провайдеры Threat Intelligence не настроены или временно недоступны."
        elif risk == "high":
            summary = "Обнаружены сильные признаки вредоносной активности. Требуется проверка аналитиком."
        elif risk == "medium":
            summary = "Есть подозрительные признаки. Рекомендуется дополнительная проверка."
        elif risk == "low":
            summary = "Провайдеры не выявили значимых признаков злоупотребления."
        else:
            summary = "Недостаточно данных для оценки репутации."

        response = IOCEnrichmentResult(
            ip=ip, scope="public", risk=risk, summary=summary, providers=providers,
        )
        async with self._lock:
            self._cache[ip] = (time.monotonic(), response)
        return response

    async def _virustotal(self, ip: str) -> IOCProviderResult:
        async with httpx.AsyncClient(timeout=8.0) as client:
            response = await client.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": self.settings.virustotal_api_key},
            )
        if response.status_code == 404:
            return IOCProviderResult(provider="VirusTotal", status="no_data", details={"message": "IP отсутствует в базе VirusTotal"})
        response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats") or {}
        return IOCProviderResult(
            provider="VirusTotal", status="ok",
            details={
                "malicious": int(stats.get("malicious") or 0),
                "suspicious": int(stats.get("suspicious") or 0),
                "harmless": int(stats.get("harmless") or 0),
                "undetected": int(stats.get("undetected") or 0),
                "reputation": attributes.get("reputation"),
                "country": attributes.get("country"),
                "as_owner": attributes.get("as_owner"),
                "analysis_date": attributes.get("last_analysis_date"),
            },
        )

    async def _abuseipdb(self, ip: str) -> IOCProviderResult:
        async with httpx.AsyncClient(timeout=8.0) as client:
            response = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": self.settings.abuseipdb_api_key, "Accept": "application/json"},
            )
        response.raise_for_status()
        data = response.json().get("data", {})
        return IOCProviderResult(
            provider="AbuseIPDB", status="ok",
            details={
                "abuse_confidence_score": int(data.get("abuseConfidenceScore") or 0),
                "total_reports": int(data.get("totalReports") or 0),
                "distinct_users": int(data.get("numDistinctUsers") or 0),
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "last_reported_at": data.get("lastReportedAt"),
                "is_tor": bool(data.get("isTor") or False),
            },
        )

    @staticmethod
    def _risk(providers: list[IOCProviderResult]) -> str:
        scores: list[int] = []
        malicious_votes = suspicious_votes = 0
        for provider in providers:
            if provider.status != "ok":
                continue
            details = provider.details
            if provider.provider == "AbuseIPDB":
                scores.append(int(details.get("abuse_confidence_score") or 0))
            elif provider.provider == "VirusTotal":
                malicious_votes += int(details.get("malicious") or 0)
                suspicious_votes += int(details.get("suspicious") or 0)
        if malicious_votes > 0 or any(score >= 75 for score in scores):
            return "high"
        if suspicious_votes > 0 or any(score >= 25 for score in scores):
            return "medium"
        if scores or any(p.status == "ok" for p in providers):
            return "low"
        return "unknown"
