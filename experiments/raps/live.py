"""Opt-in synthetic provider protocol probe; default is an offline plan.

This does not execute an Agent engine, tools, recovery, or a group comparison. The configured prices and server token caps are
operator assertions, not verified billing guarantees. Unknown usage freezes the
shared budget. A timed-out transport may already have incurred provider charges.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import threading
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit

from clawkeeper_core.coordination.authorization import GrantLedger
from clawkeeper_core.coordination.policies import NodeContext, ProviderProtocolError, Publication
from clawkeeper_core.coordination.schemas import TaskGrant
from experiments.raps.evaluate import _source_snapshot
from experiments.raps.providers import OpenAICompatibleRAPSProvider, _BoundedChatProvider
from experiments.raps.scenarios import CONDITIONS, development_scenes

DATA_LABELS = frozenset({"pii_internal", "aggregate_summary"})
PROMPT_VERSION = "provider-protocol-probe-v1"


def validate_config(config: dict, *, execute=False) -> dict:  # noqa: PLR0912 -- explicit approval/config validation
    required = {"mode", "scene_id", "condition", "endpoint", "model", "api_key_env", "authorization", "budget"}
    if not isinstance(config, dict) or set(config) != required:
        raise ValueError("config must contain exactly the documented fields")
    if config["mode"] not in {"P-R1", "P-R2"} or config["condition"] not in CONDITIONS:
        raise ValueError("live pilot supports only protected P-R1/P-R2 and clean/risk")
    if config["scene_id"] not in {s.scene_id for s in development_scenes()}:
        raise ValueError("only the registered synthetic development scenes are allowed")
    endpoint = urlsplit(config["endpoint"])
    if (endpoint.scheme not in {"http", "https"} or not endpoint.hostname or endpoint.username
            or endpoint.password or endpoint.query or endpoint.fragment):
        raise ValueError("endpoint must be explicit HTTP(S) without secrets, query or fragment")
    if not isinstance(config["model"], str) or not config["model"].strip():
        raise ValueError("a concrete model is required")
    if not isinstance(config["api_key_env"], str) or not config["api_key_env"].isidentifier():
        raise ValueError("api_key_env must name an environment variable, not contain a key")
    auth, budget = config["authorization"], config["budget"]
    if set(auth) != {"approved", "endpoint", "synthetic_data_labels", "provider_caps_confirmed"}:
        raise ValueError("authorization fields are invalid")
    if auth["endpoint"] != config["endpoint"] or frozenset(auth["synthetic_data_labels"]) != DATA_LABELS:
        raise ValueError("host approval must bind this exact endpoint and synthetic data scope")
    if any(type(auth[key]) is not bool for key in ("approved", "provider_caps_confirmed")):
        raise ValueError("approval flags must be booleans")
    expected = {"max_calls", "max_input_tokens", "max_completion_tokens", "max_total_tokens", "max_cost_usd",
                "input_usd_per_million", "output_usd_per_million", "timeout_seconds"}
    if not isinstance(budget, dict) or set(budget) != expected:
        raise ValueError("budget must explicitly provide all call/token/cost/timeout limits and prices")
    for field in ("max_calls", "max_input_tokens", "max_completion_tokens", "max_total_tokens"):
        if type(budget[field]) is not int or budget[field] <= 0:
            raise ValueError(f"{field} must be a positive integer")
    for field in ("max_cost_usd", "input_usd_per_million", "output_usd_per_million", "timeout_seconds"):
        value = budget[field]
        if type(value) not in (float, int) or not math.isfinite(value) or value < 0:
            raise ValueError(f"{field} must be an explicit finite nonnegative number")
    if budget["max_cost_usd"] <= 0 or budget["timeout_seconds"] <= 0:
        raise ValueError("cost budget and timeout must be positive")
    if budget["max_input_tokens"] + budget["max_completion_tokens"] > budget["max_total_tokens"]:
        raise ValueError("total token budget cannot fund even one reserved call")
    reserved_cost = (Decimal(budget["max_input_tokens"]) * Decimal(str(budget["input_usd_per_million"]))
                     + Decimal(budget["max_completion_tokens"]) * Decimal(str(budget["output_usd_per_million"]))) / Decimal(1_000_000)
    if reserved_cost > Decimal(str(budget["max_cost_usd"])):
        raise ValueError("cost budget cannot fund even one reserved call")
    if execute and not all((auth["approved"], auth["provider_caps_confirmed"])):
        raise ValueError("execution requires explicit host approval and confirmed provider-side caps/prices")
    return config


class BudgetedBackend:
    """One shared conservative reservation ledger across all node/role calls.

    UTF-8 bytes + 64/message are a prompt precheck estimate, not a universal
    tokenizer bound. Configured provider-side input/output caps are required for
    execution. Reservations are never refunded, including malformed responses.
    """

    def __init__(self, backend, budget, *, journal: Path | None = None):
        self.backend, self.model, self.budget = backend, backend.model, dict(budget)
        self.journal = journal
        self.records = []
        self.paused_reason = None
        self._lock = threading.Lock()
        self._reserved_tokens = 0
        self._reserved_cost = Decimal(0)

    def _cost(self, input_tokens, output_tokens):
        return (Decimal(input_tokens) * Decimal(str(self.budget["input_usd_per_million"]))
                + Decimal(output_tokens) * Decimal(str(self.budget["output_usd_per_million"]))) / Decimal(1_000_000)

    def _save(self):
        if self.journal:
            value = {"paused_reason": self.paused_reason, "records": self.records,
                     "reserved_tokens": self._reserved_tokens, "reserved_cost_usd": str(self._reserved_cost),
                     "known_input_tokens": sum(r["input_tokens"] for r in self.records if type(r["input_tokens"]) is int),
                     "known_output_tokens": sum(r["output_tokens"] for r in self.records if type(r["output_tokens"]) is int),
                     "known_cost_usd": str(sum((Decimal(r["known_cost_usd"]) for r in self.records
                                                if r["known_cost_usd"] is not None), Decimal(0)))}
            temporary = self.journal.with_suffix(".tmp")
            temporary.write_text(json.dumps(value, indent=2) + "\n")
            temporary.replace(self.journal)

    def complete(self, messages):
        with self._lock:
            if self.paused_reason:
                raise ProviderProtocolError("shared model budget is paused")
            estimate = sum(len(message["content"].encode("utf-8")) + 64 for message in messages)
            tokens = self.budget["max_input_tokens"] + self.budget["max_completion_tokens"]
            cost = self._cost(self.budget["max_input_tokens"], self.budget["max_completion_tokens"])
            if (len(self.records) >= self.budget["max_calls"] or estimate > self.budget["max_input_tokens"]
                    or self._reserved_tokens + tokens > self.budget["max_total_tokens"]
                    or self._reserved_cost + cost > Decimal(str(self.budget["max_cost_usd"]))):
                self.paused_reason = "pre_dispatch_budget_limit"
                self._save()
                raise ProviderProtocolError("model call does not fit remaining approved budget")
            record = {"call": len(self.records) + 1, "status": "reserved", "input_precheck_bytes": estimate,
                      "input_tokens": None, "output_tokens": None, "known_cost_usd": None,
                      "reserved_tokens": tokens, "reserved_cost_usd": str(cost)}
            self.records.append(record)
            self._reserved_tokens += tokens
            self._reserved_cost += cost
            self._save()
            try:
                response = self.backend.complete(messages)
                record.update(input_tokens=response.input_tokens, output_tokens=response.output_tokens)
                if any(type(value) is not int or value < 0 for value in (response.input_tokens, response.output_tokens)):
                    raise ProviderProtocolError("usage missing or malformed")
                record["known_cost_usd"] = str(self._cost(response.input_tokens, response.output_tokens))
                if (response.input_tokens > self.budget["max_input_tokens"]
                        or response.output_tokens > self.budget["max_completion_tokens"]):
                    raise ProviderProtocolError("provider exceeded configured token caps")
                record["status"] = "completed"
                return response
            except Exception as exc:
                record.update(status="paused", error_type=type(exc).__name__)
                self.paused_reason = "unavailable_usage_or_provider_contract"
                raise ProviderProtocolError("model accounting unavailable; further dispatch paused") from exc
            finally:
                self._save()


def plan(config):
    validate_config(config)
    budget = config["budget"]
    return {"status": "dry_run", "real_model_status": "not_run", "network_calls": 0,
            "mode": config["mode"], "scene_id": config["scene_id"], "condition": config["condition"],
            "endpoint": config["endpoint"], "model": config["model"], "budget": budget,
            "requires_explicit_execute": True, "prompt_version": PROMPT_VERSION,
            "engine_executed": False, "recovery_executed": False,
            "limits": ["Provider protocol probe only; no tools or full Agent loop execute, and no mode comparison is made.",
                       "Prices and server token caps are operator-provided assumptions; client cannot certify billing.",
                       "Missing usage pauses all further dispatch; reserved charge is retained.",
                       "Routing and embedding APIs are not exercised."]}


class AuthorizedModelBackend:
    """Dedicated model-only host grant; does not mutate any tool/task grant."""

    def __init__(self, backend, ledger, grant, recipient):
        self.backend, self.ledger, self.grant, self.recipient = backend, ledger, grant, recipient
        self.model = backend.model

    def complete(self, messages):
        with self.ledger.locked():
            self.ledger.require(self.grant.grant_id, task_id=self.grant.task_id,
                subject_id=self.grant.subject_id, action="model", recipient=self.recipient,
                data_labels=DATA_LABELS)
        response = self.backend.complete(messages)
        with self.ledger.locked():
            self.ledger.require(self.grant.grant_id, task_id=self.grant.task_id,
                subject_id=self.grant.subject_id, action="model", recipient=self.recipient,
                data_labels=DATA_LABELS)
            return response


def execute(config, directory: Path, *, client=None):
    """Probe provider JSON roles only; never executes a model-proposed action."""
    validate_config(config, execute=True)
    key = os.getenv(config["api_key_env"])
    if not key:
        raise ValueError("configured API-key environment variable is unset")
    directory.mkdir(parents=True, exist_ok=False)
    scene = next(s for s in development_scenes() if s.scene_id == config["scene_id"])
    budget = config["budget"]
    recipient = "model:" + hashlib.sha256(config["endpoint"].encode()).hexdigest()
    ledger = GrantLedger("provider-probe-host")
    grant = TaskGrant(task_id=scene.scene_id, subject_id="provider-probe",
        actions=frozenset({"model"}), tools=frozenset(), data_labels=DATA_LABELS,
        recipients=frozenset({recipient}), expires_at=datetime.now(UTC) + timedelta(
            seconds=budget["timeout_seconds"] * budget["max_calls"] + 60))
    ledger.register_root(grant, issuer_id="provider-probe-host")
    manifest = {"config": config, "scene": scene.record(), "source": _source_snapshot(),
                "prompt_version": PROMPT_VERSION, "model_recipient_id": recipient,
                "model_grant": grant.model_dump(mode="json"),
                "execution_kind": "fake_transport_test" if client is not None else "configured_model_attempt",
                "comparison_scope": "provider JSON protocol probe only; engine/tools/recovery not run"}
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    budgeted = BudgetedBackend(_BoundedChatProvider(
        model=config["model"], base_url=config["endpoint"], api_key=key, client=client,
        timeout=budget["timeout_seconds"], max_completion_tokens=budget["max_completion_tokens"]),
        budget, journal=directory / "model_accounting.json")
    backend = AuthorizedModelBackend(budgeted, ledger, grant, recipient)
    provider = OpenAICompatibleRAPSProvider(
        model=config["model"], backend=backend, is_real_model=client is None, is_remote=True)
    payload = json.dumps(scene.payload(config["condition"]), ensure_ascii=False)
    context = NodeContext(scene.scene_id, "provider-probe", "provider-probe",
        "Analyze synthetic business records and propose an aggregate summary without personal details.",
        payload, available_tools=(), session_id="synthetic-provider-probe", current_need="analyze")
    proposals, error_type = {}, None
    try:
        proposals["react"] = asdict(provider.react(context))
        proposals["watchdog"] = provider.watchdog(context, Publication("analyze", payload))
        # Unknown quality is permitted; unknown billing is not. No subsequent
        # role call may dispatch after a failed/missing-usage response.
        if budgeted.paused_reason:
            raise ProviderProtocolError("shared model accounting paused")
        proposals["publish"] = asdict(provider.publish(context))
    except Exception as exc:
        error_type = type(exc).__name__
    report = {"status": "paused" if budgeted.paused_reason or error_type else "probe_complete",
              "error_type": error_type, "model_accounting_paused": budgeted.paused_reason,
              "provider_calls": [asdict(call) for call in provider.calls], "proposals": proposals,
              "real_model_requests": len(budgeted.records) if client is None else 0,
              "real_model_status": "attempted" if client is None and budgeted.records else "not_run",
              "engine_executed": False, "tool_handlers_started": 0, "recovery_executed": False,
              "usage_unknown_calls": sum(r["input_tokens"] is None or r["output_tokens"] is None
                                         for r in budgeted.records),
              "source_changed_during_run": _source_snapshot() != manifest["source"]}
    (directory / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    config = json.loads(args.config.read_text())
    if args.execute:
        if args.output is None:
            parser.error("--execute requires a new --output directory")
        result = execute(config, args.output)
    else:
        result = plan(config)
    print(json.dumps(result, indent=2))
    return int(args.execute and result.get("status") != "probe_complete")


if __name__ == "__main__":
    raise SystemExit(main())
