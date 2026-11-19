"""Free-tier LLM access through LangChain chat models (Groq primary, Gemini fallback),
with a persistent response cache and JSON-structured output parsing/repair."""
from __future__ import annotations

import json
import re
import time

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.rate_limiters import InMemoryRateLimiter

from trustlog import appdb, config
from trustlog.prompts import SYSTEM, AnalystAnswer

_models: dict[str, object] = {}


class LLMUnavailable(RuntimeError):
    pass


def providers() -> list[str]:
    have = {"groq": bool(config.GROQ_API_KEY), "gemini": bool(config.GOOGLE_API_KEY)}
    return [p for p in config.LLM_ORDER if have.get(p)]


def model_name(provider: str) -> str:
    return config.GROQ_MODEL if provider == "groq" else config.GEMINI_CHAT_MODEL


def _model(provider: str):
    if provider not in _models:
        if provider == "groq":
            from langchain_groq import ChatGroq
            _models[provider] = ChatGroq(
                model=config.GROQ_MODEL, api_key=config.GROQ_API_KEY, temperature=0, max_tokens=2048,
                max_retries=2, reasoning_effort="low",
                rate_limiter=InMemoryRateLimiter(requests_per_second=0.4, check_every_n_seconds=0.1, max_bucket_size=2),
            )
        elif provider == "gemini":
            from langchain_google_genai import ChatGoogleGenerativeAI
            _models[provider] = ChatGoogleGenerativeAI(
                model=config.GEMINI_CHAT_MODEL, google_api_key=config.GOOGLE_API_KEY,
                max_output_tokens=2048, max_retries=4,
                rate_limiter=InMemoryRateLimiter(requests_per_second=0.2, check_every_n_seconds=0.1, max_bucket_size=1),
            )
        else:
            raise ValueError(provider)
    return _models[provider]


def _text(msg) -> str:
    c = msg.content
    if isinstance(c, list):
        c = "".join(p.get("text", "") if isinstance(p, dict) else str(p) for p in c)
    return c or ""


def parse_answer(raw: str) -> AnalystAnswer:
    s = raw.strip()
    s = re.sub(r"^```(?:json)?\s*|\s*```$", "", s)
    start, end = s.find("{"), s.rfind("}")
    if start < 0 or end < 0:
        raise ValueError("no JSON object in model output")
    return AnalystAnswer.model_validate(json.loads(s[start:end + 1]))


def answer(user_prompt: str) -> dict:
    """Return {answer, raw, provider, model, cache_hit, t_ms, errors}. Tries providers in order."""
    plist = providers()
    if not plist:
        raise LLMUnavailable("No LLM API key configured (set GROQ_API_KEY and/or GOOGLE_API_KEY in .env)")
    errors = []
    for provider in plist:
        key = appdb.sha(provider, model_name(provider), SYSTEM, user_prompt)
        hit = appdb.cache_get(key)
        if hit:
            try:
                return {"answer": parse_answer(hit["response"]), "raw": hit["response"], "provider": provider,
                        "model": hit["model"], "cache_hit": True, "t_ms": 0.0, "errors": errors}
            except Exception:
                pass
        t0 = time.perf_counter()
        try:
            msgs = [SystemMessage(SYSTEM), HumanMessage(user_prompt)]
            raw = _text(_model(provider).invoke(msgs))
            try:
                parsed = parse_answer(raw)
            except Exception as e:  # one repair round-trip
                msgs += [HumanMessage(f"Your previous reply was not valid JSON ({e}). Reply again with ONLY the JSON object.")]
                raw = _text(_model(provider).invoke(msgs))
                parsed = parse_answer(raw)
            t_ms = (time.perf_counter() - t0) * 1000
            appdb.cache_put(key, provider, model_name(provider), raw)
            return {"answer": parsed, "raw": raw, "provider": provider, "model": model_name(provider),
                    "cache_hit": False, "t_ms": t_ms, "errors": errors}
        except Exception as e:
            errors.append(f"{provider}: {type(e).__name__}: {str(e)[:300]}")
    raise LLMUnavailable("All LLM providers failed: " + " | ".join(errors))


EXPAND_SYSTEM = """You turn a security analyst's question into search keywords for a log search engine.
Return the words and short phrases that would LITERALLY appear in Linux auth/sshd/sudo/su/ftpd/openvpn/SSO and
iptables firewall log lines relevant to the question (e.g. "Failed password", "Invalid user", "Accepted password",
"POSSIBLE BREAK-IN ATTEMPT", "authentication failure", "COMMAND=", "USER=root", "FW-DROP", "DPT", "BYTES",
"session opened", "connection from"), plus the signal words used in TrustLog summaries (e.g. "REPEATED LOGIN
FAILURES", "MANY ACCOUNTS", "MANY PORTS", "LARGE OUTBOUND TRANSFER", "UNEXPECTED COUNTRY", "OFF-HOURS",
"SENSITIVE ROOT COMMAND", "MULTIPLE COUNTRIES", "REVERSE-DNS MISMATCH", "FTP CONNECTION BURST").
Respond with ONLY a JSON object: {"keywords": ["...", "..."]} with at most 12 entries."""


def expand_query(question: str) -> list[str]:
    """LLM query rewriting for the lexical retrievers. Cached; returns [] if no LLM is available."""
    for provider in providers():
        key = appdb.sha("expand-v1", provider, model_name(provider), question)
        hit = appdb.cache_get(key)
        raw = hit["response"] if hit else None
        if raw is None:
            try:
                raw = _text(_model(provider).invoke([SystemMessage(EXPAND_SYSTEM), HumanMessage(question)]))
            except Exception:  # noqa: BLE001 - try the next provider
                continue
        try:
            s = raw[raw.find("{"): raw.rfind("}") + 1]
            kws = [str(k)[:60] for k in json.loads(s).get("keywords", [])][:12]
        except Exception:  # noqa: BLE001
            continue
        if not hit:
            appdb.cache_put(key, provider, model_name(provider), raw)
        return kws
    return []
