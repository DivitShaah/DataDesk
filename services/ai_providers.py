"""Universal AI Provider Adapter interface for platform and BYOK providers."""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

from services.ai_key_crypto import redact_secrets


@dataclass(frozen=True)
class ProviderResponse:
    text: str
    input_tokens: int
    output_tokens: int
    model: str
    provider: str
    request_id: str = ""


class ProviderCallError(RuntimeError):
    """Sanitized provider error that never exposes raw API keys or raw upstream bodies."""

    def __init__(
        self,
        category: str,
        safe_message: str,
        *,
        status_code: int | None = None,
    ) -> None:
        super().__init__(redact_secrets(safe_message))
        self.category = category
        self.safe_message = redact_secrets(safe_message)
        self.status_code = status_code


_BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "0.0.0.0",
    "::1",
})


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(
        ip.is_global
        and not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    )


def _validate_and_resolve_https_url(base_url: str) -> tuple[str, list[str]]:
    """Validate an HTTPS URL and resolve its public IPv4/IPv6 addresses once."""
    cleaned = (base_url or "").strip().rstrip("/")
    if not cleaned:
        raise ProviderCallError(
            "bad_request",
            "Custom provider endpoint URL is required.",
        )
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        raise ProviderCallError(
            "bad_request",
            "Custom provider endpoint must be a valid https:// URL.",
        )
    if parsed.username or parsed.password:
        raise ProviderCallError(
            "bad_request",
            "Custom provider endpoint must not contain embedded credentials.",
        )
    host = parsed.hostname.strip().lower().rstrip(".")
    if (
        host in _BLOCKED_HOSTNAMES
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
    ):
        raise ProviderCallError(
            "bad_request",
            "Custom provider endpoint cannot target localhost or internal hosts.",
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ProviderCallError(
            "bad_request",
            "Custom provider endpoint contains an invalid port.",
        ) from exc
    if port == 0:
        raise ProviderCallError(
            "bad_request",
            "Custom provider endpoint contains an invalid port.",
        )
    if port is None:
        port = 443
    try:
        ipaddress.ip_address(host)
        if not _is_public_ip(host):
            raise ProviderCallError(
                "bad_request",
                "Custom provider endpoint cannot target private or reserved IP addresses.",
            )
        return cleaned, [host]
    except ValueError:
        pass
    try:
        addr_info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ProviderCallError(
            "bad_request",
            "Remote hostname could not be resolved.",
        ) from exc

    if not addr_info:
        raise ProviderCallError(
            "bad_request",
            "Remote hostname resolved to no addresses.",
        )
    validated_ips: list[str] = []
    for item in addr_info:
        resolved_ip = item[4][0]
        if not _is_public_ip(resolved_ip):
            raise ProviderCallError(
                "bad_request",
                "Custom provider endpoint resolved to a non-public IP address.",
            )
        if resolved_ip not in validated_ips:
            validated_ips.append(resolved_ip)
    return cleaned, validated_ips


def _validate_https_base_url(base_url: str) -> str:
    cleaned, _ips = _validate_and_resolve_https_url(base_url)
    return cleaned


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects strictly to a pre-validated IP (no second DNS lookup)
    while preserving the original hostname for TLS SNI and certificate verification."""

    def __init__(
        self,
        original_host: str,
        *,
        pinned_ip: str,
        port: int = 443,
        timeout: float = 30.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(original_host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._original_host = original_host

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = self._original_host
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)


def _raise_for_http_status(code: int) -> None:
    if code in (301, 302, 303, 307, 308):
        raise ProviderCallError(
            "bad_request",
            "HTTP redirects are not permitted on AI provider endpoints.",
            status_code=code,
        )
    if code in (401, 403):
        raise ProviderCallError(
            "auth_error",
            "Your API key was rejected by the provider.",
            status_code=code,
        )
    if code == 402:
        raise ProviderCallError(
            "quota_exhausted",
            "Provider account credits or quota exhausted.",
            status_code=code,
        )
    if code == 429:
        raise ProviderCallError(
            "rate_limit",
            "Provider rate limit reached. Please retry shortly.",
            status_code=code,
        )
    if 400 <= code < 500:
        raise ProviderCallError(
            "bad_request",
            "The AI provider rejected the request parameters or model.",
            status_code=code,
        )
    raise ProviderCallError(
        "server_error",
        "The AI provider returned a temporary server error.",
        status_code=code,
    )


def _http_post_json(
    url: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_seconds: float,
) -> dict[str, Any]:
    clean_url, validated_ips = _validate_and_resolve_https_url(url)
    parsed = urlparse(clean_url)
    original_host = (parsed.hostname or "").strip()
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    ssl_ctx = ssl.create_default_context()
    body = json.dumps(payload).encode("utf-8")
    req_headers = {
        "Host": parsed.netloc,
        "Content-Type": "application/json",
        "User-Agent": "DataDesk-AI-Gateway/1.0",
        "Connection": "close",
        **headers,
    }

    last_os_err: OSError | None = None
    for pinned_ip in validated_ips:
        conn = _PinnedHTTPSConnection(
            original_host,
            pinned_ip=pinned_ip,
            port=port,
            timeout=timeout_seconds,
            context=ssl_ctx,
        )
        try:
            conn.request("POST", path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            code = int(resp.status)
            if code >= 300:
                _raise_for_http_status(code)
            return json.loads(raw)
        except ProviderCallError:
            raise
        except (TimeoutError, socket.timeout) as exc:
            raise ProviderCallError(
                "timeout",
                "The AI provider request timed out.",
            ) from exc
        except ConnectionRefusedError as exc:
            last_os_err = exc
            continue
        except OSError as exc:
            last_os_err = exc
            continue
        except Exception as exc:
            raise ProviderCallError(
                "unknown",
                "Unexpected error communicating with the AI provider.",
            ) from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

    if isinstance(last_os_err, ConnectionRefusedError):
        raise ProviderCallError(
            "connection_refused",
            "Could not connect to the AI provider endpoint.",
        ) from last_os_err
    raise ProviderCallError(
        "timeout",
        "Connection to the AI provider was interrupted.",
    ) from last_os_err


def pinned_https_get_bytes(
    url: str,
    *,
    max_bytes: int,
    timeout_seconds: float = 15.0,
    user_agent: str = "DataDesk/1.0",
    max_redirects: int = 0,
) -> bytes:
    """Fetch HTTPS bytes strictly via DNS-pinned public IPs, validating every redirect hop."""
    allowed_redirects = max(int(max_redirects), 0)
    current_url = url
    visited_urls: set[str] = set()
    ssl_ctx = ssl.create_default_context()
    deadline = time.monotonic() + max(float(timeout_seconds), 0.1)

    for hop in range(allowed_redirects + 1):
        clean_url, validated_ips = _validate_and_resolve_https_url(current_url)
        if clean_url in visited_urls:
            raise ProviderCallError("bad_request", "Redirect loop detected on remote import.")
        visited_urls.add(clean_url)

        parsed = urlparse(clean_url)
        original_host = (parsed.hostname or "").strip()
        port = parsed.port or 443
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        req_headers = {
            "Host": parsed.netloc,
            "User-Agent": user_agent,
            "Connection": "close",
        }
        last_os_err: OSError | None = None
        next_redirect_url: str | None = None

        for pinned_ip in validated_ips:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProviderCallError("timeout", "Remote URL request timed out.")
            conn = _PinnedHTTPSConnection(
                original_host,
                pinned_ip=pinned_ip,
                port=port,
                timeout=remaining,
                context=ssl_ctx,
            )
            try:
                conn.request("GET", path, headers=req_headers)
                resp = conn.getresponse()
                code = int(resp.status)
                if code in (301, 302, 303, 307, 308):
                    if hop >= allowed_redirects:
                        msg = (
                            "Redirects are not allowed for remote imports."
                            if allowed_redirects == 0
                            else "Too many redirects on remote import."
                        )
                        raise ProviderCallError("bad_request", msg, status_code=code)
                    location = (resp.getheader("Location") or "").strip()
                    if not location:
                        raise ProviderCallError(
                            "bad_request",
                            "Redirect response missing Location header.",
                            status_code=code,
                        )
                    next_redirect_url = urljoin(clean_url, location)
                    break
                if code >= 400:
                    raise ProviderCallError(
                        "bad_request",
                        f"Remote URL returned HTTP {code}.",
                        status_code=code,
                    )
                if code < 200 or code >= 300:
                    raise ProviderCallError(
                        "bad_response",
                        f"Remote URL returned HTTP {code}.",
                        status_code=code,
                    )
                return resp.read(max_bytes + 1)
            except ProviderCallError:
                raise
            except (TimeoutError, socket.timeout) as exc:
                raise ProviderCallError("timeout", "Remote URL request timed out.") from exc
            except OSError as exc:
                last_os_err = exc
                continue
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        if next_redirect_url is not None:
            current_url = next_redirect_url
            continue

        raise ProviderCallError(
            "network_error",
            f"Could not reach remote host ({last_os_err.__class__.__name__ if last_os_err else 'network'}).",
        )

    raise ProviderCallError("bad_request", "Too many redirects on remote import.")


class AIProviderAdapter(ABC):
    """Common interface implemented by all platform and BYOK AI providers."""

    provider_id: str = ""
    display_name: str = ""
    default_model: str = ""
    supports_custom_base_url: bool = False

    @abstractmethod
    def chat_completion(
        self,
        api_key: str,
        system_prompt: str,
        user_prompt: str,
        *,
        model: str = "",
        temperature: float = 0.0,
        json_mode: bool = True,
        max_output_tokens: int = 1500,
        timeout_seconds: float = 30.0,
        request_id: str = "",
        base_url: str = "",
    ) -> ProviderResponse:
        """Execute a chat completion and return normalized text + token counts."""

    def validate_key(
        self,
        api_key: str,
        *,
        model: str = "",
        base_url: str = "",
        timeout_seconds: float = 12.0,
    ) -> tuple[bool, str]:
        """Make one minimal test call to verify the key works before saving."""
        clean_key = (api_key or "").strip()
        if len(clean_key) < 8:
            return False, "API key is missing or too short."
        try:
            resp = self.chat_completion(
                clean_key,
                "Reply with OK.",
                "ping",
                model=model,
                temperature=0.0,
                json_mode=False,
                max_output_tokens=8,
                timeout_seconds=timeout_seconds,
                base_url=base_url,
            )
            if not (resp.text or "").strip():
                return False, "Provider returned an empty test response."
            return True, "ok"
        except ProviderCallError as exc:
            return False, exc.safe_message
        except Exception:
            return False, "API key validation failed."


class GroqAdapter(AIProviderAdapter):
    """Groq adapter (default platform provider, also available for BYOK)."""

    provider_id = "groq"
    display_name = "Groq"
    default_model = "llama-3.3-70b-versatile"
    supports_custom_base_url = False

    def chat_completion(
        self,
        api_key: str,
        system_prompt: str,
        user_prompt: str,
        *,
        model: str = "",
        temperature: float = 0.0,
        json_mode: bool = True,
        max_output_tokens: int = 1500,
        timeout_seconds: float = 30.0,
        request_id: str = "",
        base_url: str = "",
    ) -> ProviderResponse:
        chosen_model = (model or "").strip() or self.default_model
        kwargs: dict[str, Any] = {
            "model": chosen_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "max_tokens": max_output_tokens,
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}

        try:
            from groq import Groq

            client = Groq(api_key=api_key, timeout=timeout_seconds, max_retries=0)
            completion = client.chat.completions.create(**kwargs)
            content = (completion.choices[0].message.content or "").strip()
            usage = getattr(completion, "usage", None)
            in_tok = int(getattr(usage, "prompt_tokens", 0) or 0)
            out_tok = int(getattr(usage, "completion_tokens", 0) or 0)
            return ProviderResponse(
                text=content,
                input_tokens=in_tok,
                output_tokens=out_tok,
                model=chosen_model,
                provider=self.provider_id,
                request_id=request_id,
            )
        except ProviderCallError:
            raise
        except Exception as exc:
            status_code = getattr(exc, "status_code", None)
            name = exc.__class__.__name__.lower()
            if status_code in (401, 403) or "auth" in name:
                raise ProviderCallError(
                    "auth_error",
                    "Your API key was rejected by the provider.",
                    status_code=status_code,
                ) from exc
            if status_code == 429 or "ratelimit" in name:
                raise ProviderCallError(
                    "rate_limit",
                    "Provider rate limit reached. Please retry shortly.",
                    status_code=429,
                ) from exc
            if "timeout" in name:
                raise ProviderCallError(
                    "timeout",
                    "The AI provider request timed out.",
                ) from exc
            if "connect" in name:
                raise ProviderCallError(
                    "connection_refused",
                    "Could not connect to the AI provider endpoint.",
                ) from exc
            if status_code and 400 <= int(status_code) < 500:
                raise ProviderCallError(
                    "bad_request",
                    "The AI provider rejected the request parameters or model.",
                    status_code=int(status_code),
                ) from exc
            raise ProviderCallError(
                "server_error",
                "The AI provider returned an error.",
                status_code=status_code,
            ) from exc


class OpenAICompatibleAdapter(AIProviderAdapter):
    """Adapter for OpenAI and any OpenAI-compatible chat/completions API."""

    def __init__(
        self,
        *,
        provider_id: str,
        display_name: str,
        default_model: str,
        endpoint_base_url: str,
        supports_custom_base_url: bool = False,
    ) -> None:
        self.provider_id = provider_id
        self.display_name = display_name
        self.default_model = default_model
        self._endpoint_base_url = endpoint_base_url.rstrip("/")
        self.supports_custom_base_url = supports_custom_base_url

    def chat_completion(
        self,
        api_key: str,
        system_prompt: str,
        user_prompt: str,
        *,
        model: str = "",
        temperature: float = 0.0,
        json_mode: bool = True,
        max_output_tokens: int = 1500,
        timeout_seconds: float = 30.0,
        request_id: str = "",
        base_url: str = "",
    ) -> ProviderResponse:
        chosen_model = (model or "").strip() or self.default_model
        base = self._endpoint_base_url
        if base_url.strip():
            if not self.supports_custom_base_url and self.provider_id != "custom":
                raise ProviderCallError(
                    "bad_request",
                    f"{self.display_name} does not accept a custom base URL.",
                )
            base = _validate_https_base_url(base_url)
        if not base:
            raise ProviderCallError(
                "bad_request",
                "A valid https:// base URL is required for custom OpenAI-compatible providers.",
            )
        parsed = urlparse(base)
        clean_path = parsed.path.rstrip("/")
        if not clean_path.endswith("/chat/completions"):
            clean_path = f"{clean_path}/chat/completions"
        url = urlunparse((parsed.scheme, parsed.netloc, clean_path, "", "", ""))

        payload: dict[str, Any] = {
            "model": chosen_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "max_tokens": max_output_tokens,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        headers = {"Authorization": f"Bearer {api_key}"}
        if request_id:
            headers["X-Client-Request-Id"] = request_id

        data = _http_post_json(
            url,
            headers=headers,
            payload=payload,
            timeout_seconds=timeout_seconds,
        )
        choices = data.get("choices") or []
        text = ""
        if choices:
            text = str(((choices[0].get("message") or {}).get("content")) or "").strip()
        usage = data.get("usage") or {}
        return ProviderResponse(
            text=text,
            input_tokens=int(usage.get("prompt_tokens") or 0),
            output_tokens=int(usage.get("completion_tokens") or 0),
            model=chosen_model,
            provider=self.provider_id,
            request_id=request_id,
        )


class AnthropicAdapter(AIProviderAdapter):
    """Anthropic Claude Messages API adapter."""

    provider_id = "anthropic"
    display_name = "Anthropic (Claude)"
    default_model = "claude-3-5-haiku-latest"
    supports_custom_base_url = False

    def chat_completion(
        self,
        api_key: str,
        system_prompt: str,
        user_prompt: str,
        *,
        model: str = "",
        temperature: float = 0.0,
        json_mode: bool = True,
        max_output_tokens: int = 1500,
        timeout_seconds: float = 30.0,
        request_id: str = "",
        base_url: str = "",
    ) -> ProviderResponse:
        chosen_model = (model or "").strip() or self.default_model
        sys_text = system_prompt
        if json_mode:
            sys_text = f"{system_prompt}\nRespond with valid JSON only."
        payload: dict[str, Any] = {
            "model": chosen_model,
            "system": sys_text,
            "messages": [{"role": "user", "content": user_prompt}],
            "temperature": temperature,
            "max_tokens": max_output_tokens,
        }
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
        data = _http_post_json(
            "https://api.anthropic.com/v1/messages",
            headers=headers,
            payload=payload,
            timeout_seconds=timeout_seconds,
        )
        blocks = data.get("content") or []
        parts = [str(b.get("text") or "") for b in blocks if isinstance(b, dict)]
        usage = data.get("usage") or {}
        return ProviderResponse(
            text="".join(parts).strip(),
            input_tokens=int(usage.get("input_tokens") or 0),
            output_tokens=int(usage.get("output_tokens") or 0),
            model=chosen_model,
            provider=self.provider_id,
            request_id=request_id,
        )


_SAFE_GEMINI_MODEL_RE = re.compile(r"^(?:models/)?[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class GeminiAdapter(AIProviderAdapter):
    """Google Gemini generateContent API adapter."""

    provider_id = "gemini"
    display_name = "Google Gemini"
    default_model = "gemini-2.5-flash"
    supports_custom_base_url = False

    def chat_completion(
        self,
        api_key: str,
        system_prompt: str,
        user_prompt: str,
        *,
        model: str = "",
        temperature: float = 0.0,
        json_mode: bool = True,
        max_output_tokens: int = 1500,
        timeout_seconds: float = 30.0,
        request_id: str = "",
        base_url: str = "",
    ) -> ProviderResponse:
        chosen_model = (model or "").strip() or self.default_model
        if ".." in chosen_model or not _SAFE_GEMINI_MODEL_RE.fullmatch(chosen_model):
            raise ProviderCallError(
                "bad_request",
                "Invalid Gemini model name.",
            )
        if chosen_model.startswith("models/"):
            chosen_model = chosen_model[len("models/") :]
        gen_cfg: dict[str, Any] = {
            "temperature": temperature,
            "maxOutputTokens": max_output_tokens,
        }
        if json_mode:
            gen_cfg["responseMimeType"] = "application/json"

        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": gen_cfg,
        }
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{chosen_model}:generateContent"
        data = _http_post_json(
            url,
            headers={"x-goog-api-key": api_key},
            payload=payload,
            timeout_seconds=timeout_seconds,
        )
        candidates = data.get("candidates") or []
        parts: list[str] = []
        if candidates:
            content_parts = ((candidates[0].get("content") or {}).get("parts")) or []
            parts = [str(p.get("text") or "") for p in content_parts if isinstance(p, dict)]
        meta = data.get("usageMetadata") or {}
        return ProviderResponse(
            text="".join(parts).strip(),
            input_tokens=int(meta.get("promptTokenCount") or 0),
            output_tokens=int(meta.get("candidatesTokenCount") or 0),
            model=chosen_model,
            provider=self.provider_id,
            request_id=request_id,
        )


_PROVIDER_REGISTRY: dict[str, AIProviderAdapter] = {
    "groq": GroqAdapter(),
    "openai": OpenAICompatibleAdapter(
        provider_id="openai",
        display_name="OpenAI (GPT)",
        default_model="gpt-4o-mini",
        endpoint_base_url="https://api.openai.com/v1",
        supports_custom_base_url=True,
    ),
    "anthropic": AnthropicAdapter(),
    "gemini": GeminiAdapter(),
    "deepseek": OpenAICompatibleAdapter(
        provider_id="deepseek",
        display_name="DeepSeek",
        default_model="deepseek-chat",
        endpoint_base_url="https://api.deepseek.com/v1",
    ),
    "openrouter": OpenAICompatibleAdapter(
        provider_id="openrouter",
        display_name="OpenRouter",
        default_model="openai/gpt-4o-mini",
        endpoint_base_url="https://openrouter.ai/api/v1",
    ),
    "mistral": OpenAICompatibleAdapter(
        provider_id="mistral",
        display_name="Mistral AI",
        default_model="mistral-small-latest",
        endpoint_base_url="https://api.mistral.ai/v1",
    ),
    "together": OpenAICompatibleAdapter(
        provider_id="together",
        display_name="Together AI",
        default_model="meta-llama/Llama-3.3-70B-Instruct-Turbo",
        endpoint_base_url="https://api.together.xyz/v1",
    ),
    "fireworks": OpenAICompatibleAdapter(
        provider_id="fireworks",
        display_name="Fireworks AI",
        default_model="accounts/fireworks/models/llama-v3p3-70b-instruct",
        endpoint_base_url="https://api.fireworks.ai/inference/v1",
    ),
    "xai": OpenAICompatibleAdapter(
        provider_id="xai",
        display_name="xAI (Grok)",
        default_model="grok-2-latest",
        endpoint_base_url="https://api.x.ai/v1",
    ),
    "perplexity": OpenAICompatibleAdapter(
        provider_id="perplexity",
        display_name="Perplexity",
        default_model="sonar",
        endpoint_base_url="https://api.perplexity.ai",
    ),
    "custom": OpenAICompatibleAdapter(
        provider_id="custom",
        display_name="Custom (OpenAI-Compatible)",
        default_model="gpt-4o-mini",
        endpoint_base_url="",
        supports_custom_base_url=True,
    ),
}


def get_provider_adapter(provider: str) -> AIProviderAdapter:
    """Resolve a provider adapter by identifier."""
    key = (provider or "").strip().lower()
    adapter = _PROVIDER_REGISTRY.get(key)
    if adapter is None:
        raise ProviderCallError(
            "bad_request",
            f"Unsupported AI provider '{key}'. Use a listed provider or 'custom' with an https:// endpoint.",
        )
    return adapter


def list_supported_providers() -> list[dict[str, Any]]:
    """Return provider metadata for UI dropdowns and documentation."""
    return [
        {
            "provider": adapter.provider_id,
            "display_name": adapter.display_name,
            "default_model": adapter.default_model,
            "supports_custom_base_url": adapter.supports_custom_base_url,
        }
        for adapter in _PROVIDER_REGISTRY.values()
    ]
