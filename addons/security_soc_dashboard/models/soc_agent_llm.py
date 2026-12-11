"""Thin client for Google Gemini's generateContent REST endpoint (function calling).

Kept behind one method, _generate(), so another provider can be added later
without touching the agent loop.
"""
import logging
from urllib.parse import quote

import requests

from odoo import _, api, models

_logger = logging.getLogger(__name__)

PARAM = "security_soc_dashboard."
DEFAULT_MODEL = "gemini-3.5-flash"
ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
TIMEOUT = 60


class SocAgentLLMError(Exception):
    """A user-presentable failure talking to the model."""


class SocAgentLLM(models.AbstractModel):
    _name = "soc.agent.llm"
    _description = "SOC Agent language model client"

    @api.model
    def _generate(self, system, contents, tools, allow_tools=True):
        """Send one generateContent request and return candidates[0].content (a dict).

        allow_tools=False keeps the declarations (the history may hold function calls)
        but forbids new calls, so the model must answer in text."""
        icp = self.env["ir.config_parameter"].sudo()
        key = (icp.get_param(PARAM + "agent_api_key") or "").strip()
        model = (icp.get_param(PARAM + "agent_model") or DEFAULT_MODEL).strip()
        if not key:
            raise SocAgentLLMError(_("No Gemini API key is set. A SOC Manager can add one in Security > Settings."))

        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": contents,
            "generationConfig": {"temperature": 0.2},
        }
        if tools:
            body["tools"] = [{"functionDeclarations": tools}]
            if not allow_tools:
                body["toolConfig"] = {"functionCallingConfig": {"mode": "NONE"}}
        try:
            resp = requests.post(
                ENDPOINT.format(model=quote(model, safe="-._")),
                json=body,
                headers={"x-goog-api-key": key, "Content-Type": "application/json"},
                timeout=TIMEOUT,
            )
        except requests.Timeout:
            raise SocAgentLLMError(_("Gemini did not answer within %s seconds. Try again.", TIMEOUT)) from None
        except requests.RequestException as exc:
            raise SocAgentLLMError(_("Could not reach Gemini: %s", exc)) from None

        if resp.status_code != 200:
            try:
                detail = (resp.json().get("error") or {}).get("message", "")
            except ValueError:
                detail = (resp.text or "")[:300]
            _logger.warning("SOC Agent: Gemini returned HTTP %s: %s", resp.status_code, detail)
            if resp.status_code == 429:
                raise SocAgentLLMError(_("Gemini rate limit reached (free tier). Wait a minute and try again."))
            if resp.status_code in (401, 403):
                raise SocAgentLLMError(_("Gemini refused the API key or model (HTTP %(code)s): %(detail)s",
                                         code=resp.status_code, detail=detail))
            if resp.status_code == 404:
                raise SocAgentLLMError(_("Gemini model '%s' was not found. Check the model name in Security > Settings.", model))
            raise SocAgentLLMError(_("Gemini error (HTTP %(code)s): %(detail)s", code=resp.status_code, detail=detail))

        data = resp.json()
        candidates = data.get("candidates") or []
        if not candidates:
            reason = (data.get("promptFeedback") or {}).get("blockReason", "no answer")
            raise SocAgentLLMError(_("Gemini returned no answer (%s).", reason))
        return candidates[0].get("content") or {"role": "model", "parts": []}
