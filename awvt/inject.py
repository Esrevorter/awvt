"""Parameter injection transport: GET query mutation or POST form submission.

POST submission only happens for parameters the crawler collected from POST
forms, which requires active.allow_form_post to be explicitly enabled.
"""

from __future__ import annotations

from difflib import SequenceMatcher

from .http_client import HttpClient
from .models import HttpResponse, Param
from .utils import mutate_param


async def send_param(client: HttpClient, param: Param, value: str) -> HttpResponse | None:
    if param.method == "POST":
        fields = dict(param.form_fields)
        fields[param.name] = value
        if param.enctype == "multipart/form-data":
            files = {name: (None, val) for name, val in fields.items()}
            return await client.request("POST", param.url, files=files)
        return await client.request("POST", param.url, data=fields)
    return await client.get(mutate_param(param.url, param.name, value))


def body_similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, a[:20_000], b[:20_000]).quick_ratio()
