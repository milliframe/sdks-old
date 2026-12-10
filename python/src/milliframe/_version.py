"""Package version and default endpoints for the Milliframe Python SDK."""

from __future__ import annotations

__version__ = "0.1.1"

#: Default base URL for the hosted Milliframe Cloud API.
BASE_URL = "https://api.milliframe.com"

#: Default base URL for a local self-hosted Milliframe container server.
LOCAL_SERVER_URL = "http://127.0.0.1:8080"

#: Default HTTP User-Agent header sent by the Python SDK.
USER_AGENT = f"milliframe-python/{__version__}"
