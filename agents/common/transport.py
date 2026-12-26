"""HTTPS client. Certificate verification is always on."""
import logging
import ssl

import httpx

logger = logging.getLogger(__name__)


class Transport:
    def __init__(self, server_url: str, ca_file: str | None, api_key: str | None = None):
        context = ssl.create_default_context(cafile=ca_file)
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        # trust_env=False: never route lab traffic through a system proxy.
        self.client = httpx.Client(base_url=server_url, verify=context,
                                   headers=headers, timeout=15, trust_env=False)

    def post(self, path: str, body: dict):
        """Return (status, json). Status 0 means the server was not reached."""
        try:
            response = self.client.post(path, json=body)
        except httpx.HTTPError as error:
            logger.warning("Cannot reach server: %s", error)
            return 0, None
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, None

    def close(self):
        self.client.close()
