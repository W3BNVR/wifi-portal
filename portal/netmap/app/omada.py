"""Alleen-lezen Omada Open API client (client-credentials modus)."""
import re
import threading
import time

import requests
import urllib3

urllib3.disable_warnings()  # controller op eigen netwerk met self-signed certificaat


class OmadaError(Exception):
    def __init__(self, msg, code=None):
        super().__init__(msg)
        self.code = code


def norm_mac(mac):
    h = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(h) != 12:
        return (mac or "").upper()
    return "-".join(h[i:i + 2] for i in range(0, 12, 2)).upper()


class Omada:
    def __init__(self, url, client_id, client_secret, timeout=20):
        self.url = url.rstrip("/")
        self.client_id, self.client_secret = client_id, client_secret
        self.timeout = timeout
        self.s = requests.Session()
        self.s.verify = False
        self.cid = None
        self.info = {}
        self._token, self._exp = None, 0
        self._lock = threading.Lock()

    def _auth(self):
        if self._token and time.time() < self._exp - 60:
            return
        if not self.cid:
            self.info = self.s.get(f"{self.url}/api/info", timeout=15).json().get("result") or {}
            self.cid = self.info["omadacId"]
        r = self.s.post(f"{self.url}/openapi/authorize/token",
                        params={"grant_type": "client_credentials"},
                        json={"omadacId": self.cid, "client_id": self.client_id,
                              "client_secret": self.client_secret}, timeout=15).json()
        if r.get("errorCode") != 0:
            raise OmadaError(f"Open API-login mislukt ({r.get('errorCode')}): {r.get('msg')}", r.get("errorCode"))
        self._token = r["result"]["accessToken"]
        self._exp = time.time() + int(r["result"].get("expiresIn", 3600))

    def call(self, method, path, _retry=True, **kw):
        """path zonder /openapi-prefix, met {cid} placeholder, bv. '/v1/{cid}/sites'."""
        with self._lock:
            self._auth()
            url = f"{self.url}/openapi" + path.replace("{cid}", self.cid)
            hdr = {"Authorization": f"AccessToken={self._token}"}
            resp = self.s.request(method, url, headers=hdr, timeout=self.timeout, **kw)
        try:
            data = resp.json()
        except ValueError:
            raise OmadaError(f"{method} {path}: HTTP {resp.status_code}", resp.status_code)
        if data.get("errorCode") == -44112 and _retry:  # token verlopen
            self._token = None
            return self.call(method, path, _retry=False, **kw)
        if data.get("errorCode") != 0:
            raise OmadaError(f"{data.get('msg') or 'fout'} (code {data.get('errorCode')})", data.get("errorCode"))
        return data.get("result")

    def pages(self, path, method="GET", **params):
        page = 1
        while True:
            res = self.call(method, path, params={"page": page, "pageSize": 1000, **params})
            if isinstance(res, list):
                yield from res
                return
            yield from (res or {}).get("data") or []
            if page * 1000 >= ((res or {}).get("totalRows") or 0):
                return
            page += 1
