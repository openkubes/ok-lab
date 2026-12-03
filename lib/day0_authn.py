"""Pinned enrollment authentication probes that report verdicts without credentials."""
import base64
import hashlib
import json
import re
import shlex
import ssl
from urllib.error import HTTPError
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

import yaml

import byoh_enroll as enroll
from provision_inputs import UniqueKeyLoader

REVIEW = b'{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}'
PATH = "/apis/authentication.k8s.io/v1/selfsubjectreviews"


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def bootstrap_status(config, scope, request_uid):
    """Recheck the sealed API, CA and token ID before each use. Return 201 or 401."""
    tid = enroll.token_id(request_uid)
    try:
        cfg = yaml.load(config, Loader=UniqueKeyLoader)
        [cluster] = cfg["clusters"]
        [context] = cfg["contexts"]
        [user] = cfg["users"]
        target, principal = cluster["cluster"], user["user"]
        if (context["name"] != cfg["current-context"] or context["context"]["cluster"] != cluster["name"]
                or context["context"]["user"] != user["name"]
                or set(target) != {"server", "certificate-authority-data"} or target["server"] != scope["api"]
                or set(principal) != {"token"} or not re.fullmatch(tid + r"\.[a-z0-9]{16}", principal["token"])):
            raise ValueError
        ca = base64.b64decode(target["certificate-authority-data"], validate=True)
        if hashlib.sha256(ca).hexdigest() != scope["caSHA256"]:
            raise ValueError
        return bootstrap_review(scope["api"], ca, principal["token"], enroll.TOKEN_GROUP)
    except (ValueError, KeyError, TypeError, OSError, yaml.YAMLError):
        pass
    raise enroll.Stop("bootstrap authentication returned an unexpected result") from None


def bootstrap_review(endpoint, ca, token, group):
    """Probe the exact token against a caller-verified endpoint and CA."""
    if not re.fullmatch(r"[a-z0-9]{6}\.[a-z0-9]{16}", token) or not endpoint.startswith("https://"):
        raise enroll.Stop("invalid bootstrap authentication probe")
    tid = token.partition(".")[0]
    tls = ssl.create_default_context(cadata=ca.decode("ascii"))
    opener = build_opener(ProxyHandler({}), NoRedirects(), HTTPSHandler(context=tls))
    req = Request(endpoint + PATH, headers={"Authorization": "Bearer " + token,
                  "Content-Type": "application/json"}, data=REVIEW)
    try:
        with opener.open(req, timeout=5) as response:
            user_info = json.load(response)["status"]["userInfo"]
            if (response.status == 201 and user_info["username"] == "system:bootstrap:" + tid
                    and group in user_info["groups"]):
                return 201
    except HTTPError as error:
        if error.code == 401:
            return 401
    raise enroll.Stop("bootstrap authentication returned an unexpected result")


def host_certificate(scope, cert_hash):
    """Run the client-certificate probe on the host so that its private key stays there."""
    verdict = ('import json,sys; body,code=sys.stdin.read().rsplit("\\n",1); '
               'u=json.loads(body)["status"]["userInfo"]; '
               'sys.exit(0 if code=="201" and u["username"]==sys.argv[1] and "byoh:hosts" in u["groups"] else 1)')
    script = f"""
set -euo pipefail
test ! -e {enroll.CRED} && test ! -L {enroll.CRED} || exit 1
field() {{ awk -v k="$1:" '$1==k {{print $2}}' {enroll.PERMANENT}; }}
test "$(field server)" = {shlex.quote(scope["api"])}
test "$(field certificate-authority-data | base64 -d | sha256sum)" = {shlex.quote(scope["caSHA256"] + "  -")}
test "$(field client-certificate-data | base64 -d | sha256sum)" = {shlex.quote(cert_hash + "  -")}
curl --silent --fail --noproxy '*' --proto '=https' --max-time 15 --write-out '\\n%{{http_code}}' \\
  --cacert <(field certificate-authority-data | base64 -d) \\
  --cert <(field client-certificate-data | base64 -d) \\
  --key <(field client-key-data | base64 -d) -H 'Content-Type: application/json' \\
  --data {shlex.quote(REVIEW.decode())} {shlex.quote(scope["api"] + PATH)} |
  python3 -c {shlex.quote(verdict)} {shlex.quote(enroll.identity())}
"""
    try:
        enroll.ssh(f"bash -c {shlex.quote(script)}")
    except enroll.Stop:
        raise enroll.Stop("the issued host certificate did not prove its scoped authentication") from None
