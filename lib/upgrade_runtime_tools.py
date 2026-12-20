"""Verify the bundled jq used by the signed direct-upgrade engine."""
from pathlib import Path
import re
import stat

from workspace_tools import Stop, download, owner_controlled, platform_key, sha, tools_env

DIRECTORY = "artifacts/upgrade-tools"


def jq_pin():
    settings = tools_env()
    system, machine = platform_key()
    version = settings["JQ_VERSION"]
    expected = settings[f"JQ_BINARY_SHA256_{system}_{machine}"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise Stop("invalid direct upgrade jq pin")
    platform = "macos" if system == "DARWIN" else "linux"
    url = f"https://github.com/jqlang/jq/releases/download/jq-{version}/jq-{platform}-{machine.lower()}"
    return url, expected


def stage_tools(directory: Path, fetch=download):
    url, expected = jq_pin()
    binary = fetch(url)
    if sha(binary) != expected:
        raise Stop("downloaded upgrade jq differs from its pin")
    directory.mkdir(mode=0o755)
    target = directory / "jq"
    with target.open("xb") as output:
        output.write(binary)
    target.chmod(0o755)
    return verify_tools(directory)


def verify_tools(directory: Path):
    url, expected = jq_pin()
    path = directory / "jq"
    if (not owner_controlled(directory, stat.S_ISDIR, mask=0o022) or directory.resolve() != directory
            or not owner_controlled(path, stat.S_ISREG, mask=0o022) or not path.stat().st_mode & stat.S_IXUSR
            or sha(path.read_bytes()) != expected):
        raise Stop("the signed upgrade jq is missing, unsafe or differs from its pin")
    return [{"kind": "upgrade-tool", "name": "jq", "path": f"{DIRECTORY}/jq",
             "source": url, "binary": f"sha256:{expected}"}]
