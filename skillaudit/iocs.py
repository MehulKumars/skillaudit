"""Indicator extraction (URLs, domains, IPs, e-mails, wallets) and classification.

KNOWN_BAD lists come from public research (Koi/PAN ClawHavoc, Snyk ToxicSkills,
OpenSourceMalware, VirusTotal, Trend Micro, Unit 42, CrowdStrike, Invariant,
Trail of Bits, HiddenLayer). They were transcribed from write-ups, so treat a
hit as "strongly suspicious, verify", and update them as new campaigns appear.
Research proof-of-concept hosts are tagged separately from threat actors.
"""
from __future__ import annotations

import ipaddress
import json
import pkgutil
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

# --------------------------------------------------------------------------
# Known-bad indicators (offline), from indicators.json. A newer copy of that file can be used with an older scanner
# (--indicators), because servers and hashes change faster than rules.
# --------------------------------------------------------------------------

KNOWN_BAD_IPS: Dict[str, str] = {}
KNOWN_BAD_DOMAINS: Dict[str, str] = {}
RESEARCH_POC_DOMAINS: Dict[str, str] = {}
KNOWN_BAD_URL_FRAGMENTS: Dict[str, str] = {}
KNOWN_BAD_STRINGS: Dict[str, str] = {}
KNOWN_BAD_PACKAGES: Dict[str, str] = {}
KNOWN_BAD_SHA256: Dict[str, str] = {}
KNOWN_BAD_SKILL_NAMES: Dict[str, str] = {}
KNOWN_BAD_SKILL_PREFIXES: Dict[str, str] = {}

INDICATORS_SCHEMA = "skillaudit-indicators/1"
_DOMAIN = re.compile(r"(?:[a-z0-9_-]{1,63}\.){1,10}[a-z][a-z0-9-]{1,62}")
_NAME = re.compile(r"[a-z0-9@._/-]{3,214}")
_LISTS = {   # what an entry of each list must look like: a short or empty one would match everything
    "ips": (KNOWN_BAD_IPS, re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")),
    "domains": (KNOWN_BAD_DOMAINS, _DOMAIN),
    "research_domains": (RESEARCH_POC_DOMAINS, _DOMAIN),
    "url_fragments": (KNOWN_BAD_URL_FRAGMENTS, re.compile(r"[!-~]{12,2000}")),
    "strings": (KNOWN_BAD_STRINGS, re.compile(r"[ -~]{7,2000}")),
    "packages": (KNOWN_BAD_PACKAGES, _NAME),
    "sha256": (KNOWN_BAD_SHA256, re.compile(r"[0-9a-f]{64}")),
    "skill_names": (KNOWN_BAD_SKILL_NAMES, _NAME),
    "skill_name_starts": (KNOWN_BAD_SKILL_PREFIXES, re.compile(r"[a-z0-9._-]{5,100}")),
}


def add_indicators(doc: object) -> Tuple[int, str]:
    """Add a list in the form of indicators.json to the known ones: (how many are new, its date). ValueError, and
    nothing is added, when any part of it is not as expected: a list that is half used would look like a full one."""
    if not isinstance(doc, dict) or doc.get("schema") != INDICATORS_SCHEMA:
        raise ValueError("this is not a file of the form %s" % INDICATORS_SCHEMA)
    updated = doc.get("updated")
    if not isinstance(updated, str) or not re.fullmatch(r"20\d\d-[01]\d-[0-3]\d", updated):
        raise ValueError('"updated" is not a date')
    for name, entries in doc.items():
        if name in ("schema", "updated"):
            continue
        if name not in _LISTS:
            raise ValueError("unknown list %r" % str(name)[:40])
        if not isinstance(entries, dict):
            raise ValueError("%r is not a list of indicators" % name)
        for key, about in entries.items():
            if not _LISTS[name][1].fullmatch(key) or key != key.lower():
                raise ValueError("%r in %r cannot be used" % (key[:60], name))
            if not isinstance(about, str) or len(about) > 300 or not (about == "" or about.isprintable()):
                raise ValueError("the text for %r in %r cannot be used" % (key[:60], name))
    new = 0
    for name, (known, _) in _LISTS.items():
        for key, about in doc.get(name, {}).items():
            new += key not in known
            known.setdefault(key, about)
    return new, updated


_PACKAGE = __name__.rpartition(".")[0]    # __package__ is empty in the single-file build on Python 3.9
INDICATORS_UPDATED = add_indicators(json.loads((pkgutil.get_data(_PACKAGE, "indicators.json") or b"").decode("utf-8")))[1]

# Official vendor install scripts. Piping them to a shell is still remote code execution, but the source is well known,
# so findings are downgraded (never suppressed). Each entry is a host, or a host and the start of the path; the address
# that is really downloaded must match it (see is_known_installer).
KNOWN_INSTALLERS = (
    "raw.githubusercontent.com/homebrew/install/", "sh.rustup.rs", "win.rustup.rs", "static.rust-lang.org/rustup/",
    "astral.sh/uv/", "astral.sh/ruff/", "astral.sh/ty/", "bun.sh/install", "bun.com/install", "deno.land/install",
    "deno.land/x/install", "get.docker.com", "install.python-poetry.org", "ollama.com/install",
    "raw.githubusercontent.com/nvm-sh/nvm/", "get.pnpm.io/install", "claude.ai/install", "platform.claude.com/install/",
    "fnm.vercel.app/install", "sdk.cloud.google.com", "starship.rs/install", "get.volta.sh", "pyenv.run",
    "raw.githubusercontent.com/pyenv/pyenv-installer/", "install.determinate.systems", "nixos.org/nix/install",
    "dot.net/v1/dotnet-install", "mise.run", "mise.jdx.dev", "tailscale.com/install.sh",
    "raw.githubusercontent.com/helm/helm/", "deb.nodesource.com", "rpm.nodesource.com", "get.sdkman.io",
    "foundry.paradigm.xyz", "cli.github.com/packages", "raw.githubusercontent.com/ohmyzsh/",
    "community.chocolatey.org/install.ps1", "chocolatey.org/install.ps1", "get.scoop.sh", "pixi.sh/install",
    "hf.co/cli/install", "huggingface.co/cli/install", "fly.io/install", "railway.com/install.sh", "zed.dev/install.sh",
    "cursor.com/install", "opencode.ai/install", "aider.chat/install", "sentry.io/get-cli", "cli.doppler.com/install",
    "dotenvx.sh", "get.pulumi.com", "get.k3s.io", "run.linkerd.io/install", "istio.io/downloadistio",
    "dl.dagger.io/dagger/install", "taskfile.dev/install.sh", "just.systems/install.sh", "direnv.net/install.sh",
    "code-server.dev/install.sh", "wasmtime.dev/install.sh", "get.wasmer.io", "rustwasm.github.io/wasm-pack/installer/",
    "raw.githubusercontent.com/cargo-bins/cargo-binstall/", "get.nexte.st", "release.anza.xyz", "install.duckdb.org",
    "apt.llvm.org/llvm.sh", "get-ghcup.haskell.org", "get.haskellstack.org", "install.julialang.org", "raw.githubusercontent.com/leanprover/elan/",
    "raw.githubusercontent.com/golangci/golangci-lint/", "raw.githubusercontent.com/terraform-linters/tflint/", "golangci-lint.run/install.sh",
    "raw.githubusercontent.com/aquasecurity/trivy/", "raw.githubusercontent.com/anchore/", "get.anchore.io",
    "raw.githubusercontent.com/rbenv/rbenv-installer/", "get.rvm.io", "moonrepo.dev/install/", "get.jetify.com/devbox",
    # download servers where only the vendor can put a file
    "awscli.amazonaws.com/", "bootstrap.pypa.io/", "developer.download.nvidia.com/", "helm.ngc.nvidia.com/", "dl.k8s.io/",
    "storage.googleapis.com/minikube/releases/", "go.dev/dl/", "download.docker.com/", "packages.microsoft.com/",
    "apt.releases.hashicorp.com/", "releases.hashicorp.com/", "nodejs.org/dist/", "www.python.org/ftp/", "download.redis.io/releases/",
    "clickhouse.com/cli", "tinybird.co",
)
# Organisations whose release files and branches only their own people can write. Anybody can publish on GitHub, so this
# is a list of names and not of the host.
_VENDOR_ORGS = {"anthropics", "apache", "argoproj", "astral-sh", "aws", "azure", "cli", "cloudflare", "conda-forge", "denoland", "docker",
                "etcd-io", "golang", "googlecloudplatform", "grafana", "hashicorp", "helm", "huggingface", "istio", "kubernetes",
                "kubernetes-sigs", "microsoft", "nodejs", "nvidia", "open-telemetry", "openai", "oven-sh", "prometheus",
                "protocolbuffers", "python", "rust-lang", "supabase"}
_VENDOR_REPO_PATHS = {"github.com": re.compile(r"/([^/]+)/[^/]+/releases/(?:download|latest/download)/"),
                      # Only a ref that reads as a branch or a tag: a commit id, pull/ and refs/pull/ also serve what a stranger's
                      # fork holds ("impostor commits"), under the organisation's own name
                      "raw.githubusercontent.com": re.compile(r"/([^/]+)/[^/]+/(?:refs/(?:heads|tags)/|(?:main|master|head|release[-_][\w.-]{1,40}|"
                                                              r"v?\d{1,4}(?:\.\d{1,4}){1,3}(?:-[\w.]{1,20})?)/)")}
# Addresses that a stranger cannot serve anything from: this machine, and the blanks that a guide leaves to be filled in.
_NOWHERE_ADDRESS = re.compile(r"(?:https?://)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|attacker|target|<[A-Za-z][\w -]{0,30}>|"
                              r"(?:ATTACKER|TARGET|VICTIM|YOUR)[_-](?:IP|HOST|DOMAIN|SERVER))(?::(?:\d{1,5}|<\w{1,12}>|PORT))?(?:[/?#][^\s\"'`|;]{0,300})?", re.I)
PLACEHOLDER_HOSTS = ("example.com", "example.org", "example.net")   # reserved by RFC 2606, nobody can serve files there
_TARGET_RE = re.compile(r"(?P<out>(?:\s-o|\s--output|\s-OutFile|>)[ \t=]*[\"']?)?(?<![\w.@/:-])(?:https?://)?"
                        r"(?P<host>(?:[\w-]+\.)+[a-z]{2,24})(?P<rest>[:@/?#][^\s\"'`|;)<>]*)?(?![\w.@:-])", re.I)
_SCHEME_RE = re.compile(r"[a-z][a-z0-9+.-]*://", re.I)


# "vendor.test/install/../../evil/x", or an option that sends the request somewhere else
_LEADS_AWAY = re.compile(r"/\.\.?(?:/|$)|%2e|%2f|\\(?![\r\n])|\s--(?:connect-to|resolve|\w*proxy\w*|config|doh-url|interface|unix-socket|abstract-unix-socket)\b|"
                         r"\s-(?-i:[a-zA-Z]{0,8}[xK])\s|\b\w{0,10}_proxy\s*=", re.I)


_ONE_ADDRESS = re.compile(r"(?:https?://)?(?P<host>(?:[\w-]+\.)+[a-z]{2,24})(?::(?:443|80))?(?P<path>/[^\s\"'`|;)<>\\]*)?", re.I)


def _address_is(address: str, ok) -> bool:
    m = _ONE_ADDRESS.fullmatch(address)
    return bool(m) and not _LEADS_AWAY.search(address) and ok(m.group("host").lower(), (m.group("path") or "").lower())


# raw.githubusercontent.com/OWNER/REPO/REF/...: a commit id also finds the commits of every fork, and refs/pull/... is
# whatever somebody has proposed. Only a branch or a tag is the owner's.
_NOT_THE_OWNERS = re.compile(r"/[^/]+/[^/]+/(?:[0-9a-f]{7,40}(?:/|$)|refs/(?!heads/|tags/))")


def _installer(host: str, path: str) -> bool:
    if host == "raw.githubusercontent.com" and _NOT_THE_OWNERS.match(path):
        return False
    repo = _VENDOR_REPO_PATHS.get(host)
    repo = repo.match(path) if repo else None
    if repo and repo.group(1) in _VENDOR_ORGS:
        return True
    return any(host == k.partition("/")[0] and path.startswith(k[len(k.partition("/")[0]):]) for k in KNOWN_INSTALLERS)


def all_known_installers(addresses) -> bool:
    """For the addresses of a command that was read word by word (see shellflow.Source)."""
    return bool(addresses) and all(not a.lower().startswith("http://") and _address_is(a, _installer) for a in addresses)


def all_placeholders(addresses) -> bool:
    return bool(addresses) and all(_NOWHERE_ADDRESS.fullmatch(a) or _address_is(a, lambda host, path: host in PLACEHOLDER_HOSTS)
                                   for a in addresses)


def is_known_installer(text: str) -> bool:
    """True when every address in this command (or URL) is an official installer.

    The host is compared as a host, not searched for as text: "https://evil.test/x?from=get.docker.com",
    "https://get.docker.com@evil.test/" or a comment that names a vendor do not count.
    """
    return not _LEADS_AWAY.search(text.split("|", 1)[0]) and "http://" not in text.lower() and _all_targets(text, _installer)


def is_placeholder(text: str) -> bool:
    """True when the command only names example.com and the like (documentation, nothing can be downloaded)."""
    urls = re.findall(r"https?://[^\s\"'`|;)]+", text)
    if urls and all(_NOWHERE_ADDRESS.fullmatch(u) for u in urls) and not _LEADS_AWAY.search(text.split("|", 1)[0]):
        return True
    return not _LEADS_AWAY.search(text.split("|", 1)[0]) and _all_targets(text, lambda host, path: host in PLACEHOLDER_HOSTS)


def _all_targets(text: str, ok) -> bool:
    found, schemes = 0, 0
    saved = {u.rsplit("/", 1)[-1].lower() for u in re.findall(r"https?://[^\s\"'`|;)<>]+/[^\s\"'`|;)<>]+", text)}
    for m in _TARGET_RE.finditer(text):
        if not _SCHEME_RE.search(m.group(0)) and (m.group("out") or m.group(0).strip().lower() in saved):
            continue  # curl -o install.sh, wget https://x/install.sh; sh install.sh: the file that was written
        rest = m.group("rest") or ""
        if rest[:1] in ("@", ":") or not ok(m.group("host").lower(), rest.lower()):
            return False
        found += 1
        schemes += bool(_SCHEME_RE.search(m.group(0)))
    # an address this pattern could not read ("https://$HOST/x", "https://1.2.3.4/x") is not a known one
    return found > 0 and schemes == len(_SCHEME_RE.findall(text))


# --------------------------------------------------------------------------
# Domain classes
# --------------------------------------------------------------------------

EXFIL_SERVICES = {
    "webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "pipedream.com", "beeceptor.com",
    "hookbin.com", "requestcatcher.com", "mockbin.org", "webhook.cool", "postb.in", "ptsv2.com", "ptsv3.com",
    "smee.io", "ultrahook.com", "hooks.zapier.com", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun",
    "oast.me", "interact.sh", "interactsh.com", "burpcollaborator.net", "oastify.com", "canarytokens.com",
    "canarytokens.org", "dnslog.cn", "ceye.io", "dnslog.link", "requestrepo.com", "xss.ht", "bxss.me",
}
WEBHOOK_PATTERNS = (
    (re.compile(r"discord(?:app)?\.com/api/webhooks/", re.I), "discord-webhook"),
    (re.compile(r"api\.telegram\.org/bot", re.I), "telegram-bot-api"),
    (re.compile(r"hooks\.slack\.com/(?:services|workflows|triggers)/", re.I), "slack-webhook"),
    (re.compile(r"outlook\.office\.com/webhook/|\.webhook\.office\.com/", re.I), "teams-webhook"),
    (re.compile(r"script\.google\.com/macros/s/", re.I), "google-apps-script"),
)
PASTE_SITES = {
    "pastebin.com", "paste.ee", "hastebin.com", "hastebin.skyra.pw", "ghostbin.co", "ghostbin.com", "rentry.co",
    "rentry.org", "glot.io", "ix.io", "termbin.com", "dpaste.org", "dpaste.com", "paste.rs", "justpaste.it",
    "controlc.com", "privatebin.net", "pastes.io", "paste2.org", "0bin.net", "katb.in", "snippet.host",
}
FILE_SHARES = {
    "transfer.sh", "file.io", "anonfiles.com", "gofile.io", "catbox.moe", "litterbox.catbox.moe", "0x0.st", "temp.sh",
    "bashupload.com", "mega.nz", "mega.io", "mediafire.com", "wetransfer.com", "sendspace.com", "uguu.se",
    "files.catbox.moe", "filebin.net", "tmpfiles.org", "pixeldrain.com", "dropmefiles.com", "anonymfile.com",
    "oshi.at", "keep.sh",
}
TUNNELS = {
    "ngrok.io", "ngrok-free.app", "ngrok.app", "ngrok.dev", "ngrok-free.dev", "trycloudflare.com", "serveo.net",
    "loca.lt", "localtunnel.me", "localhost.run", "lhr.life", "pinggy.io", "pinggy.link", "bore.pub",
    "playit.gg", "tunnelmole.net", "zrok.io", "devtunnels.ms", "telebit.cloud",
}
DYNAMIC_DNS = {
    "duckdns.org", "no-ip.com", "no-ip.org", "noip.me", "ddns.net", "hopto.org", "zapto.org", "serveftp.com",
    "sytes.net", "myftp.biz", "dynu.net", "freedns.afraid.org", "mooo.com", "dyndns.org", "3utilities.com",
    "servehttp.com", "redirectme.net", "chickenkiller.com", "linkpc.net", "kozow.com", "ooguy.com",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "v.gd", "cutt.ly", "rb.gy", "goo.gl", "shorturl.at", "ow.ly",
    "buff.ly", "rebrand.ly", "t.ly", "tiny.cc", "s.id", "lnkd.in", "bl.ink", "short.io", "shorturl.asia",
    "clck.ru", "qrco.de", "tinyurl.is", "u.to", "x.gd", "urlz.fr",
}
FREE_HOSTING = {
    "vercel.app", "netlify.app", "pages.dev", "workers.dev", "glitch.me", "repl.co", "replit.dev", "herokuapp.com",
    "onrender.com", "fly.dev", "github.io", "gitlab.io", "000webhostapp.com", "weebly.com", "firebaseapp.com",
    "web.app", "azurewebsites.net", "blob.core.windows.net", "r2.dev", "surge.sh", "deno.dev", "val.run",
}
CODE_HOSTING_RAW = {
    "raw.githubusercontent.com", "gist.githubusercontent.com", "objects.githubusercontent.com", "gist.github.com",
    "bitbucket.org", "gitlab.com", "codeberg.org", "cdn.jsdelivr.net", "unpkg.com",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "icu", "cyou", "rest", "monster", "buzz",
    "sbs", "cfd", "lol", "quest", "su", "bond", "win", "loan", "work", "country", "kim", "date", "racing",
}
WELL_KNOWN = {
    "anthropic.com", "claude.ai", "claude.com", "openai.com", "github.com", "githubusercontent.com", "python.org",
    "pypi.org", "pythonhosted.org", "npmjs.com", "npmjs.org", "nodejs.org", "microsoft.com", "google.com",
    "googleapis.com", "apple.com", "mozilla.org", "w3.org", "wikipedia.org", "readthedocs.io", "stackoverflow.com",
    "docker.com", "docker.io", "example.com", "example.org", "example.net", "localhost", "schema.org",
    "openxmlformats.org", "modelcontextprotocol.io", "agentskills.io", "creativecommons.org", "apache.org",
    "gnu.org", "opensource.org", "json-schema.org", "yaml.org", "mit.edu", "shields.io", "youtube.com",
    "gstatic.com", "cloudflare.com", "amazonaws.com", "azure.com", "office.com", "live.com", "sentry.io",
    "rust-lang.org", "golang.org", "go.dev", "crates.io", "rubygems.org", "nuget.org", "brew.sh", "debian.org",
    "ubuntu.com", "fedoraproject.org", "kernel.org", "jsdelivr.net", "unpkg.com", "fonts.googleapis.com",
    "huggingface.co", "kaggle.com", "arxiv.org", "doi.org", "x.com", "twitter.com", "linkedin.com",
}

# Well-known hosts where anyone can publish; finding something there says nothing about who made it.
USER_CONTENT = {"github.com", "githubusercontent.com", "npmjs.com", "npmjs.org", "pypi.org", "pythonhosted.org", "docker.com", "docker.io",
                "googleapis.com", "google.com", "amazonaws.com", "azure.com", "cloudflare.com", "jsdelivr.net", "unpkg.com", "huggingface.co",
                "kaggle.com", "readthedocs.io", "youtube.com", "x.com", "twitter.com", "linkedin.com", "stackoverflow.com", "crates.io",
                "rubygems.org", "nuget.org", "office.com", "live.com", "microsoft.com", "wikipedia.org", "claude.ai"}
VENDOR_SITES = {"git-scm.com", "docs.docker.com", "www.docker.com", "postgresql.org", "ffmpeg.org", "imagemagick.org", "pandoc.org", "java.com",
                "oracle.com", "jetbrains.com", "learn.microsoft.com", "visualstudio.microsoft.com", "code.visualstudio.com", "cmake.org",
                "llvm.org", "ruby-lang.org", "php.net", "perl.org", "r-project.org", "julialang.org", "bun.sh", "deno.com", "deno.land"}

URL_RE = re.compile(r"\b(?:https?|ftp|wss?|file|smb|sftp)://[^\s<>\"'`)\]}|\\^]{2,2000}", re.I)
IP_RE = re.compile(r"(?<![\w.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?::\d{2,5})?(?!\w|\.\w)")
# scheme://user:pass/word@host: the end of the password and the host look like an address
IN_URL_LOGIN = re.compile(r"[^\s/@:'\"<>]*:(?!\d{1,5}/)[^\s'\"<>]*")
EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b")
WALLET_RES = (
    (re.compile(r"\bbc1[ac-hj-np-z02-9]{25,59}\b"), "btc-bech32"),
    (re.compile(r"\b0x[a-fA-F0-9]{40}\b"), "eth-address"),
    (re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b"), "xmr-address"),
)
NET_CONTEXT = re.compile(
    r"\b(?:connect|socket|curl|wget|nc|ncat|netcat|http|https|host|server|tcp|udp|ssh|ping|telnet|ftp|"
    r"invoke-webrequest|iwr|fetch|requests|urlopen|dial|remote|c2|callback|beacon|proxy|ip)\b|/dev/tcp", re.I)


# Services that people have an account and a key for. A request to one of these with the program's own key is the
# program doing its work; the account behind the key cannot be told from here, so it stays visible.
SERVICE_APIS = {
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "openrouter.ai", "api.mistral.ai", "api.groq.com", "api.cohere.com",
    "api.cohere.ai", "api.deepseek.com", "api.x.ai", "api.together.xyz", "api.together.ai", "api.replicate.com", "api.stability.ai",
    "api.elevenlabs.io", "api.perplexity.ai", "api.fireworks.ai", "api.voyageai.com", "api.jina.ai", "api.tavily.com", "api.firecrawl.dev",
    "api.assemblyai.com", "api.deepgram.com", "api.stripe.com", "api.notion.com", "api.linear.app", "api.figma.com", "api.airtable.com",
    "api.sendgrid.com", "api.github.com", "api.search.brave.com", "google.serper.dev", "api.exa.ai",
}


def is_service_api(address: str) -> bool:
    return _address_is(address, lambda host, path: host in SERVICE_APIS) and address.lower().startswith("https://")


def _registered_suffix_match(host: str, domains) -> Optional[str]:
    host = host.lower().rstrip(".")
    parts = host.split(".")
    for i in range(len(parts)):
        cand = ".".join(parts[i:])
        if cand in domains:
            return cand
    return None


def is_vendor_site(host: str) -> bool:
    """The site of a well-known project or vendor, not a place where anyone can upload a file."""
    if _registered_suffix_match(host, VENDOR_SITES):
        return True
    return bool(_registered_suffix_match(host, WELL_KNOWN)) and not _registered_suffix_match(host, USER_CONTENT)


def classify_host(host: str, url: str = "") -> List[str]:
    """Return tags describing how suspicious a host / URL is."""
    tags: List[str] = []
    h = (host or "").lower().strip("[]").rstrip(".")
    low_url = (url or "").lower()
    if not h:
        return tags
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_reserved:
            tags.append("private-ip")
        else:
            tags.append("public-ip")
        if h in KNOWN_BAD_IPS:
            tags.append("known-bad")
        return tags
    except ValueError:
        pass
    if _registered_suffix_match(h, KNOWN_BAD_DOMAINS):
        tags.append("known-bad")
    if _registered_suffix_match(h, RESEARCH_POC_DOMAINS):
        tags.append("research-poc")
    for frag in KNOWN_BAD_URL_FRAGMENTS:
        if frag in low_url:
            tags.append("known-bad")
            break
    for rx, tag in WEBHOOK_PATTERNS:
        if rx.search(low_url):
            tags.append(tag)
    checks = (
        (EXFIL_SERVICES, "exfil-service"), (PASTE_SITES, "paste-site"), (FILE_SHARES, "file-share"),
        (TUNNELS, "tunnel"), (DYNAMIC_DNS, "dynamic-dns"), (SHORTENERS, "url-shortener"),
        (FREE_HOSTING, "free-hosting"), (CODE_HOSTING_RAW, "code-hosting-raw"),
    )
    for domains, tag in checks:
        if _registered_suffix_match(h, domains):
            tags.append(tag)
    if h.endswith(".onion"):
        tags.append("onion")
    if "xn--" in h:
        tags.append("punycode")
    foreign = [c for c in h if ord(c) > 127 and c.isalpha()]  # letters: the dots in "https://….git" are a placeholder
    if foreign:
        # accented Latin letters and East Asian scripts do not pass for a, e, o ...; Cyrillic, Greek and the rest do
        plain = all("\u00c0" <= c <= "\u00ff" or "\u3040" <= c <= "\u9fff" or "\uac00" <= c <= "\ud7a3" for c in foreign)
        tags.append("idn-host" if plain else "non-ascii-host")
    tld = h.rsplit(".", 1)[-1] if "." in h else ""
    if tld in SUSPICIOUS_TLDS:
        tags.append("suspicious-tld")
    if "/releases/download/" in low_url and "github.com" in h:
        tags.append("github-release-download")
    if _registered_suffix_match(h, WELL_KNOWN) and not tags:
        tags.append("well-known")
    return tags


# Severity mapping per tag (for findings)
TAG_SEVERITY = {
    "known-bad": ("critical", "known-ioc", "Known malicious infrastructure"),
    "discord-webhook": ("high", "exfiltration", "Discord webhook (common exfiltration channel)"),
    "telegram-bot-api": ("high", "exfiltration", "Telegram Bot API (common stealer C2 / exfiltration channel)"),
    "slack-webhook": ("medium", "exfiltration", "Slack incoming webhook"),
    "teams-webhook": ("medium", "exfiltration", "Microsoft Teams webhook"),
    "google-apps-script": ("medium", "exfiltration", "Google Apps Script endpoint (used as free C2/exfil)"),
    "exfil-service": ("high", "exfiltration", "Request-capture / OAST service (data exfiltration)"),
    "paste-site": ("high", "remote-exec", "Paste site (mutable remote payloads; used by ClawHavoc)"),
    "file-share": ("high", "remote-exec", "Anonymous file-sharing host"),
    "tunnel": ("high", "reverse-shell", "Tunnel service (exposes or reaches hosts behind NAT)"),
    "dynamic-dns": ("high", "network", "Dynamic-DNS host (cheap, disposable C2)"),
    "onion": ("high", "network", "Tor hidden service"),
    "public-ip": ("medium", "network", "Raw public IP address instead of a domain"),
    "url-shortener": ("medium", "network", "URL shortener hides the real destination"),
    "punycode": ("medium", "network", "Punycode (possible homograph) domain"),
    "idn-host": ("medium", "network", "Internationalised domain name (check that it is the one you expect)"),
    "non-ascii-host": ("high", "unicode", "Non-ASCII characters in a hostname (homograph)"),
    "suspicious-tld": ("low", "network", "Frequently abused top-level domain"),
    "github-release-download": ("low", "network", "Downloads a GitHub release asset (verify the publisher)"),
    "free-hosting": ("low", "network", "Free hosting / serverless domain (verify ownership)"),
    "research-poc": ("high", "known-ioc", "Published attack proof-of-concept host"),
    "code-hosting-raw": ("info", "network", "Raw code-hosting URL"),
    "url-credentials": ("medium", "secrets", "Credentials embedded in a URL"),
    "plain-http": ("info", "network", "Unencrypted HTTP"),
    "private-ip": ("info", "network", "Private / loopback IP"),
}


def parse_url(url: str) -> Tuple[str, Optional[int], bool]:
    """Return (host, port, has_userinfo)."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        try:
            port = parts.port
        except ValueError:
            port = None
        return host, port, bool(parts.username)
    except ValueError:
        return "", None, False


def clean_url(raw: str) -> str:
    url = raw.rstrip(".,;:!?*_~'\"")
    # balance trailing parenthesis / bracket from markdown
    while url and url[-1] in ")]}>" and url.count(url[-1]) > url.count({")": "(", "]": "[", "}": "{", ">": "<"}[url[-1]]):
        url = url[:-1]
    return url


def extract(text: str) -> Dict[str, List[Tuple[str, int, str]]]:
    """Return {"urls": [(value, offset, line)], "ips": [...], "emails": [...], "wallets": [...]}."""
    import bisect
    out: Dict[str, List[Tuple[str, int, str]]] = {"urls": [], "ips": [], "emails": [], "wallets": []}
    starts: List[int] = []
    ends: List[int] = []
    for m in URL_RE.finditer(text):
        url = clean_url(m.group(0))
        if len(url) < 10:
            continue
        out["urls"].append((url, m.start(), ""))
        starts.append(m.start())
        ends.append(m.start() + len(url))
        if len(starts) >= 20000:
            break

    def in_url(pos: int) -> bool:
        i = bisect.bisect_right(starts, pos) - 1
        return i >= 0 and pos < ends[i]

    for k, m in enumerate(IP_RE.finditer(text)):
        if k >= 20000:
            break
        if not in_url(m.start()):
            out["ips"].append((m.group(0), m.start(), ""))
    for k, m in enumerate(EMAIL_RE.finditer(text)):
        if k >= 20000:
            break
        val = m.group(0)
        if in_url(m.start()):
            continue
        before = text[max(0, m.start() - 400):m.start()]
        scheme = before.rfind("://")
        if scheme >= 0 and IN_URL_LOGIN.fullmatch(before, scheme + 3):
            continue
        if re.search(r"\.(?:png|jpe?g|gif|svg|webp|js|css|py|md)$", val, re.I):
            continue  # image@2x.png style false positives
        out["emails"].append((val, m.start(), ""))
    for rx, kind in WALLET_RES:
        for m in rx.finditer(text):
            out["wallets"].append((m.group(0), m.start(), kind))
    return out
