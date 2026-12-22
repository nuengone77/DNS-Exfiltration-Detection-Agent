"""Build benign browsing lists for lab DNS collection from a Tranco top-sites list.

Input : data/raw/tranco/top-1m.csv.zip (downloaded 2026-12-07 from
        https://tranco-list.eu/top-1m.csv.zip, daily list last modified 2026-12-06;
        cite: Le Pochat et al., "Tranco", NDSS 2019).
        data/raw/blocklists/stevenblack_gambling_porn_hosts.txt (downloaded 2026-12-07 from
        https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-porn/hosts,
        list dated 2026-12-03, 163,790 domains; base list = ads/malware/trackers).
Output: lab/benign/lists/sites_NNN.txt (NNN = round number, from 003; round 2 used sites.txt),
        `per_list` URLs each, in rank order. Only full lists are written; old lists are removed first.

Filters (imperfect; report this as a limitation):
- only Tranco ranks <= max_rank (default 5000: high-ranking sites only);
- StevenBlack blocklist: a site is dropped if it, any parent domain, or www.<site> is listed.
  (URLhaus download URLs returned HTTP 410 on 2026-12-07, so URLhaus is not used [ตรวจสอบ].)
- adult, gambling and piracy keywords;
- infrastructure/CDN/ad-serving domains that have no normal web page;
- domains already in lab/benign/sites.txt (round 2).

Usage (repo root): .venv/Scripts/python -I lab/benign/make_site_lists.py [max_rank] [per_list]
"""

from __future__ import annotations

import csv
import io
import re
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ZIP_PATH = REPO / "data" / "raw" / "tranco" / "top-1m.csv.zip"
BLOCKLIST = REPO / "data" / "raw" / "blocklists" / "stevenblack_gambling_porn_hosts.txt"
OUT_DIR = Path(__file__).resolve().parent / "lists"
DONE_LIST = Path(__file__).resolve().parent / "sites.txt"

BLOCK_WORDS = (
    # adult
    "porn", "sex", "xxx", "adult", "18plus", "dating", "hookup", "xvideo", "xnxx", "xhamster",
    "hentai", "nsfw", "escort", "onlyfans", "chaturbate", "stripchat", "bongacams", "livejasmin",
    "spankbang", "redtube", "youporn", "brazzers", "erotic", "nude", "fetish", "milf", "camgirl",
    "cam4", "camsoda", "myfreecams", "jerk", "fap",
    # gambling
    "casino", "poker", "betting", "bet365", "1xbet", "gambl", "slot", "lottery", "sportsbook",
    # piracy
    "torrent", "piratebay", "1337x", "rarbg", "yts.", "fmovies", "123movies", "putlocker",
)
INFRA_WORDS = (
    "amazonaws", "cloudfront", "akamai", "akadns", "edgekey", "edgesuite", "googleapis",
    "gstatic", "googleusercontent", "googlevideo", "ggpht", "doubleclick", "googlesyndication",
    "googleadservices", "googletagmanager", "google-analytics", "ytimg", "fbcdn", "cdninstagram",
    "azureedge", "azurefd", "trafficmanager", "windows.net", "msedge.net", "office.net",
    "live.net", "apple-dns", "icloud-content", "aaplimg", "mzstatic", "cdn", "dns", "ntp",
    "ocsp", "digicert", "letsencrypt", "root-servers", "arpa", "gvt1", "gvt2", "akam",
    "fastly", "edgecast", "llnwd", "tiktokcdn", "byteoversea", "ibyteimg", "pstatp",
    "adnxs", "adsrvr", "criteo", "rubiconproject", "pubmatic", "openx", "casalemedia",
    "scorecardresearch", "taboola", "outbrain", "moatads", "3lift", "smartadserver",
    "nflxvideo", "nflxso", "nflximg", "ezviz", "hik-connect", "tuya",
    "xiaomi.net", "miui", "samsungcloud", "sentry", "segment.io", "branch.io", "appsflyer",
    "adjust.com", "domaincontrol", "gtld-servers", "-servers.", "onesignal", "pushwoosh",
    "crashlytics", "firebaseio", "app-measurement",
)
BET_OK = {"alphabet.com", "abc.xyz"}
DOMAIN_RE = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")


def load_done() -> set[str]:
    done = set()
    for line in DONE_LIST.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^https?://(?:www\.)?([^/]+)", line.strip())
        if m:
            done.add(m.group(1).lower())
    return done


def load_blocklist() -> set[str]:
    blocked = set()
    for line in BLOCKLIST.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1") and parts[1] not in ("0.0.0.0", "localhost"):
            blocked.add(parts[1].lower())
    if len(blocked) < 1000:
        raise RuntimeError(f"Blocklist looks empty or wrong: {BLOCKLIST}")
    return blocked


def blocklisted(domain: str, blocked: set[str]) -> bool:
    labels = domain.split(".")
    return ("www." + domain) in blocked or any(
        ".".join(labels[i:]) in blocked for i in range(len(labels) - 1))


def keep(domain: str, done: set[str]) -> bool:
    if not DOMAIN_RE.match(domain) or domain in done:
        return False
    if "bet" in domain and domain not in BET_OK:  # betting sites slip past word lists
        return False
    return not any(w in domain for w in BLOCK_WORDS + INFRA_WORDS)


def main() -> None:
    max_rank = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    per_list = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    if not 1 <= max_rank <= 100_000 or not 1 <= per_list <= 1000:
        raise SystemExit("max_rank must be 1..100000 and per_list 1..1000")
    done = load_done()
    blocked = load_blocklist()
    picked: list[str] = []
    stats = {"rows": 0, "keyword_infra_done": 0, "blocklist": 0}
    with zipfile.ZipFile(ZIP_PATH) as z, z.open("top-1m.csv") as f:
        for rank, domain in csv.reader(io.TextIOWrapper(f, encoding="utf-8")):
            if int(rank) > max_rank:
                break
            stats["rows"] += 1
            d = domain.strip().lower()
            if not keep(d, done):
                stats["keyword_infra_done"] += 1
            elif blocklisted(d, blocked):
                stats["blocklist"] += 1
            else:
                picked.append(d)
    OUT_DIR.mkdir(exist_ok=True)
    for old in OUT_DIR.glob("sites_*.txt"):
        old.unlink()
    n_lists = len(picked) // per_list
    for i in range(n_lists):
        chunk = picked[i * per_list:(i + 1) * per_list]
        header = (f"# Generated by make_site_lists.py from Tranco (list of 2026-12-06), ranks <= {max_rank}, "
                  f"keyword + StevenBlack filtered. Round {i + 3}. One URL per line.\n")
        (OUT_DIR / f"sites_{i + 3:03d}.txt").write_text(
            header + "".join(f"https://{d}\n" for d in chunk), encoding="utf-8")
    print(f"ranks read {stats['rows']}, dropped keyword/infra/done {stats['keyword_infra_done']}, "
          f"dropped blocklist {stats['blocklist']}, kept {len(picked)} -> {n_lists} full lists of "
          f"{per_list} (unused tail {len(picked) - n_lists * per_list})")


if __name__ == "__main__":
    main()
