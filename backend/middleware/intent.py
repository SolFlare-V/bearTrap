"""Heuristic intent guess from the commands a visitor typed. Pattern matching only: it is a hint, not a finding."""
from __future__ import annotations

import re
from typing import Any

# label -> (weight per hit, patterns). Weights are rough risk points, capped per label.
_RULES: dict[str, tuple[int, list[tuple[str, str]]]] = {
    "ransomware": (35, [
        (r"\b(openssl\s+enc|gpg\s+(-c|--symmetric|--encrypt))\b", "encrypts files with a tool"),
        (r"\bfind\b.*-exec\s+(shred|rm|openssl|gpg)", "bulk-modifies files with find -exec"),
        (r"\b(shred|wipefs)\b", "destroys files"),
        (r"\bvssadmin|\bwbadmin\b|\bbcdedit\b", "touches backup or recovery tooling"),
        (r"\.(locked|encrypted|crypt|enc)\b|\bREADME_?DECRYPT|\bHOW_TO_RECOVER", "ransom-style file names"),
        (r"\brm\s+-\w*r\w*f?\s+.*(backup|/var/backups)", "deletes backups"),
    ]),
    "miner": (35, [
        (r"\b(xmrig|minerd|cpuminer|ethminer|nbminer|t-rex)\b", "names a crypto miner"),
        (r"stratum\+(tcp|ssl)://|\bmonero\b|\bnanopool\b|supportxmr|\bminexmr\b", "mining pool reference"),
        (r"\bnice\s+-n\s*-?\d+.*\b(cpu|miner)|\bcpulimit\b", "CPU-throttled background job"),
    ]),
    "persistence": (22, [
        (r"\bcrontab\b|/etc/cron|/var/spool/cron", "edits scheduled jobs"),
        (r"authorized_keys", "touches SSH authorized_keys"),
        (r"\b(useradd|adduser|usermod)\b", "creates or changes an account"),
        (r"\bsystemctl\s+(enable|daemon-reload)|/etc/systemd/system|/etc/rc\.local|\.bashrc|\.profile\b|/etc/profile", "autostart / shell startup"),
        (r"\bsudoers|visudo\b", "edits sudo rules"),
        (r"\bnohup\b|\bat\s+now\b|\bsetsid\b", "detached background process"),
    ]),
    "credential_theft": (20, [
        (r"/etc/shadow|/etc/passwd|/etc/sudoers", "reads the account database"),
        (r"\.ssh/(id_|known_hosts)|id_rsa|id_ed25519", "reads SSH private keys"),
        (r"\.env\b|\.aws/credentials|\.pgpass|\.netrc|\.git-credentials|\.docker/config", "reads stored credentials"),
        (r"\b(grep|egrep|rg|find)\b.*(password|passwd|secret|token|api[_-]?key)", "searches for secrets"),
        (r"\b(history|\.bash_history)\b", "reads shell history"),
        (r"\b(mimikatz|hashcat|john|hydra)\b", "password-cracking tool"),
        (r"\b(cat|less|more|head|tail|strings)\b.*\b(config|settings|secrets?)[\w.]*\b", "reads config files"),
    ]),
    "data_theft": (20, [
        (r"\bpsql\b|\bmysql\b|\bmysqldump\b|\bpg_dump\b|\bsqlite3\b", "talks to a database client"),
        (r"\bselect\b.+\bfrom\b|\bcopy\b.+\bto\b|\\copy", "runs a data query or export"),
        (r"\b(tar|zip|7z|gzip|bzip2)\b.*\b(backup|\.csv|\.sql|/srv|/var/backups|payroll|accounts)", "archives data"),
        (r"\b(scp|rsync|sftp|curl\s+.*(-T|--upload-file|-F)|wget\s+--post-file|nc\s+\S+\s+\d+\s*<)\b", "moves files off the host"),
        (r"\b(base64)\b.*\b(csv|sql|dump)", "encodes data for transfer"),
        (r"payroll|ledger|transactions|accounts\.csv|\.sql\b|\.bak\b", "goes after financial data files"),
    ]),
    "recon": (8, [
        (r"^\s*(whoami|id|hostname|uname|w|who|last|uptime|env|printenv|pwd)\b", "basic host identification"),
        (r"^\s*(ls|find|tree|locate|ps|top|netstat|ss|ifconfig|ip\s+(a|addr|route)|df|lsblk|mount|lscpu|free)\b", "looks around"),
        (r"\bcat\s+/etc/(os-release|issue|hosts|resolv\.conf)|/proc/(cpuinfo|version|meminfo)", "reads system info"),
        (r"\b(nmap|ping|arp|dig|nslookup|traceroute)\b", "network discovery"),
        (r"\bsudo\s+-l\b|\bgetcap\b|find\s+/\s+-perm", "looks for privilege paths"),
    ]),
}

_MILESTONE_HINT = {
    "PERSISTENCE": "persistence",
    "PRIV_ESC": "credential_theft",
    "CREDENTIAL": "credential_theft",
    "DATA_ACCESS": "data_theft",
    "EXFIL": "data_theft",
}

_VERDICTS = {
    "recon": "Looks like a visitor getting oriented on the host (heuristic guess from the commands typed).",
    "credential_theft": "Looks like a visitor hunting for passwords or keys (heuristic guess from the commands typed).",
    "data_theft": "Looks like a visitor after data such as database contents or files (heuristic guess from the commands typed).",
    "persistence": "Looks like a visitor trying to keep access, for example with a scheduled job or new account (heuristic guess).",
    "miner": "Looks like a visitor trying to run a crypto miner (heuristic guess from the commands typed).",
    "ransomware": "Looks like a visitor trying to encrypt or destroy files (heuristic guess from the commands typed).",
    "unknown": "Not enough commands to guess what the visitor wants (heuristic).",
}

# When labels tie, the more serious one wins.
_PRIORITY = ["ransomware", "miner", "persistence", "data_theft", "credential_theft", "recon"]


def classify_intent(commands: list[str], milestones: list[str]) -> dict[str, Any]:
    """Guess the visitor's goal. Returns {label, score (0-100 risk), verdict (one sentence), reasons}. Heuristic only."""
    cmds = [str(c).strip()[:400] for c in (commands or []) if str(c).strip()]
    totals: dict[str, int] = {}
    reasons: dict[str, list[str]] = {}
    for label, (weight, rules) in _RULES.items():
        seen: set[str] = set()
        for cmd in cmds:
            for pat, why in rules:
                if why in seen:
                    continue
                if re.search(pat, cmd, re.IGNORECASE):
                    seen.add(why)
                    totals[label] = totals.get(label, 0) + weight
                    reasons.setdefault(label, []).append(why)
    for m in milestones or []:
        label = _MILESTONE_HINT.get(str(m).split(":")[0].upper())
        if label:
            totals[label] = totals.get(label, 0) + 15
            reasons.setdefault(label, []).append(f"milestone {m}")
    if not totals:
        label = "unknown"
        score = 5 if cmds else 0
        why: list[str] = ["no recognised command patterns"] if cmds else ["no commands yet"]
    else:
        # Recon alone is the weakest signal: it only wins when nothing else matched.
        top = max(totals.values())
        candidates = [lb for lb in _PRIORITY if totals.get(lb) == top]
        label = candidates[0]
        others = [lb for lb in totals if lb != "recon" and lb != label]
        if label == "recon" and others:
            label = max(others, key=lambda lb: (totals[lb], -_PRIORITY.index(lb)))
        score = min(100, totals[label] + 4 * len([lb for lb in totals if lb != label]) + (3 if len(cmds) > 10 else 0))
        why = reasons[label][:5]
    return {"label": label, "score": int(score), "verdict": _VERDICTS[label], "reasons": why}


def hint_for_prompt(intent: dict[str, Any]) -> str:
    """A short, neutral line for the model prompt. Empty when there is no useful signal."""
    label = (intent or {}).get("label", "unknown")
    topic = {
        "recon": "looking around the system",
        "credential_theft": "looking for credentials",
        "data_theft": "after data",
        "persistence": "trying to stay on the server",
        "miner": "interested in compute",
        "ransomware": "interested in file operations",
    }.get(label)
    if not topic:
        return ""
    return f"The visitor seems to be {topic}; keep any invented files consistent with what was already shown."
