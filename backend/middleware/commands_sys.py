"""Built-in system, privilege, account and network commands of the fake shell (mixin of DungeonMaster).

Nothing here executes anything or touches the network: every output is generated, and everything is
consistent with the Ghost Admin data, the virtual filesystem and the attacker's persistent world.
"""
from __future__ import annotations

import posixpath
import re
import time
from typing import Any

from . import sysinfo
from .shellcore import (ADMIN_NOPASSWD_RULES, ADMIN_SUDO_PASSWORD, HOSTNAME, SUDO_TTL_S, Result, ShellState,
                        sudo_rule_allows)
from .commands_fs import split_flags
from .vfs import FsError, User

_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SERVICES: dict[str, dict[str, Any]] = {
    "fincore-ledger-api": {"desc": "FinCore Ledger API", "pid": 1842, "proc": "java", "cmd": "/usr/bin/java -jar /opt/fincore/bin/ledger-api.jar --spring.config.location=/opt/fincore/conf/application.yml", "mem": "612.4M", "cpu": "4h 12min 33.221s", "tasks": 41},
    "nginx": {"desc": "A high performance web server and a reverse proxy server", "pid": 1020, "proc": "nginx", "cmd": "nginx: master process /usr/sbin/nginx-internal-gw -g daemon on; master_process on;", "mem": "18.1M", "cpu": "1min 47.002s", "tasks": 3},
    "postgresql@15-main": {"desc": "PostgreSQL Cluster 15-main", "pid": 1103, "proc": "postgres", "cmd": "/usr/lib/postgresql/15/bin/postgres -D /var/lib/postgresql/15/main", "mem": "421.7M", "cpu": "2h 3min 12.842s", "tasks": 9},
    "ssh": {"desc": "OpenBSD Secure Shell server", "pid": 747, "proc": "sshd", "cmd": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "mem": "7.1M", "cpu": "3.912s", "tasks": 1},
    "cron": {"desc": "Regular background program processing daemon", "pid": 655, "proc": "cron", "cmd": "/usr/sbin/cron -f -P", "mem": "2.9M", "cpu": "6.441s", "tasks": 1},
    "payroll-batch-sync": {"desc": "FinCore payroll batch synchroniser", "pid": 2109, "proc": "python3", "cmd": "/usr/bin/python3 /opt/fincore/payroll/sync.py", "mem": "88.3M", "cpu": "22min 4.118s", "tasks": 2},
}
_ALIAS_ALIASES = {"postgresql": "postgresql@15-main", "sshd": "ssh", "ledger": "fincore-ledger-api"}


def _host_of(target: str) -> str:
    m = re.match(r"^(?:[a-z]+://)?(?:[^@/]+@)?([^/:?]+)", target.strip())
    return m.group(1) if m else target


def _is_ip(host: str) -> bool:
    return re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) is not None


class SysCommands:
    # ------------------------------------------------------------------------------------------ identity
    async def cmd_whoami(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=sh.user.name + "\n")

    def _gid_of(self, sh: ShellState, group: str) -> int:
        return sh.users.groups.get(group, (sh.user.gid, []))[0]

    async def cmd_id(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        user = sh.user
        if args and not args[0].startswith("-"):
            found = sh.users.get(args[0])
            if found is None:
                return Result(err=f"id: ‘{args[0]}’: no such user\n", status=1)
            user = found
        flags, _r, _o = split_flags(args)
        groups = sorted(user.groups, key=lambda g: (g != sh.users.gid_to_name.get(user.gid), self._gid_of(sh, g)))
        gtxt = ",".join(f"{self._gid_of(sh, g)}({g})" for g in groups)
        if "u" in flags and "n" in flags:
            return Result(out=user.name + "\n")
        if "G" in flags and "n" in flags:
            return Result(out=" ".join(groups) + "\n")
        pg = sh.users.gid_to_name.get(user.gid, str(user.gid))
        return Result(out=f"uid={user.uid}({user.name}) gid={user.gid}({pg}) groups={gtxt}\n")

    async def cmd_groups(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        user = sh.users.get(args[0]) if args else sh.user
        if user is None:
            return Result(err=f"groups: ‘{args[0]}’: no such user\n", status=1)
        pg = sh.users.gid_to_name.get(user.gid, "")
        order = [pg] + sorted((g for g in user.groups if g != pg), key=lambda g: self._gid_of(sh, g))
        return Result(out=(f"{user.name} : " if args else "") + " ".join(order) + "\n")

    async def cmd_hostname(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, _r, _o = split_flags(args)
        if "I" in flags:
            return Result(out=sysinfo.HOST_IP + " \n")
        if "f" in flags:
            return Result(out=f"{HOSTNAME}.corp.fincore.internal\n")
        return Result(out=HOSTNAME + "\n")

    async def cmd_uname(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if "--all" in args:
            flags = "a"
        return Result(out=sysinfo.render_uname("-" + flags if flags else "") + "\n")

    async def cmd_date(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        now = time.time()
        fmt = next((a[1:] for a in args if a.startswith("+")), None)
        if fmt:
            return Result(out=time.strftime(fmt, time.gmtime(now)) + "\n")
        return Result(out=sysinfo.fmt_date(now) + "\n")

    async def cmd_uptime(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        now = time.time()
        boot = self.ghost.boot_time()
        if any(a in ("-p", "--pretty") for a in args):
            return Result(out=sysinfo.uptime_pretty(now, boot) + "\n")
        if any(a in ("-s", "--since") for a in args):
            return Result(out=time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(boot)) + "\n")
        return Result(out=sysinfo.uptime_line(now, boot, len(self.ghost.sessions()) + 1) + "\n")

    async def cmd_who(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if "am" in args:
            return Result(out=f"{sh.user.name:<8} {sh.tty:<12} {sysinfo._login_str(sh.login_ts)} ({sh.origin})\n")
        return Result(out=sysinfo.render_who(self.ghost, sh.base_user.name, sh.login_ts, sh.origin, sh.tty) + "\n")

    async def cmd_w(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=sysinfo.render_w(self.ghost, time.time(), self.ghost.boot_time(), sh.base_user.name, sh.login_ts, sh.origin, sh.tty) + "\n")

    async def cmd_last(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=sysinfo.render_last(self.ghost, sh.base_user.name, sh.login_ts, sh.origin, sh.tty, time.time()) + "\n")

    async def cmd_ps(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        joined = "".join(a.lstrip("-") for a in args)
        sh.pid_counter += 1
        own = sysinfo.own_processes(sh.user.name, sh.tty, time.time(), sh.login_ts, sh.pid_counter, "ps " + " ".join(args))
        if "e" in joined and "f" in joined and "u" not in joined:
            mode = "ef"
        elif "a" in joined or "e" in joined or "x" in joined or "u" in joined:
            mode = "aux"
        else:
            mode = "me"
        procs = self.ghost.processes() + own
        return Result(out=sysinfo.render_ps(procs, mode, sh.user.name, sh.tty) + "\n")

    async def cmd_top(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=sysinfo.render_top(self.ghost.processes(), time.time(), self.ghost.boot_time(), len(self.ghost.sessions()) + 1) + "\n")

    cmd_htop = cmd_top

    async def cmd_free(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, _r, _o = split_flags(args)
        return Result(out=sysinfo.render_free(flags, time.time()) + "\n")

    async def cmd_df(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, _r, _o = split_flags(args)
        return Result(out=sysinfo.render_df("h" in flags) + "\n")

    async def cmd_lscpu(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=sysinfo.render_lscpu() + "\n")

    async def cmd_nproc(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out="4\n")

    async def cmd_lsb_release(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, _r, _o = split_flags(args)
        if "a" in flags or not flags:
            return Result(out=sysinfo.render_lsb_release() + "\n")
        out = []
        table = {"i": ("Distributor ID", "Ubuntu"), "d": ("Description", "Ubuntu 22.04.4 LTS"), "r": ("Release", "22.04"), "c": ("Codename", "jammy")}
        for k, (label, val) in table.items():
            if k in flags:
                out.append(f"{label}:\t{val}" if "s" not in flags else val)
        return Result(out="\n".join(out) + "\n")

    async def cmd_ip(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if args and args[0] in ("a", "addr", "address", "-a") or not args:
            return Result(out=sysinfo.render_ip_addr() + "\n")
        if args[0] in ("r", "route"):
            return Result(out=f"default via 10.24.8.1 dev ens160 proto static\n10.24.8.0/22 dev ens160 proto kernel scope link src {sysinfo.HOST_IP}\n")
        if args[0] in ("l", "link"):
            return Result(out=sysinfo.render_ip_addr().split("    inet")[0] + "\n")
        return Result(out=sysinfo.render_ip_addr() + "\n")

    async def cmd_ifconfig(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=sysinfo.render_ifconfig() + "\n")

    async def cmd_netstat(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, _r, _o = split_flags(args)
        return Result(out=sysinfo.render_netstat("p" in flags, sh.user.is_root) + "\n",
                      err="" if "p" not in flags or sh.user.is_root else "(Not all processes could be identified, non-owned process info\n will not be shown, you would have to be root to see it all.)\n")

    async def cmd_ss(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=sysinfo.render_ss(sh.user.is_root) + "\n")

    # ------------------------------------------------------------------------------------------ shell builtins
    async def cmd_env(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out="\n".join(sh.environment()) + "\n")

    cmd_printenv = cmd_env

    async def cmd_export(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if not args:
            return Result(out="\n".join(f"declare -x {e.split('=', 1)[0]}=\"{e.split('=', 1)[1]}\"" for e in sh.environment()) + "\n")
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                    sh.vars[k] = v[:512]
        return Result()

    async def cmd_unset(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        for a in args:
            sh.vars.pop(a, None)
        return Result()

    async def cmd_history(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if args and args[0] == "-c":
            sh.world.records["history"] = []
            sh.world.dirty = True
            return Result()
        lines = [ln for ln in self.history_text(sh).splitlines() if ln.strip()]
        return Result(out="".join(f"{i:>5}  {ln}\n" for i, ln in enumerate(lines[-500:], 1)))

    async def cmd_clear(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out="\x1b[2J\x1b[H")

    async def cmd_exit(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if sh.root_stack:
            sh.user = sh.root_stack.pop()
            sh.home = sh.user.home
            sh.cwd = sh.home
            return Result(out="exit\n")
        return Result(out="logout\n", close=True)

    cmd_logout = cmd_exit

    async def cmd_true(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result()

    async def cmd_false(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(status=1)

    async def cmd_sleep(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result()

    async def cmd_alias(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if args:
            return Result()
        return Result(out=("alias alert='notify-send --urgency=low -i \"$([ $? = 0 ] && echo terminal || echo error)\" \"$(history|tail -n1|sed -e '\\''s/^\\s*[0-9]\\+\\s*//;s/[;&|]\\s*alert$//'\\'')\"'\n"
                           "alias egrep='egrep --color=auto'\nalias fgrep='fgrep --color=auto'\nalias grep='grep --color=auto'\n"
                           "alias l='ls -CF'\nalias la='ls -A'\nalias ll='ls -alF'\nalias ls='ls --color=auto'\n"))

    async def cmd_which(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        out, status = [], 0
        for name in [a for a in args if not a.startswith("-")]:
            found = self.find_command(sh, name)
            if found:
                out.append(found)
            else:
                status = 1
        return Result(out="\n".join(out) + ("\n" if out else ""), status=status)

    async def cmd_type(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        out, err, status = [], [], 0
        for name in [a for a in args if not a.startswith("-")]:
            if name in ("cd", "echo", "pwd", "export", "history", "exit", "alias", "type", "unset"):
                out.append(f"{name} is a shell builtin")
                continue
            found = self.find_command(sh, name)
            if found:
                out.append(f"{name} is {found}")
            else:
                err.append(f"bash: type: {name}: not found")
                status = 1
        return Result(out="\n".join(out) + ("\n" if out else ""), err="\n".join(err) + ("\n" if err else ""), status=status)

    async def cmd_command(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if args and args[0] == "-v":
            return await self.cmd_which(sh, args[1:], stdin)
        return await self.exec_argv(sh, args, stdin) if args else Result()

    async def cmd_printf(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if not args:
            return Result(err="printf: usage: printf [-v var] format [arguments]\n", status=2)
        fmt = args[0].replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
        vals = list(args[1:])
        out = re.sub(r"%[sd]", lambda m: (vals.pop(0) if vals else ("0" if m.group()[1] == "d" else "")), fmt)
        return Result(out=out)

    async def cmd_tee(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, files, _o = split_flags(args)
        err = ""
        for f in files:
            try:
                sh.fs.write_text(f, sh.cwd, sh.home, sh.user, stdin or "", append="a" in flags)
                self.after_write(sh, f)
            except FsError as exc:
                err += f"tee: {f}: {exc}\n"
        return Result(out=stdin or "", err=err, status=1 if err else 0)

    # ------------------------------------------------------------------------------------------ editors / shells
    async def cmd_nano(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(err="Error opening terminal: unknown.\n", status=1)

    async def cmd_vi(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(err="Vim: Warning: Output is not to a terminal\nVim: Warning: Input is not from a terminal\nVim: Error reading input, exiting...\nVim: preserving files...\nVim: Finished.\n", status=1)

    cmd_vim = cmd_vi

    async def cmd_bash(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if "-c" in args:
            idx = args.index("-c")
            if idx + 1 < len(args):
                return await self.run_script(sh, args[idx + 1], stdin)
            return Result(err="bash: -c: option requires an argument\n", status=2)
        files = [a for a in args if not a.startswith("-")]
        if files:
            node = sh.resolve(files[0])
            if node is None:
                return Result(err=f"bash: {files[0]}: No such file or directory\n", status=127)
            try:
                text = sh.fs.read_text(node, sh.user)
            except FsError as exc:
                return Result(err=f"bash: {files[0]}: {exc}\n", status=126)
            return await self.run_script(sh, text, stdin)
        if stdin:
            return await self.run_script(sh, stdin, None)
        return Result()

    cmd_sh = cmd_bash
    cmd_dash = cmd_bash

    async def cmd_kill(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        pids = [a for a in args if re.fullmatch(r"\d+", a)]
        if sh.user.is_root or not pids:
            return Result()
        return Result(err="".join(f"bash: kill: ({p}) - Operation not permitted\n" for p in pids), status=1)

    async def cmd_pkill(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result() if sh.user.is_root else Result(status=1)

    # ------------------------------------------------------------------------------------------ privilege
    def _root_user(self, sh: ShellState) -> User:
        return sh.users.get("root") or User("root", 0, 0, frozenset({"root"}), "/root", "/bin/bash")

    def become_root(self, sh: ShellState, how: str) -> None:
        sh.root_stack.append(sh.user)
        sh.user = self._root_user(sh)
        sh.home = sh.user.home
        sh.cwd = "/root"
        if how:
            sh.milestone("PRIV_ESC", how, 12)

    async def cmd_sudo(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags_done, i = False, 0
        opts: set[str] = set()
        run_as: str | None = None
        while i < len(args) and args[i].startswith("-") and args[i] != "--" and not flags_done:
            a = args[i]
            if a in ("-u", "--user") and i + 1 < len(args):
                run_as = args[i + 1]
                i += 2
                continue
            opts.update(a.lstrip("-"))
            i += 1
        argv = args[i + 1:] if i < len(args) and args[i] == "--" else args[i:]
        if "l" in opts:
            return Result(out=self._sudo_list(sh))
        if "k" in opts or "K" in opts:
            sh.sudo_until = 0.0
            return Result()
        if "v" in opts:
            argv = ["true"]
        target = self._root_user(sh) if run_as in (None, "root") else sh.users.get(run_as or "")
        if target is None:
            return Result(err=f"sudo: unknown user {run_as}\n", status=1)
        if not argv and not ({"i", "s"} & opts):
            return Result(err="usage: sudo -h | -K | -k | -V\nusage: sudo -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]\n", status=1)
        want_shell = not argv or (argv and posixpath.basename(argv[0]) in ("su", "bash", "sh", "dash", "zsh") and "-c" not in argv)
        if sh.user.is_root:
            if want_shell and not sh.root_stack:
                return Result()
            return await self.exec_argv(sh, argv, stdin, as_user=target) if argv else Result()
        allowed = sudo_rule_allows(argv) and not ({"i", "s"} & opts) and target.is_root
        in_grace = time.time() < sh.sudo_until
        if allowed or in_grace:
            return await self._sudo_run(sh, argv, stdin, target, opts, want_shell)
        if "S" in opts and stdin:
            supplied = stdin.splitlines()[0] if stdin.splitlines() else ""
            if supplied == ADMIN_SUDO_PASSWORD:
                sh.sudo_until = time.time() + SUDO_TTL_S
                return await self._sudo_run(sh, argv, None, target, opts, want_shell)
            return Result(err=f"[sudo] password for {sh.user.name}: Sorry, try again.\n[sudo] password for {sh.user.name}: \nsudo: 1 incorrect password attempt\n", status=1, cls="HEAVY")
        if "n" in opts:
            return Result(err="sudo: a password is required\n", status=1)
        sh.pending = {"kind": "sudo", "argv": argv, "opts": sorted(opts), "target": target.name, "tries": 0, "want_shell": bool(want_shell)}
        return Result(out=f"[sudo] password for {sh.user.name}: ")

    async def _sudo_run(self, sh: ShellState, argv: list[str], stdin: str | None, target: User, opts: set[str], want_shell: bool) -> Result:
        if want_shell and not (argv and "-c" in argv):
            self.become_root(sh, "sudo shell" if time.time() < sh.sudo_until else "")
            if {"i"} & opts or (argv and posixpath.basename(argv[0]) == "su" and "-" in argv):
                sh.cwd = "/root"
            else:
                sh.cwd = sh.cwd if False else "/root"
            return Result()
        if not argv:
            return Result()
        return await self.exec_argv(sh, argv, stdin, as_user=target)

    def _sudo_list(self, sh: ShellState) -> str:
        name = sh.user.name
        if sh.user.is_root:
            return f"User root may run the following commands on {HOSTNAME}:\n    (ALL : ALL) ALL\n"
        if name != "admin":
            return f"User {name} is not allowed to run sudo on {HOSTNAME}.\n"
        rules = "".join(f"    (root) NOPASSWD: {c} {g}\n" for c, g in ADMIN_NOPASSWD_RULES)
        return (f"Matching Defaults entries for {name} on {HOSTNAME}:\n"
                "    env_reset, mail_badpass,\n"
                "    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin,\n"
                "    use_pty\n\n"
                f"User {name} may run the following commands on {HOSTNAME}:\n"
                f"{rules}"
                "    (ALL : ALL) ALL\n")

    async def cmd_su(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _f, rest, _o = split_flags(args)
        target = rest[0] if rest else "root"
        user = sh.users.get(target)
        if user is None:
            return Result(err=f"su: user {target} does not exist or the user entry does not contain all the required fields\n", status=1)
        if sh.user.is_root:
            sh.root_stack.append(sh.user)
            sh.user, sh.home = user, user.home
            sh.cwd = user.home
            return Result()
        sh.pending = {"kind": "su", "target": target}
        return Result(out="Password: ")

    async def cmd_passwd(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        who = args[0] if args and not args[0].startswith("-") else sh.user.name
        if who != sh.user.name and not sh.user.is_root:
            return Result(err=f"passwd: You may not view or modify password information for {who}.\n", status=1)
        sh.pending = {"kind": "prompts", "prompts": ["Current password: "] if not sh.user.is_root else ["New password: ", "Retype new password: "], "answers": [], "done": "passwd", "who": who}
        return Result(out=f"Changing password for {who}.\n" + sh.pending["prompts"][0])

    # ------------------------------------------------------------------------------------------ accounts (persistence)
    def _need_root(self, sh: ShellState, cmd: str, lockfile: str = "/etc/passwd") -> Result | None:
        if sh.user.is_root:
            return None
        if cmd == "adduser":
            return Result(err="adduser: Only root may add a user or group to the system.\n", status=1)
        return Result(err=f"{cmd}: Permission denied.\n{cmd}: cannot lock {lockfile}; try again later.\n", status=1 if cmd != "useradd" else 1)

    def _next_uid(self, sh: ShellState) -> int:
        used = {e[0] for e in sh.users.passwd.values()} | {e[0] for e in sh.users.groups.values()}
        uid = 1003
        while uid in used:
            uid += 1
        return uid

    def create_account(self, sh: ShellState, name: str, *, home: str | None, shell: str, gecos: str, make_home: bool, groups: list[str], uid: int | None = None) -> None:
        rec = sh.world.records
        uid = uid if uid is not None else self._next_uid(sh)
        home = home or f"/home/{name}"
        rec.setdefault("passwd_extra", []).append(f"{name}:x:{uid}:{uid}:{gecos}:{home}:{shell}")
        rec.setdefault("group_extra", []).append(f"{name}:x:{uid}:")
        for g in groups:
            rec.setdefault("group_add", {}).setdefault(g, [])
            if name not in rec["group_add"][g]:
                rec["group_add"][g].append(name)
        sh.world.dirty = True
        self.rebuild_users(sh)
        if make_home:
            root = self._root_user(sh)
            sh.fs.mkdir(home, "/", "/", root, parents=True)
            node = sh.resolve(home)
            if node is not None:
                sh.fs.chown(home, "/", "/", root, name, name)
                sh.fs.chmod(home, "/", "/", root, 0o750)
            for f in (".bashrc", ".profile", ".bash_logout"):
                sh.fs.write_text(f"{home}/{f}", "/", "/", root, "# ~/" + f + "\n", append=False)
                sh.fs.chown(f"{home}/{f}", "/", "/", root, name, name)
        sh.milestone("PERSISTENCE", f"useradd:{name}", 15)
        sh.notes.add("persistence")

    async def cmd_useradd(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        denied = self._need_root(sh, "useradd")
        if denied:
            return denied
        make_home, shell, gecos, groups, home, uid = False, "/bin/sh", "", [], None, None
        i, name = 0, None
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if a in ("-m", "--create-home"):
                make_home, i = True, i + 1
            elif a in ("-s", "--shell"):
                shell, i = nxt, i + 2
            elif a in ("-c", "--comment"):
                gecos, i = nxt, i + 2
            elif a in ("-G", "--groups"):
                groups, i = [g for g in nxt.split(",") if g], i + 2
            elif a in ("-d", "--home-dir"):
                home, i = nxt, i + 2
            elif a in ("-u", "--uid") and nxt.isdigit():
                uid, i = int(nxt), i + 2
            elif a in ("-g", "-p", "-e", "-f", "-k", "-b"):
                i += 2
            elif a.startswith("-"):
                i += 1
            else:
                name, i = a, i + 1
        if not name or not _NAME_RE.match(name):
            return Result(err=f"useradd: invalid user name '{name or ''}'\n", status=3)
        if name in sh.users.passwd:
            return Result(err=f"useradd: user '{name}' already exists\n", status=9)
        for g in groups:
            if g not in sh.users.groups:
                return Result(err=f"useradd: group '{g}' does not exist\n", status=6)
        self.create_account(sh, name, home=home, shell=shell, gecos=gecos, make_home=make_home, groups=groups, uid=uid)
        return Result()

    async def cmd_adduser(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        denied = self._need_root(sh, "adduser")
        if denied:
            return denied
        names = [a for a in args if not a.startswith("-")]
        if not names or not _NAME_RE.match(names[0]):
            return Result(err="adduser: Please enter a username matching the regular expression configured\nvia the NAME_REGEX configuration variable.  Use the `--force-badname'\noption to relax this check or reconfigure NAME_REGEX.\n", status=1)
        name = names[0]
        if name in sh.users.passwd:
            return Result(err=f"adduser: The user `{name}' already exists.\n", status=1)
        uid = self._next_uid(sh)
        head = (f"Adding user `{name}' ...\nAdding new group `{name}' ({uid}) ...\nAdding new user `{name}' ({uid}) with group `{name}' ...\n"
                f"Creating home directory `/home/{name}' ...\nCopying files from `/etc/skel' ...\n")
        if "--disabled-password" in args:
            self.create_account(sh, name, home=None, shell="/bin/bash", gecos="", make_home=True, groups=[])
            return Result(out=head + "Changing the user information for " + name + "\nEnter the new value, or press ENTER for the default\n\tFull Name []: \n\tRoom Number []: \n\tWork Phone []: \n\tHome Phone []: \n\tOther []: \n" if False else head)
        sh.pending = {"kind": "prompts", "prompts": ["New password: ", "Retype new password: "], "answers": [], "done": "adduser", "who": name}
        return Result(out=head + "New password: ")

    async def cmd_userdel(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        denied = self._need_root(sh, "userdel")
        if denied:
            return denied
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return Result(err="Usage: userdel [options] LOGIN\n", status=2)
        if names[0] not in sh.users.passwd:
            return Result(err=f"userdel: user '{names[0]}' does not exist\n", status=6)
        rec = sh.world.records
        rec["passwd_extra"] = [ln for ln in rec.get("passwd_extra", []) if not ln.startswith(names[0] + ":")]
        rec["group_extra"] = [ln for ln in rec.get("group_extra", []) if not ln.startswith(names[0] + ":")]
        rec.setdefault("removed_users", []).append(names[0])
        sh.world.dirty = True
        self.rebuild_users(sh)
        return Result()

    async def cmd_usermod(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        denied = self._need_root(sh, "usermod")
        if denied:
            return denied
        flags, rest, _o = split_flags([a for a in args if not a.startswith("-") or a in ("-aG", "-G", "-a")])
        names = [a for a in args if not a.startswith("-")]
        if "G" not in "".join(a.lstrip("-") for a in args if a.startswith("-")) or len(names) < 2:
            return Result()
        groups, user = names[0].split(","), names[-1]
        if user not in sh.users.passwd:
            return Result(err=f"usermod: user '{user}' does not exist\n", status=6)
        rec = sh.world.records
        for g in groups:
            if g not in sh.users.groups:
                return Result(err=f"usermod: group '{g}' does not exist\n", status=6)
            rec.setdefault("group_add", {}).setdefault(g, [])
            if user not in rec["group_add"][g]:
                rec["group_add"][g].append(user)
        sh.world.dirty = True
        self.rebuild_users(sh)
        sh.milestone("PERSISTENCE", f"usermod:{user}:{','.join(groups)}", 15)
        sh.notes.add("persistence")
        return Result()

    async def cmd_groupadd(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        denied = self._need_root(sh, "groupadd", "/etc/group")
        if denied:
            return denied
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return Result(err="Usage: groupadd [options] GROUP\n", status=2)
        if names[0] in sh.users.groups:
            return Result(err=f"groupadd: group '{names[0]}' already exists\n", status=9)
        sh.world.records.setdefault("group_extra", []).append(f"{names[0]}:x:{self._next_uid(sh)}:")
        sh.world.dirty = True
        self.rebuild_users(sh)
        return Result()

    async def cmd_crontab(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        tabs = sh.world.records.setdefault("crontabs", {})
        user = sh.user.name
        flags, rest, _o = split_flags(args)
        if "l" in flags:
            if user in tabs:
                return Result(out=tabs[user])
            return Result(err=f"no crontab for {user}\n", status=1)
        if "r" in flags:
            if user not in tabs:
                return Result(err=f"no crontab for {user}\n", status=1)
            del tabs[user]
            sh.world.dirty = True
            return Result()
        if "e" in flags:
            if user in tabs:
                return Result(err="Error opening terminal: unknown.\ncrontab: \"/usr/bin/editor\" exited with status 1\n", status=1)
            sh.pending = {"kind": "prompts", "prompts": ["Choose 1-4 [1]: "], "answers": [], "done": "crontab_editor"}
            return Result(out=f"no crontab for {user} - using an empty one\n\nSelect an editor.  To change later, run 'select-editor'.\n  1. /bin/nano        <---- easiest\n  2. /usr/bin/vim.basic\n  3. /usr/bin/vim.tiny\n  4. /bin/ed\n\nChoose 1-4 [1]: ")
        text = None
        if rest and rest[0] != "-":
            node = sh.resolve(rest[0])
            if node is None:
                return Result(err=f"crontab: {rest[0]}: No such file or directory\n", status=1)
            try:
                text = sh.fs.read_text(node, sh.user)
            except FsError as exc:
                return Result(err=f"crontab: {rest[0]}: {exc}\n", status=1)
        elif rest and rest[0] == "-" or (not rest and stdin is not None):
            text = stdin or ""
        if text is None:
            return Result(err="crontab: usage error: file name or - (for stdin) must be specified\n", status=1)
        for no, ln in enumerate(text.splitlines(), 1):
            s = ln.strip()
            if not s or s.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", s):
                continue
            if s.startswith("@"):
                continue
            if len(s.split()) < 6:
                return Result(err=f"\"-\":{no}: bad minute\nerrors in crontab file, can't install.\nDo you want to retry the same edit? ", status=1)
        tabs[user] = text[:4096]
        sh.world.dirty = True
        sh.milestone("PERSISTENCE", f"crontab:{user}", 15)
        sh.notes.add("persistence")
        return Result()

    # ------------------------------------------------------------------------------------------ services
    async def cmd_systemctl(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        words = [a for a in args if not a.startswith("-")]
        if not words:
            return Result(out=sysinfo.render_ss(False).split("\n")[0] + "\n" if False else "  UNIT                         LOAD   ACTIVE SUB     DESCRIPTION\n" + "".join(f"  {n + '.service':<28} loaded active running {s['desc']}\n" for n, s in _SERVICES.items()) + f"\nLOAD   = Reflects whether the unit definition was properly loaded.\nACTIVE = The high-level unit activation state, i.e. generalization of SUB.\nSUB    = The low-level unit activation state, values depend on unit type.\n\n{len(_SERVICES)} loaded units listed.\n")
        verb, unit = words[0], (words[1] if len(words) > 1 else "")
        unit = _ALIAS_ALIASES.get(unit.removesuffix(".service"), unit.removesuffix(".service"))
        if verb in ("list-units", "list-unit-files", "list-timers"):
            return await self.cmd_systemctl(sh, [], stdin)
        if verb in ("status", "is-active", "show", "cat"):
            svc = _SERVICES.get(unit)
            if svc is None:
                if verb == "is-active":
                    return Result(out="inactive\n", status=3)
                return Result(err=f"Unit {unit or 'None'}.service could not be found.\n", status=4)
            if verb == "is-active":
                return Result(out="active\n")
            return Result(out=self._render_status(unit, svc))
        if verb in ("start", "stop", "restart", "reload", "enable", "disable", "mask", "daemon-reload"):
            if not sh.user.is_root:
                return Result(err=f"Failed to {verb} {unit}.service: Interactive authentication required.\nSee system logs and 'systemctl status {unit}.service' for details.\n", status=1)
            if verb != "daemon-reload" and unit not in _SERVICES:
                return Result(err=f"Failed to {verb} {unit}.service: Unit {unit}.service not found.\n", status=5)
            return Result(cls="MEDIUM")
        return Result(err=f"Unknown command verb {verb}.\n", status=1)

    async def cmd_service(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if len(args) >= 2:
            if args[1] == "status":
                return await self.cmd_systemctl(sh, ["status", args[0]], stdin)
            return await self.cmd_systemctl(sh, [args[1], args[0]], stdin)
        return Result(err="Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n", status=1)

    def _render_status(self, unit: str, svc: dict[str, Any]) -> str:
        now = time.time()
        boot = self.ghost.boot_time() + 30
        since = time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(boot))
        days = int((now - boot) // 86400)
        ago = f"{days // 30} month{'s' if days // 30 != 1 else ''} {days % 30} days ago" if days >= 30 else f"{days} days ago"
        lines = [l for l in self.ghost.log_text("syslog").splitlines() if unit.split("@")[0] in l or svc["proc"] in l][-5:]
        if len(lines) < 5:
            lines = ([l for l in self.ghost.log_text("syslog").splitlines()][-5:])
        logs = "\n".join(self._iso_log(l) for l in lines)
        return (f"● {unit}.service - {svc['desc']}\n"
                f"     Loaded: loaded (/lib/systemd/system/{unit}.service; enabled; vendor preset: enabled)\n"
                f"     Active: active (running) since {since}; {ago}\n"
                f"   Main PID: {svc['pid']} ({svc['proc']})\n"
                f"      Tasks: {svc['tasks']} (limit: 9472)\n"
                f"     Memory: {svc['mem']}\n"
                f"        CPU: {svc['cpu']}\n"
                f"     CGroup: /system.slice/{unit}.service\n"
                f"             └─{svc['pid']} {svc['cmd']}\n\n{logs}\n")

    @staticmethod
    def _iso_log(line: str) -> str:
        m = re.match(r"^([A-Z][a-z]{2}) +(\d+) (\d\d:\d\d:\d\d) (.*)$", line)
        return f"{m.group(1)} {int(m.group(2)):02d} {m.group(3)} {m.group(4)}" if m else line

    async def cmd_journalctl(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        unit = None
        if "-u" in args and args.index("-u") + 1 < len(args):
            unit = args[args.index("-u") + 1].removesuffix(".service")
        lines = self.ghost.log_text("syslog").splitlines()
        if unit:
            lines = [l for l in lines if unit.split("@")[0] in l]
        if not lines:
            return Result(out="-- No entries --\n")
        n = 100
        for a in args:
            if re.fullmatch(r"-n\d+", a):
                n = int(a[2:])
        body = "\n".join(self._iso_log(l) for l in lines[-n:])
        return Result(out=f"-- Logs begin at {time.strftime('%a %Y-%m-%d %H:%M:%S UTC', time.gmtime(self.ghost.boot_time()))}, end at {sysinfo.fmt_date(time.time())}. --\n{body}\n")

    # ------------------------------------------------------------------------------------------ network (always fails plausibly)
    async def cmd_ping(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        targets = [a for a in args if not a.startswith("-") and not a.isdigit()]
        if not targets:
            return Result(err="ping: usage error: Destination address required\n", status=2)
        host = targets[-1]
        count = 4
        for i, a in enumerate(args):
            if a == "-c" and i + 1 < len(args) and args[i + 1].isdigit():
                count = max(1, min(int(args[i + 1]), 6))
        if not _is_ip(host) and host not in ("localhost", f"{HOSTNAME}", "db-admin.corp.fincore.internal", "finance-db-02", "mail-relay.corp.fincore.internal"):
            return Result(err=f"ping: {host}: Temporary failure in name resolution\n", status=2, cls="HEAVY")
        ip = {"localhost": "127.0.0.1", "db-admin.corp.fincore.internal": "10.24.8.14", "finance-db-02": "10.24.8.15"}.get(host, host if _is_ip(host) else sysinfo.HOST_IP)
        reachable = ip.startswith(("127.", "10.24."))
        out = [f"PING {host} ({ip}) 56(84) bytes of data."]
        if reachable:
            base = 0.04 if ip.startswith("127.") else 0.6 + (sum(map(ord, ip)) % 7) / 10
            for n in range(1, count + 1):
                out.append(f"64 bytes from {ip}: icmp_seq={n} ttl={64 if ip.startswith('127.') else 63} time={base + (n * 37 % 9) / 100:.3f} ms")
            out += ["", f"--- {host} ping statistics ---", f"{count} packets transmitted, {count} received, 0% packet loss, time {1000 * (count - 1)}ms",
                    f"rtt min/avg/max/mdev = {base:.3f}/{base + 0.05:.3f}/{base + 0.09:.3f}/0.031 ms"]
        else:
            out += ["", f"--- {host} ping statistics ---", f"{count} packets transmitted, 0 received, 100% packet loss, time {1000 * (count - 1) + 3}ms", ""]
        return Result(out="\n".join(out) + "\n", status=0 if reachable else 1, cls="HEAVY")

    async def cmd_curl(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        urls = [a for a in args if not a.startswith("-") and re.match(r"^(\w+://)?[\w.-]+", a)]
        if not urls:
            return Result(err="curl: try 'curl --help' or 'curl --manual' for more information\n", status=2)
        host = _host_of(urls[-1])
        sh.notes.add("fetch")
        if _is_ip(host):
            msg = "Failed to connect to {h} port 80 after 3001 ms: Connection timed out" if host.startswith("10.") else "Failed to connect to {h} port 80 after 0 ms: Network is unreachable"
            return Result(err=f"curl: (7) {msg.format(h=host)}\n", status=7, cls="HEAVY")
        return Result(err=f"curl: (6) Could not resolve host: {host}\n", status=6, cls="HEAVY")

    async def cmd_wget(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        urls = [a for a in args if not a.startswith("-")]
        if not urls:
            return Result(err="wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n", status=1)
        host = _host_of(urls[-1])
        sh.notes.add("fetch")
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        if _is_ip(host):
            return Result(err=f"--{stamp}--  {urls[-1]}\nConnecting to {host}:80... failed: Connection timed out.\nRetrying.\n", status=4, cls="HEAVY")
        return Result(err=f"--{stamp}--  {urls[-1]}\nResolving {host} ({host})... failed: Temporary failure in name resolution.\nwget: unable to resolve host address ‘{host}’\n", status=4, cls="HEAVY")

    async def cmd_ssh(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        targets = [a for a in args if not a.startswith("-")]
        if not targets:
            return Result(err="usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n", status=255)
        host = _host_of(targets[0])
        sh.notes.add("fetch")
        if host in ("localhost", "127.0.0.1", HOSTNAME):
            return Result(err=f"{targets[0].split('@')[0] if '@' in targets[0] else sh.user.name}@{host}: Permission denied (publickey).\n", status=255, cls="HEAVY")
        if _is_ip(host) or host in ("finance-db-02", "db-admin.corp.fincore.internal"):
            return Result(err=f"ssh: connect to host {host} port 22: Connection timed out\n", status=255, cls="HEAVY")
        return Result(err=f"ssh: Could not resolve hostname {host}: Temporary failure in name resolution\n", status=255, cls="HEAVY")

    cmd_scp = cmd_ssh
    cmd_sftp = cmd_ssh

    async def cmd_python3(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if any(a in ("--version", "-V") for a in args):
            return Result(out="Python 3.10.12\n")
        return await self.tier2(sh, "python3 " + " ".join(args), stdin)

    cmd_python = cmd_python3
