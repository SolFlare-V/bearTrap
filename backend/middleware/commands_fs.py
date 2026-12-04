"""Built-in file and text commands of the fake shell (a mixin of DungeonMaster; nothing touches the real OS)."""
from __future__ import annotations

import fnmatch
import hashlib
import posixpath
import re
import time

from .shellcore import Result, ShellState, clip, colorize, columns, human_size, ls_date
from .vfs import FsError, Node, User, mode_string

_FS_MSG = {
    "No such file or directory": "No such file or directory",
}


def split_flags(args: list[str]) -> tuple[str, list[str], dict[str, str]]:
    """('lah', ['path'], {'n': '5'}) for `ls -lah path`; handles `--`, long options are ignored."""
    letters, rest = "", []
    opts: dict[str, str] = {}
    it = iter(range(len(args)))
    i = 0
    end = False
    while i < len(args):
        a = args[i]
        if end or a == "-" or not a.startswith("-"):
            rest.append(a)
        elif a == "--":
            end = True
        elif a.startswith("--"):
            pass
        else:
            letters += a[1:]
        i += 1
    return letters, rest, opts


def _safe_regex(pattern: str, *, fixed: bool, ignore: bool, word: bool) -> re.Pattern[str]:
    """Compile a user regex defensively (catastrophic backtracking would stall the whole engine)."""
    risky = len(pattern) > 200 or re.search(r"\([^)]*[+*][^)]*\)[+*{]", pattern) is not None
    if fixed or risky:
        pattern = re.escape(pattern)
    if word:
        pattern = rf"\b(?:{pattern})\b"
    flags = re.IGNORECASE if ignore else 0
    try:
        return re.compile(pattern, flags)
    except re.error:
        return re.compile(re.escape(pattern), flags)


class FsCommands:
    # ------------------------------------------------------------------------------------------ helpers
    def _fs_err(self, cmd: str, path: str, exc: FsError, verb: str = "access") -> str:
        msg = str(exc)
        if msg == "No such file or directory":
            return f"{cmd}: cannot {verb} '{path}': {msg}\n"
        return f"{cmd}: cannot {verb} '{path}': {msg}\n"

    def _read_node(self, sh: ShellState, node: Node, cmd: str, shown: str) -> tuple[str | None, str]:
        try:
            text = sh.fs.read_text(node, sh.user)
        except FsError as exc:
            return None, f"{cmd}: {shown}: {exc}\n"
        self.hook_path(sh, node.path, "read")
        return text, ""

    # ------------------------------------------------------------------------------------------ navigation
    async def cmd_pwd(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=sh.cwd + "\n")

    async def cmd_cd(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _l, rest, _o = split_flags(args)
        target = rest[0] if rest else sh.home
        if target == "-":
            target = sh.prev_cwd or sh.cwd
        node = sh.resolve(target)
        if node is None:
            return Result(err=f"bash: cd: {target}: No such file or directory\n", status=1)
        if not node.is_dir:
            return Result(err=f"bash: cd: {target}: Not a directory\n", status=1)
        if sh.fs.traverse_error(node, sh.user) or not (node.m & 0o111 and _can_x(node, sh.user)):
            return Result(err=f"bash: cd: {target}: Permission denied\n", status=1)
        sh.prev_cwd, sh.cwd = sh.cwd, node.path
        self.hook_path(sh, node.path, "enter")
        return Result(out=(node.path + "\n") if target == "-" else "")

    async def cmd_ls(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, paths, _o = split_flags(args)
        long, show_all, almost = "l" in flags, "a" in flags, "A" in flags
        human, one = "h" in flags, "1" in flags
        by_time, by_size, rev = "t" in flags, "S" in flags, "r" in flags
        dir_only, recursive, classify = "d" in flags, "R" in flags, "F" in flags
        color = bool(getattr(sh, "stdout_tty", True))
        now = time.time()
        out: list[str] = []
        err: list[str] = []
        status = 0

        def entries_of(d: Node) -> list[tuple[str, Node]]:
            kids = [(n.name, n) for n in sh.fs.listdir(d)]
            if show_all:
                parent = sh.resolve(posixpath.dirname(d.path) or "/") or d
                kids = [(".", d), ("..", parent)] + kids
            elif not almost:
                kids = [(n, k) for n, k in kids if not n.startswith(".")]
            if by_time:
                kids.sort(key=lambda e: -e[1].mt)
            elif by_size:
                kids.sort(key=lambda e: -e[1].s)
            if rev:
                kids.reverse()
            return kids

        def fmt(name: str, node: Node) -> tuple[str, int]:
            shown = name + ("/" if classify and node.is_dir else "")
            return colorize(node, shown, color), len(shown)

        def long_row(name: str, node: Node) -> str:
            size = human_size(node.s) if human else str(node.s)
            nlink = 2 if node.is_dir else 1
            text = colorize(node, name, color)
            if node.is_link and node.to:
                text += f" -> {node.to}"
            return f"{mode_string(node)} {nlink:>2} {node.u:<8} {node.g:<8} {size:>7} {ls_date(node.mt, now)} {text}"

        def render_dir(d: Node, shown: str, header: bool) -> None:
            nonlocal status
            if sh.fs.traverse_error(d, sh.user) or not _can_r(d, sh.user):
                err.append(f"ls: cannot open directory '{shown}': Permission denied")
                status = 2
                return
            self.hook_path(sh, d.path, "enter")
            kids = entries_of(d)
            if header:
                out.append(f"{shown}:")
            if long:
                total = sum(0 if n.is_link else max(4, -(-n.s // 4096) * 4) for _nm, n in kids)
                out.append(f"total {total}")
                out.extend(long_row(nm, n) for nm, n in kids)
            elif one:
                out.extend(fmt(nm, n)[0] for nm, n in kids)
            else:
                out.extend(columns([fmt(nm, n) for nm, n in kids]))
            if recursive:
                for nm, n in kids:
                    if n.is_dir and nm not in (".", ".."):
                        out.append("")
                        render_dir(n, posixpath.join(shown, nm), True)

        targets = paths or ["."]
        files: list[tuple[str, Node]] = []
        dirs: list[tuple[str, Node]] = []
        for p in targets:
            # `ls -l /bin` shows the symlink itself; `ls -l /bin/` (trailing slash) follows it, like coreutils.
            node = sh.resolve(p, follow=p.endswith("/") or not (long or dir_only))
            if node is None:
                err.append(f"ls: cannot access '{p}': No such file or directory")
                status = 2
            elif node.is_dir and not dir_only:
                dirs.append((p, node))
            else:
                files.append((p, node))
        if files:
            if long:
                out.extend(long_row(p, n) for p, n in files)
            elif one:
                out.extend(fmt(p, n)[0] for p, n in files)
            else:
                out.extend(columns([fmt(p, n) for p, n in files]))
        multi = len(targets) > 1 or recursive
        for i, (p, d) in enumerate(dirs):
            if files or i > 0:
                out.append("")
            render_dir(d, p, multi)
        return Result(out="\n".join(out) + ("\n" if out else ""), err="\n".join(err) + ("\n" if err else ""), status=status)

    # ------------------------------------------------------------------------------------------ reading
    async def cmd_cat(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, files, _o = split_flags(args)
        number = "n" in flags
        out, err, status = [], [], 0
        if not files:
            out.append(stdin or "")
        for f in files:
            if f == "-":
                out.append(stdin or "")
                continue
            node = sh.resolve(f)
            if node is None:
                invented = await self.maybe_invent_file(sh, f)
                if invented is not None:
                    out.append(invented)
                    continue
                err.append(f"cat: {f}: No such file or directory\n")
                status = 1
                continue
            text, e = self._read_node(sh, node, "cat", f)
            if text is None:
                err.append(e)
                status = 1
            else:
                out.append(text)
        body = "".join(out)
        if number:
            body = "".join(f"{i:>6}\t{ln}" for i, ln in enumerate(body.splitlines(True), 1))
        return Result(out=clip(body), err="".join(err), status=status)

    def _line_count(self, flags: str, args: list[str]) -> tuple[int, list[str]]:
        n, rest, i = 10, [], 0
        while i < len(args):
            a = args[i]
            if a == "-n" and i + 1 < len(args) and args[i + 1].lstrip("+-").isdigit():
                n = int(args[i + 1].lstrip("+-"))
                i += 2
            elif re.fullmatch(r"-n\d+", a):
                n = int(a[2:])
                i += 1
            elif re.fullmatch(r"-\d+", a):
                n = int(a[1:])
                i += 1
            elif a.startswith("-") and a != "-":
                i += 1
            else:
                rest.append(a)
                i += 1
        return min(n, 5000), rest

    async def _head_tail(self, sh: ShellState, args: list[str], stdin: str | None, name: str) -> Result:
        n, files = self._line_count("", args)
        out, err, status = [], [], 0
        sources: list[tuple[str, str]] = []
        if not files:
            sources.append(("", stdin or ""))
        for f in files:
            node = sh.resolve(f)
            if node is None:
                err.append(f"{name}: cannot open '{f}' for reading: No such file or directory\n")
                status = 1
                continue
            text, e = self._read_node(sh, node, name, f)
            if text is None:
                err.append(e.replace(f"{name}: {f}:", f"{name}: cannot open '{f}' for reading:"))
                status = 1
            else:
                sources.append((f, text))
        for idx, (label, text) in enumerate(sources):
            lines = text.splitlines(True)
            chosen = lines[:n] if name == "head" else lines[-n:] if n else []
            if len(sources) > 1:
                out.append(("\n" if idx else "") + f"==> {label} <==\n")
            out.append("".join(chosen))
        return Result(out=clip("".join(out)), err="".join(err), status=status)

    async def cmd_head(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return await self._head_tail(sh, args, stdin, "head")

    async def cmd_tail(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return await self._head_tail(sh, args, stdin, "tail")

    async def cmd_less(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return await self.cmd_cat(sh, [a for a in args if not a.startswith("-")], stdin)

    cmd_more = cmd_less

    async def cmd_echo(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        newline, escapes, words = True, False, list(args)
        while words and re.fullmatch(r"-[neE]+", words[0]):
            newline = "n" not in words[0] and newline
            if "e" in words[0]:
                escapes = True
            if "E" in words[0]:
                escapes = False
            words.pop(0)
        text = " ".join(words)
        if escapes:
            text = (text.replace("\\n", "\n").replace("\\t", "\t").replace("\\e", "\x1b").replace("\\033", "\x1b")
                    .replace("\\\\", "\\"))
        return Result(out=text + ("\n" if newline else ""))

    # ------------------------------------------------------------------------------------------ text filters
    async def cmd_wc(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, files, _o = split_flags(args)
        texts: list[tuple[str, str]] = []
        err = ""
        if not files:
            texts.append(("", stdin or ""))
        for f in files:
            node = sh.resolve(f)
            if node is None:
                err += f"wc: {f}: No such file or directory\n"
                continue
            t, e = self._read_node(sh, node, "wc", f)
            if t is None:
                err += e
            else:
                texts.append((f, t))
        out = []
        for label, t in texts:
            counts = {"l": t.count("\n"), "w": len(t.split()), "c": len(t.encode("utf-8", "replace"))}
            sel = [k for k in "lwc" if k in flags] or ["l", "w", "c"]
            out.append(" ".join(str(counts[k]) for k in sel) + (f" {label}" if label else ""))
        return Result(out="\n".join(out) + ("\n" if out else ""), err=err, status=1 if err else 0)

    async def cmd_sort(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, files, _o = split_flags(args)
        text = stdin or ""
        for f in files:
            node = sh.resolve(f)
            if node is not None:
                t, _e = self._read_node(sh, node, "sort", f)
                text += t or ""
        lines = text.splitlines()
        if "n" in flags:
            lines.sort(key=lambda s: (float(m.group()) if (m := re.match(r"-?\d+(\.\d+)?", s.strip())) else 0.0))
        else:
            lines.sort()
        if "u" in flags:
            lines = list(dict.fromkeys(lines))
        if "r" in flags:
            lines.reverse()
        return Result(out="\n".join(lines) + ("\n" if lines else ""))

    async def cmd_uniq(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, _files, _o = split_flags(args)
        out: list[tuple[str, int]] = []
        for ln in (stdin or "").splitlines():
            if out and out[-1][0] == ln:
                out[-1] = (ln, out[-1][1] + 1)
            else:
                out.append((ln, 1))
        return Result(out="".join((f"{c:>7} {ln}\n" if "c" in flags else f"{ln}\n") for ln, c in out))

    async def cmd_cut(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        delim, field, i = "\t", None, 0
        while i < len(args):
            a = args[i]
            if a == "-d" and i + 1 < len(args):
                delim, i = args[i + 1], i + 2
            elif a.startswith("-d"):
                delim, i = a[2:], i + 1
            elif a == "-f" and i + 1 < len(args):
                field, i = args[i + 1], i + 2
            elif a.startswith("-f"):
                field, i = a[2:], i + 1
            else:
                i += 1
        if not field:
            return Result(err="cut: you must specify a list of bytes, characters, or fields\n", status=1)
        wanted: list[int] = []
        for part in field.split(","):
            if "-" in part:
                lo, _, hi = part.partition("-")
                wanted.extend(range(int(lo or 1), int(hi or 20) + 1))
            elif part.isdigit():
                wanted.append(int(part))
        out = []
        for ln in (stdin or "").splitlines():
            cols = ln.split(delim)
            out.append(delim.join(cols[w - 1] for w in wanted if 0 < w <= len(cols)))
        return Result(out="\n".join(out) + ("\n" if out else ""))

    async def cmd_basename(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=posixpath.basename(args[0].rstrip("/")) + "\n" if args else "", err="" if args else "basename: missing operand\n")

    async def cmd_dirname(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        return Result(out=(posixpath.dirname(args[0].rstrip("/")) or ".") + "\n" if args else "", err="" if args else "dirname: missing operand\n")

    async def cmd_realpath(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        if not args:
            return Result(err="realpath: missing operand\n", status=1)
        node = sh.resolve(args[-1])
        if node is None:
            return Result(err=f"realpath: {args[-1]}: No such file or directory\n", status=1)
        return Result(out=node.path + "\n")

    async def cmd_grep(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, rest, _o = split_flags([a for a in args if a != "-e"])
        if not rest:
            return Result(err="Usage: grep [OPTION]... PATTERNS [FILE]...\n", status=2)
        pattern, files = rest[0], rest[1:]
        rx = _safe_regex(pattern, fixed="F" in flags, ignore="i" in flags, word="w" in flags)
        invert, number, count, list_only = "v" in flags, "n" in flags, "c" in flags, "l" in flags
        recursive = "r" in flags or "R" in flags
        quiet = "q" in flags
        sources: list[tuple[str, str]] = []
        err = ""
        if not files and not recursive:
            sources.append(("(standard input)", stdin or ""))
        for f in files or (["."] if recursive else []):
            node = sh.resolve(f)
            if node is None:
                err += f"grep: {f}: No such file or directory\n"
                continue
            candidates = [node]
            if node.is_dir:
                if not recursive:
                    err += f"grep: {f}: Is a directory\n"
                    continue
                candidates = [n for n in sh.fs.walk(node) if n.is_file]
            for n in candidates:
                shown = f if n is node else (n.path if f.startswith("/") else posixpath.relpath(n.path, sh.cwd))
                try:
                    sources.append((shown, sh.fs.read_text(n, sh.user)[:65536]))
                    self.hook_path(sh, n.path, "read")
                except FsError as exc:
                    err += f"grep: {shown}: {exc}\n"
        multi = len(sources) > 1 or recursive
        out: list[str] = []
        matched_any = False
        for label, text in sources:
            hits = []
            for no, ln in enumerate(text.splitlines(), 1):
                if bool(rx.search(ln)) != invert:
                    hits.append((no, ln))
            if hits:
                matched_any = True
            if list_only:
                if hits:
                    out.append(label)
            elif count:
                out.append((f"{label}:" if multi else "") + str(len(hits)))
            elif not quiet:
                for no, ln in hits:
                    out.append((f"{label}:" if multi else "") + (f"{no}:" if number else "") + ln)
        return Result(out=clip("\n".join(out) + ("\n" if out else "")), err=err, status=0 if matched_any else (2 if err else 1))

    async def cmd_find(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        starts: list[str] = []
        i = 0
        while i < len(args) and not args[i].startswith("-") and args[i] not in ("(", "!"):
            starts.append(args[i])
            i += 1
        name_pat = iname_pat = ftype = None
        perm: tuple[str, int] | None = None
        maxdepth = 99
        user_f = None
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if a == "-name":
                name_pat, i = nxt, i + 2
            elif a == "-iname":
                iname_pat, i = nxt, i + 2
            elif a == "-type":
                ftype, i = nxt, i + 2
            elif a == "-maxdepth":
                maxdepth, i = int(nxt) if nxt.isdigit() else 99, i + 2
            elif a == "-user":
                user_f, i = nxt, i + 2
            elif a == "-perm":
                m = re.fullmatch(r"([-/]?)(?:u=s|(\d+))", nxt)
                if m:
                    bits = 0o4000 if nxt.endswith("u=s") else int(m.group(2), 8)
                    perm = (m.group(1) or "=", bits)
                i += 2
            elif a in ("-exec", "-ok"):
                while i < len(args) and args[i] not in (";", "+", "\\;"):
                    i += 1
                i += 1
            else:
                i += 1
        out: list[str] = []
        err: list[str] = []
        for start in starts or ["."]:
            root = sh.resolve(start)
            if root is None:
                err.append(f"find: ‘{start}’: No such file or directory")
                continue
            base_depth = root.path.count("/") if root.path != "/" else 0

            def visit(node: Node, shown: str, depth: int) -> None:
                if len(out) > 2000:
                    return
                ok = True
                if name_pat is not None and not fnmatch.fnmatchcase(node.name, name_pat):
                    ok = False
                if iname_pat is not None and not fnmatch.fnmatchcase(node.name.lower(), iname_pat.lower()):
                    ok = False
                if ftype and {"f": "f", "d": "d", "l": "l"}.get(ftype) != node.t:
                    ok = False
                if user_f and node.u != user_f:
                    ok = False
                if perm:
                    ok = ok and ((node.m & perm[1]) == perm[1] if perm[0] in ("-", "/") else node.m & 0o7777 == perm[1])
                if ok:
                    out.append(shown)
                if node.is_dir and depth < maxdepth:
                    if sh.fs.traverse_error(node, sh.user) or not _can_r(node, sh.user):
                        err.append(f"find: ‘{shown}’: Permission denied")
                        return
                    for child in sh.fs.listdir(node):
                        visit(child, shown.rstrip("/") + "/" + child.name if shown != "/" else "/" + child.name, depth + 1)

            visit(root, start, 0)
        return Result(out=clip("\n".join(out) + ("\n" if out else "")), err="\n".join(err) + ("\n" if err else ""), status=1 if err else 0)

    async def cmd_du(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, paths, _o = split_flags(args)
        out = []
        for p in paths or ["."]:
            node = sh.resolve(p)
            if node is None:
                return Result(err=f"du: cannot access '{p}': No such file or directory\n", status=1)
            total = sum(max(4096, n.s) for n in sh.fs.walk(node, max_nodes=2000))
            out.append(f"{human_size(total) if 'h' in flags else total // 1024}\t{p}")
        return Result(out="\n".join(out) + "\n")

    async def cmd_stat(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _f, paths, _o = split_flags(args)
        if not paths:
            return Result(err="stat: missing operand\n", status=1)
        out = []
        for p in paths:
            node = sh.resolve(p, follow=False)
            if node is None:
                return Result(err=f"stat: cannot statx '{p}': No such file or directory\n", status=1)
            kind = {"d": "directory", "l": "symbolic link", "f": "regular file" if node.s else "regular empty file"}[node.t]
            ino = int(hashlib.md5(node.path.encode()).hexdigest()[:6], 16)
            ts = time.strftime("%Y-%m-%d %H:%M:%S.000000000 +0000", time.gmtime(node.mt))
            out.append(
                f"  File: {p}\n  Size: {node.s:<10} Blocks: {max(8, -(-node.s // 512)):<10} IO Block: 4096   {kind}\n"
                f"Device: 802h/2050d\tInode: {ino:<10} Links: {2 if node.is_dir else 1}\n"
                f"Access: ({node.m & 0o7777:04o}/{mode_string(node)})  Uid: ({sh.users.passwd.get(node.u, (0,))[0]:>5}/{node.u:>8})   Gid: ({sh.users.groups.get(node.g, (0,))[0]:>5}/{node.g:>8})\n"
                f"Access: {ts}\nModify: {ts}\nChange: {ts}\n Birth: -")
        return Result(out="\n".join(out) + "\n")

    async def cmd_file(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _f, paths, _o = split_flags(args)
        out = []
        for p in paths:
            node = sh.resolve(p, follow=False)
            if node is None:
                out.append(f"{p}: cannot open `{p}' (No such file or directory)")
            elif node.is_dir:
                out.append(f"{p}: directory")
            elif node.is_link:
                out.append(f"{p}: symbolic link to {node.to}")
            elif node.name.endswith(".zip"):
                out.append(f"{p}: Zip archive data, at least v2.0 to extract, compression method=deflate")
            elif node.name.endswith(".gz"):
                out.append(f"{p}: gzip compressed data, from Unix")
            elif node.b:
                out.append(f"{p}: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped" if node.m & 0o111 else f"{p}: data")
            elif node.name.endswith(".html"):
                out.append(f"{p}: HTML document, ASCII text, with very long lines")
            elif node.x is not None and node.x.startswith("#!"):
                out.append(f"{p}: {node.x.splitlines()[0][2:].strip().split('/')[-1]} script, ASCII text executable")
            else:
                out.append(f"{p}: ASCII text" if node.s else f"{p}: empty")
        return Result(out="\n".join(out) + ("\n" if out else ""))

    # ------------------------------------------------------------------------------------------ modifying
    async def cmd_touch(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _f, paths, _o = split_flags(args)
        if not paths:
            return Result(err="touch: missing file operand\n", status=1)
        err = ""
        for p in paths:
            try:
                sh.fs.touch(p, sh.cwd, sh.home, sh.user)
            except FsError as exc:
                err += f"touch: cannot touch '{p}': {exc}\n"
        return Result(err=err, status=1 if err else 0)

    async def cmd_mkdir(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, paths, _o = split_flags(args)
        if not paths:
            return Result(err="mkdir: missing operand\n", status=1)
        err = ""
        for p in paths:
            try:
                sh.fs.mkdir(p, sh.cwd, sh.home, sh.user, parents="p" in flags)
            except FsError as exc:
                err += f"mkdir: cannot create directory ‘{p}’: {exc}\n"
        return Result(err=err, status=1 if err else 0)

    async def cmd_rm(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, paths, _o = split_flags(args)
        if not paths:
            return Result(err="rm: missing operand\n", status=1)
        err = ""
        for p in paths:
            try:
                sh.fs.remove(p, sh.cwd, sh.home, sh.user, recursive="r" in flags or "R" in flags)
            except FsError as exc:
                if "f" in flags and str(exc) == "No such file or directory":
                    continue
                msg = "cannot remove directory" if str(exc) == "Is a directory" else "cannot remove"
                err += (f"rm: cannot remove '{p}': Is a directory\n" if str(exc) == "Is a directory" else f"rm: cannot remove '{p}': {exc}\n")
        return Result(err=err, status=1 if err else 0)

    async def cmd_rmdir(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _f, paths, _o = split_flags(args)
        err = ""
        for p in paths:
            try:
                sh.fs.rmdir(p, sh.cwd, sh.home, sh.user)
            except FsError as exc:
                err += f"rmdir: failed to remove '{p}': {exc}\n"
        return Result(err=err, status=1 if err else 0)

    async def cmd_cp(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _f, paths, _o = split_flags(args)
        if len(paths) < 2:
            return Result(err="cp: missing destination file operand\n", status=1)
        err = ""
        for src in paths[:-1]:
            try:
                sh.fs.copy(src, paths[-1], sh.cwd, sh.home, sh.user)
            except FsError as exc:
                err += f"cp: cannot {'stat' if str(exc).startswith('No such') else 'create regular file for'} '{src}': {exc}\n"
        return Result(err=err, status=1 if err else 0)

    async def cmd_mv(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _f, paths, _o = split_flags(args)
        if len(paths) < 2:
            return Result(err="mv: missing destination file operand\n", status=1)
        err = ""
        for src in paths[:-1]:
            try:
                sh.fs.move(src, paths[-1], sh.cwd, sh.home, sh.user)
            except FsError as exc:
                err += f"mv: cannot move '{src}' to '{paths[-1]}': {exc}\n"
        return Result(err=err, status=1 if err else 0)

    async def cmd_ln(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        flags, paths, _o = split_flags(args)
        if len(paths) != 2 or "s" not in flags:
            return Result(err="ln: only symbolic links (ln -s TARGET LINK) are supported\n", status=1)
        try:
            sh.fs.symlink(paths[0], paths[1], sh.cwd, sh.home, sh.user)
        except FsError as exc:
            return Result(err=f"ln: failed to create symbolic link '{paths[1]}': {exc}\n", status=1)
        return Result()

    async def cmd_chmod(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _f, rest, _o = split_flags([a for a in args if not re.fullmatch(r"-[Rrwxst]+", a) or a == "-"])
        specs = [a for a in args if not a.startswith("-") or re.fullmatch(r"-?[ugoa]*[-+=][rwxst]+", a)]
        if len(specs) < 2:
            return Result(err="chmod: missing operand\n", status=1)
        spec, paths = specs[0], specs[1:]
        err = ""
        for p in paths:
            node = sh.resolve(p)
            if node is None:
                err += f"chmod: cannot access '{p}': No such file or directory\n"
                continue
            try:
                sh.fs.chmod(p, sh.cwd, sh.home, sh.user, _new_mode(node.m, spec))
            except FsError as exc:
                err += f"chmod: changing permissions of '{p}': {exc}\n"
            except ValueError:
                return Result(err=f"chmod: invalid mode: ‘{spec}’\n", status=1)
        return Result(err=err, status=1 if err else 0)

    async def cmd_chown(self, sh: ShellState, args: list[str], stdin: str | None) -> Result:
        _f, rest, _o = split_flags(args)
        if len(rest) < 2:
            return Result(err="chown: missing operand\n", status=1)
        owner, _, group = rest[0].partition(":")
        err = ""
        for p in rest[1:]:
            try:
                sh.fs.chown(p, sh.cwd, sh.home, sh.user, owner, group or None)
            except FsError as exc:
                err += f"chown: changing ownership of '{p}': {exc}\n"
        return Result(err=err, status=1 if err else 0)


# --------------------------------------------------------------------------------------------------------------


def _can_r(node: Node, user: User) -> bool:
    from .vfs import R, can
    return can(node, user, R)


def _can_x(node: Node, user: User) -> bool:
    from .vfs import X, can
    return can(node, user, X)


def _new_mode(old: int, spec: str) -> int:
    if re.fullmatch(r"[0-7]{3,4}", spec):
        return int(spec, 8)
    m = re.fullmatch(r"([ugoa]*)([-+=])([rwxst]+)", spec)
    if not m:
        raise ValueError(spec)
    who, op, perms = m.groups()
    who = who or "a"
    bits = 0
    for ch, val in (("r", 4), ("w", 2), ("x", 1)):
        if ch in perms:
            bits |= val
    mask = 0
    for w, shift in (("u", 6), ("g", 3), ("o", 0)):
        if w in who or "a" in who:
            mask |= bits << shift
    if op == "+":
        return old | mask
    if op == "-":
        return old & ~mask
    clear = 0
    for w, shift in (("u", 6), ("g", 3), ("o", 0)):
        if w in who or "a" in who:
            clear |= 7 << shift
    return (old & ~clear) | mask
