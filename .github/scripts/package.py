#!/usr/bin/env python3
"""Package a build for the console: stage per-architecture files, write manifest.json, push and verify.

One package is a flat set of files plus manifest.json. Each file is named <name>-<goos>-<goarch>, so the amd64 and arm64
builds of a release sit side by side in one GitHub Release and one OCI artifact without colliding; the manifest names
each file's goos/goarch, and the installed name is the file name without that suffix. An architecture-neutral file (a
JVM jar) has goarch "all" and is published once, for every architecture.

Subcommands (all refuse rather than guess; a refusal exits non-zero with the reason on stderr):
  stage      copy dist/<f> to <out>/files/<f>-<goos>-<goarch> and record its entry in <out>/entries/<goarch>.json;
             an ELF file must be built for goarch and need no glibc newer than GLIBC_FLOOR
  manifest   merge the staged entries into <pkg>/files/manifest.json with the build's identity and schema pin
  verify     check a directory against its manifest.json: exactly the listed files, each sha256 and size
  sums       write SHA256SUMS for the artifact files of a package
  push       oras push a package directory as one OCI artifact (to a registry or a local OCI layout)
  pull       oras pull an artifact into an empty directory, check the OCI manifest, then verify the files
  exists     print "present" or "absent" for a registry tag; anything else (auth, network) is a refusal
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile

ARTIFACT_TYPE = "application/vnd.openexchange.component.v1+json"
MANIFEST_MEDIA_TYPE = "application/vnd.openexchange.manifest.v1+json"
FILE_MEDIA_TYPE = "application/octet-stream"
TITLE = "org.opencontainers.image.title"
REVISION = "org.opencontainers.image.revision"
SOURCE = "org.opencontainers.image.source"
MANIFEST = "manifest.json"

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ARCHES = ("amd64", "arm64", "all")
CHANNELS = ("edge", "release")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")

# The engine hosts run Ubuntu 24.04 on amd64 and arm64. A staged ELF file must be built for the architecture it is
# staged as, and must not need a glibc symbol version newer than the one that release ships.
ELF_MACHINE = {"amd64": 0x3E, "arm64": 0xB7}
SHT_GNU_VERNEED = 0x6FFFFFFE
GLIBC_FLOOR = "2.39"
GLIBC_FLOOR_OS = "Ubuntu 24.04"


def refuse(msg):
    print(f"package.py: {msg}", file=sys.stderr)
    sys.exit(1)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_sha(value, what):
    if not SHA_RE.match(value or ""):
        refuse(f"{what} must be a full 40-hex commit sha, got {value!r}")


def elf_info(path):
    """None for a file that is not ELF; else (e_machine, [glibc versions it needs]) of a 64-bit little-endian ELF.

    The versions come from the GNU version-needs section (.gnu.version_r), which strip keeps: every GLIBC_x.y the
    dynamic loader checks at start. A static binary has none."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF":
        return None
    if data[4] != 2 or data[5] != 1:
        refuse(f"{path}: not a 64-bit little-endian ELF")
    machine, = struct.unpack_from("<H", data, 18)
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    if shnum == 0 or shentsize != 64:
        refuse(f"{path}: an ELF without section headers: its glibc needs cannot be read")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    needs = []
    for _name, sh_type, _flags, _addr, offset, _size, link, info, _align, _entsize in sections:
        if sh_type != SHT_GNU_VERNEED:
            continue
        stroff = sections[link][4]

        def cstr(at):
            return data[stroff + at:data.index(b"\0", stroff + at)].decode()

        vn = offset
        for _ in range(info):
            _version, cnt, _file, aux, nxt = struct.unpack_from("<HHIII", data, vn)
            va = vn + aux
            for _ in range(cnt):
                _hash, _vflags, _other, name, vnext = struct.unpack_from("<IHHII", data, va)
                n = cstr(name)
                if n.startswith("GLIBC_"):
                    needs.append(n)
                va += vnext
            vn += nxt
    return machine, needs


def glibc_version(name):
    """GLIBC_2.38 -> (2, 38). GLIBC_ABI_DT_RELR is the marker of glibc 2.36's packed relocations; anything else that is
    not a numbered version (GLIBC_PRIVATE) is refused: no stock install promises it."""
    if name == "GLIBC_ABI_DT_RELR":
        return (2, 36)
    m = re.match(r"^GLIBC_([0-9]+(?:\.[0-9]+)*)$", name)
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def check_elf(path, goarch):
    """An ELF file must be built for goarch and need no glibc newer than GLIBC_FLOOR; a non-ELF file passes."""
    info = elf_info(path)
    if info is None:
        return "not ELF"
    machine, needs = info
    if goarch == "all":
        refuse(f"{path} is an ELF binary staged as architecture-neutral")
    if machine != ELF_MACHINE[goarch]:
        refuse(f"{path}: ELF machine {machine:#x}, {goarch} is {ELF_MACHINE[goarch]:#x}")
    floor = glibc_version(f"GLIBC_{GLIBC_FLOOR}")
    newest = (0,)
    for n in needs:
        v = glibc_version(n)
        if v is None:
            refuse(f"{path} needs {n}, which no stock glibc promises")
        if v > floor:
            refuse(f"{path} needs {n}; the floor is glibc {GLIBC_FLOOR} ({GLIBC_FLOOR_OS})")
        newest = max(newest, v)
    need = "no glibc symbol version" if not needs else "GLIBC_" + ".".join(map(str, newest))
    return f"ELF {goarch}, needs {need}"


def cmd_stage(a):
    if a.goarch not in ARCHES:
        refuse(f"unknown goarch {a.goarch!r}")
    if a.goos != "linux":
        refuse(f"unknown goos {a.goos!r}")
    reported = {}
    for pair in a.reported or []:
        name, _, sha = pair.partition("=")
        check_sha(sha, f"reportedSha of {name}")
        reported[name] = sha
    files = a.files.split()
    if not files or len(set(files)) != len(files):
        refuse("--files must name each file once")
    unknown = set(reported) - set(files)
    if unknown:
        refuse(f"reportedSha given for files not staged: {sorted(unknown)}")
    os.makedirs(os.path.join(a.out, "files"), exist_ok=True)
    os.makedirs(os.path.join(a.out, "entries"), exist_ok=True)
    entries_path = os.path.join(a.out, "entries", f"{a.goarch}.json")
    if os.path.exists(entries_path):
        refuse(f"{entries_path} already exists: one stage per architecture")
    entries = []
    for f in files:
        if not NAME_RE.match(f):
            refuse(f"file name {f!r} is not a plain name")
        src = os.path.join(a.dist, f)
        if not os.path.isfile(src):
            refuse(f"{src} does not exist")
        print(f"{f}: {check_elf(src, a.goarch)}")
        name = f"{f}-{a.goos}-{a.goarch}"
        dst = os.path.join(a.out, "files", name)
        shutil.copyfile(src, dst)
        entry = {"name": name, "sha256": sha256_of(dst), "bytes": os.path.getsize(dst),
                 "goos": a.goos, "goarch": a.goarch}
        if f in reported:
            entry["reportedSha"] = reported[f]
        entries.append(entry)
    with open(entries_path, "w") as out:
        json.dump(entries, out, indent=2)
        out.write("\n")
    print(f"staged {len(entries)} files for {a.goos}/{a.goarch}")


def simulator_catalog(entries_dir, artifacts):
    digests = {e["name"]: e["sha256"] for e in artifacts}
    for arch in ELF_MACHINE:
        name = f"market-sim-linux-{arch}"
        report = os.path.join(entries_dir, f"market-sim-catalog-v1-{arch}.sha256")
        if name not in digests or not os.path.isfile(report):
            return False
        with open(report) as f:
            if f.read().strip() != digests[name]:
                refuse(f"catalog capability report does not match {name}")
    return True


def cmd_manifest(a):
    check_sha(a.sha, "--sha")
    if a.channel not in CHANNELS:
        refuse(f"--channel must be one of {CHANNELS}, got {a.channel!r}")
    if a.channel == "release":
        if not VERSION_RE.fullmatch(a.version or ""):
            refuse(f"a release needs a version X.Y.Z or X.Y.Z-rc.N, got {a.version!r}")
        if a.tag != f"v{a.version}":
            refuse(f"a release's tag must be v{a.version}, got {a.tag!r}")
    elif a.version or a.tag:
        refuse("an edge build carries no version and no tag")
    if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", a.built_at or ""):
        refuse(f"--built-at must be ISO-8601 UTC, got {a.built_at!r}")
    if not re.match(r"^[0-9]+$", a.run_id or ""):
        refuse(f"--run-id must be numeric, got {a.run_id!r}")
    if not a.sha.startswith(a.short_sha or "-") or len(a.short_sha) < 7:
        refuse(f"--short-sha {a.short_sha!r} is not a prefix of {a.sha}")

    entries_dir = os.path.join(a.pkg, "entries")
    files_dir = os.path.join(a.pkg, "files")
    found = sorted(f[:-5] for f in os.listdir(entries_dir) if f.endswith(".json"))
    want = sorted(a.arch)
    if found != want:
        refuse(f"staged architectures {found} are not the required {want}")
    artifacts = []
    for arch in want:
        with open(os.path.join(entries_dir, f"{arch}.json")) as f:
            artifacts.extend(json.load(f))
    names = [e["name"] for e in artifacts]
    if len(set(names)) != len(names) or MANIFEST in names:
        refuse("artifact names collide")

    m = {
        "repo": a.repo,
        "sha": a.sha,
        "shortSha": a.short_sha,
        "ref": a.ref,
        "tag": a.tag,
        "channel": a.channel,
        "version": a.version,
        "builtAt": a.built_at,
        "runId": a.run_id,
    }
    if a.no_money_schema:
        if a.money_version is not None or a.money_ref or a.money_sha256:
            refuse("--no-money-schema with a money schema pin")
    else:
        if a.money_version is None or a.money_version < 1:
            refuse("--money-version must be a positive integer")
        check_sha(a.money_ref, "--money-ref")
        if not re.match(r"^[0-9a-f]{64}$", a.money_sha256 or ""):
            refuse(f"--money-sha256 must be 64 hex, got {a.money_sha256!r}")
        m["moneySchemaVersion"] = a.money_version
        m["moneySchemaSha256"] = a.money_sha256
        m["moneySchemaRef"] = a.money_ref
    name = "money-check.pyz-linux-all"
    if a.repo == "tools" and name in names:
        with zipfile.ZipFile(os.path.join(files_dir, name)) as tool:
            marker = "market-catalog-v1"
            if marker in tool.namelist() and tool.read(marker) == b"1\n":
                m["features"] = [marker]
    if a.repo == "tools" and simulator_catalog(entries_dir, artifacts):
        m.setdefault("features", []).append("market-sim-catalog-v1")
    m["artifacts"] = artifacts

    path = os.path.join(files_dir, MANIFEST)
    if os.path.exists(path):
        refuse(f"{path} already exists")
    with open(path, "w") as f:
        json.dump(m, f, indent=2)
        f.write("\n")
    verify_dir(files_dir)
    print(open(path).read())


def verify_dir(d, sums=None):
    """Exactly the files the manifest lists plus manifest.json, each with its sha256 and size."""
    with open(os.path.join(d, MANIFEST)) as f:
        m = json.load(f)
    check_sha(m.get("sha"), "manifest sha")
    listed = {e["name"]: e for e in m["artifacts"]}
    if len(listed) != len(m["artifacts"]):
        refuse("manifest lists a name twice")
    present = set()
    for root, _dirs, files in os.walk(d):
        for f in files:
            present.add(os.path.relpath(os.path.join(root, f), d))
    expected = set(listed) | {MANIFEST}
    if present != expected:
        refuse(f"files {sorted(present)} do not match the manifest {sorted(expected)}")
    for name, e in listed.items():
        p = os.path.join(d, name)
        got_sum, got_bytes = sha256_of(p), os.path.getsize(p)
        if got_sum != e["sha256"] or got_bytes != e["bytes"]:
            refuse(f"{name}: sha256 {got_sum} bytes {got_bytes}, manifest says {e['sha256']} {e['bytes']}")
    if sums:
        lines = {}
        with open(sums) as f:
            for line in f:
                s, _, n = line.rstrip("\n").partition("  ")
                lines[n] = s
        if lines != {n: e["sha256"] for n, e in listed.items()}:
            refuse("SHA256SUMS does not match the manifest")
    print(f"verified {len(listed)} files of {m['repo']} {m['sha']} ({m.get('channel')}) against manifest.json")
    return m


def cmd_verify(a):
    verify_dir(a.dir, a.sums)


def cmd_sums(a):
    with open(os.path.join(a.dir, MANIFEST)) as f:
        m = json.load(f)
    with open(a.out, "w") as out:
        for e in sorted(m["artifacts"], key=lambda e: e["name"]):
            out.write(f"{e['sha256']}  {e['name']}\n")
    verify_dir(a.dir, a.out)


def oras(args, cwd=None):
    print("+ oras " + " ".join(args), flush=True)
    r = subprocess.run(["oras"] + args, cwd=cwd)
    if r.returncode != 0:
        refuse(f"oras {args[0]} exited {r.returncode}")


def target_args(a):
    if a.layout:
        return ["--oci-layout", f"{os.path.abspath(a.layout)}:{a.tag}"]
    return ["--registry-config", os.path.abspath(a.registry_config), f"{a.repository}:{a.tag}"]


def cmd_push(a):
    m = verify_dir(a.dir)
    if a.tag != m["sha"]:
        refuse(f"the OCI tag must be the manifest's sha {m['sha']}, got {a.tag}")
    files = [f"{e['name']}:{FILE_MEDIA_TYPE}" for e in m["artifacts"]] + [f"{MANIFEST}:{MANIFEST_MEDIA_TYPE}"]
    args = ["push"] + target_args(a) + [
        "--artifact-type", ARTIFACT_TYPE,
        "--annotation", f"{REVISION}={m['sha']}",
        "--annotation", f"{SOURCE}=https://github.com/openexch/{m['repo']}",
    ] + files
    oras(args, cwd=a.dir)


def cmd_pull(a):
    if os.path.exists(a.out) and os.listdir(a.out):
        refuse(f"{a.out} is not empty")
    os.makedirs(a.out, exist_ok=True)
    fetched = os.path.join(os.path.dirname(os.path.abspath(a.out)), "oci-manifest.json")
    oras(["manifest", "fetch", "--output", fetched] + target_args(a))
    with open(fetched) as f:
        oci = json.load(f)
    oras(["pull", "--output", os.path.abspath(a.out)] + target_args(a))
    m = verify_dir(a.out)
    if a.tag != m["sha"]:
        refuse(f"tag {a.tag} holds a manifest for {m['sha']}")
    if oci.get("artifactType") != ARTIFACT_TYPE:
        refuse(f"artifactType is {oci.get('artifactType')!r}")
    if oci.get("annotations", {}).get(REVISION) != m["sha"]:
        refuse(f"the revision annotation does not name {m['sha']}")
    layers = {}
    for layer in oci.get("layers", []):
        layers[layer.get("annotations", {}).get(TITLE)] = layer.get("mediaType")
    want = {e["name"]: FILE_MEDIA_TYPE for e in m["artifacts"]}
    want[MANIFEST] = MANIFEST_MEDIA_TYPE
    if layers != want or len(oci.get("layers", [])) != len(want):
        refuse(f"the OCI layers {layers} are not the manifest's files {want}")
    if a.expect_manifest:
        with open(a.expect_manifest, "rb") as x, open(os.path.join(a.out, MANIFEST), "rb") as y:
            if x.read() != y.read():
                refuse("the pulled manifest.json is not the one this job wrote")
    if a.arch:
        got = sorted({e["goarch"] for e in m["artifacts"]})
        if got != sorted(set(a.arch)):
            refuse(f"{a.tag} carries architectures {got}, not the required {sorted(set(a.arch))}")
    print(f"pulled {a.repository if not a.layout else a.layout}:{a.tag}: OCI manifest and every file verified")


def cmd_exists(a):
    r = subprocess.run(["oras", "manifest", "fetch", "--descriptor", "--registry-config",
                        os.path.abspath(a.registry_config), f"{a.repository}:{a.tag}"],
                       capture_output=True, text=True)
    if r.returncode == 0:
        print("present")
        return
    err = (r.stderr or "") + (r.stdout or "")
    if re.search(r"not found|name unknown|manifest unknown", err, re.IGNORECASE):
        print("absent")
        return
    refuse(f"cannot tell whether {a.repository}:{a.tag} exists: {err.strip()}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("stage")
    s.add_argument("--dist", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--files", required=True)
    s.add_argument("--goos", default="linux")
    s.add_argument("--goarch", required=True)
    s.add_argument("--reported", action="append", metavar="FILE=SHA")
    s.set_defaults(fn=cmd_stage)

    s = sub.add_parser("manifest")
    s.add_argument("--pkg", required=True)
    s.add_argument("--arch", action="append", required=True)
    s.add_argument("--repo", required=True)
    s.add_argument("--sha", required=True)
    s.add_argument("--short-sha", required=True)
    s.add_argument("--ref", required=True)
    s.add_argument("--tag", default="")
    s.add_argument("--channel", required=True)
    s.add_argument("--version", default="")
    s.add_argument("--built-at", required=True)
    s.add_argument("--run-id", required=True)
    s.add_argument("--money-version", type=int)
    s.add_argument("--money-ref")
    s.add_argument("--money-sha256")
    s.add_argument("--no-money-schema", action="store_true")
    s.set_defaults(fn=cmd_manifest)

    s = sub.add_parser("verify")
    s.add_argument("dir")
    s.add_argument("--sums")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("sums")
    s.add_argument("dir")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_sums)

    for name, fn in (("push", cmd_push), ("pull", cmd_pull), ("exists", cmd_exists)):
        s = sub.add_parser(name)
        s.add_argument("--repository", help="e.g. ghcr.io/openexch/gateway-package")
        s.add_argument("--layout", help="a local OCI layout directory instead of a registry")
        s.add_argument("--registry-config", help="credentials file; an empty one pulls anonymously")
        s.add_argument("--tag", required=True)
        if name == "push":
            s.add_argument("--dir", required=True)
        if name == "pull":
            s.add_argument("--out", required=True)
            s.add_argument("--expect-manifest")
            s.add_argument("--arch", action="append", help="an architecture the package must carry (repeat for each)")
        s.set_defaults(fn=fn)

    a = p.parse_args()
    if a.cmd in ("push", "pull", "exists"):
        if bool(a.layout) == bool(a.repository):
            refuse("give exactly one of --repository and --layout")
        if a.repository and not a.registry_config:
            refuse("--repository needs --registry-config")
        if a.cmd == "exists" and a.layout:
            refuse("exists is for a registry")
        check_sha(a.tag, "--tag")
    a.fn(a)


if __name__ == "__main__":
    main()
