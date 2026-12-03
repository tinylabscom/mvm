"""Host side of scripts/measure-fips-cast-al2023.sh.

serve WORK
    Answer exactly one HTTP request on stdin/stdout. qemu's user-mode network
    runs this once per guest connection (a guestfwd command), so the host
    listens on no socket another local user could reach. GET serves a fixed
    list of files from WORK/serve; one PUT of results.tar is accepted, size
    capped, and every later PUT is refused.

unpack TAR RESULTS
    Copy the expected members of the guest's results tar into RESULTS and
    print the guest's exit status. The archive is guest-controlled: anything
    but a regular file with an expected name refuses the whole archive, JSON
    samples must parse, and nothing is extracted through the filesystem.
"""

import json
import os
import shutil
import sys
import tarfile

SERVED = ("meta-data", "user-data", "vendor-data", "source.tar.gz", "source.sha")
UPLOAD = "results.tar"
UPLOAD_LIMIT = 64 << 20
RESULT_FILES = (
    "fips-cast-baseline.json",
    "fips-cast-module.json",
    "fips-cast-guest.log",
    "fips-cast-host.txt",
)
EXIT_STATUS = "exit-status"


def respond(out, status, reason, length=0):
    out.write(
        f"HTTP/1.1 {status} {reason}\r\nContent-Length: {length}\r\n"
        "Connection: close\r\n\r\n".encode()
    )
    out.flush()


def serve(work, inp, out):
    request = inp.readline(8192).decode("latin-1").split()
    headers = {}
    while True:
        line = inp.readline(8192)
        if line in (b"\r\n", b"\n", b""):
            break
        name, _, value = line.decode("latin-1").partition(":")
        headers[name.strip().lower()] = value.strip()
    if len(request) != 3:
        return respond(out, 400, "Bad Request")
    method, path, _ = request
    name = path.removeprefix("/")
    if method == "GET" and name in SERVED:
        file = os.path.join(work, "serve", name)
        respond(out, 200, "OK", os.path.getsize(file))
        with open(file, "rb") as f:
            shutil.copyfileobj(f, out)
        return out.flush()
    if method != "PUT" or name != UPLOAD:
        return respond(out, 404, "Not Found")
    try:
        length = int(headers["content-length"])
    except (KeyError, ValueError):
        return respond(out, 411, "Length Required")
    if not 0 < length <= UPLOAD_LIMIT:
        return respond(out, 413, "Payload Too Large")
    upload = os.path.join(work, "upload")
    try:
        os.close(os.open(os.path.join(upload, "claimed"), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        return respond(out, 409, "Conflict")
    body = inp.read(length)
    if len(body) != length:
        return respond(out, 400, "Bad Request")
    part = os.path.join(upload, UPLOAD + ".part")
    with open(part, "wb") as f:
        f.write(body)
    os.replace(part, os.path.join(upload, UPLOAD))
    respond(out, 201, "Created")


def unpack(tar_path, results):
    found = {}
    try:
        with tarfile.open(tar_path, "r:") as tar:
            for member in tar:
                name = member.name.removeprefix("./")
                if name in ("", ".") and member.isdir():
                    continue
                if name not in RESULT_FILES + (EXIT_STATUS,) or not member.isfile() or name in found:
                    sys.exit(f"error: refusing results member {member.name!r}")
                found[name] = tar.extractfile(member).read()
    except tarfile.TarError as err:
        sys.exit(f"error: unreadable results tar: {err}")
    if EXIT_STATUS not in found:
        sys.exit("error: the results tar has no exit status")
    try:
        status = int(found.pop(EXIT_STATUS))
        for name, data in found.items():
            if name.endswith(".json"):
                json.loads(data)
    except ValueError as err:
        sys.exit(f"error: malformed results: {err}")
    for name, data in found.items():
        fd = os.open(
            os.path.join(results, name),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
            0o644,
        )
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    print(status)


def main(argv):
    if len(argv) == 3 and argv[1] == "serve":
        # stderr is the guest's connection too; keep diagnostics off the wire.
        sys.stderr = open(os.path.join(argv[2], "helper.log"), "a")
        serve(argv[2], sys.stdin.buffer, sys.stdout.buffer)
    elif len(argv) == 4 and argv[1] == "unpack":
        unpack(argv[2], argv[3])
    else:
        sys.exit("usage: fips_cast_helper.py serve WORK | unpack TAR RESULTS")


if __name__ == "__main__":
    main(sys.argv)
