"""Run the FIPS CAST measurement's host helper against hostile guests."""

import io
import json
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest

HELPER = pathlib.Path(__file__).resolve().with_name("fips_cast_helper.py")
GOOD = {
    "fips-cast-baseline.json": b'{"samples": [1]}',
    "fips-cast-module.json": b'{"samples": [2]}',
    "fips-cast-guest.log": b"log\n",
    "fips-cast-host.txt": b"== date\n",
    "exit-status": b"0\n",
}


def run(*args, data=b""):
    return subprocess.run(
        [sys.executable, str(HELPER), *args], input=data, capture_output=True, check=False
    )


def make_tar(path, files, extra=()):
    with tarfile.open(path, "w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo("./" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in extra:
            tar.addfile(info)


class Serve(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        (self.work / "serve").mkdir()
        (self.work / "upload").mkdir()
        (self.work / "serve" / "user-data").write_text("#cloud-config\n")

    def request(self, data):
        return run("serve", str(self.work), data=data).stdout

    def put(self, body, length=None):
        length = len(body) if length is None else length
        return self.request(
            f"PUT /results.tar HTTP/1.1\r\nContent-Length: {length}\r\n\r\n".encode() + body
        )

    def test_serves_listed_files_only(self):
        self.assertTrue(self.request(b"GET /user-data HTTP/1.1\r\n\r\n").endswith(b"#cloud-config\n"))
        for path in (b"/../serve/user-data", b"/helper.log", b"/upload/claimed"):
            reply = self.request(b"GET " + path + b" HTTP/1.1\r\n\r\n")
            self.assertTrue(reply.startswith(b"HTTP/1.1 404"), reply)

    def test_accepts_exactly_one_upload(self):
        self.assertTrue(self.put(b"first").startswith(b"HTTP/1.1 201"))
        self.assertTrue(self.put(b"second").startswith(b"HTTP/1.1 409"))
        self.assertEqual((self.work / "upload" / "results.tar").read_bytes(), b"first")

    def test_refuses_oversize_and_unsized_uploads(self):
        self.assertTrue(self.put(b"", length=(64 << 20) + 1).startswith(b"HTTP/1.1 413"))
        reply = self.request(b"PUT /results.tar HTTP/1.1\r\n\r\nbody")
        self.assertTrue(reply.startswith(b"HTTP/1.1 411"), reply)
        self.assertEqual(sorted(p.name for p in (self.work / "upload").iterdir()), [])


class Unpack(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.tar = self.dir / "results.tar"
        self.out = self.dir / "out"
        self.out.mkdir()

    def unpack(self):
        return run("unpack", str(self.tar), str(self.out))

    def assert_refused(self):
        result = self.unpack()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_copies_expected_files_and_prints_status(self):
        make_tar(self.tar, {**GOOD, "exit-status": b"3\n"})
        result = self.unpack()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"3\n")
        self.assertEqual(
            sorted(p.name for p in self.out.iterdir()), sorted(set(GOOD) - {"exit-status"})
        )
        json.loads((self.out / "fips-cast-module.json").read_bytes())

    def test_accepts_every_file_the_guest_measurement_writes(self):
        script = HELPER.with_name("measure-fips-cast.sh").read_text()
        written = set(re.findall(r"\$results/([\w.-]+)", script))
        self.assertTrue(written)
        make_tar(self.tar, {**{name: b"{}" for name in written}, "exit-status": b"0\n"})
        result = self.unpack()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuses_symlink_member(self):
        link = tarfile.TarInfo("./fips-cast-guest.log")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        files = dict(GOOD)
        del files["fips-cast-guest.log"]
        make_tar(self.tar, files, [link])
        self.assert_refused()

    def test_refuses_hardlink_member(self):
        link = tarfile.TarInfo("./fips-cast-guest.log")
        link.type, link.linkname = tarfile.LNKTYPE, "./exit-status"
        files = dict(GOOD)
        del files["fips-cast-guest.log"]
        make_tar(self.tar, files, [link])
        self.assert_refused()

    def test_refuses_traversal_and_unexpected_names(self):
        for name in ("../x", "/etc/x", "fips-cast-extra.json"):
            with self.subTest(name=name):
                make_tar(self.tar, {**GOOD, name: b"{}"})
                self.assert_refused()

    def test_refuses_malformed_samples_and_missing_status(self):
        make_tar(self.tar, {**GOOD, "fips-cast-module.json": b"not json"})
        self.assert_refused()
        files = dict(GOOD)
        del files["exit-status"]
        make_tar(self.tar, files)
        self.assert_refused()

    def test_refuses_garbage(self):
        self.tar.write_bytes(b"not a tar archive" * 64)
        self.assert_refused()


if __name__ == "__main__":
    unittest.main()
