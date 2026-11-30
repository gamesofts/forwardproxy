import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
import subprocess
import base64
import os
import tempfile

spec = importlib.util.spec_from_file_location(
    "detect", Path(__file__).parents[1] / "scripts/detect-caddy-release.py"
)
detect = importlib.util.module_from_spec(spec)
spec.loader.exec_module(detect)


class ReleaseDetectionTests(unittest.TestCase):
    def setUp(self):
        self.upstream = {"tag_name": "v2.11.7", "draft": False, "prerelease": False}

    def test_new_stable_version(self):
        result = detect.select_release(self.upstream, None)
        self.assertEqual(result["tag"], "caddy-v2.11.7")
        self.assertEqual(result["should_build"], "true")
        self.assertEqual(result["release_exists"], "false")

    def test_complete_release_is_not_rebuilt(self):
        existing = {"draft": False, "assets": [
            {"name": "caddy-v2.11.7-linux-amd64.tar.gz"}, {"name": "SHA256SUMS"}
        ]}
        self.assertEqual(detect.select_release(self.upstream, existing)["should_build"], "false")

    def test_revision_release_has_distinct_immutable_tag(self):
        result = detect.select_release(self.upstream, None, revision="abcdef123456")
        self.assertEqual(result["tag"], "caddy-v2.11.7-naive-abcdef123456")
        self.assertEqual(result["archive"], "caddy-v2.11.7-naive-abcdef123456-linux-amd64.tar.gz")
        self.assertEqual(result["should_build"], "true")

    def test_published_source_revision_is_not_rebuilt(self):
        existing = {
            "draft": False,
            "target_commitish": "a" * 40,
            "assets": [
                {"name": "caddy-v2.11.7-naive-aaaaaaaaaaaa-linux-amd64.tar.gz"},
                {"name": "SHA256SUMS"},
            ],
        }
        result = detect.select_release(self.upstream, existing, revision="aaaaaaaaaaaa")
        self.assertEqual(result["should_build"], "false")

    def test_invalid_revision_is_rejected(self):
        for revision in ("A" * 12, "a" * 11, "../unsafe", "a" * 13):
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                detect.select_release(self.upstream, None, revision=revision)

    def test_new_fork_source_publishes_new_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "outputs"
            summary = Path(directory) / "summary"
            module = {"content": base64.b64encode(b"module caddy\n\ngo 1.26.0\n").decode()}
            original = {
                "draft": False,
                "target_commitish": "b" * 40,
                "assets": [
                    {"name": "caddy-v2.11.7-linux-amd64.tar.gz"},
                    {"name": "SHA256SUMS"},
                ],
            }
            env = {
                "REQUESTED_VERSION": "",
                "SOURCE_SHA": "a" * 40,
                "GITHUB_EVENT_NAME": "schedule",
                "GITHUB_REPOSITORY": "gamesofts/forwardproxy",
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary),
            }
            with patch.dict(os.environ, env), patch.object(
                detect, "gh_api", side_effect=[self.upstream, module]
            ), patch.object(detect, "find_release", side_effect=[original, None]) as lookup:
                detect.main()
            result = output.read_text()
            self.assertIn("tag=caddy-v2.11.7-naive-aaaaaaaaaaaa", result)
            self.assertIn("archive=caddy-v2.11.7-naive-aaaaaaaaaaaa-linux-amd64.tar.gz", result)
            self.assertIn("source_sha=" + "a" * 40, result)
            self.assertIn("should_build=true", result)
            self.assertIn("release_exists=false", result)
            self.assertEqual(lookup.call_count, 2)

    def test_manual_rebuild_current_source_creates_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "outputs"
            summary = Path(directory) / "summary"
            module = {"content": base64.b64encode(b"module caddy\n\ngo 1.26.0\n").decode()}
            original = {
                "draft": False,
                "target_commitish": "a" * 40,
                "assets": [
                    {"name": "caddy-v2.11.7-linux-amd64.tar.gz"},
                    {"name": "SHA256SUMS"},
                ],
            }
            env = {
                "REQUESTED_VERSION": "",
                "REBUILD_CURRENT": "true",
                "SOURCE_SHA": "a" * 40,
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REPOSITORY": "gamesofts/forwardproxy",
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary),
            }
            with patch.dict(os.environ, env), patch.object(
                detect, "gh_api", side_effect=[self.upstream, module]
            ), patch.object(detect, "find_release", side_effect=[original, None]):
                detect.main()
            self.assertIn("tag=caddy-v2.11.7-naive-aaaaaaaaaaaa", output.read_text())
            self.assertIn("should_build=true", output.read_text())

    def test_revision_tag_cannot_be_reused_for_another_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            module = {"content": base64.b64encode(b"module caddy\n\ngo 1.26.0\n").decode()}
            original = {
                "draft": False,
                "target_commitish": "b" * 40,
                "assets": [
                    {"name": "caddy-v2.11.7-linux-amd64.tar.gz"},
                    {"name": "SHA256SUMS"},
                ],
            }
            revision = {
                "draft": False,
                "target_commitish": "a" * 12 + "b" * 28,
                "assets": [
                    {"name": "caddy-v2.11.7-naive-aaaaaaaaaaaa-linux-amd64.tar.gz"},
                    {"name": "SHA256SUMS"},
                ],
            }
            env = {
                "REQUESTED_VERSION": "",
                "SOURCE_SHA": "a" * 40,
                "GITHUB_EVENT_NAME": "schedule",
                "GITHUB_REPOSITORY": "gamesofts/forwardproxy",
                "GITHUB_OUTPUT": str(Path(directory) / "outputs"),
                "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary"),
            }
            with patch.dict(os.environ, env), patch.object(
                detect, "gh_api", side_effect=[self.upstream, module]
            ), patch.object(detect, "find_release", side_effect=[original, revision]):
                with self.assertRaises(ValueError):
                    detect.main()

    def test_partial_draft_is_retried(self):
        result = detect.select_release(self.upstream, {"draft": True, "assets": []})
        self.assertEqual(result["should_build"], "true")
        self.assertEqual(result["release_exists"], "true")

    def test_incomplete_public_release_is_not_overwritten(self):
        with self.assertRaises(ValueError):
            detect.select_release(self.upstream, {"draft": False, "assets": []})

    def test_prerelease_draft_and_invalid_tags_are_rejected(self):
        for change in ({"prerelease": True}, {"draft": True}, {"tag_name": "v2.12.0-beta.1"}, {"tag_name": "v2.11.7\nshould_build=false"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                detect.select_release({**self.upstream, **change}, None)

    def test_not_found_is_distinct_from_permission_failure(self):
        with patch.object(detect.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "gh: Not Found (HTTP 404)")):
            self.assertIsNone(detect.gh_api("repos/example/release"))
        with patch.object(detect.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "gh: Forbidden (HTTP 403)")):
            with self.assertRaises(RuntimeError):
                detect.gh_api("repos/example/release")

    def test_detection_pins_draft_source_and_required_go_family(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "outputs"
            summary = Path(directory) / "summary"
            module = {"content": base64.b64encode(b"module caddy\n\ngo 1.26.0\n").decode()}
            existing = {"tag_name": "caddy-v2.11.7", "draft": True, "target_commitish": "b" * 40, "assets": []}
            env = {"REQUESTED_VERSION": "", "SOURCE_SHA": "a" * 40, "GITHUB_EVENT_NAME": "schedule",
                   "GITHUB_REPOSITORY": "gamesofts/forwardproxy",
                   "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)}
            with patch.dict(os.environ, env), patch.object(detect, "gh_api", side_effect=[self.upstream, None, [existing], module]):
                detect.main()
            text = output.read_text()
            self.assertIn("source_sha=" + "b" * 40, text)
            self.assertIn("go_version=1.26.x", text)
            self.assertIn("make_latest=true", text)

    def test_invalid_version_input_does_not_call_api(self):
        with patch.dict(os.environ, {"REQUESTED_VERSION": "v2.11.7; touch file"}), patch.object(detect, "gh_api") as api:
            with self.assertRaises(ValueError):
                detect.main()
            api.assert_not_called()

    def test_draft_found_when_by_tag_returns_404(self):
        draft = {"tag_name": "caddy-v2.11.7", "draft": True, "id": 402428409}
        with patch.object(detect, "gh_api", side_effect=[None, [draft]]) as api:
            self.assertEqual(detect.find_release("gamesofts/forwardproxy", "caddy-v2.11.7"), draft)
            self.assertIn("per_page=100&page=1", api.call_args.args[0])

    def test_draft_lookup_searches_later_pages(self):
        first = [{"tag_name": f"other-{n}"} for n in range(100)]
        draft = {"tag_name": "caddy-v2.11.7", "draft": True}
        with patch.object(detect, "gh_api", side_effect=[None, first, [draft]]) as api:
            self.assertEqual(detect.find_release("gamesofts/forwardproxy", "caddy-v2.11.7"), draft)
            self.assertIn("page=2", api.call_args.args[0])

    def test_missing_release_stops_after_last_page(self):
        with patch.object(detect, "gh_api", side_effect=[None, []]):
            self.assertIsNone(detect.find_release("gamesofts/forwardproxy", "caddy-v2.11.7"))


class CaddyHTTP2PatchTests(unittest.TestCase):
    build_script = Path(__file__).parents[1] / "scripts/build-caddy.sh"

    def run_patch(self, source: str):
        with tempfile.TemporaryDirectory() as directory:
            app_go = Path(directory) / "app.go"
            app_go.write_text(source)
            proc = subprocess.run(
                ["bash", "-c", 'source "$1" && patch_caddy_http2 "$2"', "_", str(self.build_script), str(app_go)],
                capture_output=True,
                text=True,
            )
            return proc, app_go.read_text()

    def test_patches_caddy_h2server_defaults(self):
        cases = [
            "\t\th2server := new(http2.Server)\n",
            "\t\thttp2.ConfigureServer(srv.server, new(http2.Server))\n",
            "\t\th2server := &http2.Server{}\n",
        ]
        expected = (
            "&http2.Server{"
            "MaxUploadBufferPerConnection: 16 << 20, "
            "MaxUploadBufferPerStream: 4 << 20, "
            "MaxConcurrentStreams: 1000}"
        )
        for line in cases:
            with self.subTest(line=line.strip()):
                proc, patched = self.run_patch("package caddyhttp\nfunc f() {\n" + line + "}\n")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(expected, patched)

    def test_rejects_missing_or_multiple_matches(self):
        proc, _ = self.run_patch("package caddyhttp\nfunc f() {}\n")
        self.assertNotEqual(proc.returncode, 0)

        proc, _ = self.run_patch(
            "package caddyhttp\nfunc f() {\n\th2server := new(http2.Server)\n\th2server := &http2.Server{}\n}\n"
        )
        self.assertNotEqual(proc.returncode, 0)


class CaddyRSTGuardPatchTests(unittest.TestCase):
    build_script = Path(__file__).parents[1] / "scripts/build-caddy.sh"

    sample_listen_unix = (
        "package caddy\n\n"
        "func reusePort(network, address string, conn syscall.RawConn) error {\n"
        "\tif IsUnixNetwork(network) {\n"
        "\t\treturn nil\n"
        "\t}\n"
        "\treturn conn.Control(func(descriptor uintptr) {\n"
        "\t\tif err := unix.SetsockoptInt(int(descriptor), unix.SOL_SOCKET, unixSOREUSEPORT, 1); err != nil {\n"
        "\t\t\tLog().Error(\"setting SO_REUSEPORT\", zap.Error(err))\n"
        "\t\t}\n"
        "\t})\n"
        "}\n"
    )

    def run_patch(self, listen_unix_source: str):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            listen_unix = root / "listen_unix.go"
            listen_unix.write_text(listen_unix_source)
            proc = subprocess.run(
                ["bash", "-c", 'source "$1" && patch_caddy_rst_guard "$2"', "_", str(self.build_script), str(root)],
                capture_output=True,
                text=True,
            )
            files = {
                "listen_unix.go": listen_unix.read_text(),
                "rst_guard_linux.go": (root / "rst_guard_linux.go").read_text()
                if (root / "rst_guard_linux.go").exists()
                else None,
                "rst_guard_other.go": (root / "rst_guard_other.go").read_text()
                if (root / "rst_guard_other.go").exists()
                else None,
            }
            return proc, files

    def test_patches_reuse_port_and_generates_rst_guard_files(self):
        proc, files = self.run_patch(self.sample_listen_unix)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("\treturn conn.Control(func(descriptor uintptr) {\n\t\tattachRSTGuard(network, address, descriptor)\n", files["listen_unix.go"])
        self.assertIsNotNone(files["rst_guard_linux.go"])
        self.assertIn("SO_ATTACH_FILTER", files["rst_guard_linux.go"])
        self.assertIn('case "tcp", "tcp4", "tcp6":', files["rst_guard_linux.go"])
        self.assertIsNotNone(files["rst_guard_other.go"])
        self.assertIn("func attachRSTGuard(string, string, uintptr) {}", files["rst_guard_other.go"])

    def test_ignores_conn_control_outside_reuse_port(self):
        extra = (
            "package caddy\n\n"
            "func other(conn syscall.RawConn) error {\n"
            "\treturn conn.Control(func(descriptor uintptr) {\n"
            "\t})\n"
            "}\n\n"
            + self.sample_listen_unix.split("package caddy\n\n", 1)[1]
        )
        proc, files = self.run_patch(extra)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(files["listen_unix.go"].count("attachRSTGuard(network, address, descriptor)"), 1)

    def test_rejects_missing_or_multiple_matches(self):
        proc, _ = self.run_patch("package caddy\nfunc reusePort(network, address string, conn syscall.RawConn) error { return nil }\n")
        self.assertNotEqual(proc.returncode, 0)

        duplicated = self.sample_listen_unix + "\n" + self.sample_listen_unix.split("package caddy\n\n", 1)[1]
        proc, _ = self.run_patch(duplicated)
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
