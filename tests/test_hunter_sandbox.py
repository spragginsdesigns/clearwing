"""Unit tests for HunterSandbox and BuildSystemDetector with docker mocked."""

from __future__ import annotations

import os
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from clearwing.sandbox.backend import SandboxBackend, SandboxEnvironment
from clearwing.sandbox.builders import BuildSystemDetector
from clearwing.sandbox.hunter_sandbox import HunterSandbox


@pytest.fixture
def temp_repo(tmp_path: Path):
    """Create a tiny temp directory tree to act as a cloned repo."""
    return tmp_path


# --- BuildSystemDetector ---------------------------------------------------


class TestBuildSystemDetector:
    def test_detects_make(self, temp_repo: Path):
        (temp_repo / "Makefile").write_text("all:\n\techo hi\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "make"
        assert recipe.primary_language == "c"
        assert "asan" in recipe.sanitizer_flags

    def test_detects_cmake(self, temp_repo: Path):
        (temp_repo / "CMakeLists.txt").write_text("project(foo)\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "cmake"
        assert recipe.primary_language == "cpp"
        assert "build.cmake" in recipe.features

    def test_detects_cargo(self, temp_repo: Path):
        (temp_repo / "Cargo.toml").write_text('[package]\nname = "x"\n')
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "cargo"
        assert recipe.primary_language == "rust"
        assert recipe.profile == "rust"

    def test_detects_go(self, temp_repo: Path):
        (temp_repo / "go.mod").write_text("module foo\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "go"
        assert recipe.primary_language == "go"
        assert "race" in recipe.sanitizer_flags

    def test_detects_python_pyproject(self, temp_repo: Path):
        (temp_repo / "pyproject.toml").write_text("[project]\nname='x'\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "python"
        assert recipe.primary_language == "python"

    def test_detects_python_setup_py(self, temp_repo: Path):
        (temp_repo / "setup.py").write_text("from setuptools import setup\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "python"

    def test_detects_npm(self, temp_repo: Path):
        (temp_repo / "package.json").write_text('{"name":"x"}\n')
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "npm"
        assert recipe.primary_language == "node"

    def test_cmake_takes_priority_over_makefile(self, temp_repo: Path):
        (temp_repo / "CMakeLists.txt").write_text("project(foo)\n")
        (temp_repo / "Makefile").write_text("all:\n\techo hi\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "cmake"

    def test_cargo_takes_priority_over_makefile(self, temp_repo: Path):
        (temp_repo / "Cargo.toml").write_text('[package]\nname = "x"\n')
        (temp_repo / "Makefile").write_text("all:\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "cargo"

    def test_unknown_returns_unknown(self, temp_repo: Path):
        # Empty repo
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.system == "unknown"
        assert recipe.primary_language == "unknown"

    def test_language_guess_from_python_files(self, temp_repo: Path):
        # No build system files, just .py files
        (temp_repo / "main.py").write_text("print('hi')\n")
        (temp_repo / "lib.py").write_text("x = 1\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.primary_language == "python"

    def test_language_guess_from_c_files(self, temp_repo: Path):
        (temp_repo / "main.c").write_text("int main(){}\n")
        (temp_repo / "util.h").write_text("#define X 1\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert recipe.primary_language == "c"

    def test_recipe_includes_source_search_feature(self, temp_repo: Path):
        (temp_repo / "Makefile").write_text("all:\n")
        recipe = BuildSystemDetector.detect(str(temp_repo))
        assert "source.search" in recipe.features


# --- HunterSandbox.build_image ---------------------------------------------


@pytest.fixture
def mock_docker():
    with (
        patch("clearwing.sandbox.dind.get_docker_host", return_value=None),
        patch("docker.from_env") as mock_from_env,
    ):
        mock_client = MagicMock()
        mock_from_env.return_value = mock_client
        yield mock_client


class TestHunterSandboxBuildImage:
    @patch("clearwing.sandbox.hunter_sandbox.subprocess.run")
    def test_build_image_calls_images_build(self, mock_run, temp_repo: Path):
        (temp_repo / "Makefile").write_text("all:\n")
        # inspect miss → build
        mock_run.side_effect = [
            MagicMock(returncode=1),  # docker image inspect
            MagicMock(returncode=0, stdout="", stderr=""),  # docker build
        ]

        sb = HunterSandbox(repo_path=str(temp_repo))
        with patch("clearwing.sandbox.hunter_sandbox.subprocess.Popen") as mock_popen:
            mock_proc = MagicMock()
            mock_proc.stdout = iter([])
            mock_proc.wait.return_value = 0
            mock_proc.returncode = 0
            mock_popen.return_value = mock_proc
            tag = sb.build_image()
        assert tag.startswith("clearwing-sourcehunt:")
        mock_popen.assert_called_once()
        args = mock_popen.call_args[0][0]
        assert "docker" in args[0]
        assert tag in args
        assert not any(arg.startswith("--progress") for arg in args)

    @patch("clearwing.sandbox.hunter_sandbox.subprocess.run")
    def test_build_image_reuses_cached(self, mock_run, temp_repo: Path):
        (temp_repo / "Makefile").write_text("all:\n")
        # docker image inspect succeeds → cached
        mock_run.return_value = MagicMock(returncode=0)

        sb = HunterSandbox(repo_path=str(temp_repo))
        sb.build_image()
        mock_run.assert_called_once()
        argv = mock_run.call_args[0][0]
        assert "inspect" in argv

    def test_dockerfile_includes_recipe_apt_packages(self, temp_repo: Path):
        (temp_repo / "Makefile").write_text("all:\n")
        sb = HunterSandbox(repo_path=str(temp_repo))
        df = sb._render_dockerfile()
        assert "FROM gcc:12-bookworm" in df
        assert "ripgrep" in df
        assert "gdb" in df
        assert "ltrace" not in df

    def test_environment_spec_sets_sanitizer_env(self, temp_repo: Path):
        (temp_repo / "Makefile").write_text("all:\n")
        sb = HunterSandbox(repo_path=str(temp_repo))
        spec = sb._environment_spec(["asan", "ubsan"])
        assert "fsanitize=address" in spec.environment["CFLAGS"]

    def test_dockerfile_for_python_no_gcc_needed(self, temp_repo: Path):
        (temp_repo / "pyproject.toml").write_text("[project]\nname='x'\n")
        sb = HunterSandbox(repo_path=str(temp_repo))
        df = sb._render_dockerfile()
        assert "FROM python:3.12-slim" in df
        assert "gcc" not in df.split("\n")[0].lower()

    def test_image_tag_is_content_addressed(self, temp_repo: Path):
        (temp_repo / "Makefile").write_text("all:\n")

        sb1 = HunterSandbox(repo_path=str(temp_repo), sanitizers=["asan"])
        sb2 = HunterSandbox(repo_path=str(temp_repo), sanitizers=["asan"])
        sb3 = HunterSandbox(repo_path=str(temp_repo), sanitizers=["asan", "ubsan"])
        # Same config → same tag
        assert sb1._compute_tag(sb1._render_dockerfile()) == sb2._compute_tag(
            sb2._render_dockerfile()
        )
        # Different sanitizers → different tag
        tag_a = sb1._compute_tag(sb1._render_dockerfile())
        tag_c = sb3._compute_tag(sb3._render_dockerfile())
        # Note: dockerfile is identical because env is from recipe; sanitizer
        # list is hashed in too, so tags differ
        assert tag_a != tag_c


class TestHunterSandboxSpawn:
    def test_spawn_starts_no_network_container(self, temp_repo: Path, mock_docker):
        (temp_repo / "Makefile").write_text("all:\n")
        mock_docker.images.get.return_value = MagicMock()  # cached
        mock_container = MagicMock()
        mock_container.id = "cid"
        mock_container.short_id = "cid"
        mock_docker.containers.run.return_value = mock_container

        sb = HunterSandbox(repo_path=str(temp_repo))
        sb.build_image()
        spawned = sb.spawn(session_id="test-session", scratch_mount=False)

        assert spawned.is_running
        kwargs = mock_docker.containers.run.call_args.kwargs
        assert kwargs["network_mode"] == "none"
        # Workspace mount is read-only
        volumes = kwargs["volumes"]
        repo_abs = os.path.abspath(str(temp_repo))
        assert volumes[repo_abs]["bind"] == "/workspace"
        assert volumes[repo_abs]["mode"] == "ro"
        # Session id was injected into env
        assert kwargs["environment"]["CLEARWING_SESSION_ID"] == "test-session"

    def test_spawn_passes_inline_seccomp_json_not_path(self, temp_repo: Path, mock_docker):
        """Regression: Docker's Engine API rejects path-form seccomp options
        (it expects the option string after `seccomp=` to be JSON content).
        The SDK doesn't read the file client-side the way `docker run` does,
        so hunter spawns must inline the profile. See hunter_sandbox.py.
        """
        import json

        (temp_repo / "Makefile").write_text("all:\n")
        mock_docker.images.get.return_value = MagicMock()
        mock_container = MagicMock()
        mock_container.id = "cid"
        mock_container.short_id = "cid"
        mock_docker.containers.run.return_value = mock_container

        sb = HunterSandbox(repo_path=str(temp_repo))
        sb.build_image()
        sb.spawn(session_id="seccomp-test", scratch_mount=False)

        kwargs = mock_docker.containers.run.call_args.kwargs
        sec_opts = kwargs["security_opt"]
        seccomp_opts = [o for o in sec_opts if o.startswith("seccomp=")]
        assert len(seccomp_opts) == 1, sec_opts
        value = seccomp_opts[0][len("seccomp=") :]
        # Must be parseable JSON, not a filesystem path
        assert not value.startswith("/"), (
            f"seccomp option must be inline JSON, not a path: {value[:60]}"
        )
        parsed = json.loads(value)
        assert parsed.get("defaultAction") == "SCMP_ACT_ERRNO"
        assert not any("mount" in rule["names"] for rule in parsed["syscalls"])
        assert "no-new-privileges:true" in sec_opts

    def test_spawn_with_scratch_mount(self, temp_repo: Path, mock_docker):
        (temp_repo / "Makefile").write_text("all:\n")
        mock_docker.images.get.return_value = MagicMock()
        mock_container = MagicMock()
        mock_container.id = "cid"
        mock_container.short_id = "cid"
        mock_docker.containers.run.return_value = mock_container

        sb = HunterSandbox(repo_path=str(temp_repo))
        sb.build_image()
        sb.spawn(scratch_mount=True)

        kwargs = mock_docker.containers.run.call_args.kwargs
        volumes = kwargs["volumes"]
        # Find the rw mount (the scratch dir)
        rw_mounts = [(host, info) for host, info in volumes.items() if info["mode"] == "rw"]
        assert len(rw_mounts) == 1
        assert rw_mounts[0][1]["bind"] == "/scratch"

        # Cleanup the host scratch dir
        sb.cleanup()

    def test_cleanup_stops_all_spawned(self, temp_repo: Path, mock_docker):
        (temp_repo / "Makefile").write_text("all:\n")
        mock_docker.images.get.return_value = MagicMock()
        mock_container = MagicMock()
        mock_container.id = "cid"
        mock_container.short_id = "cid"
        mock_docker.containers.run.return_value = mock_container

        sb = HunterSandbox(repo_path=str(temp_repo))
        sb.build_image()
        sb.spawn(scratch_mount=False)
        sb.spawn(scratch_mount=False)
        sb.cleanup()
        # Both containers stopped (call_count == 2 since same mock used twice)
        assert mock_container.stop.call_count == 2
        assert mock_container.remove.call_count == 2

    def test_cleanup_remove_image(self, temp_repo: Path, mock_docker):
        (temp_repo / "Makefile").write_text("all:\n")
        mock_docker.images.get.return_value = MagicMock()

        sb = HunterSandbox(repo_path=str(temp_repo))
        sb.build_image()
        sb.cleanup(remove_image=True)
        mock_docker.images.remove.assert_called_once()


class TestSpawnLeaks:
    @pytest.fixture
    def scratch_root(self, tmp_path: Path, monkeypatch) -> Path:
        """Where spawn() creates its scratch directories during the test."""
        root = tmp_path / "scratch-root"
        root.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(root))
        return root

    @pytest.fixture
    def backend(self) -> MagicMock:
        backend = MagicMock(spec=SandboxBackend)
        backend.name = "test"
        backend.ensure_environment.return_value = SandboxEnvironment("env", cached=True)
        backend.available_cpus.return_value = (4.0, "test")
        return backend

    @pytest.mark.parametrize("step", ["start", "copy_tree_into"])
    @pytest.mark.parametrize("error", [RuntimeError("failed"), KeyboardInterrupt()])
    def test_failed_spawn_releases_its_sandbox(
        self, temp_repo: Path, scratch_root: Path, backend, step, error
    ):
        instance = backend.create.return_value
        getattr(instance, step).side_effect = error
        manager = HunterSandbox(repo_path=str(temp_repo), backend=backend)

        with pytest.raises(type(error)):
            manager.spawn(writable_workspace=True)

        instance.stop.assert_called_once_with()
        assert list(scratch_root.iterdir()) == []

    def test_spawn_that_cannot_create_a_sandbox_leaves_no_scratch_dir(
        self, temp_repo: Path, scratch_root: Path, backend
    ):
        backend.create.side_effect = RuntimeError("no such environment")
        manager = HunterSandbox(repo_path=str(temp_repo), backend=backend)

        with pytest.raises(RuntimeError, match="no such environment"):
            manager.spawn()
        with pytest.raises(ValueError, match="cpus"):
            manager.spawn(cpus=-1)

        assert list(scratch_root.iterdir()) == []

    def test_sandbox_that_starts_during_cleanup_is_stopped(
        self, temp_repo: Path, scratch_root: Path, backend
    ):
        starting, cleaned_up = threading.Event(), threading.Event()
        instance = backend.create.return_value

        def slow_start():
            starting.set()
            assert cleaned_up.wait(timeout=10)

        instance.start.side_effect = slow_start
        manager = HunterSandbox(repo_path=str(temp_repo), backend=backend)

        with ThreadPoolExecutor(max_workers=1) as pool:
            spawning = pool.submit(manager.spawn)
            assert starting.wait(timeout=10)
            manager.cleanup()
            instance.stop.assert_not_called()  # it is not running yet
            cleaned_up.set()
            with pytest.raises(RuntimeError, match="cleaned up"):
                spawning.result(timeout=10)

        instance.stop.assert_called_once_with()
        assert list(scratch_root.iterdir()) == []

    def test_spawn_after_cleanup_is_refused(self, temp_repo: Path, backend):
        manager = HunterSandbox(repo_path=str(temp_repo), backend=backend)
        manager.cleanup()

        with pytest.raises(RuntimeError, match="cleaned up"):
            manager.spawn()

        backend.create.assert_not_called()
