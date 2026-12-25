"""Integration tests for sandbox creation with REAL Docker.

These tests actually build images and spawn containers. They require a running
Docker daemon. Mark: @pytest.mark.integration — skip in CI without Docker.

Key failure modes these tests catch:

1. Docker Python SDK `images.build()` fails when ~/.docker/config.json has a
   credential helper (e.g. docker-credential-gcloud) that errors. The SDK
   eagerly resolves creds for ALL configured registries before pulling the
   base image. The `docker build` CLI does NOT have this problem — it only
   auths against registries it actually needs.

2. gcc:13 (bookworm) dropped ltrace and has apt issues on arm64.

3. `docker build` platform mismatch on Apple Silicon — C/C++ toolchains
   run under qemu if linux/amd64 is forced, which is extremely slow and
   sometimes miscompiles.

4. apt-get install fails inside the image for certain packages on non-amd64.
"""

from __future__ import annotations

import os
import platform
import subprocess
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from clearwing.sandbox.backend import (
    DockerSandboxBackend,
    SandboxEnvironmentSpec,
    SandboxRunConfig,
)
from clearwing.sandbox.builders import BuildSystemDetector
from clearwing.sandbox.hunter_sandbox import HunterSandbox
from clearwing.sourcehunt.reveng_decompiler import REVENG_DOCKERFILE, RevengSandbox


def _docker_available() -> bool:
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=10)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


pytestmark = [
    pytest.mark.skipif(not _docker_available(), reason="Docker daemon not available"),
    pytest.mark.integration,
]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def c_repo(tmp_path: Path) -> Path:
    (tmp_path / "Makefile").write_text(
        "CC=gcc\nCFLAGS ?= -Wall\n\nall: main\n\nmain: main.c\n\t$(CC) $(CFLAGS) -o $@ $<\n"
    )
    (tmp_path / "main.c").write_text(
        "#include <stdio.h>\n#include <string.h>\n\n"
        "int main(int argc, char **argv) {\n"
        "    char buf[64];\n"
        "    if (argc > 1) strcpy(buf, argv[1]);\n"
        '    printf("ok\\n");\n'
        "    return 0;\n"
        "}\n"
    )
    return tmp_path


@pytest.fixture
def cpp_repo(tmp_path: Path) -> Path:
    (tmp_path / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.10)\n"
        "project(test_sandbox LANGUAGES CXX)\n"
        "add_executable(main main.cpp)\n"
    )
    (tmp_path / "main.cpp").write_text(
        "#include <iostream>\n"
        "#include <cstring>\n\n"
        "int main(int argc, char** argv) {\n"
        "    char buf[64];\n"
        "    if (argc > 1) std::strcpy(buf, argv[1]);\n"
        '    std::cout << "ok" << std::endl;\n'
        "    return 0;\n"
        "}\n"
    )
    return tmp_path


@pytest.fixture
def go_repo(tmp_path: Path) -> Path:
    (tmp_path / "go.mod").write_text("module example.com/test\n\ngo 1.22\n")
    (tmp_path / "main.go").write_text(
        'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("ok") }\n'
    )
    return tmp_path


@pytest.fixture
def python_repo(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text(
        "[project]\nname = 'test_sandbox'\nversion = '0.1.0'\n"
    )
    (tmp_path / "main.py").write_text("print('ok')\n")
    return tmp_path


# ---------------------------------------------------------------------------
# Image build tests — does `docker build` succeed at all?
# ---------------------------------------------------------------------------


class TestDockerSdkVsCliBuilds:
    """Demonstrate and test the Docker SDK credential bug.

    The Python Docker SDK's images.build() eagerly resolves credentials for
    ALL registries in ~/.docker/config.json. If any credHelper (like
    docker-credential-gcloud) errors, the entire build fails — even though
    the base image doesn't need that registry at all.

    The `docker build` CLI only authenticates against registries it needs to
    pull from, so it succeeds where the SDK fails.
    """

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_sdk_build_may_fail_with_cred_helpers(self, c_repo: Path):
        """Document that the SDK path can fail due to credential helpers.

        This test PASSES either way (success or cred-helper failure) — it
        exists to document and detect the failure mode. If it hits the
        credential error, we know the subprocess fallback is required.
        """
        sb = HunterSandbox(repo_path=str(c_repo))
        try:
            sb.build_image()
            # If we get here, SDK build works (no cred helper issue)
            sb.cleanup(remove_image=True)
        except RuntimeError as e:
            if "Credentials store" in str(e) or "credential" in str(e).lower():
                # Expected failure — credential helper broke the SDK
                pytest.skip(
                    f"Docker SDK build fails due to credential helper: {e}. "
                    f"This confirms the subprocess-based build path is needed."
                )
            raise

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_cli_build_succeeds_for_c(self, c_repo: Path):
        """docker build CLI succeeds where SDK may fail."""
        sb = HunterSandbox(repo_path=str(c_repo))
        dockerfile = sb._render_dockerfile()
        tag = sb._compute_tag(dockerfile)

        with tempfile.TemporaryDirectory() as build_dir:
            df_path = Path(build_dir) / "Dockerfile"
            df_path.write_text(dockerfile)

            result = subprocess.run(
                ["docker", "build", "--progress=plain", "-t", tag, build_dir],
                capture_output=True,
                text=True,
                timeout=120,
            )

        assert result.returncode == 0, (
            f"docker build CLI failed for C sandbox:\n{result.stderr[-2000:]}"
        )
        # Verify image exists
        inspect = subprocess.run(
            ["docker", "image", "inspect", tag],
            capture_output=True,
            timeout=10,
        )
        assert inspect.returncode == 0
        subprocess.run(["docker", "rmi", tag], capture_output=True, timeout=10)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_cli_build_succeeds_for_cpp(self, cpp_repo: Path):
        """docker build CLI succeeds for C++ (cmake) sandbox."""
        sb = HunterSandbox(repo_path=str(cpp_repo))
        dockerfile = sb._render_dockerfile()
        tag = sb._compute_tag(dockerfile)

        with tempfile.TemporaryDirectory() as build_dir:
            df_path = Path(build_dir) / "Dockerfile"
            df_path.write_text(dockerfile)

            result = subprocess.run(
                ["docker", "build", "--progress=plain", "-t", tag, build_dir],
                capture_output=True,
                text=True,
                timeout=120,
            )

        assert result.returncode == 0, (
            f"docker build CLI failed for C++ sandbox:\n{result.stderr[-2000:]}"
        )
        subprocess.run(["docker", "rmi", tag], capture_output=True, timeout=10)


class TestImageBuildActuallyWorks:
    """These test that HunterSandbox.build_image() produces a usable image.

    If these fail, the sandbox is broken for that language.
    Uses subprocess-based build to avoid the credential helper bug.
    """

    def _build_via_cli(self, sb: HunterSandbox) -> str:
        """Build the sandbox image using docker CLI (bypasses SDK cred bug)."""
        dockerfile = sb._render_dockerfile()
        tag = sb._compute_tag(dockerfile)
        with tempfile.TemporaryDirectory() as build_dir:
            (Path(build_dir) / "Dockerfile").write_text(dockerfile)
            result = subprocess.run(
                ["docker", "build", "--progress=plain", "-t", tag, build_dir],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if result.returncode != 0:
                raise RuntimeError(f"docker build failed:\n{result.stderr[-2000:]}")
        return tag

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_c_image_builds(self, c_repo: Path):
        sb = HunterSandbox(repo_path=str(c_repo))
        tag = self._build_via_cli(sb)
        assert tag.startswith("clearwing-sourcehunt:")
        result = subprocess.run(
            ["docker", "image", "inspect", tag],
            capture_output=True,
            timeout=10,
        )
        assert result.returncode == 0, f"Image {tag} not found after build"
        subprocess.run(["docker", "rmi", tag], capture_output=True, timeout=10)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_cpp_image_builds(self, cpp_repo: Path):
        sb = HunterSandbox(repo_path=str(cpp_repo))
        tag = self._build_via_cli(sb)
        assert tag.startswith("clearwing-sourcehunt:")
        result = subprocess.run(
            ["docker", "image", "inspect", tag],
            capture_output=True,
            timeout=10,
        )
        assert result.returncode == 0, f"Image {tag} not found after build"
        subprocess.run(["docker", "rmi", tag], capture_output=True, timeout=10)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_cpp_image_has_cmake(self, cpp_repo: Path):
        """CMake projects need cmake available inside the container."""
        sb = HunterSandbox(repo_path=str(cpp_repo))
        tag = self._build_via_cli(sb)
        try:
            result = subprocess.run(
                ["docker", "run", "--rm", tag, "cmake", "--version"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert result.returncode == 0, f"cmake not available: {result.stderr}"
            assert "cmake version" in result.stdout
        finally:
            subprocess.run(["docker", "rmi", tag], capture_output=True, timeout=10)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_c_image_has_gcc_with_sanitizers(self, c_repo: Path):
        """The whole point: gcc must support -fsanitize=address."""
        sb = HunterSandbox(repo_path=str(c_repo))
        tag = self._build_via_cli(sb)
        try:
            result = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    tag,
                    "sh",
                    "-c",
                    "echo 'int main(){}' > /tmp/t.c && "
                    "gcc -fsanitize=address -o /tmp/t /tmp/t.c && "
                    "echo SUCCESS",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert result.returncode == 0, (
                f"gcc -fsanitize=address failed:\nstdout: {result.stdout}\nstderr: {result.stderr}"
            )
            assert "SUCCESS" in result.stdout
        finally:
            subprocess.run(["docker", "rmi", tag], capture_output=True, timeout=10)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_c_image_has_ripgrep(self, c_repo: Path):
        """Hunters use grep_source which shells out to rg."""
        sb = HunterSandbox(repo_path=str(c_repo))
        tag = self._build_via_cli(sb)
        try:
            result = subprocess.run(
                ["docker", "run", "--rm", tag, "rg", "--version"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert result.returncode == 0, f"ripgrep not available: {result.stderr}"
        finally:
            subprocess.run(["docker", "rmi", tag], capture_output=True, timeout=10)

    @pytest.mark.integration
    @pytest.mark.timeout(60)
    def test_python_image_builds(self, python_repo: Path):
        sb = HunterSandbox(repo_path=str(python_repo))
        tag = self._build_via_cli(sb)
        try:
            result = subprocess.run(
                ["docker", "run", "--rm", tag, "python3", "--version"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert result.returncode == 0
        finally:
            subprocess.run(["docker", "rmi", tag], capture_output=True, timeout=10)


# ---------------------------------------------------------------------------
# Container spawn + exec tests — can we actually run commands?
# ---------------------------------------------------------------------------


# Prints how each system call fails. EPERM and ENOSYS here come from the filter:
# with these arguments the kernel itself would accept the call, or return EINVAL
# (EOPNOTSUPP for socketpair).
SECCOMP_PROBE = """
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static char zeros[128];
static int pair[2];

static void report(const char *name, long result) {
    printf("%s %s\\n", name, result < 0 ? strerrorname_np(errno) : "ALLOWED");
}

static void *thread(void *arg) { return arg; }

#ifdef __x86_64__
/* The 32-bit socket call, made from a 64-bit program. The argument block must
   lie below 4 GiB because the kernel reads its address as a 32-bit value. */
static long socketcall_socket(int family, int type) {
    unsigned *args = mmap(0, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    args[0] = family;
    args[1] = type;
    long result;
    __asm__ volatile("int $0x80" : "=a"(result)
                     : "a"(102), "b"(1), "c"(args) : "memory", "r8", "r9", "r10", "r11");
    if (result >= 0) return result;
    errno = -result;
    return -1;
}
#else
static long socketcall_socket(int family, int type) { errno = ENOSYS; return -1; }
#endif

int main(void) {
    pthread_t t;
    report("socket(AF_INET)", socket(AF_INET, SOCK_STREAM, 0));
    report("socket(AF_ALG)", socket(AF_ALG, SOCK_SEQPACKET, 0));
    report("socketcall(AF_ALG)", socketcall_socket(AF_ALG, SOCK_SEQPACKET));
    report("socketpair(AF_UNIX)", socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    report("socketpair(AF_ALG)", socketpair(AF_ALG, SOCK_SEQPACKET, 0, pair));
    report("io_uring_setup", syscall(SYS_io_uring_setup, 4, zeros));
    report("bpf", syscall(SYS_bpf, 0, zeros, sizeof zeros));
    report("userfaultfd", syscall(SYS_userfaultfd, 1));
    fflush(stdout);
    long child = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (child == 0) _exit(0);
    report("clone(CLONE_NEWUSER)", child);
    report("clone3", syscall(SYS_clone3, 0, 0));
    printf("pthread_create %s\\n", pthread_create(&t, 0, thread, 0) ? "failed" : "ok");
    pthread_join(t, 0);
    printf("NoNewPrivs: %d\\n", prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    return 0;
}
"""


class TestContainerSpawnAndExec:
    """Verify that spawned containers can execute commands correctly."""

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_c_spawn_and_compile(self, c_repo: Path):
        """Full flow: build image → spawn → compile with ASan → run."""
        sb = HunterSandbox(repo_path=str(c_repo))
        sb.build_image()
        container = sb.spawn(session_id="integ-c", scratch_mount=True)

        try:
            # Verify workspace is mounted
            result = container.exec("ls /workspace/main.c")
            assert result.exit_code == 0, f"workspace mount failed: {result.stderr}"

            # Compile with sanitizers (CFLAGS from env)
            result = container.exec(
                "cd /workspace && make 2>&1",
                timeout=30,
            )
            # On ro mount, make will fail to write — that's expected.
            # The important thing is gcc + asan are available.
            # Let's compile in /scratch instead
            result = container.exec(
                "cp /workspace/main.c /scratch/ && cd /scratch && gcc $CFLAGS -o main main.c 2>&1",
                timeout=30,
            )
            assert result.exit_code == 0, f"ASan compile failed:\n{result.stdout}\n{result.stderr}"

            # Run — should work without crashing
            result = container.exec("/scratch/main", timeout=10)
            assert result.exit_code == 0
            assert "ok" in result.stdout

            # Trigger the overflow — ASan should catch it but not abort
            # (halt_on_error=0)
            result = container.exec(
                "/scratch/main " + "A" * 200,
                timeout=10,
            )
            # ASan reports the error but doesn't abort (halt_on_error=0)
            combined = (result.stdout or "") + (result.stderr or "")
            assert "AddressSanitizer" in combined or result.exit_code != 0
        finally:
            sb.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_cpp_spawn_and_compile(self, cpp_repo: Path):
        """C++ with CMake: build image → spawn → cmake + make → run."""
        sb = HunterSandbox(repo_path=str(cpp_repo))
        sb.build_image()
        container = sb.spawn(session_id="integ-cpp", scratch_mount=True)

        try:
            # Copy source to scratch (workspace is ro)
            result = container.exec(
                "cp -r /workspace/* /scratch/ && ls /scratch/CMakeLists.txt",
                timeout=15,
            )
            assert result.exit_code == 0, f"copy failed: {result.stderr}"

            # Build with cmake
            result = container.exec(
                "cd /scratch && mkdir -p build && cd build && "
                'cmake -DCMAKE_C_FLAGS="$CFLAGS" -DCMAKE_CXX_FLAGS="$CXXFLAGS" .. && '
                "make 2>&1",
                timeout=60,
            )
            assert result.exit_code == 0, f"cmake build failed:\n{result.stdout}\n{result.stderr}"

            # Run
            result = container.exec("/scratch/build/main", timeout=10)
            assert result.exit_code == 0
            assert "ok" in result.stdout
        finally:
            sb.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_writable_workspace_compile(self, c_repo: Path):
        """Writable workspace: copy_tree_into → compile in /workspace directly."""
        sb = HunterSandbox(repo_path=str(c_repo), deep_agent_mode=True)
        sb.build_image()
        container = sb.spawn(
            session_id="integ-writable",
            writable_workspace=True,
            scratch_mount=False,
        )

        try:
            # Workspace should be writable — compile directly
            result = container.exec(
                "cd /workspace && gcc $CFLAGS -o main main.c 2>&1",
                timeout=30,
            )
            assert result.exit_code == 0, (
                f"Compile in writable workspace failed:\n{result.stdout}\n{result.stderr}"
            )

            # Git should be initialized (if git is available)
            result = container.exec("cd /workspace && git log --oneline -1", timeout=10)
            # git init is best-effort, don't hard-fail
            if result.exit_code == 0:
                assert "initial" in result.stdout.lower()
        finally:
            sb.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    @pytest.mark.parametrize("writable_workspace", [False, True])
    def test_scratch_files_can_be_written_and_made_executable(
        self, c_repo: Path, writable_workspace: bool
    ):
        """Hunters drop scripts with write_file, then chmod and run them."""
        sb = HunterSandbox(repo_path=str(c_repo))
        container = sb.spawn(writable_workspace=writable_workspace)

        try:
            container.write_file("/scratch/run.sh", b"#!/bin/sh\necho ran > /scratch/out\n")
            result = container.exec("chmod +x /scratch/run.sh && /scratch/run.sh")
            assert result.exit_code == 0, result.stderr
            assert container.read_file("/scratch/out") == b"ran\n"
        finally:
            sb.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(60)
    def test_source_readable_only_through_a_supplementary_group(self, tmp_path: Path):
        """A tree shared with one of the caller's groups stays readable."""
        groups = set(os.getgroups()) - {os.getgid()}
        if os.getuid() == 0 or not groups:
            pytest.skip("needs a non-root user with a supplementary group")
        image = "gcc:12-bookworm"
        tree = tmp_path / "tree"
        tree.mkdir(mode=0o750)
        source = tree / "main.c"
        source.write_text("int main;\n")
        source.chmod(0o640)

        def chown_tree(owner: str) -> None:
            # Only root can give files away, so borrow root from a container.
            subprocess.run(
                ["docker", "run", "--rm", "-v", f"{tree}:/tree", image]
                + ["chown", "-R", owner, "/tree"],
                check=True,
                timeout=30,
            )

        chown_tree(f"0:{groups.pop()}")
        container = DockerSandboxBackend().create(
            image, SandboxRunConfig(mounts=[(str(tree), "/workspace", "ro")])
        )
        try:
            container.start()
            result = container.exec("cat /workspace/main.c")
            assert result.exit_code == 0, result.stderr
            assert result.stdout == "int main;\n"
        finally:
            container.stop()
            chown_tree(f"{os.getuid()}:{os.getgid()}")  # so pytest can delete it

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_seccomp_profile_blocks_kernel_attack_surface(self, c_repo: Path):
        """Each blocked call must fail in the filter, not later in the kernel."""
        sb = HunterSandbox(repo_path=str(c_repo))
        container = sb.spawn()

        try:
            container.write_file("/scratch/probe.c", SECCOMP_PROBE.encode())
            result = container.exec(
                "gcc -w -pthread -o /scratch/probe /scratch/probe.c && /scratch/probe"
            )
            assert result.exit_code == 0, result.stderr
            assert result.stdout.splitlines() == [
                "socket(AF_INET) ALLOWED",
                "socket(AF_ALG) EPERM",
                "socketcall(AF_ALG) ENOSYS",
                "socketpair(AF_UNIX) ALLOWED",
                "socketpair(AF_ALG) EPERM",
                "io_uring_setup EPERM",
                "bpf EPERM",
                "userfaultfd EPERM",
                "clone(CLONE_NEWUSER) EPERM",
                "clone3 ENOSYS",
                "pthread_create ok",
                "NoNewPrivs: 1",
            ]
        finally:
            sb.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_sanitizers_and_gdb_work_under_the_seccomp_profile(self, c_repo: Path):
        sb = HunterSandbox(repo_path=str(c_repo))
        container = sb.spawn()

        try:
            container.write_file(
                "/scratch/bugs.c",
                b"#include <stdlib.h>\n"
                b"int main(int argc, char **argv) {\n"
                b"  if (argc > 1) return (0x7fffffff + argc) & 1;\n"
                b"  char *p = malloc(8); free(p); return p[0];\n"
                b"}\n",
            )
            build = container.exec(
                "gcc -g -fsanitize=address,undefined -o /scratch/bugs /scratch/bugs.c"
            )
            assert build.exit_code == 0, build.stderr

            asan = container.exec("/scratch/bugs")
            assert "AddressSanitizer: heap-use-after-free" in asan.stderr
            ubsan = container.exec("/scratch/bugs overflow")
            assert "runtime error: signed integer overflow" in ubsan.stderr

            # Compile without sanitizers: LeakSanitizer refuses to run in gdb.
            gdb = container.exec(
                "gcc -g -o /scratch/plain /scratch/bugs.c && "
                "gdb -batch -ex 'break main' -ex run -ex bt /scratch/plain"
            )
            assert "Breakpoint 1, main" in gdb.stdout, gdb.stderr
            assert "disabling address space randomization" not in gdb.stderr
        finally:
            sb.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_concurrent_builds_of_one_environment_all_succeed(self):
        backend = DockerSandboxBackend(profile_images={"generic": "alpine:latest"})
        # A fresh key gives a tag that does not exist yet, which is what races.
        spec = SandboxEnvironmentSpec(cache_key=uuid.uuid4().hex, profile="generic")

        with ThreadPoolExecutor(max_workers=6) as pool:
            builds = [pool.submit(backend.ensure_environment, spec) for _ in range(6)]
            references = {build.result().reference for build in builds}

        assert len(references) == 1
        backend.release_environment(references.pop())

    @pytest.mark.integration
    @pytest.mark.timeout(60)
    def test_network_actually_blocked(self, c_repo: Path):
        """Containers must not have network access (isolation)."""
        sb = HunterSandbox(repo_path=str(c_repo))
        sb.build_image()
        container = sb.spawn(session_id="integ-net", scratch_mount=False)

        try:
            result = container.exec(
                "curl -s --max-time 3 http://1.1.1.1 2>&1 || "
                "wget -q --timeout=3 http://1.1.1.1 -O /dev/null 2>&1 || "
                "echo NETWORK_BLOCKED",
                timeout=10,
            )
            combined = (result.stdout or "") + (result.stderr or "")
            # Either the commands fail or we see our marker
            assert "NETWORK_BLOCKED" in combined or result.exit_code != 0
        finally:
            sb.cleanup(remove_image=True)


# ---------------------------------------------------------------------------
# Platform-specific tests
# ---------------------------------------------------------------------------


class TestPlatformBuild:
    """Test that the image actually builds on the host platform.

    On Apple Silicon (arm64), key failures:
      - ltrace is NOT available in Debian bookworm arm64 repos
      - Running linux/amd64 images under qemu is extremely slow and can miscompile
      - A single missing package in `apt-get install` fails the entire build

    These tests run against the HOST architecture to catch real failures.
    """

    @pytest.mark.integration
    @pytest.mark.timeout(180)
    def test_base_image_pullable(self, c_repo: Path):
        """Verify the configured base image can be pulled."""
        recipe = BuildSystemDetector.detect(str(c_repo))
        base = DockerSandboxBackend()._profile_images[recipe.profile]
        result = subprocess.run(
            ["docker", "pull", base],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"Cannot pull base image {base}:\n{result.stderr}"

    @pytest.mark.integration
    @pytest.mark.timeout(180)
    def test_cpp_base_image_pullable(self, cpp_repo: Path):
        recipe = BuildSystemDetector.detect(str(cpp_repo))
        base = DockerSandboxBackend()._profile_images[recipe.profile]
        result = subprocess.run(
            ["docker", "pull", base],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"Cannot pull base image {base}:\n{result.stderr}"

    @pytest.mark.integration
    @pytest.mark.timeout(180)
    def test_required_features_resolve_on_native_arch(self, c_repo: Path):
        """Verify Docker's private feature packages install on native arch."""
        recipe = BuildSystemDetector.detect(str(c_repo))
        backend = DockerSandboxBackend()
        base = backend._profile_images[recipe.profile]
        packages = [
            package for feature in recipe.features for package in backend._feature_packages[feature]
        ]
        pkg_list = " ".join(dict.fromkeys(packages))
        result = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                base,
                "sh",
                "-c",
                f"apt-get update -qq && "
                f"DEBIAN_FRONTEND=noninteractive apt-get install -y -qq {pkg_list} 2>&1",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, (
            f"apt-get install failed for packages [{pkg_list}] in {base}:\n"
            f"{result.stdout[-2000:]}\n{result.stderr[-2000:]}"
        )

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_optional_packages_degrade_gracefully(self, c_repo: Path):
        """Optional packages (ltrace) may be missing on arm64 — build must not fail.

        ltrace is x86_64-only (no arm64 package in any Debian release).
        HunterSandbox installs it in a best-effort layer (|| true) so the image
        still builds. strace (in COMMON_APT_PACKAGES) covers the debugging use
        case on all architectures.

        This test builds a deep_agent_mode image and verifies:
        1. The image builds successfully regardless of architecture.
        2. strace is always available as the portable alternative.
        """
        sandbox = HunterSandbox(
            str(c_repo),
            languages=["c"],
            deep_agent_mode=True,
        )
        tag = sandbox.build_image()
        try:
            # strace must always be present
            result = subprocess.run(
                ["docker", "run", "--rm", tag, "strace", "--version"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert result.returncode == 0, (
                f"strace missing from deep_agent_mode image: {result.stderr}"
            )

            # ltrace is best-effort — document its presence/absence
            ltrace_result = subprocess.run(
                ["docker", "run", "--rm", tag, "which", "ltrace"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            host_arch = platform.machine()
            if host_arch in ("arm64", "aarch64"):
                # Expected: ltrace absent on arm64, build still succeeded
                assert True
            else:
                # On x86_64 we expect ltrace to have installed
                assert ltrace_result.returncode == 0, f"ltrace should be available on {host_arch}"
        finally:
            sandbox.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_deep_agent_all_packages_install_native(self, c_repo: Path):
        """Full deep-agent package list must install on native arch.

        This is the exact set that HunterSandbox adds when deep_agent_mode=True.
        If ANY package is unavailable, the entire Dockerfile build fails because
        apt-get runs as one RUN layer.
        """
        sandbox = HunterSandbox(str(c_repo), deep_agent_mode=True)
        recipe = sandbox.build_recipe
        backend = DockerSandboxBackend()
        base = backend._profile_images[recipe.profile]
        features = [*recipe.features, *sandbox.extra_features]
        all_packages = [
            package for feature in features for package in backend._feature_packages[feature]
        ]
        all_packages = list(dict.fromkeys(all_packages))
        pkg_list = " ".join(all_packages)
        result = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                base,
                "sh",
                "-c",
                f"apt-get update -qq && "
                f"DEBIAN_FRONTEND=noninteractive apt-get install -y -qq {pkg_list} 2>&1",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            # Find which package failed
            missing = []
            for pkg in all_packages:
                check = subprocess.run(
                    [
                        "docker",
                        "run",
                        "--rm",
                        base,
                        "sh",
                        "-c",
                        f"apt-get update -qq 2>/dev/null && "
                        f"apt-cache show {pkg} >/dev/null 2>&1 && echo FOUND || echo MISSING",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if "MISSING" in check.stdout:
                    missing.append(pkg)
            pytest.fail(
                f"deep_agent_mode package install failed in {base}.\n"
                f"Missing packages: {missing}\n"
                f"Host arch: {platform.machine()}\n"
                f"This means HunterSandbox.build_image() will fail for C/C++ "
                f"targets with deep_agent_mode=True on this platform.\n"
                f"apt output: {result.stdout[-1000:]}"
            )

    @pytest.mark.integration
    @pytest.mark.timeout(60)
    def test_host_arch_detection(self):
        """Document what arch Docker uses by default on this host."""
        result = subprocess.run(
            ["docker", "run", "--rm", "alpine:latest", "uname", "-m"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        container_arch = result.stdout.strip()
        host_arch = platform.machine()
        assert result.returncode == 0
        # On Apple Silicon the default is arm64 unless overridden
        if host_arch in ("arm64", "aarch64"):
            assert container_arch == "aarch64", (
                f"Expected native arm64 container but got {container_arch}"
            )


# ---------------------------------------------------------------------------
# MSan variant (historically problematic — needs libc++ instrumented)
# ---------------------------------------------------------------------------


class TestMsanVariant:
    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_msan_image_builds(self, c_repo: Path):
        """MSan variant must build without error."""
        sb = HunterSandbox(
            repo_path=str(c_repo),
            sanitizers=["msan"],
        )
        tag = sb.build_image()
        result = subprocess.run(
            ["docker", "image", "inspect", tag],
            capture_output=True,
            timeout=10,
        )
        assert result.returncode == 0
        sb.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_msan_compile_works(self, c_repo: Path):
        """MSan requires special linking — verify it actually works."""
        sb = HunterSandbox(repo_path=str(c_repo), sanitizers=["msan"])
        sb.build_image()
        container = sb.spawn(session_id="integ-msan", scratch_mount=True)

        try:
            # MSan compile — may fail if gcc doesn't have msan runtime
            result = container.exec(
                "echo 'int main(){}' > /scratch/t.c && "
                "gcc -fsanitize=memory -o /scratch/t /scratch/t.c 2>&1",
                timeout=30,
            )
            # If MSan isn't supported by this gcc version, that's a known
            # limitation — record it but don't hard-fail
            if result.exit_code != 0:
                combined = (result.stdout or "") + (result.stderr or "")
                if "unrecognized" in combined or "not supported" in combined.lower():
                    pytest.skip("gcc in base image doesn't support -fsanitize=memory")
                pytest.fail(f"MSan compile failed unexpectedly:\n{combined}")
        finally:
            sb.cleanup(remove_image=True)


# ---------------------------------------------------------------------------
# Deep agent mode (the mode used by cross-file-chatter branch)
# ---------------------------------------------------------------------------


class TestDeepAgentMode:
    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_deep_agent_packages_installed(self, c_repo: Path):
        """Deep agent mode must have valgrind, python3, git, ltrace."""
        sb = HunterSandbox(repo_path=str(c_repo), deep_agent_mode=True)
        tag = sb.build_image()

        for tool in ["valgrind", "python3", "git"]:
            result = subprocess.run(
                ["docker", "run", "--rm", tag, "which", tool],
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert result.returncode == 0, f"Deep agent tool {tool!r} not found in image {tag}"
        sb.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(120)
    def test_deep_agent_valgrind_runs(self, c_repo: Path):
        """Valgrind must actually execute (not just be installed)."""
        sb = HunterSandbox(repo_path=str(c_repo), deep_agent_mode=True)
        sb.build_image()
        container = sb.spawn(session_id="integ-valgrind", scratch_mount=True)

        try:
            # Compile a simple binary
            result = container.exec(
                "echo 'int main(){}' > /scratch/t.c && "
                "gcc -g -o /scratch/t /scratch/t.c && "
                "valgrind --error-exitcode=1 /scratch/t 2>&1",
                timeout=30,
            )
            combined = (result.stdout or "") + (result.stderr or "")
            # Valgrind should run and report 0 errors
            assert "ERROR SUMMARY: 0 errors" in combined, (
                f"Valgrind didn't run cleanly:\n{combined}"
            )
        finally:
            sb.cleanup(remove_image=True)

    @pytest.mark.integration
    @pytest.mark.timeout(180)
    def test_deep_agent_writable_full_flow(self, c_repo: Path):
        """End-to-end: deep agent spawns writable, compiles, runs, gets ASan trace."""
        sb = HunterSandbox(repo_path=str(c_repo), deep_agent_mode=True)
        sb.build_image()
        container = sb.spawn(
            session_id="integ-deep-full",
            writable_workspace=True,
            scratch_mount=False,
            memory_mb=4096,
        )

        try:
            # Source should be in /workspace
            result = container.exec("cat /workspace/main.c", timeout=5)
            assert result.exit_code == 0
            assert "strcpy" in result.stdout

            # Compile with ASan flags from env
            result = container.exec(
                "cd /workspace && gcc $CFLAGS -o main main.c 2>&1",
                timeout=30,
            )
            assert result.exit_code == 0, f"Compile failed:\n{result.stdout}\n{result.stderr}"

            # Trigger overflow
            result = container.exec(
                f"/workspace/main {'A' * 200} 2>&1",
                timeout=10,
            )
            combined = (result.stdout or "") + (result.stderr or "")
            assert "AddressSanitizer" in combined, f"Expected ASan report, got:\n{combined}"
        finally:
            sb.cleanup(remove_image=True)


class TestReverseEngineeringSandbox:
    @pytest.mark.timeout(120)
    def test_every_package_of_the_image_is_available(self):
        """One package missing from the base release fails the whole build."""
        base = REVENG_DOCKERFILE.split()[1]
        packages = REVENG_DOCKERFILE.split("install -y -qq")[1].split("&&")[0].replace("\\", " ")
        result = subprocess.run(
            ["docker", "run", "--rm", base, "sh", "-c"]
            + [f"apt-get update -qq && apt-get install --dry-run -qq {' '.join(packages.split())}"],
            capture_output=True,
            text=True,
            timeout=110,
        )
        assert result.returncode == 0, result.stderr

    @pytest.mark.timeout(60)
    def test_private_binary_runs_and_its_neighbours_stay_hidden(self, tmp_path: Path):
        """The binary is 0700 in a 0700 directory, next to a private file."""
        private = tmp_path / "private"
        private.mkdir(mode=0o700)
        (private / "id_rsa").write_text("secret")
        binary = private / "target"
        binary.write_text("#!/bin/sh\necho ran\n")
        binary.chmod(0o700)
        sandbox = RevengSandbox()
        sandbox._image_tag = "gcc:12-bookworm"  # the real image takes minutes to build

        container = sandbox.spawn(str(binary))
        assert container is not None
        try:
            result = container.exec(["/workspace/binary/target"])
            assert (result.stdout, result.stderr) == ("ran\n", "")
            assert container.exec("ls /workspace/binary").stdout == "target\n"
            assert "NoNewPrivs:\t1" in container.exec("cat /proc/self/status").stdout
            assert container.exec("echo x >> /workspace/binary/target").exit_code != 0
        finally:
            sandbox.cleanup()
