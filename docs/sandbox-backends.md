# Sandbox backends

SourceHunt separates the environment it needs from the runtime that provides
it. `HunterSandbox` selects a logical toolchain profile, tool features,
sanitizers, resource limits, mounts, and security policy. A trusted
`SandboxBackend` prepares that environment and creates `SandboxInstance`
objects that execute commands and transfer files.

An environment is not necessarily an OCI image. A Docker backend may build
and cache an image, Kubernetes may use a configured image plus an ephemeral
volume, and a local backend may use a rootfs overlay. These choices, including
base images and package-manager commands, belong to the provider.

Docker remains the zero-configuration default:

```python
from clearwing.sandbox import HunterSandbox

sandbox = HunterSandbox("/path/to/source")
sandbox.prepare_environment()
instance = sandbox.spawn()
...
sandbox.cleanup()
```

`cleanup()` stops every sandbox and closes the manager. A later `spawn()` raises
`RuntimeError`, and a sandbox that is still starting in another thread is
stopped as soon as it is up. Create a new `HunterSandbox` to start again.

On native Linux, the Docker backend runs a container that bind-mounts the
source tree with the caller's uid and gid. Container root has every capability
except `SYS_PTRACE` dropped, so without this it could not open a private (0700)
clone or write to `/scratch`. Hunts with a writable workspace mount nothing from
the host: they run as root on a copy of the source and use the image's own
`/scratch`. Under rootless Docker, `userns-remap` and Docker Desktop, container
uids are not host uids, so the container stays root there.

Running as the caller has two effects inside read-only hunts: system directories
such as `/usr` are not writable, and `gdb -p` can only attach to child processes
when the host sets `kernel.yama.ptrace_scope=1`.

It also gives code in the container your own access to the source tree. The
container gets your supplementary groups too, so a file that only you or one of
your groups can read, such as a 0600 `.env`, is readable by the target code. The
mount is read-only, but that only stops writes to files: a process can still
connect to a Unix socket or open a FIFO that lies inside the tree. Keep secrets
and live sockets out of a tree before you hunt in it.

Docker containers run under a default-deny seccomp profile and with
`no-new-privileges`. The allowlist is Docker's own default profile with some
calls removed; `clearwing/sandbox/seccomp_profiles.py` names the source version
and every difference. A tool that uses a blocked call sees `EPERM`, for example
`io_uring`, `bpf`, `userfaultfd`, `perf_event_open`, a new user namespace, or an
`AF_PACKET` or `AF_ALG` socket. The 32-bit x86 `socketcall` is refused with
`ENOSYS`, so a 32-bit program whose C library opens sockets through it cannot use
sockets at all, not even local ones.

`sourcehunt --reveng` starts its container through the same Docker backend. It
mounts only the binary, not the directory around it, so a library that the binary
expects next to itself is not visible.

Two agent tools start containers of their own:

| Tool | `no-new-privileges` | Seccomp profile | Capabilities |
|---|---|---|---|
| Runtime-created tools (`create_custom_tool`) | yes | same as hunts | none |
| Kali container (`kali_setup`) | yes | Docker's default | Docker's default |

The Kali container keeps Docker's defaults because the hunt profile blocks the
`AF_PACKET` sockets that port scanners and sniffers use. Inside it, `sudo` and other
setuid programs no longer raise privileges, which matters only after switching to
a non-root user. Older containers keep their original settings until you recreate them.

Both `interactive` and `interactive --no-tui` create a session-specific Kali
container on first use. After the interface closes, Clearwing shows the name,
image and full ID and asks whether to stop and remove that container.
The default is no. Declining leaves it running. Cleanup is unavailable to the model, and
resuming a saved session does not grant permission to remove an old container.

`clearwing prestage --import` copies each image tar to a private temporary file,
checks the SHA-256 of that copy and loads the same copy, so set `TMPDIR` to a
directory with room for the largest tar. The checksums come from the bundle's own
manifest, which is not signed: they detect damage in transit and changes during
the import, not a bundle that was replaced as a whole.

When enhanced isolation (`--gvisor`) is requested, a sandbox either runs under
that runtime or does not start; Clearwing never falls back to the default
runtime. `sourcehunt --reveng`, `--watch` and `--webhook` cannot use it yet and
refuse the flag. On Kubernetes the pod uses the RuntimeClass named by
`CLEARWING_SANDBOX_RUNTIME_CLASS` (default `gvisor`), and every sandbox pod uses
the `RuntimeDefault` seccomp profile.

Applications can inject a backend directly:

```python
from clearwing.sandbox import HunterSandbox, SocketSandboxBackend

backend = SocketSandboxBackend("unix:///run/my-service/sandbox.sock")
sandbox = HunterSandbox("/path/to/source", backend=backend)
```

Alternatively, set `CLEARWING_SANDBOX_ENDPOINT`. When it is absent or empty,
Clearwing uses `DockerSandboxBackend`. Supported endpoint forms are:

- `unix:///absolute/path.sock` — connect to a Unix stream socket.
- `fd://N` — adopt an inherited, already-connected Unix stream socket.

An inherited endpoint is normally a `socketpair`, not an OS pipe: JSON-RPC
requests and responses need one full-duplex stream. A process supervisor can
reserve any descriptor of at least 3 and pass, for example,
`CLEARWING_SANDBOX_ENDPOINT=fd://4` to Clearwing. Clearwing takes ownership of
the inherited descriptor and closes it with the RPC connection; the supervisor
retains only its own endpoint of the socketpair.

## Environment contract

`SandboxEnvironmentSpec` contains only logical requirements:

- `cache_key` — SHA-256 identity of the complete logical request.
- `profile` — one of `c-cpp`, `rust`, `go`, `python`, `java`, `node`, or
  `generic`.
- `features` — required capability codes. Unknown or unsupported required
  codes must fail preparation.
- `optional_features` — capabilities that may be unavailable without failing
  preparation.
- `sanitizers` — the requested instrumentation variants.
- `environment` — compiler and sanitizer environment variables associated
  with the variant.
- `timeout_seconds` — preparation deadline.

The current feature vocabulary is deliberately closed and maintained in
Clearwing. It includes codes such as `build.make`, `build.cmake`,
`build.cargo`, `build.go`, `build.maven`, `build.npm`, `build.native`,
`toolchain.native`, `toolchain.clang`, `source.search`, `debug.native`,
`debug.valgrind`, `trace.syscalls`, `trace.library-calls`, `process.timeout`,
`runtime.python`, `trust.roots`, and `vcs.git`.

Build-system detection is deterministic. Repository markers such as
`CMakeLists.txt`, `Cargo.toml`, `go.mod`, `pom.xml`, `package.json`, and
`pyproject.toml` select a hardcoded profile and feature set. The hunter model
does not submit environment codes, package names, setup commands, images, or
runtime flags.

The environment request intentionally contains no Dockerfile, base-image
name, registry reference, distro package name, or arbitrary setup command.
For example, Clearwing requests `source.search`; the default Docker adapter
privately resolves that code to its Debian package. Another provider may
satisfy it from a preinstalled tool bundle. Provider-specific resolution must
not leak back into the logical contract.

`ensure_environment` returns an opaque environment reference. Clearwing only
passes that reference back to `create`; it does not interpret it as an image,
pod, path, or provider-native identifier. `release_environment` permits an
explicit cleanup request, but a provider may retain safe content-addressed
caches according to deployment policy.

The checked-out repository is separate from environment preparation. It is
mounted read-only for normal hunts or copied into the sandbox for explicitly
writable flows. This separation allows environment preparation to use narrowly
controlled package access without exposing source or mission secrets, while
actual repository commands run with networking disabled.

Version 1 is a local-or-shared-filesystem protocol: mount entries and
`sandbox.tree.copy` identify host paths. The backend must resolve them inside
the same filesystem namespace, or translate them to an equivalent approved
workspace mount. Transporting a workspace to an arbitrary remote host is
outside this contract.

## Backend interface

`SandboxBackend` provides four operations:

- Report available CPU capacity.
- Ensure a logical environment exists and return an opaque reference.
- Create a sandbox from that reference and `SandboxRunConfig`.
- Release a prepared environment when cleanup is requested.

The returned `SandboxInstance` provides `start`, `exec`, `write_file`,
`read_file`, `copy_tree_into`, and `stop`, plus runtime-neutral identity and
lifecycle properties. Downstream SourceHunt code depends on this protocol,
not on the Docker SDK implementation.

## JSON-RPC protocol

The socket adapter uses JSON-RPC 2.0. Each request or response is one UTF-8
JSON object followed by `\n`; an individual record is limited to 16 MiB.
Requests may be concurrent and responses may arrive out of order. The client
correlates them by integer `id`.

| Method | Parameters | Result |
|---|---|---|
| `sandbox.capabilities` | `{}` | `{"protocol_version": 1}` |
| `sandbox.capacity` | `{}` | `{"cpus": number|null, "source": string}` |
| `sandbox.environment.ensure` | `{"spec": SandboxEnvironmentSpec}` | `{"environment_ref": string, "cached": bool, "output"?: [string]}` |
| `sandbox.environment.release` | `{"environment_ref": string}` | `{}` |
| `sandbox.start` | `{"environment_ref": string, "config": SandboxRunConfig}` | `{"sandbox_id": string, "short_id"?: string}` |
| `sandbox.exec` | sandbox id, command, timeout, environment, working directory | `ExecResult` fields |
| `sandbox.file.write` | sandbox id, path, base64 content | `{}` |
| `sandbox.file.read` | sandbox id and path | `{"content_base64": string}` |
| `sandbox.tree.copy` | sandbox id, host path, container path | `{}` |
| `sandbox.stop` | `{"sandbox_id": string}` | `{}` |

Binary file bodies use strict standard base64. The v1 API returns buffered
command output, matching the existing `SandboxContainer.exec` contract. For
`sandbox.exec`, a command array is direct argv while a string runs through
`/bin/sh -c`; `env` overlays the instance environment, a null `workdir` uses
the configured working directory, and a non-positive effective timeout means
no execution deadline.

JSON-RPC errors use the standard `error.code`, `error.message`, and optional
`error.data` fields. Clearwing exposes them as `SandboxRpcError`.

## Security responsibilities

A sandbox backend is trusted infrastructure, not an agent tool. A service
implementing this protocol must independently:

- Authenticate or physically confine access to the endpoint. Inherited
  socketpairs are preferred; pathname sockets should have restrictive owner
  and mode settings.
- Validate every code and field and bound runtime output, file bodies, and
  preparation logs. Unknown required environment codes fail closed.
- Constrain host paths to the run's approved workspace. A path received from
  Clearwing is a request, not authorization to expose arbitrary host files.
- Enforce requested no-network behavior, read-only source semantics, resource
  limits, capabilities, seccomp policy, deadlines, and cleanup.
- Treat environment references and sandbox ids as opaque, connection- or
  run-scoped handles and reconcile leaked workloads when the client
  disconnects.
- Keep registry, cloud, cluster, and package-repository credentials on the
  trusted side of the socket and out of prepared execution sandboxes.

Environment preparation should be secretless and isolated from the repository.
Repository build, test, fuzz, and PoC commands run in the no-network execution
sandbox because project build systems themselves are untrusted code.
