"""Tests for offline sandbox-image bundles (air-gap / data-diode export+import)."""

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest

from clearwing.sandbox.backend import DockerSandboxBackend, SandboxEnvironmentSpec
from clearwing.sandbox.image_prestage import (
    BaseImagePin,
    ImagePinStore,
    PinManifest,
    offline_image_tag,
)
from clearwing.sandbox.offline_bundle import (
    BUNDLE_IMAGES_DIR,
    BUNDLE_MANIFEST_NAME,
    BundleManifest,
    export_bundle,
    import_bundle,
)


@dataclass
class _Result:
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


class _FakeDocker:
    def __init__(self, save_writes=b"IMAGEBYTES", load_fail=False):
        self.calls = []
        self.save_writes = save_writes
        self.load_fail = load_fail
        self.loaded = None

    def run(self, cmd, **kw):
        self.calls.append(cmd)
        if cmd[:2] == ["docker", "save"]:
            out_path = cmd[cmd.index("-o") + 1]
            tag = cmd[-1]
            # Distinct bytes per image so per-tar checksums differ.
            Path(out_path).write_bytes(self.save_writes + tag.encode())
            return _Result(0)
        if cmd[:2] == ["docker", "load"]:
            if self.load_fail:
                return _Result(1, "", "load error")
            self.loaded = self._image_bytes(cmd, kw)
            return _Result(0)
        return _Result(0)

    @staticmethod
    def _image_bytes(cmd, kw):
        """What the docker CLI reads: the -i file, or else its standard input."""
        if "-i" in cmd:
            return Path(cmd[cmd.index("-i") + 1]).read_bytes()
        with os.fdopen(os.dup(kw["stdin"].fileno()), "rb") as stdin:
            return stdin.read()


def _pinned_manifest(profiles):
    m = PinManifest()
    for p in profiles:
        m.pins[p] = BaseImagePin(
            profile=p, tag_ref=f"{p}:tag", repo_digest=f"{p}@sha256:" + "e" * 64
        )
    m.last_prestage_at = 10.0
    return m


def test_export_builds_saves_and_writes_manifest():
    built = []

    def build_fn(profile, base_ref):
        built.append((profile, base_ref))
        return offline_image_tag(profile)

    d = _FakeDocker()
    out = tempfile.mkdtemp()
    m = _pinned_manifest(["python", "c-cpp"])
    manifest = export_bundle(
        out,
        pin_manifest=m,
        build_fn=build_fn,
        feature_packages=["gcc", "cmake"],
        process=d,
        now=lambda: 123.0,
    )
    # Both profiles built from their pinned digests.
    assert ("python", "python@sha256:" + "e" * 64) in built
    assert set(manifest.fat_tags()) == {
        offline_image_tag("python"),
        offline_image_tag("c-cpp"),
    }
    # One tar per profile + per-entry checksum recorded.
    assert (Path(out) / BUNDLE_IMAGES_DIR / "python.tar").exists()
    assert (Path(out) / BUNDLE_IMAGES_DIR / "c-cpp.tar").exists()
    for e in manifest.entries:
        assert e.sha256 and e.image_tar == f"{e.profile}.tar"
    disk = json.loads((Path(out) / BUNDLE_MANIFEST_NAME).read_text())
    assert disk["created_at"] == 123.0 and len(disk["entries"]) == 2


def test_export_rejects_unpinned_profile():
    m = PinManifest()
    m.pins["go"] = BaseImagePin(profile="go", tag_ref="go:tag")  # no repo_digest
    try:
        export_bundle(
            tempfile.mkdtemp(),
            pin_manifest=m,
            build_fn=lambda p, r: "x",
            feature_packages=[],
            process=_FakeDocker(),
        )
        assert False, "expected ValueError"
    except ValueError as e:
        assert "go" in str(e)


def test_import_verifies_loads_and_installs_pins():
    # First export a bundle.
    d = _FakeDocker()
    out = tempfile.mkdtemp()
    m = _pinned_manifest(["node"])
    export_bundle(
        out,
        pin_manifest=m,
        build_fn=lambda p, r: offline_image_tag(p),
        feature_packages=["git"],
        process=d,
        now=lambda: 5.0,
    )
    # Then import it on a fresh "host".
    d2 = _FakeDocker()
    store = ImagePinStore(path=f"{tempfile.mkdtemp()}/pins.json")
    manifest = import_bundle(out, process=d2, pin_store=store)
    assert d2.loaded == (Path(out) / BUNDLE_IMAGES_DIR / "node.tar").read_bytes()
    installed = store.load()
    assert installed.pins["node"].repo_digest == "node@sha256:" + "e" * 64
    assert installed.pins["node"].tag_ref == offline_image_tag("node")
    assert manifest.created_at == 5.0


def test_import_detects_corruption():
    d = _FakeDocker()
    out = tempfile.mkdtemp()
    m = _pinned_manifest(["python"])
    export_bundle(
        out,
        pin_manifest=m,
        build_fn=lambda p, r: offline_image_tag(p),
        feature_packages=[],
        process=d,
    )
    # Corrupt one image tar after checksum was recorded.
    (Path(out) / BUNDLE_IMAGES_DIR / "python.tar").write_bytes(b"TAMPERED")
    try:
        import_bundle(out, process=_FakeDocker())
        assert False, "expected integrity error"
    except RuntimeError as e:
        assert "integrity" in str(e)


def _bundle_with_entry(root: Path, image_tar: str, sha256: str) -> Path:
    bundle = root / "bundle"
    (bundle / BUNDLE_IMAGES_DIR).mkdir(parents=True)
    entry = {
        "profile": "python",
        "base_repo_digest": "python@sha256:" + "e" * 64,
        "fat_image_tag": offline_image_tag("python"),
        "image_tar": image_tar,
        "sha256": sha256,
    }
    (bundle / BUNDLE_MANIFEST_NAME).write_text(json.dumps({"entries": [entry]}))
    return bundle


def test_import_refuses_an_entry_without_a_checksum(tmp_path):
    bundle = _bundle_with_entry(tmp_path, "python.tar", sha256="")
    (bundle / BUNDLE_IMAGES_DIR / "python.tar").write_bytes(b"IMAGE")
    docker = _FakeDocker()

    with pytest.raises(RuntimeError, match="no sha256"):
        import_bundle(bundle, process=docker)
    assert docker.calls == []

    import_bundle(bundle, process=docker, verify=False)
    assert docker.loaded == b"IMAGE"


@pytest.mark.parametrize("how", ["overwrite", "replace"])
def test_import_loads_the_bytes_it_checked(tmp_path, how):
    # Someone who can write to the bundle changes the tar after the checksum.
    bundle = _bundle_with_entry(tmp_path, "python.tar", hashlib.sha256(b"GOOD").hexdigest())
    tar = bundle / BUNDLE_IMAGES_DIR / "python.tar"
    tar.write_bytes(b"GOOD")

    class SwapBeforeLoad(_FakeDocker):
        def run(self, cmd, **kw):
            if how == "replace":
                (tmp_path / "evil.tar").write_bytes(b"EVIL")
                (tmp_path / "evil.tar").replace(tar)
            else:
                tar.write_bytes(b"EVIL")
            return super().run(cmd, **kw)

    docker = SwapBeforeLoad()
    import_bundle(bundle, process=docker)
    assert tar.read_bytes() == b"EVIL"
    assert docker.loaded == b"GOOD"


@pytest.mark.parametrize("verify", [True, False])
@pytest.mark.parametrize("how", ["dotdot", "absolute", "symlink", "symlinked images dir"])
def test_import_refuses_a_tar_outside_the_images_directory(tmp_path, how, verify):
    # The checksum is right, so only the location can be the reason to refuse.
    evil = tmp_path / "evil.tar"
    evil.write_bytes(b"EVIL")
    image_tar = {"dotdot": "../../evil.tar", "absolute": str(evil)}.get(how, "evil.tar")
    bundle = _bundle_with_entry(tmp_path, image_tar, hashlib.sha256(b"EVIL").hexdigest())
    images = bundle / BUNDLE_IMAGES_DIR
    if how == "symlink":
        (images / "evil.tar").symlink_to(evil)
    elif how == "symlinked images dir":
        images.rmdir()
        images.symlink_to(tmp_path, target_is_directory=True)
    docker = _FakeDocker()

    with pytest.raises(RuntimeError, match="outside the images directory"):
        import_bundle(bundle, process=docker, verify=verify)
    assert docker.calls == []


def test_import_refuses_a_bundle_without_images(tmp_path):
    # Importing it would replace the installed pins with an empty set.
    (tmp_path / BUNDLE_MANIFEST_NAME).write_text(json.dumps({"entries": []}))
    store = ImagePinStore(path=tmp_path / "pins.json")
    store.save(_pinned_manifest(["python"]))

    with pytest.raises(RuntimeError, match="lists no images"):
        import_bundle(tmp_path, process=_FakeDocker(), pin_store=store)
    assert "python" in store.load().pins


PINNED = "python@sha256:" + "e" * 64


bad_refs = pytest.mark.parametrize(
    "ref",
    [
        PINNED + "\nRUN id",
        PINNED + "\n",
        "python\nRUN id #@sha256:" + "e" * 64,
        PINNED + " AS x",
        "--platform=x " + PINNED,
        "",
    ],
    ids=["newline", "trailing newline", "newline in name", "alias", "option", "empty"],
)


@bad_refs
def test_import_refuses_a_malformed_base_image(tmp_path, ref):
    bundle = _bundle_with_entry(tmp_path, "python.tar", hashlib.sha256(b"IMAGE").hexdigest())
    (bundle / BUNDLE_IMAGES_DIR / "python.tar").write_bytes(b"IMAGE")
    manifest_path = bundle / BUNDLE_MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text())
    manifest["entries"][0]["base_repo_digest"] = ref
    manifest_path.write_text(json.dumps(manifest))
    docker = _FakeDocker()
    with pytest.raises(RuntimeError, match="'python': not a valid digest-pinned image"):
        import_bundle(bundle, process=docker)
    assert docker.calls == []


@bad_refs
def test_offline_dockerfile_refuses_a_malformed_base_image(ref):
    with pytest.raises(ValueError, match="not a valid digest-pinned image"):
        DockerSandboxBackend().render_offline_dockerfile("python", ref)


@bad_refs
def test_sandbox_dockerfile_refuses_a_malformed_base_image(ref):
    # The profile images come from the pin store, which import_bundle fills.
    backend = DockerSandboxBackend(profile_images={"python": ref})
    with pytest.raises(ValueError, match="not a valid image reference"):
        backend._render_dockerfile(SandboxEnvironmentSpec(cache_key="k", profile="python"))


@pytest.mark.parametrize("name", ["python", "gcc:12-bookworm", "localhost:5000/team/my_gcc"])
def test_pinned_and_plain_base_images_are_accepted(name):
    pinned = name + "@sha256:" + "e" * 64
    spec = SandboxEnvironmentSpec(cache_key="k", profile="python")

    offline = DockerSandboxBackend().render_offline_dockerfile("python", pinned)
    assert offline.startswith(f"FROM {pinned}\n")
    for ref in (name, pinned):
        backend = DockerSandboxBackend(profile_images={"python": ref})
        assert backend._render_dockerfile(spec).startswith(f"FROM {ref}\n")


def test_unpinned_base_image_is_refused_for_the_offline_image():
    with pytest.raises(ValueError, match="digest-pinned"):
        DockerSandboxBackend().render_offline_dockerfile("python", "python:3.12-slim")


def test_bundle_manifest_round_trip():
    m = BundleManifest.from_dict(
        {
            "schema_version": 2,
            "created_at": 1.0,
            "feature_packages": ["gcc"],
            "entries": [
                {
                    "profile": "python",
                    "base_repo_digest": "python@sha256:x",
                    "fat_image_tag": "clearwing-sandbox-offline:python",
                    "image_tar": "python.tar",
                    "sha256": "abc",
                }
            ],
        }
    )
    assert m.fat_tags() == ["clearwing-sandbox-offline:python"]
    rt = BundleManifest.from_dict(m.to_dict())
    assert rt.entries[0].sha256 == "abc" and rt.entries[0].image_tar == "python.tar"
