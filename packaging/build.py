#!/usr/bin/env python3
"""Make a package for every installer from one set of release archives.

    python3 packaging/build.py VERSION DIST OUT

DIST holds the release archives, repx-vVERSION-TARGET.tar.gz (.zip for
Windows). Their SHA-256 goes into each manifest, so every installer delivers
the same bytes. Nothing is compiled or downloaded here.

OUT gets:
    VERSION, install.sh, install.ps1          what the one-line installers fetch
    repx.json                                 Scoop
    repx.rb, bottles/                         Homebrew formula for the tap, and its bottles
    wheels/*.whl                              pip, pipx and uv (as repx-cli)
    linux/                                    .deb, .rpm, .apk and Arch, by nfpm.yaml
    aur/, winget/, chocolatey/                manifests to submit to each
"""
import base64, gzip, hashlib, io, json, os, re, shutil, sys, tarfile, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = "https://github.com/saintbelow/repX"
ABOUT = "Reverse engineering with a disassembler, decompiler and two-way debugger"
LONG = ("repX reads programs, libraries, drivers and object files for Windows, macOS and Linux. It has a "
        "disassembler, a decompiler, a debugger and emulator, function diffing, and findings that show their "
        "evidence. Your files never leave your machine.")
TARGETS = {
    "aarch64-apple-darwin": "macosx_11_0_arm64",
    "x86_64-apple-darwin": "macosx_10_12_x86_64",
    # Static, so they run with any C library; pip needs both names.
    "aarch64-unknown-linux-musl": "manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64",
    "x86_64-unknown-linux-musl": "manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64",
    "x86_64-pc-windows-msvc": "win_amd64",
}

# Homebrew uses a bottle on any newer macOS than the one it is named for.
BOTTLES = {
    "aarch64-apple-darwin": "arm64_big_sur",
    "x86_64-apple-darwin": "big_sur",
    "aarch64-unknown-linux-musl": "arm64_linux",
    "x86_64-unknown-linux-musl": "x86_64_linux",
}

class Release:
    def __init__(self, version, dist):
        self.v, self.dist = version, dist

    def file(self, target):
        return f"repx-v{self.v}-{target}" + (".zip" if "windows" in target else ".tar.gz")

    def path(self, target):
        return os.path.join(self.dist, self.file(target))

    def url(self, target):
        return f"{REPO}/releases/download/v{self.v}/{self.file(target)}"

    def sha(self, target):
        with open(self.path(target), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def binary(self, target):
        if "windows" in target:
            with zipfile.ZipFile(self.path(target)) as z:
                return z.read("repx.exe")
        with tarfile.open(self.path(target)) as t:
            return t.extractfile("repx").read()

def bottle(r, target, out):
    """Without a bottle, Homebrew treats a formula as a source build and asks for
    a compiler, even when there is nothing to compile. Returns the SHA-256."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as t:
        i = tarfile.TarInfo(f"repx/{r.v}/bin/repx")
        data = r.binary(target)
        i.size, i.mode, i.mtime = len(data), 0o555, 1577836800
        t.addfile(i, io.BytesIO(data))
    data = gzip.compress(raw.getvalue(), mtime=0)
    with open(os.path.join(out, f"repx-{r.v}.{BOTTLES[target]}.bottle.tar.gz"), "wb") as f:
        f.write(data)
    return hashlib.sha256(data).hexdigest()

def homebrew(r, bottles):
    wide = max(len(tag) for tag, _ in bottles) + 1
    def arm_or_intel(arm, intel):
        return (f'    on_arm do\n      url "{r.url(arm)}"\n      sha256 "{r.sha(arm)}"\n    end\n'
                f'    on_intel do\n      url "{r.url(intel)}"\n      sha256 "{r.sha(intel)}"\n    end\n')
    return f'''class Repx < Formula
  desc "{ABOUT}"
  homepage "{REPO}"
  version "{r.v}"
  license :cannot_represent # MIT + No Capture, MITNC-1.1: see LICENSE

  bottle do
    root_url "{REPO}/releases/download/v{r.v}"
{"".join(f'    sha256 cellar: :any_skip_relocation, {tag + ":":{wide}} "{sha}"' + chr(10) for tag, sha in bottles)}  end

  on_macos do
{arm_or_intel("aarch64-apple-darwin", "x86_64-apple-darwin")}  end

  on_linux do
{arm_or_intel("aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl")}  end

  def install
    bin.install "repx"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/repx version")
    assert_match "format", shell_output("#{{bin}}/repx info #{{bin}}/repx")
  end
end
'''

def scoop(r):
    t = "x86_64-pc-windows-msvc"
    base = f"{REPO}/releases/download/v$version/repx-v$version-{t}"
    return json.dumps({
        "version": r.v, "description": ABOUT, "homepage": REPO,
        "license": {"identifier": "MITNC-1.1", "url": f"{REPO}/blob/main/LICENSE"},
        "architecture": {"64bit": {"url": r.url(t), "hash": r.sha(t)}},
        "bin": "repx.exe",
        "checkver": {"github": REPO},
        "autoupdate": {"architecture": {"64bit": {"url": f"{base}.zip", "hash": {"url": f"{base}.sha256"}}}},
    }, indent=4) + "\n"

def winget(r):
    t, pid = "x86_64-pc-windows-msvc", "saintbelow.repX"
    head = f"PackageIdentifier: {pid}\nPackageVersion: {r.v}\n"
    tail = "ManifestVersion: 1.6.0\n"
    return {
        f"{pid}.yaml": head + "DefaultLocale: en-US\nManifestType: version\n" + tail,
        f"{pid}.installer.yaml": head + "InstallerType: zip\nNestedInstallerType: portable\nNestedInstallerFiles:\n- RelativeFilePath: repx.exe\n  PortableCommandAlias: repx\n"
            f"Installers:\n- Architecture: x64\n  InstallerUrl: {r.url(t)}\n  InstallerSha256: {r.sha(t).upper()}\nManifestType: installer\n" + tail,
        f"{pid}.locale.en-US.yaml": head + f"PackageLocale: en-US\nPublisher: Rishi Saha\nPackageName: repX\nPackageUrl: {REPO}\nLicense: MITNC-1.1\nLicenseUrl: {REPO}/blob/main/LICENSE\n"
            f"ShortDescription: \"{ABOUT}\"\nDescription: \"{LONG}\"\nTags:\n- decompiler\n- debugger\n- disassembler\n- reverse-engineering\nManifestType: defaultLocale\n" + tail,
    }

def chocolatey(r):
    t = "x86_64-pc-windows-msvc"
    return {
        "repx.nuspec": f'''<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>repx</id>
    <version>{r.v}</version>
    <title>repX</title>
    <authors>Rishi Saha</authors>
    <projectUrl>{REPO}</projectUrl>
    <licenseUrl>{REPO}/blob/main/LICENSE</licenseUrl>
    <packageSourceUrl>{REPO}/tree/main/packaging</packageSourceUrl>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <tags>reverse-engineering decompiler disassembler debugger cli</tags>
    <summary>{ABOUT}</summary>
    <description>{LONG}</description>
  </metadata>
  <files><file src="tools\\**" target="tools" /></files>
</package>
''',
        "tools/chocolateyinstall.ps1": f'''$ErrorActionPreference = 'Stop'
Install-ChocolateyZipPackage -PackageName 'repx' `
  -Url64bit '{r.url(t)}' `
  -Checksum64 '{r.sha(t)}' -ChecksumType64 'sha256' `
  -UnzipLocation (Split-Path -Parent $MyInvocation.MyCommand.Definition)
''',
    }

def aur(r):
    arm, intel = "aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"
    v = r.v.replace("-", "_")
    info = [("pkgdesc", ABOUT), ("pkgver", v), ("pkgrel", "1"), ("url", REPO), ("arch", "x86_64"), ("arch", "aarch64"), ("license", "LicenseRef-MITNC-1.1"),
            ("optdepends", "gdb: gdbserver, to debug live programs"), ("provides", "repx"), ("conflicts", "repx"),
            ("source_x86_64", r.url(intel)), ("sha256sums_x86_64", r.sha(intel)), ("source_aarch64", r.url(arm)), ("sha256sums_aarch64", r.sha(arm))]
    return {
        "PKGBUILD": f'''# Maintainer: Rishi Saha
pkgname=repx-bin
pkgver={v}
pkgrel=1
pkgdesc="{ABOUT}"
arch=('x86_64' 'aarch64')
url="{REPO}"
license=('LicenseRef-MITNC-1.1')
optdepends=('gdb: gdbserver, to debug live programs')
provides=('repx')
conflicts=('repx')
source_x86_64=("{r.url(intel)}")
sha256sums_x86_64=('{r.sha(intel)}')
source_aarch64=("{r.url(arm)}")
sha256sums_aarch64=('{r.sha(arm)}')

package() {{
  install -Dm755 repx "$pkgdir/usr/bin/repx"
}}
''',
        ".SRCINFO": "pkgbase = repx-bin\n" + "".join(f"\t{k} = {x}\n" for k, x in info) + "\npkgname = repx-bin\n",
    }

def wheel(r, target, out):
    """A wheel is a ZIP; one holding only a script installs a plain program."""
    tag, v = TARGETS[target], re.sub(r"-(?:alpha|beta|rc)\.?", lambda m: {"a": "a", "b": "b", "r": "rc"}[m[0][1]], r.v)
    exe = "repx.exe" if "windows" in target else "repx"
    info = f"repx_cli-{v}.dist-info"
    readme = open(os.path.join(HERE, "..", "npm", "repx", "README.md")).read().replace("npm install -g @saintbelow/repx", "pipx install repx-cli")
    files = {
        f"repx_cli-{v}.data/scripts/{exe}": r.binary(target),
        f"{info}/METADATA": (f"Metadata-Version: 2.1\nName: repx-cli\nVersion: {v}\nSummary: {ABOUT}\nHome-page: {REPO}\nAuthor: Rishi Saha\nLicense: LicenseRef-MITNC-1.1\n"
                             f"Requires-Python: >=3.8\nDescription-Content-Type: text/markdown\n\n{readme}").encode(),
        f"{info}/WHEEL": ("Wheel-Version: 1.0\nGenerator: repx packaging/build.py\nRoot-Is-Purelib: false\n" + "".join(f"Tag: py3-none-{t}\n" for t in tag.split("."))).encode(),
        f"{info}/LICENSE": open(os.path.join(HERE, "..", "LICENSE"), "rb").read(),
    }
    record = "".join(f"{n},sha256={base64.urlsafe_b64encode(hashlib.sha256(d).digest()).rstrip(b'=').decode()},{len(d)}\n" for n, d in files.items())
    files[f"{info}/RECORD"] = (record + f"{info}/RECORD,,\n").encode()
    with zipfile.ZipFile(os.path.join(out, f"repx_cli-{v}-py3-none-{tag}.whl"), "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            i = zipfile.ZipInfo(n, (2020, 1, 1, 0, 0, 0))  # the same input gives the same file
            i.compress_type, i.external_attr = zipfile.ZIP_DEFLATED, (0o100755 if "/scripts/" in n else 0o100644) << 16
            z.writestr(i, d)

def main():
    if len(sys.argv) != 4 or not re.fullmatch(r"\d+\.\d+\.\d+(-(alpha|beta|rc)\.?\d+)?", sys.argv[1]):
        sys.exit(__doc__)
    r, out = Release(sys.argv[1], sys.argv[2]), sys.argv[3]
    missing = [r.file(t) for t in TARGETS if not os.path.exists(r.path(t))]
    if missing:
        sys.exit("missing: " + ", ".join(missing))
    shutil.rmtree(out, ignore_errors=True)
    def put(name, text):
        path = os.path.join(out, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", newline="\n") as f:
            f.write(text)
    put("VERSION", f"v{r.v}\n")
    for n in ("install.sh", "install.ps1"):
        put(n, open(os.path.join(HERE, n)).read())
    os.makedirs(os.path.join(out, "bottles"))
    put("repx.rb", homebrew(r, [(tag, bottle(r, t, os.path.join(out, "bottles"))) for t, tag in BOTTLES.items()]))
    put("repx.json", scoop(r))
    for folder, made in (("winget", winget(r)), ("chocolatey", chocolatey(r)), ("aur", aur(r))):
        for n, text in made.items():
            put(f"{folder}/{n}", text)
    for folder in ("wheels", "linux"):
        os.makedirs(os.path.join(out, folder))
    for t in TARGETS:
        wheel(r, t, os.path.join(out, "wheels"))
    # nfpm.yaml takes the binary from linux/ARCH/repx.
    for t, arch in (("x86_64-unknown-linux-musl", "amd64"), ("aarch64-unknown-linux-musl", "arm64")):
        path = os.path.join(out, "linux", arch, "repx")
        os.makedirs(os.path.dirname(path))
        with open(path, "wb") as f:
            f.write(r.binary(t))
        os.chmod(path, 0o755)
    for base, _, names in sorted(os.walk(out)):
        for n in sorted(names):
            print(os.path.relpath(os.path.join(base, n), out))

if __name__ == "__main__":
    main()
