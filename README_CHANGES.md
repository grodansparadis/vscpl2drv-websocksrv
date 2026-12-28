# Changes in vscpl2drv-websocksrv

Every change that goes into a release is listed here, newest release first.
Add each change under **Unreleased** when it is made. When a release is
tagged, rename **Unreleased** to the version and date, and start a new
**Unreleased** section above it.

## Unreleased

- Docs: link to the documentation at the top of the README
- vscp library b77097bc: VSCP event dates read from JSON and XML were one month late, and the legacy JSON key `vscpObId` is read
## v2026.12.14 - 2026-12-23

- Docs: install with apt from the VSCP apt repository, https://apt.vscp.org
- Replaced the external README logo with a locally included, attributed VSCP logo.
- macOS: no .dmg any more (it came out empty); the .tar.gz is the macOS package
- Fix: a log file that cannot be opened no longer stops the driver: it is reported, and the driver logs without it. The log file is only opened when file logging is enabled.
- Fix: debug and trace messages reach the log when its level asks for them (the logger itself held them back at info).

## v2026.12.4 - 2026-12-01

- Packages: the Linux packages are built on Ubuntu 22.04 (they install and load on Debian 12 and Ubuntu 22.04/24.04), the Raspberry Pi builds make .deb packages (32 and 64 bit), the .deb depends on the runtime libraries the driver needs (it depended on libexpat-dev and libssl-dev), Linux files go under /usr, and every package has its platform in its name. CI uploads only the packages (the macOS artifact was 21 GB: it took every matching file under build/)
- Build against vscp v26.12.1.3 (was d75d4f5c6)
- Mongoose 7.24, pinned to its commit (was 7.23)
- Build against the latest vscp master (d75d4f5c6)
- Man page vscpl2drv-websocksrv(1) describes the driver and its configuration file. It is converted from man/vscpl2drv-websocksrv.1.md with pandoc when the driver is built and installed in share/man/man1; old man page scripts and generated files are removed
- Fix the CI checksum step: readable SHA256SUMS files, bash 3.2 on macOS, and jobs that run in a subfolder
- Add scripts/download-artifacts.sh to download and verify the newest CI build artifacts
- CI writes a SHA256SUMS-<artifact> checksum file into every uploaded build artifact
- Fix TLS (wss://) for the websocket listener (01d53c0)
- chore: bump version after push (0f0e23c)
- Use GPL version 2 only in all source notices (aa41e07)
- chore: bump version after push (55f3268)
- chore: bump version after push (a30da58)
- Pin CI checkouts to event SHA for closed PR reruns (85377c3)
- Initial plan (b6b1d26)
- chore: bump version after push (a316845)
- chore: bump version after push (3d3e028)
- Fix Raspberry Pi build container TLS certificates (4b666c0)
- chore: bump version after push (8ad9477)
- Fix Windows header and max macro compilation (b9468ec)
- chore: bump version after push (640177b)
- Remove redundant Expat linkage (0ffe5c2)
- Link Expat into driver target (8b04c5a)
- Link Expat through vscp-common (1c8f026)
- chore: bump version after push (da27ed7)
- Fix libsodium header discovery in CMake (9960879)
- chore: bump version after push (85e754b)
- Pin Windows CI runner to match Visual Studio 2022 generator (ff87c1f)
- Initial plan (16ab026)
- chore: bump version after push (db97af1)
- chore: bump version after push (587408a)
- Updated version (0e21402)
- Remove obsolete VSCP checkout from CI (380225b)
- chore: bump version after push (053e271)
- Fix obsolete VSCP checkout and missing sodium in CMake CI (161efd4)
- Install libsodium for Ubuntu CI (12d9a1d)
- Remove obsolete VSCP checkout from CI (00b3035)
- chore: bump version after push (708ea9f)
- Added auto versioning (1140ade)
- Initial plan (3fc8878)
- Fixed badges (2b51660)
- Install libsodium for Ubuntu builds (4d8dbaf)
- Fix CMake workflow dependency setup (2fbad9a)
- Initial plan (a0d12f5)
- Added build badges (b3d33c2)
- Updated version (3352ad3)
- Updated the build structure (b253c01)
- Changed docs link (807fb5f)
- Rearranged readme (db78786)
- Corrected version for docs (03e32bb)
- Conosole and file logging have now can have different log levels (ae9e9a1)
- Removed unused files (83069d2)
- Path to configuration file now also can contain the configuration itself (starts with "{" ) (73abd95)
- Fixed cross build scripts (cfb7449)

## v15.2.0 - 2025-11-06

- Fixed library search on windows (1ee7f6e)
- Fixed problem finding expat on Raspberry Pi (911c9ba)
- Fixed vaerion missnaming problem (fa2ee3d)
- Fixed version (558706a)
- Fixed link to manual (ef95f89)
- Updated manual (46b5458)
- Updated docs with latest info (2839f29)
- Added missing file (fbea682)
- Version is now fetched from version.h (87b6f77)
- Fixed varaible problem (a00a7b1)
- Test mac issues (13972ec)
- Fixed conflicty (5e73bd9)
- Fixed header issue (75ffb10)
- Fixed openssl build issue for mac (1340c24)
- Fixed byteswap problem for mac (8b04236)
- handled byteswap for Macintosh (19b1a26)
- Testing mac build (80fc89c)
- test (2cb0176)
- removed wix generation (cefe069)
- test (036b71a)
- test (76d65ee)
- Test (516359a)
- test (9c7a409)
- Test (7782434)
- test (0766eb8)
- TEsty (1687c1d)
- test (cb1b6c1)
- ty test (12312d6)
- Fixed byteswapy (65cf16b)
- TGest (9728a54)
- Test (d5b1fef)
- Testing (699ee0e)
- Fixed testapp build (3c32e32)
- Testing new version of crossplatform build action (7df1b7c)
- Testing cross build (4faa540)
- Testing (fe06c2b)
- Testing cross build action (f88ff39)
- Another try to use utf8 on windows build on Github (201ae08)
- Another try on utf support on windows (42518cc)
- Added utf8 support (0be660b)
- Changed pthread include logic (221b623)
- Ported to Windows (ab58080)
- Release version will be 2.0 (ec921cd)
- Added extra include for pthreads on windows (a0db31e)
- pthreads search path on windows updated (11d4ae1)
- Better expat detection on mac (c351c92)
- Test (a400236)
- test (e3732c6)
- Test (9e20811)
- Testing (eb36cfd)
- ...and 6 earlier commits (see `git log`)
