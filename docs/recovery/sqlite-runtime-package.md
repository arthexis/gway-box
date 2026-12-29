# Private SQLite package for Box

Box builds its SQLite 3.55.0 package on Debian Bookworm for ARM64 and amd64. The build checks the official upstream archive and C amalgamation SHA3-256. Its versioned package owns only files under /opt/gway-box-sqlite/3.55.0 and has no package scripts, users, services, or system-library replacement. The launcher uses the glibc loader's process-local library path and supplies Python isolated mode. The runtime keeps trusted schema off by default. The fixed probe checks the exact upstream source ID, legacy Python backup, JSON expression index, committed WAL and genuine corruption.

The package workflow compares two builds on the same toolchain, installs and reinstalls the package in a disposable container, and verifies both removal and the ordinary Debian Python SQLite version. Source and package checksums are separate. Same-toolchain reproducibility does not imply identical bytes after toolchain changes.

For integration with the normal Remote publication, admit only the ARM64 package from the exact reviewed Box workflow run. Pin its SHA-256 in the reviewed release contract and verify it again inside the privileged installation path. Keep the old versioned runtime available until the package, receiver and writer have been verified together. Do not switch the installed writer or receiver to the launcher independently. An existing owner and its current installer authority are sufficient. Package upload by CI does not install it, mount media or authorize a backup.

Upgrading the private engine requires changing both upstream digests, the probe's source ID and the versioned package and launcher paths. Run the same AMD64 and ARM64 package checks and record the new exact package digests. Do not repoint a mutable shared-library symlink.
