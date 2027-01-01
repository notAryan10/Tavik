# Changelog

All notable changes to TAVIK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Image commands: `tavik pull`, `images`, `rmi`, `run`, `logs`, and `gc`; container commands: `tavik container ls` and `stop`.
- Rootless containers: user namespaces, UID/GID mappings with subuid/subgid ranges, and delegated cgroups v2.
- OverlayFS writable layer per container for `tavik run`, over a cached image root filesystem.
- Image garbage collection that keeps blobs and cached root filesystems still used by images or containers.
- OCI `mounts`: bind mounts and new filesystems such as `tmpfs`, with a standard set of device files when `/dev` is mounted fresh. Entries that cannot be applied are rejected.
- `scripts/validate-rootful-arm64.sh` for running the root-only tests on Linux ARM64.

### Changed
- `tavik exec` prints output as it arrives. The CLI and the daemon must be updated together, since the messages for `logs` and `exec` changed.
- `container stop` uses the image's stop signal when none is given.
- Unknown signals are rejected. Before this, they were silently sent as `SIGTERM`.
- `container rm` and `run` report cleanup failures. If the runtime cannot clean up after a failed start, the bundle is kept for recovery.

### Fixed
- `tavik exec` no longer blocks the daemon, and its output is no longer limited in size or altered if it is not text. If the command could not be started, this is now an error instead of exit code 1.
- `tavik logs` works for logs of any size and no longer loses or repeats text. `logs -f` ends when the container can no longer write output.
- A slow or stalled image pull no longer blocks `run`, `rmi`, and `gc`. Stalled registry connections now time out.
- `container rm` removes read-only directories and files owned by other container users in rootless mode. If it still fails, it can be run again.
- `run` with the name of an existing container no longer leaves an unused bundle behind.
- A container whose PID was reused by another process is no longer reported as running.
- An interrupted `tavik gc` can no longer leave an incomplete root filesystem that later runs would use.
- Two simultaneous `run` requests with the same ID can no longer delete the running container's files. The second request now fails.
- When a container cannot be created, the error now gives the reason. Before this, it only said that `tavikr init` had failed.
- Containers now get the `/dev`, `/dev/pts`, `/dev/shm`, and `/sys` mounts listed in the default spec. Before this, the `mounts` list was ignored.
- `tavik gc` stops without deleting anything if it cannot read the image list or any container's state.
- `container ls` skips containers with unreadable state and logs a warning in the daemon.

### Security
- `tavik exec` runs its helper from a sealed copy, so a container cannot overwrite the host's `tavikr`. Values given with `--env` no longer show up in the host's process list.
- `tavik exec` applies the container's user, capabilities, `noNewPrivileges`, seccomp filter, cgroup, environment, and working directory. Before this, commands ran with the daemon's privileges and environment.
- `tavik exec` refuses to run if the container's process has exited or its PID was reused. Before this, the command could run on the host.
- `tavikr` now enforces `root.readonly`. Before this, the setting was accepted but ignored, and the container got a writable root filesystem.
- The daemon validates container IDs on every container command, rejecting path separators, `..`, whitespace, and control characters.
- `tavikr` now applies the OCI `linux.maskedPaths` and `linux.readonlyPaths` settings, and `tavikr spec` writes the same default lists as runc. `/proc/kcore`, `/proc/keys` and similar files are hidden; `/proc/sys`, `/proc/sysrq-trigger`, `/proc/bus`, `/proc/fs` and `/proc/irq` are read-only. Before this, the container saw a fully writable `/proc`.
- Masked and read-only paths must be absolute and free of `..`; other values are rejected when the bundle is loaded.

## [0.2.0] - 2026-11-07

### Added
- **`crates/tavik-runtime` (`tavikr`)**:
  - Implemented standard OCI Runtime Specification v1.2 data models (`Spec`, `Process`, `Root`, `Mount`, `Linux`, `ContainerState`).
  - Standalone `tavikr` OCI runtime binary supporting `create`, `start`, `state`, `kill`, `delete`, and `spec`.
  - OCI bundle parser and validator verifying `config.json` schema and `rootfs/` existence.
  - Linux namespace engine configuring `CLONE_NEWPID`, `CLONE_NEWNS`, `CLONE_NEWUTS`, `CLONE_NEWIPC`, and `CLONE_NEWNET`.
  - Mount namespace isolation making root private (`MS_REC | MS_PRIVATE`), bind mounting rootfs, and mounting `/proc` inside container namespace.
  - Inter-process synchronization via `UnixDatagram::pair()` for container init coordination.
- **Daemon OCI Integration**:
  - Extended IPC protocol with `ContainerCreate`, `ContainerStart`, `ContainerState`, `ContainerKill`, and `ContainerDelete` actions.
  - Added `ContainerExecutor` instance into `tavikd`.
- **CLI Commands**:
  - Added `tavik container <create|start|state|kill|rm|spec>` command family.
- **Integration Tests**:
  - Added `tests/integration/tests/oci_runtime_test.rs` covering OCI bundle validation, container state transitions, and daemon RPC.

## [0.1.0] - 2026-11-07

### Added
- Initial project architecture and workspace setup (`tavik-common`, `tavik-core`, `tavik-daemon`, `tavik-cli`).
- Length-delimited framing codec (`TavikCodec`, `TavikServerCodec`, `TavikClientCodec`) with 16 MiB safety cap.
- Atomic state store with rename-based persistence and boot-time PID reconciliation.
- Asynchronous process supervisor with stdout/stderr redirection and signal escalation.
- Daemon Unix domain socket server (`tavikd`).
- CLI client (`tavik`) supporting `version`, `info`, `ps`, `inspect`, `stop`, `run-task`, `ping`, and `shutdown`.
