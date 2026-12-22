# TAVIK Project Roadmap

## Phase 0: Research & Architecture (Completed)
- [x] Environment inspection and cross-platform verification.
- [x] Architectural documentation and workspace design.
- [x] Protocol and IPC framing specifications.
- [x] Security and isolation roadmap.

## Phase 1: Foundation Engine (Completed)
- [x] Modular Rust workspace configuration.
- [x] `tavik-common`: Protocol, IPC framing, typed errors, host feature detection.
- [x] `tavik-core`: Atomic persistent state store, asynchronous process supervisor.
- [x] `tavik-daemon`: `tavikd` Unix domain socket server, signal handlers, RPC router.
- [x] `tavik-cli`: `tavik` CLI client (`version`, `info`, `daemon`, `ps`, `inspect`, `stop`, `run-task`).
- [x] Comprehensive unit and integration test suite.

## Phase 2: OCI Container Runtime (`tavikr`) (Completed & Verified)
- [x] OCI Runtime Specification v1.2 compliance models (`config.json`, `ContainerState`).
- [x] Standalone `tavikr` OCI runtime binary with `create`, `start`, `state`, `kill`, `delete`, `init`, and `spec` commands.
- [x] Bundle loader and integrity validation.
- [x] Dedicated single-threaded init trampoline (`tavikr init`) eliminating Tokio multithreaded `fork()` hazards.
- [x] True PID namespace isolation (container init runs as PID 1; host monitors host PID).
- [x] True mount isolation engine with `MS_REC | MS_PRIVATE`, `pivot_root`, and old-root detachment via `umount2(MNT_DETACH)`.
- [x] Dedicated container `/proc` filesystem mount reflecting isolated container PID space.
- [x] Persistent FIFO lifecycle synchronization protocol (`create` pauses workload; `start` triggers `execve`).
- [x] File descriptor sanitization (`close_range(3, ...)`) and `PR_SET_NO_NEW_PRIVS` security enforcement.
- [x] Daemon RPC integration for OCI container lifecycle management (`tavik container ...`).
- [x] Empirical Linux ARM64 integration testing verifying PID 1, procfs, and filesystem isolation.

## Phase 3: Resource Governance & Security Controls (In Progress)
- [x] cgroups v2 resource controllers (`cpu`, `memory`, `pids`) and atomic `cgroup.kill` with `pidfd` fallback (`tavik-cgroups`).
- [x] Linux capabilities bounding, effective, inheritable, and ambient sets with dynamic `cap_last_cap` validation (`tavik-security`).
- [x] Seccomp BPF syscall compiler and kernel installer for `aarch64` and `x86_64` (`tavik-security`).
- [x] `PR_SET_NO_NEW_PRIVS` enforcement and UID/GID/supplementary-group privilege transitions.
- [x] Race-free `pidfd` lifecycle supervision, durable cgroup ownership markers, and failure/recovery handling.
- [x] Rootless container execution (user namespaces, UID/GID mappings, subuid/subgid, delegated cgroups v2).
- [x] Rootless lifecycle and ID-mapping tests (`rootless_runtime_test.rs`); each skips itself when the host lacks what it needs.
- [ ] Rootless failure-recovery tests on Linux ARM64.
- [x] OCI `maskedPaths`/`readonlyPaths` hardening.
- [x] Read-only rootfs (`root.readonly`).
- [x] OCI `mounts` (bind, `tmpfs`, `devpts`, `sysfs`) and default `/dev` device files.
- [ ] Shared and slave mount propagation.

## Phase 4: Image & Storage Engine (In Progress)
- [x] OCI Image Specification v1.1 config parsing, UID/GID/volume resolution (`tavik-image`).
- [x] OCI Distribution Specification v1.1 pull client with bearer/basic auth, manifests/indexes, and streaming downloads (`tavik-registry`).
- [x] Content-Addressable Storage (CAS) with SHA-256 verification, deduplication, and metadata locking (`tavik-store`).
- [x] Tar layer unpacker (raw/gzip/zstd) with whiteouts, opaque whiteouts, and descriptor-relative path-traversal prevention (`tavik-image`).
- [x] End-to-end `ImageService` bundle assembly and container execution (`tavik-core`).
- [x] CLI commands for images and containers (`tavik pull`, `images`, `rmi`, `run`, `logs`, `gc`, `container ls`, `container stop`).
- [x] OverlayFS writable layer per container over a shared, cached image root filesystem.
- [ ] OverlayFS lowerdir per image layer, so images share unpacked layers.
- [ ] Automated Linux tests for `tavik run` and the OverlayFS mount.
- [x] Reference-aware image garbage collection (`tavik gc`).
- [ ] Disk quota accounting.

## Phase 5: Incremental Build Engine
- [ ] Dockerfile syntax parser and AST generator.
- [ ] Build dependency DAG execution.
- [ ] Content-addressable build caching with cache invalidation rules.
- [ ] Multi-stage build support and target filtering.
- [ ] Parallel step execution for independent layers.

## Phase 6: Container Networking
- [ ] Bridge networking and virtual Ethernet (`veth`) pair creation via Netlink.
- [ ] Network namespace configuration.
- [ ] IPAM (IP Address Management) and subnet allocation.
- [ ] Port mapping with iptables/nftables and NAT forwarding.
- [ ] Embedded DNS resolver for container service discovery.

## Phase 7: Advanced Performance & Lazy Pulling
- [ ] eStargz / Nydus lazy image pulling support.
- [ ] Zero-copy filesystem streaming.
- [ ] Sub-millisecond cold start optimization.
- [ ] High-density concurrent container startup profiling.

## Phase 8: Production Hardening
- [ ] Crash resilience and automated orphan reconciliation.
- [ ] Comprehensive fuzz testing of OCI parsing and IPC inputs.
- [ ] End-to-end compatibility test suite against official OCI test images.
- [ ] Production packaging (RPM, DEB, static binary distributions).
