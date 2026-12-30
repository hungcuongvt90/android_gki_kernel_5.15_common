# Ishtar kernel integration

This branch imports the complete Android common 5.15.194 tree from
`f4321180a3973d19b626b3eef51871199e4e1fac`, matching the kernel in the ROM.
The import tree is `e87d40341e4942561d306794be4009ddcfff93d0`. It retains
the user's original `android13-5.15-8gen2` commit as its parent; the original
branches and every previous edit remain available there.

Three scheduler fixes from that branch are replayed individually: schedutil
thread affinity, current CPU-capacity updates, and ascending idle balance.
The capacity-update field remains allocated to preserve the original layout.
Kosiou's ARM64 CRC32 LZ4 hash improvement is adapted to the existing 5.15.194
compressor. Its original API and workspace sizes stay intact, with the normal
multiply implementation retained for CPUs without CRC32. The new LZ4 1.11
workspace layout, kcompressd, ntsync and Droidspaces/cgroup changes are outside
this first phone compatibility build.

The scoped IPv4/IPv6/BPF tethering implementation uses the existing ROM's
`IshtarPort.java` runtime interface. It compensates one forwarding hop for
selected Wi-Fi/USB downstream and upstream links, retains expiration checks,
and clears detached interfaces. Other forwarding and phone traffic retain
their native behavior. The older blanket TTL/IPv6 override is replaced on
this branch by this scoped implementation.

The checked-in config and original public module certificate come from the
ROM's baseline kernel. Only the build identity, ThinLTO, original certificate
selection, generated ABI allowlist and power-efficient workqueue default
change. Existing charging, thermal, CPU/GPU frequency and SELinux behavior
remain those of the 5.15.194 baseline. Module CRC and signature protection
remain enabled. No rooting framework is injected.

The workflow in this repository builds with four make jobs, four linker
threads and four ThinLTO jobs. It keeps the baseline Clang r450784e to avoid
an unnecessary CFI/toolchain compatibility change, verifies every cached
compiler file, and reuses ccache/ThinLTO caches. Ubuntu 22.04 provides the
older BTF tooling; a small BTF generation probe runs before compilation.
Compiler output and failure reports are visible directly in Actions.

The kernel keeps its real version and identifies itself as
`5.15.194-android13-8-ishtar-g<12-digit Git revision>`. Automatic SCM versioning
stays enabled for the kernel and its modules. The ABI input contains 8,585 entries: 8,575
kernel exports plus ten supplied by the unchanged external zsmalloc module.
The build checks kernel symbol versions and retains the original module
trust certificate. QEMU then boots
the actual Image, checks native power-efficient workqueues, exercises all
28 native/BPF IPv4/IPv6 packet cases, and runs 24 in-kernel LZ4 round trips.
The test module is signed with the build's temporary key and is used only
inside QEMU. Private signing keys are never uploaded.

Artifacts and the CI prerelease include the Image, config, symbol versions,
source identity, checksums and readable verification reports. They are inputs to ROM
packaging, not a standalone flashable ZIP. A successful emulated boot does
not establish physical phone boot, tethering or battery behavior.

QEMU userspace is built from the source in this directory and the pinned
official BusyBox musl ARM64 container. BusyBox source is available at
https://busybox.net/downloads/ and the official image build definitions at
https://github.com/docker-library/busybox.
