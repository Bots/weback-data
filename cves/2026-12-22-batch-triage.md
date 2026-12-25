# Triage: 2026-12-22/23 Linux kernel CVE batch (553 kernel CVEs)

Method candidate triage for the Dec 22-23, 2026 mass CVE assignment
(548+ kernel CVEs in one day, 552 over two days). Source: NVD bulk export,
published 2026-12-22 through 2026-12-23.

## Filters

A CVE becomes a WeBack method candidate only if it passes all four:

1. Bug class: use-after-free, double-free, type confusion, or OOB write
   (root primitives). Infoleak / OOB read counts as a companion primitive
   (KASLR defeat, structure discovery).
2. Reachable from an unprivileged app context (uid 2000 / app uid, no
   CAP_NET_ADMIN, no root): core syscall paths, Bluetooth, input/HID,
   DRM render nodes, ALSA, TTY/PTY.
3. Affects kernels Samsung actually ships (6.1.x / 6.6.x / 6.12.x GKI,
   android14-16). Per-CVE version check is TODO; NVD descriptions do not
   carry affected ranges for this batch.
4. Exploitability: controllable object reclaim (same shape as our
   existing timer UAF and Wacom HID UAF methods) beats everything else.

## Numbers

- 553 kernel CVEs triaged.
- By class: 319 other (mostly refcount/cleanup/DoS), 150 resource/leak,
  58 UAF, 23 infoleak, 12 null deref, 12 OOB read, 8 double-free,
  2 race, 1 each type-confusion / OOB write / overflow.
- By reachability: ~230 net-driver fixes (mostly hardware we do not
  expose), 91 not reachable from an app at all (iSCSI target, SMB server,
  NFS, RDMA), 55 TTY, 53 DRM, 37 char/misc, 21 USB (mostly gadget mode,
  which needs root to configure), 20 netfilter/xfrm (need CAP_NET_ADMIN).

## Tier 1: method candidates

- **CVE-2026-157558** - Bluetooth: L2CAP: clear the SDU... (UAF).
  The standout of the batch. Bluetooth sockets are reachable from apps
  (with Bluetooth permissions), L2CAP objects are reclaimable, and the
  bug class matches our proven UAF pipeline end to end. TODO: affected
  version check against 6.1/6.6/6.12 GKI, PoC hunt, prototype.
- **CVE-2026-146388 / CVE-2026-146391** - tun/tap: clear the socket file
  pointer (UAF). /dev/net/tun is not directly openable by apps, but the
  VpnService path hands a tun fd to the system server and back; worth
  checking whether the fd lifecycle reaches the bug from an app.
- **CVE-2026-157681** - wifi: cfg80211: unlink hidden S... (UAF).
  nl80211 is system-restricted on Android, but if the bug is reachable
  through standard connect/scan flows driven by an app, the WifiManager
  path may reach it. Needs a closer look.

## Companion infoleaks (KASLR/structure discovery)

- **CVE-2026-146277** - selinux: fix uninit-value... An uninitialized
  value leak in SELinux is notable for us: SELinux state is central to
  the pipeline. Reachability of the specific path from an app is TODO.
- The batch has 23 infoleaks and 12 OOB reads total; most are in
  unreachable drivers. Full data retained in the triage working set.

## Explicitly not useful

Server-side paths (iSCSI target, ksmbd/SMB server, NFS, RDMA/mlx4),
AMD-specific DRM (amdgpu/amdkfd), drm/v3d (Broadcom), USB gadget
functions (f_ncm, f_printer, midi2, u_audio, configfs; root-only to
configure), memstick/firewire/serial rp2 hardware, ext4/btrfs internal
workqueues not triggerable from an app.

## No warranty

All candidates are experimental security research targets. Nothing in
this triage is a claim of exploitability on any shipping device. Running
kernel exploits can panic, bootloop, or in a worst case lose data. Use
only on devices you own, back up first. The project assumes no liability
for damage of any kind. See docs/SAFETY.md in the app repo.

## Update 2026-12-25: config-level reachability

Follow-up on the Tier 1 shortlist: the Bluetooth L2CAP candidate
(CVE-2026-157558, see cves/CVE-2026-157558.md) requires BNEP or 6LoWPAN
(kernels whose L2CAP receive callback frees the skb). Both are compiled
out of the Android GKI kernels inspected (S26 6.12.69 rooted config,
emulator 6.1.23 ikconfig), so the UAF is not reachable on those builds
despite the version window matching. Lesson applied to the filter list:
reachability check 2 now includes "the freeing consumer is compiled into
the target kernel config" (check /proc/config.gz per device or per
firmware ikconfig). The candidate stays open for kernels that ship
BNEP/6LoWPAN.
