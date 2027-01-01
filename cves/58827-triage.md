# CVE-2026-58827 triage

dma-buf fork use-after-free in the Android common kernel per-process dmabuf
RSS accounting. Candidate root method for WeBack. Flagged as the best generic
candidate in the 2026-12-28 survey; deep-dived 2027-01-01 against the full
NVD record, both fix commits, and the current profile catalog.

## The bug

Fix commits 769fa413e80c and 6642375b48be (android common kernel, both
"ANDROID: Compute dmabuf info for forks from scratch", T.J. Mercier, April
2026; two variants of the same fix, RCU and file_lock fd iteration, for
different branches):

- On fork (!CLONE_VM && !CLONE_FILES) the old dup_dma_buf_info() built the
  child's task_dma_buf_info as a copy of the parent's record list and did
  atomic64_inc(&dmabuf->nr_task_refs) per record. This assumes parent and
  child share every fd and VMA dmabuf reference.
- Two ways the assumption breaks: madvise(MADV_DONTFORK) on a dmabuf VMA
  (VM_DONTCOPY, the child inherits the copied record but gets no real ref),
  and a race between copy_files/copy_mm and copy_dmabuf_info where a parent
  thread closes fds or unmaps before the copy runs.
- Result: stale dmabuf pointers and inflated nr_task_refs in the child. The
  inc lands on a freed struct dma_buf at fork; the put-side dec fires on
  child exit. CWE-416, CVSS 8.4 (AV:L/AC:L/PR:N/UI:N), local EoP, no extra
  privileges, no user interaction.
- The fix replaces the copy with compute_dmabuf_info(), which recomputes the
  child's accounting from the child's actual fd table and VMAs at fork time.

## Four filters

1. Bug class: use-after-free, a root primitive. PASS.
2. Reachability from shell uid 2000: the trigger is mmap +
   madvise(MADV_DONTFORK) + fork on a dmabuf fd, all unprivileged syscalls.
   Caveat: the attacker needs a dmabuf fd first. /dev/dma_heap/system is not
   built on the S948U December config (CONFIG_DMABUF_HEAPS_SYSTEM=n), so the
   fd must come from AHardwareBuffer/gralloc or a vendor heap. Doable from
   shell and from an app, but it is an extra step the 143466 chain does not
   have. PASS with caveat.
3. Affected kernels: the feature exists only on the android14-6.1,
   android15-6.6 and android16-6.12 common kernel branches (branch-tip
   checks: all three carry the fixed compute_dmabuf_info; android13-5.15 and
   android-mainline do not have the feature at all). Vulnerable window per
   branch: from the feature merge (6.12: 2025-08-28, 6.1: 2026-03-10) until
   the fix reached the device, via the April 2026 common-branch fix or the
   Samsung 2026-11-05 SPL wave, whichever came first. PASS for part of the
   fleet.
4. Exploitability shape: deterministic trigger via MADV_DONTFORK (no race
   needed), repeatable atomic64_inc at a fixed offset (~0xf0, the
   ANDROID_KABI_RESERVE(1) slot) in a reclaimed kmalloc-256 object. No
   public PoC and no demonstrated root chain. PARTIAL.

## Fleet matrix (47 cataloged profiles)

- 5.15 android13 (S23, one A17 profile): feature absent from the branch.
  Immune. 2 profiles.
- 6.1.162 android14-11 (9 profiles: S24 family, A55, A56, Tab S10 Ultra,
  Tab A11+): feature merged 2026-03-10. A55 (build 2025-10-03) predates it,
  immune. S24+ SM-S926B (build 2026-12-07) is patched by the SPL gate. A56
  (build 2026-10-09) and the remaining 6.1 builds: unverified, vulnerable
  unless SPL >= 2026-11-05; needs getprop on a device.
- 6.6 android15-8 (9 profiles: S25 family, S26 FE, A36, A56 6.6): feature
  present. Vulnerable if SPL < 2026-11-05. Build dates not in the catalog.
- 6.12 android16-6 (27 profiles: S26 family, Z Fold, A07/A16/A17/A24):
  feature in every build. The December wave (6.12.69 p84ec37b, SPL
  2026-12-05) is patched: the bulletin gate alone decides, and the fix has
  been on the common branch since April 2026, months before those builds.
  Pre-November builds (6.12.38 gfde7767, 6.12.58 p3cde1d4 Z Fold, older S26
  builds p964381c / pb4d3caf / pc8e829d / pef2bbf9) are the vulnerable pool.

December-wave verdict: the fix IS in the Samsung December kernels (SPL
2026-11-05 bulletin gate, plus a build date well after the April 2026
common-branch fix). 58827 is out for every BZL-wave unit. A symbol check on
the extracted S948U December build was inconclusive (dup_dma_buf_info and
compute_dmabuf_info are static and inlined, absent from kallsyms and BTF),
but the feature itself is confirmed present there (dma_buf_account_task,
task_dmabuf_record_cachep, dma_buf_tasks_rs).

## Public PoC status

None as of 2027-01-01. thehackerwire: "No Public PoC Detected", not in the
CISA KEV catalog, EPSS 0.12%. GitHub repo and code search: no exploit repos,
only advisory mirrors. Unchanged since the 2026-12-28 survey. First-mover
opportunity, but full exploit-dev work.

## CVE record vs survey note

No contradiction. NVD (status Analyzed, last modified 2026-11-09) matches
the survey: CWE-416, CVSS 8.4, the two android common kernel fix commits,
the 2026-11-01 bulletin. NVD's description says "race condition"; the fix
commit message confirms the race AND the deterministic MADV_DONTFORK path,
so the survey's deterministic trigger stands. NVD carries no affected
version ranges (the CPE entry is just "google:android"), so the version
analysis rests on the fix commits and branch-tip checks, as the survey
assumed. The fix shipped in the 2026-11-01 bulletin (Samsung SPL 2026-11-05
wave), matching the survey's patch-level gate.

## Root-plan fit

The primitive is a repeatable inc at a fixed offset in a reclaimed
kmalloc-256 object. Unlike 143466's three stale-pinet6 xchg writes, an
inc-only primitive has no demonstrated path to a cred write or a
modprobe_path overwrite; it would need a refcount-overflow or
pointer-increment companion sitting at exactly ~0xf0 in a useful victim
struct, with per-device offsets (the syms infra covers this). No infoleak
comes with the bug, so KASLR defeat needs a companion primitive. Porting
cost is full original exploit development, higher than the 143466
profile-driven port.

## Verdict

Not usable as a method today. Parked as a backup candidate:

- No public PoC, no demonstrated root chain.
- The December-wave test fleet (every S26 BZL build) is patched; only
  pre-November-SPL builds qualify, and the catalog holds few of those.
- Revisit if a public PoC lands or a pre-November 6.12/6.6 device joins the
  fleet. TODO: getprop ro.build.version.security_patch on an A56 (SM-A566B)
  and any pre-November S26 build; prototype dmabuf-fd acquisition from
  shell uid 2000.

## No warranty

This data drives security research software that exploits kernel
vulnerabilities. Profiles and methods marked unverified may fail, panic,
bootloop, or in a worst case lose data. Use only on devices you own and
back up first. The project and its contributors assume no liability for
any damage. Verified status is claimed only after a manual run on the
exact build.

## References

- https://android.googlesource.com/kernel/common/+/6642375b48bea1fc287a9281db591a8edc74db79
- https://android.googlesource.com/kernel/common/+/769fa413e80cca30ff767f6f3e18f920d0353f67
- https://source.android.com/docs/security/bulletin/2026/2026-11-01
- https://www.thehackerwire.com/vulnerability/CVE-2026-58827/
