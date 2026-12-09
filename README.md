# Use-After-Rebirth: A Past-Life LPE Bug Class in TCP/IP

<p align="center">
  <img src="assets/tux.png" width="400" alt="tux">
</p>

# Abstract

<p align="center">
  <img src="assets/demo.gif" width="320" alt="demo">
</p>

This document describes **Use-After-Rebirth (CVE-2026-143204, CVE-2026-143466)**, a class of TCP/IP bugs discovered and reported by [Hyunwoo Kim (@v4bel)](https://x.com/v4bel).

Use-After-Rebirth is a class of bugs that arise from a socket’s **rebirth** and reuse, whether a connected TCP socket becomes a listener or an IPv6 socket becomes an IPv4 socket.

These vulnerabilities can be triggered without a user namespace. They enable local privilege escalation and container escape on Linux distributions. Because they affect the Linux kernel’s TCP/IP stack rather than a specific chipset, they can also grant full root privilege from the `untrusted_app` domain on a substantial number of Android devices.

> [!NOTE]
> After these vulnerabilities were reported to linux-distros@vs.openwall.org and the agreed embargo ended, the vulnerability details were posted to oss-security and this Use-After-Rebirth document was published.

# What is Use-After-Rebirth?

Use-After-Rebirth describes what happens when the same TCP socket changes roles between a listener and an active connection, or is converted from IPv6 to IPv4, while state from its previous role survives. The kernel copies parent state when it creates a child socket for a new request, and packet receive paths sometimes process listener state without taking the socket lock. At this boundary, leftover requests, pointers, queues, and flags can lead to use-after-free or out-of-bounds writes.

The [reported series](https://lore.kernel.org/netdev/20260824033331.1084971-1-imv4bel@gmail.com/) covers the following seven LPE vulnerabilities, with an LPE exploit for each one.

1. [`pinet6` inherited by a child after `IPV6_ADDRFORM`](https://lore.kernel.org/netdev/20260824033331.1084971-2-imv4bel@gmail.com/): A child of a socket converted to IPv4 and reused as a listener inherits its parent's `pinet6`. It accesses that pointer after the parent is freed, causing **use-after-free**.
2. [Premature freeing of an IPv6 request socket](https://lore.kernel.org/netdev/20260824033331.1084971-4-imv4bel@gmail.com/): After address family conversion, an ehash bucket mismatch causes a request reference to be dropped twice. The request remains in the accept queue and is used again, causing **use-after-free**.
3. [A slab out-of-bounds write after `sk_clone()`](https://lore.kernel.org/netdev/20260824033331.1084971-5-imv4bel@gmail.com/): A race between `IPV6_ADDRFORM` and child cloning makes `sk_clone()` allocate a smaller TCP object. `tcp_v6_mapped_child_init()` then copies `ipv6_pinfo` past the end of that object, causing an **out-of-bounds write**.
4. [A shallow copy of the OOO RB tree](https://lore.kernel.org/netdev/20260824033331.1084971-6-imv4bel@gmail.com/): Child cleanup frees an OOO skb shared with the parent. The parent then uses the remaining tree pointer, causing **use-after-free**.
5. [A state race during listener processing without a lock](https://lore.kernel.org/netdev/20260824033331.1084971-7-imv4bel@gmail.com/): A listener state race frees a SYN skb being transmitted by another CPU. The transmit path uses it again, causing **use-after-free**.
6. [`sk_tsq_flags` inherited without a reference](https://lore.kernel.org/netdev/20260824033331.1084971-8-imv4bel@gmail.com/): A child inherits `sk_tsq_flags` without acquiring a reference, causing a socket with an open fd to be freed prematurely. A later `setsockopt()` through that fd causes **use-after-free**.
7. [Inherited retransmission state](https://lore.kernel.org/netdev/20260824033331.1084971-9-imv4bel@gmail.com/): A child inherits the parent's retransmission skb pointer. The parent frees the skb, and the child's retransmission path causes **use-after-free**.

The reproductions of these seven LPEs converge on TCP socket role transitions and address family conversion through `IPV6_ADDRFORM`. Related bug reports had already emerged from fuzzing and auditing with AI. Rather than adding special cases to the TCP fast path for each flaw, the [maintainers' final patch series](https://lore.kernel.org/netdev/20260904033543.2635540-1-kuniyu@google.com/) adopted two changes: [block the problematic TCP role transitions](https://git.kernel.org/linus/8cc3aef0cb198049805ecc061a2cc7b79b0ae43e) and [remove conversion through `IPV6_ADDRFORM`](https://git.kernel.org/linus/31c5ea8a3296e1486ac34bccea452bfe8c0bb1f9).

The TCP fix rejects the `connect() -> connect(AF_UNSPEC) -> listen()` role transition with `-EINVAL`. The `IPV6_ADDRFORM` fix removes conversion from `AF_INET6` to `AF_INET`. These changes alter UAPI behavior, so applications that depend on these transitions must be rewritten.

These two patches address **most** of the vulnerabilities in this bug class, though some remain.

# Affected Versions

- **CVE-2026-143204:** The TCP socket role transitions addressed by this patch were already possible in the earliest Git record, [`1da177e4c3f4` (2005-04-16)](https://git.kernel.org/linus/1da177e4c3f41524e886b7f1b8a0c1fc7321cac2), and were blocked by [`8cc3aef0cb19` (2026-09-08)](https://git.kernel.org/linus/8cc3aef0cb198049805ecc061a2cc7b79b0ae43e).
- **CVE-2026-143466:** The `IPV6_ADDRFORM` feature was already present in the earliest Git record, [`1da177e4c3f4` (2005-04-16)](https://git.kernel.org/linus/1da177e4c3f41524e886b7f1b8a0c1fc7321cac2), and was removed by [`31c5ea8a3296` (2026-09-08)](https://git.kernel.org/linus/31c5ea8a3296e1486ac34bccea452bfe8c0bb1f9).

The two features date back to the first Git record, but the individual vulnerabilities that arose from them were introduced at different times.

The two final commits also resolve the [lhash2/ehash lookup issue](https://lore.kernel.org/netdev/20260731140512.566464-1-david.lee@trailofbits.com/) reported by David Lee and Kyle Zeng, the [BPF socket reference leak](https://lore.kernel.org/netdev/20260803-sockmap-lookup-tcp-leak-v2-0-306e025bfe66@rbox.co/) reported by Michal Luczaj, and the [UDP IPv6 cork race](https://lore.kernel.org/netdev/20260902010408.1057857-1-4ncienth@gmail.com/) reported by Daehyeon Ko.

# Technical Analysis

## CVE-2026-143204: Blocking TCP role transitions and the OOO queue UAF

In the [OOO bug](https://lore.kernel.org/netdev/20260824033331.1084971-6-imv4bel@gmail.com/), the parent socket changes from a listener to an active connection and takes ownership of an OOO skb while a request is being processed. `inet_csk_clone_lock()` copies the parent's OOO RB tree and `ooo_last_skb` into the child. Because the parent is no longer a listener, `inet_csk_reqsk_queue_add()` discards the child, and the child's `tcp_disconnect()` cleans up the shared skb. The parent is left with a tree that points to the freed skb.

The KASAN report in the public patch records a later write in the parent's `tcp_data_queue_ofo()`. The PoC uses a later purge of the parent's stale tree to exploit the UAF.

The public Ubuntu PoC turns this use-after-free into a full local privilege escalation. Starting as an ordinary user, it launches a root shell on a vulnerable Ubuntu 26.04 `7.0.0-30-generic` system.

This vulnerability can also be used on a **Samsung Galaxy S26 Ultra** `SM-S948N` running `S948NKSU6ZZKU` firmware (One UI 9.5 beta) to gain full root privilege from the `untrusted_app` domain without any additional app permissions. The Android exploit will be released after the vulnerability is patched on Galaxy devices. (Android exploit hash: `6179c88ce8a2826f4013bd8d652ad6a1795d189cb1979845c4522e195e9d51d3`)

For the detailed technical information, [see here](CVE-2026-143204/).

## CVE-2026-143466: Removing `IPV6_ADDRFORM` and the stale `pinet6` UAF

The [`pinet6` bug](https://lore.kernel.org/netdev/20260824033331.1084971-2-imv4bel@gmail.com/) begins when `IPV6_ADDRFORM` is applied to an IPv4-mapped TCPv6 child. The conversion changes the socket's protocol and address family but leaves its `pinet6` and IPv6 destructor in place. After that socket is disconnected and made a listener again, its new child inherits the parent's `pinet6`. When the parent is freed, the child's IPv6 cleanup path reads and writes the freed `ipv6_pinfo`.

The final upstream fix removed the entire `IPV6_ADDRFORM` conversion mechanism.

The public Ubuntu PoC turns this use-after-free into a full local privilege escalation. Starting as an ordinary user, it launches a root shell on a vulnerable Ubuntu 26.04 `7.0.0-30-generic` system.

For the detailed technical information, [see here](CVE-2026-143466/).
