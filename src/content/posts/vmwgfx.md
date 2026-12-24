---
title: "[Linux- drm/vmwgfx] Linux LPE in vmwgfx"
published: 2026-12-20
tags: ["linux", "nasm", "pwn", "0day", "poc", "research", "kernel", "vmwgfx"]
category: "research"
draft: true
description: Write-up about a bug I found in the vmwgfx driver and how to exploit it to achieve LPE
---

# Introduction

vmwgfx ([CONFIG_DRM_VMWGFX](https://www.kernelconfig.io/CONFIG_DRM_VMWGFX)) is a kernel driver used by linux guests running on vmware/esxi. It is handling SVGA2 and 3d acceleration. This driver especially exposes `/dev/dri/card0` which is accessible to unprivileged user in the video group. 

TL;DR:
- The framebuffer destroy paths are not locked which leads to different races conditions against other operations which are properly locking the buffer object the framebuffer is linked to.
- Exploitable UAF between `vmw_bo_dirty_scan_pagetable` and `RMFB`
- We can overwrite the `dirty->bitmap` within the freed `dirty` tracker object.
- Cross-cache from kmalloc-part-XX to kmalloc-cg-96 to corrupt `struct pipe_buffer` objects
- `vmw_bo_dirty_scan_pagetable` will overwrite flags of the slot 1 of a pipe_buffer object enabling `PIPE_BUF_FLAG_CAN_MERGE` 
- DirtyPipe
- WIN

# How I found the bug

I was blindy grepping the pattern which got me my [last linux LPE](https://nasm.re/posts/cve-2026-64582/), basically whether we could race the `kref_get` against the `kref_put` enabling a strong UAF which can be used to LPE with Dirty Pageflags (if we can kref_get multiple times a freed object). And that is how I encountered this bug in vmwgfx. Actually while checking online whether it was already known it happened to be reported already by Sashiko AI (the AI agent reviewing the linux kernel commits) [in July](https://lore.kernel.org/all/20260731170408.A6E2C1F00AC4@smtp.kernel.org/), but apparently nobody cared much about it?

Almost 6 months from now on, the UAF is still present upstream.

# Root-cause analysis

To understand the bug I need to give a little background about vmwgfx. The bug is lying in the lifetime of the framebuffer object. A framebuffer is a 