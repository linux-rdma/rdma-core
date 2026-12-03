---
date: 2026-11-30
footer: libibverbs
header: "Libibverbs Programmer's Manual"
layout: page
license: 'Licensed under the OpenIB.org BSD license (FreeBSD Variant) - See COPYING.md'
section: 3
title: ibv_create_comp_action
tagline: Verbs
---

# NAME

**ibv_create_comp_mem_action** - Create a memory completion action

**ibv_destroy_comp_action** - Destroy a completion action

# SYNOPSIS

```c
#include <infiniband/verbs.h>

struct ibv_comp_mem_action *
ibv_create_comp_mem_action(struct ibv_context *context,
                           struct ibv_comp_mem_action_init_attr *attr);

int ibv_destroy_comp_action(struct ibv_comp_action *comp_action);
```

# DESCRIPTION

Completion actions let an application observe completions without polling a
completion queue. A completion action is an operation registered with the
device that the device performs when a completion triggers it.

Each action type is created with its own verb and returns its own object,
which embeds the common **struct ibv_comp_action** in its *comp_action*
member. The generic completion action verbs take that member. The action
types are:

Counter
:	Created by **ibv_create_comp_cntr**(3) with
	**IBV_COMP_CNTR_INIT_ATTR_COMP_ACTION**. The action increments the
	counter.

Memory
:	Created by **ibv_create_comp_mem_action**(). The action modifies
	application memory.

An action can be triggered in the following ways:

QP trigger
:	The action is attached to a QP with **ibv_qp_attach_comp_action**(3)
	and is performed on completions of the selected operation types on
	that QP.

WR trigger
:	The action is performed when a work request that names it completes,
	at the initiator or at the target. This is useful mainly for transports
	that complete work requests out of order, where a completion count
	alone does not tell which requests have completed. See
	**ibv_comp_action_enable_wr_trigger**(3).

The action types, triggers and limits supported by the device are reported by
**ibv_query_comp_action_caps**(3).

**ibv_create_comp_mem_action**() creates a memory completion action for the
RDMA device context *context*. A memory completion action modifies application
memory described by *attr*.

**ibv_destroy_comp_action**() releases all resources associated with the
completion action *comp_action*. For a counter action, this is equivalent to
**ibv_destroy_comp_cntr**(3). The action must not be attached to any QP. If a
WR trigger is enabled, its trigger ID is released as well. Destroying an action
while work requests that name it are in flight is racy, and those work
requests may complete with an error.

# ARGUMENTS

## ibv_comp_action

```c
enum ibv_comp_action_type {
	IBV_COMP_ACTION_TYPE_CNTR	= 1 << 0,
	IBV_COMP_ACTION_TYPE_MEM	= 1 << 1,
};

struct ibv_comp_action {
	struct ibv_context *context;
	struct ibv_pd *pd;
	uint32_t handle;
	uint32_t trigger_id;
	enum ibv_comp_action_type type;
};
```

*context*
:	Device context associated with the completion action.

*pd*
:	Protection domain of the action. Set by
	**ibv_comp_action_enable_wr_trigger**(3), NULL before.

*handle*
:	Kernel object handle for the completion action.

*trigger_id*
:	Identifier that work requests use to name the action. Set by
	**ibv_comp_action_enable_wr_trigger**(3).

*type*
:	The action type.

## ibv_comp_mem_action

```c
struct ibv_comp_mem_action {
	struct ibv_comp_action comp_action;
};
```

*comp_action*
:	The memory action as a completion action, to be used with the
	completion action verbs, such as
	**ibv_comp_action_enable_wr_trigger**(3).

## ibv_comp_mem_action_init_attr

```c
enum ibv_comp_mem_action_modify_type {
	IBV_COMP_MEM_ACTION_SET_INITIATOR_OFF_VAL,
};

struct ibv_comp_mem_action_init_attr {
	uint32_t comp_mask;
	uint32_t flags;
	struct ibv_buf *buf;
	uint64_t offset;
	uint64_t length;
	uint32_t modify_size;
	enum ibv_comp_mem_action_modify_type modify_type;
};
```

*comp_mask*
:	Compatibility mask.

*flags*
:	Reserved for future use, for now must be 0.

*buf*
:	Buffer holding the target memory, obtained from **ibv_alloc_buf**(3) or
	**ibv_alloc_user_buf**(3).

*offset*
:	Start of the target memory within *buf*. The target memory must be
	aligned to *modify_size*.

*length*
:	Length of the target memory in bytes. The range starting at *offset*
	must lie within *buf*. Devices may require *length* to equal
	*modify_size*.

*modify_size*
:	Size of each memory modification in bytes: 1, 2, or 4.

*modify_type*
:	The memory modification performed when the action is triggered. The
	values are described below.

**IBV_COMP_MEM_ACTION_SET_INITIATOR_OFF_VAL**
:	Write a value supplied by the initiator's work request to the target
	memory. The 64-bit data operand of the work request is interpreted as
	follows. The low 32 bits hold the value to write; its least significant
	*modify_size* bytes are written. The high 32 bits hold the byte offset
	in the target memory that will be set. The offset plus *modify_size*
	must not exceed *length*; otherwise the device completes the work
	request in error. Can only be triggered by work requests.

# RETURN VALUE

**ibv_create_comp_mem_action**() returns a pointer to the allocated
ibv_comp_mem_action object, or NULL if the request fails (and sets errno to
indicate the failure reason).

**ibv_destroy_comp_action**() returns 0 on success, or the value of errno on
failure (which indicates the failure reason).

# ERRORS

EOPNOTSUPP
:	Memory completion actions, or the requested configuration, are not
	supported on this device.

ENOMEM
:	Not enough resources to create the completion action.

EINVAL
:	Invalid argument(s) passed.

EBUSY
:	The action is still attached to a QP
	(**ibv_destroy_comp_action**() only).

# SEE ALSO

**ibv_query_comp_action_caps**(3), **ibv_qp_attach_comp_action**(3),
**ibv_comp_action_enable_wr_trigger**(3), **ibv_wr_post**(3),
**ibv_alloc_buf**(3), **ibv_alloc_user_buf**(3),
**ibv_create_comp_cntr**(3)

# AUTHORS

Michael Margolin <mrgolin@amazon.com>
