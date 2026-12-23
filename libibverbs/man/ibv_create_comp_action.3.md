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

**ibv_destroy_comp_action** - Destroy a completion action

# SYNOPSIS

```c
#include <infiniband/verbs.h>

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
};

struct ibv_comp_action {
	struct ibv_context *context;
	uint32_t handle;
	enum ibv_comp_action_type type;
	struct ibv_pd *trigger_pd;
	uint32_t trigger_id;
};
```

*context*
:	Device context associated with the completion action.

*handle*
:	Kernel object handle for the completion action.

*type*
:	The action type.

*trigger_pd*
:	Protection domain of the QPs that can trigger the action. Set by
	**ibv_comp_action_enable_wr_trigger**(3), NULL before.

*trigger_id*
:	Identifier that work requests use to name the action. Set by
	**ibv_comp_action_enable_wr_trigger**(3).

# RETURN VALUE

**ibv_destroy_comp_action**() returns 0 on success, or the value of errno on
failure (which indicates the failure reason).

# ERRORS

EBUSY
:	The action is still attached to a QP
	(**ibv_destroy_comp_action**() only).

# SEE ALSO

**ibv_query_comp_action_caps**(3), **ibv_qp_attach_comp_action**(3),
**ibv_comp_action_enable_wr_trigger**(3), **ibv_wr_post**(3),
**ibv_create_comp_cntr**(3)

# AUTHORS

Michael Margolin <mrgolin@amazon.com>
