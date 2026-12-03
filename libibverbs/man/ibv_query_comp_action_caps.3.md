---
date: 2026-11-30
footer: libibverbs
header: "Libibverbs Programmer's Manual"
layout: page
license: 'Licensed under the OpenIB.org BSD license (FreeBSD Variant) - See COPYING.md'
section: 3
title: ibv_query_comp_action_caps
tagline: Verbs
---

# NAME

**ibv_query_comp_action_caps** - Query completion action capabilities

# SYNOPSIS

```c
#include <infiniband/verbs.h>

int ibv_query_comp_action_caps(struct ibv_context *context,
                               struct ibv_comp_action_caps *caps);
```

# DESCRIPTION

**ibv_query_comp_action_caps**() queries the completion action capabilities
of the RDMA device associated with *context*.

# ARGUMENTS

## ibv_comp_action_caps

```c
enum ibv_comp_action_op {
	IBV_COMP_ACTION_OP_SEND				= 1 << 0,
	IBV_COMP_ACTION_OP_RECV				= 1 << 1,
	IBV_COMP_ACTION_OP_RDMA_READ			= 1 << 2,
	IBV_COMP_ACTION_OP_REMOTE_RDMA_READ		= 1 << 3,
	IBV_COMP_ACTION_OP_RDMA_WRITE			= 1 << 4,
	IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE		= 1 << 5,
	IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_IMM	= 1 << 6,
};

enum ibv_comp_action_cap_flags {
	IBV_COMP_ACTION_CAP_WR_TRIGGER			= 1 << 0,
	IBV_COMP_ACTION_CAP_WR_TRIGGER_WITH_DATA	= 1 << 1,
};

struct ibv_comp_action_caps {
	uint32_t comp_mask;
	uint32_t cap_flags;
	uint32_t max_trigger_ids;
	uint32_t max_cntr_actions;
	uint32_t cntr_supported_qp_attach_ops;
	uint32_t cntr_supported_wr_trigger_ops;
	uint32_t max_mem_actions;
	uint32_t mem_supported_wr_trigger_ops;
};
```

*comp_mask*
:	Compatibility mask.

*cap_flags*
:	A bitmask of **ibv_comp_action_cap_flags** values indicating general
	completion action capabilities of the device:

**IBV_COMP_ACTION_CAP_WR_TRIGGER**
:	Work requests posted on this device can name completion actions, using
	the setters without data described in **ibv_wr_post**(3).

**IBV_COMP_ACTION_CAP_WR_TRIGGER_WITH_DATA**
:	Work requests posted on this device can name completion actions using
	the setters with data.

*max_trigger_ids*
:	The maximum number of trigger IDs that can be allocated with
	**ibv_comp_action_enable_wr_trigger**(3), shared by all action types.

*max_cntr_actions*
:	The maximum number of counter completion actions. Every completion
	counter can be used as a completion action, so this equals
	*max_counters* reported by **ibv_query_comp_cntr_caps**(3).

*cntr_supported_qp_attach_ops*
:	A bitmask of **ibv_comp_action_op** values indicating which completion
	events can trigger a counter action attached to a QP with
	**ibv_qp_attach_comp_action**(3). 0 if counter actions cannot be
	attached to a QP.

*cntr_supported_wr_trigger_ops*
:	A bitmask of **ibv_comp_action_op** values indicating which completion
	events of a work request can trigger a counter action it names. 0 if
	counter actions cannot be triggered by work requests.

*max_mem_actions*
:	The maximum number of memory completion actions that can be created.
	0 if memory completion actions are not supported.

*mem_supported_wr_trigger_ops*
:	A bitmask of **ibv_comp_action_op** values indicating which completion
	events of a work request can trigger a memory action it names.

The **ibv_comp_action_op** values are described below.

**IBV_COMP_ACTION_OP_SEND**
:	Send completion.

**IBV_COMP_ACTION_OP_RECV**
:	Receive completion.

**IBV_COMP_ACTION_OP_RDMA_READ**
:	RDMA read initiator completion.

**IBV_COMP_ACTION_OP_REMOTE_RDMA_READ**
:	RDMA read target (responder) completion.

**IBV_COMP_ACTION_OP_RDMA_WRITE**
:	RDMA write initiator completion.

**IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE**
:	RDMA write target completion.

**IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_IMM**
:	RDMA write with immediate target completion.

# RETURN VALUE

**ibv_query_comp_action_caps**() returns 0 on success, or the value of errno
on failure (which indicates the failure reason).

# ERRORS

EOPNOTSUPP
:	Completion actions are not supported on this device.

# SEE ALSO

**ibv_create_comp_action**(3), **ibv_qp_attach_comp_action**(3),
**ibv_comp_action_enable_wr_trigger**(3), **ibv_wr_post**(3),
**ibv_create_comp_cntr**(3), **ibv_query_comp_cntr_caps**(3)

# AUTHORS

Michael Margolin <mrgolin@amazon.com>
