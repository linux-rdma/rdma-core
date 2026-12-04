---
date: 2026-11-30
footer: libibverbs
header: "Libibverbs Programmer's Manual"
layout: page
license: 'Licensed under the OpenIB.org BSD license (FreeBSD Variant) - See COPYING.md'
section: 3
title: ibv_comp_action_enable_wr_trigger
tagline: Verbs
---

# NAME

**ibv_comp_action_enable_wr_trigger** - Allow work requests to trigger a
completion action

# SYNOPSIS

```c
#include <infiniband/verbs.h>

int
ibv_comp_action_enable_wr_trigger(struct ibv_comp_action *comp_action,
                                  struct ibv_comp_action_wr_trigger_attr *attr);
```

# DESCRIPTION

**ibv_comp_action_enable_wr_trigger**() allows work requests to trigger the
completion action *comp_action*. Once enabled, the action is performed when a
work request that names it by its trigger ID completes, at the initiator or at
the target. See the completion action setters in **ibv_wr_post**(3). This is
useful mainly for transports that complete work requests out of order, where a
completion count alone does not tell which requests have completed.

The call associates the action with the protection domain in *attr* and
allocates the trigger ID, returned in *comp_action->pd* and
*comp_action->trigger_id*. The trigger ID must be communicated out-of-band to
any remote peer that names the action in its work requests. A WR trigger can
be enabled once per action. Destroying the action releases its trigger ID.
Destroying an action while work requests that name it are in flight is racy,
and those work requests may complete with an error.

The action types and completion events that can be triggered by work requests
are reported by **ibv_query_comp_action_caps**(3).

# ARGUMENTS

## ibv_comp_action_wr_trigger_attr

```c
struct ibv_comp_action_wr_trigger_attr {
	uint32_t comp_mask;
	uint32_t flags;
	struct ibv_pd *pd;
};
```

*comp_mask*
:	Compatibility mask.

*flags*
:	Reserved for future use, for now must be 0.

*pd*
:	Protection domain to associate with the action. It must match the
	protection domain of the QP whose completion triggers the action: the
	initiator QP for local actions and the destination QP for remote
	actions.

# RETURN VALUE

**ibv_comp_action_enable_wr_trigger**() returns 0 on success, or the value of
errno on failure (which indicates the failure reason).

# ERRORS

EOPNOTSUPP
:	The action type cannot be triggered by work requests on this device.

ENOMEM
:	No trigger ID available.

EINVAL
:	Invalid argument(s) passed.

EBUSY
:	A WR trigger is already enabled for the action.

# SEE ALSO

**ibv_create_comp_action**(3), **ibv_qp_attach_comp_action**(3),
**ibv_query_comp_action_caps**(3), **ibv_wr_post**(3),
**ibv_create_qp_ex**(3), **ibv_create_comp_cntr**(3)

# AUTHORS

Michael Margolin <mrgolin@amazon.com>
