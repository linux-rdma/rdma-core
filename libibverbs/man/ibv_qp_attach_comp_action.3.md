---
date: 2026-11-30
footer: libibverbs
header: "Libibverbs Programmer's Manual"
layout: page
license: 'Licensed under the OpenIB.org BSD license (FreeBSD Variant) - See COPYING.md'
section: 3
title: ibv_qp_attach_comp_action
tagline: Verbs
---

# NAME

**ibv_qp_attach_comp_action** - Attach a completion action to a QP

# SYNOPSIS

```c
#include <infiniband/verbs.h>

int ibv_qp_attach_comp_action(struct ibv_qp *qp,
                              struct ibv_comp_action *comp_action,
                              struct ibv_qp_attach_comp_action_attr *attr);
```

# DESCRIPTION

**ibv_qp_attach_comp_action**() attaches the completion action *comp_action*
to the queue pair *qp*. The device performs the action on every completion on
*qp* of the operation types selected by *attr*.

The action types that can be attached to a QP and the operation types they can
be triggered by are reported by **ibv_query_comp_action_caps**(3).

The QP must be in **IBV_QPS_RESET** or **IBV_QPS_INIT** state when attaching
a completion action. Attempting to attach an action to a QP in any other state
will fail with EINVAL.

The same action can be attached to multiple QPs. Multiple actions can be
attached to the same QP, provided their *op_mask* values do not overlap. Each
QP and operation type pair can be associated with at most one action.

There is no explicit detach operation. A completion action is implicitly
detached when the QP it is attached to is destroyed. A completion action
cannot be destroyed while it is still attached to any QP; the QP must be
destroyed first.

**ibv_qp_attach_comp_cntr**(3) is equivalent to attaching the *comp_action*
member of a completion counter.

# ARGUMENTS

*qp*
:	The queue pair whose completions trigger the action.

*comp_action*
:	The completion action to attach.

*attr*
:	Attach attributes specifying which operation types trigger the action.

## ibv_qp_attach_comp_action_attr

```c
struct ibv_qp_attach_comp_action_attr {
	uint32_t comp_mask;
	uint32_t op_mask;
};
```

*comp_mask*
:	Compatibility mask.

*op_mask*
:	Bitmask of **ibv_comp_action_op** values specifying which operation
	types trigger the action. See **ibv_query_comp_action_caps**(3) for the
	list of operations.

# RETURN VALUE

**ibv_qp_attach_comp_action**() returns 0 on success, or the value of errno on
failure (which indicates the failure reason).

# ERRORS

EINVAL
:	Invalid argument(s) passed.

EOPNOTSUPP
:	The action type cannot be attached to a QP, or the requested operation
	types are not supported on this device.

EBUSY
:	The *op_mask* overlaps with an action already attached to this QP.

# SEE ALSO

**ibv_create_comp_action**(3), **ibv_query_comp_action_caps**(3),
**ibv_create_comp_cntr**(3), **ibv_qp_attach_comp_cntr**(3),
**ibv_create_qp**(3)

# AUTHORS

Michael Margolin <mrgolin@amazon.com>
