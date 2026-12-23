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
struct ibv_comp_action_caps {
	uint32_t comp_mask;
	uint32_t max_cntr_actions;
	uint64_t cntr_max_value;
	uint32_t cntr_supported_qp_attach_ops;
};
```

*comp_mask*
:	Compatibility mask.

*max_cntr_actions*
:	The maximum number of counter completion actions. Every completion
	counter can be used as a completion action, so this equals
	*max_counters* reported by **ibv_query_comp_cntr_caps**(3).

*cntr_max_value*
:	The maximum value a counter action can hold.

*cntr_supported_qp_attach_ops*
:	A bitmask of **ibv_comp_action_op** values indicating which
	completion events can trigger a counter action attached to a QP with
	**ibv_qp_attach_comp_action**(3). 0 if counter actions cannot be
	attached to a QP.

# RETURN VALUE

**ibv_query_comp_action_caps**() returns 0 on success, or the value of errno
on failure (which indicates the failure reason).

# ERRORS

EOPNOTSUPP
:	Completion actions are not supported on this device.

# SEE ALSO

**ibv_create_comp_action**(3), **ibv_qp_attach_comp_action**(3),
**ibv_create_comp_cntr**(3), **ibv_query_comp_cntr_caps**(3)

# AUTHORS

Michael Margolin <mrgolin@amazon.com>
