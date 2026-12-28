# SPDX-License-Identifier: (GPL-2.0 OR Linux-OpenIB)
# Copyright Amazon.com, Inc. or its affiliates. All rights reserved.

#cython: language_level=3

from pyverbs.base import PyverbsRDMAError
from pyverbs.pd cimport PD
cimport pyverbs.libibverbs as v


cdef class CompAction(PyverbsCM):
    """
    Common part of all completion action types. The underlying ibv_comp_action
    is embedded in the type specific object, which owns its lifetime.
    """
    def enable_wr_trigger(self, PD pd not None):
        """
        Allow work requests to trigger this action.
        :param pd: Protection domain of the work requests' QPs
        :return: The trigger ID that work requests use to name the action
        """
        cdef v.ibv_comp_action_wr_trigger_attr attr

        attr.comp_mask = 0
        attr.flags = 0
        attr.pd = pd.pd
        rc = v.ibv_comp_action_enable_wr_trigger(self.action, &attr)
        if rc:
            raise PyverbsRDMAError('Failed to enable comp action WR trigger', rc)
        self.pd = pd
        pd.add_ref(self)
        return self.action.trigger_id

    @property
    def trigger_id(self):
        return self.action.trigger_id if self.action != NULL else None

    @property
    def action_type(self):
        return self.action.type if self.action != NULL else None
