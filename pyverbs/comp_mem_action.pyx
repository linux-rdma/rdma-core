# SPDX-License-Identifier: (GPL-2.0 OR Linux-OpenIB)
# Copyright Amazon.com, Inc. or its affiliates. All rights reserved.

#cython: language_level=3

from pyverbs.base import PyverbsRDMAErrno, PyverbsRDMAError
from pyverbs.comp_action cimport CompAction
from pyverbs.device cimport Context
from pyverbs.mr cimport Buf
cimport pyverbs.libibverbs_enums as e
cimport pyverbs.libibverbs as v


cdef class CompMemActionInitAttr(PyverbsObject):
    """Represents ibv_comp_mem_action_init_attr struct."""
    def __init__(self, Buf buf=None, offset=0, length=None, modify_size=4,
                 modify_type=e.IBV_COMP_MEM_ACTION_SET_INITIATOR_OFF_VAL,
                 comp_mask=0, flags=0):
        """
        :param buf: Buf holding the target memory
        :param offset: Start of the target memory within buf
        :param length: Length of the target memory (defaults to modify_size)
        :param modify_size: Size in bytes of each memory modification
        :param modify_type: The memory modification (IBV_COMP_MEM_ACTION_*)
        """
        super().__init__()
        self.attr.comp_mask = comp_mask
        self.attr.flags = flags
        self.attr.buf = buf.bufh if buf is not None else NULL
        self.attr.offset = offset
        self.attr.length = modify_size if length is None else length
        self.attr.modify_size = modify_size
        self.attr.modify_type = modify_type
        self.buf = buf

    @property
    def offset(self):
        return self.attr.offset

    @property
    def length(self):
        return self.attr.length

    @property
    def modify_size(self):
        return self.attr.modify_size

    @property
    def modify_type(self):
        return self.attr.modify_type


cdef class CompMemAction(CompAction):
    """Memory completion action, modifies application memory when triggered."""
    def __init__(self, Context ctx not None, CompMemActionInitAttr attr not None):
        super().__init__()
        self.mem_action = v.ibv_create_comp_mem_action(ctx.context, &attr.attr)
        if self.mem_action == NULL:
            raise PyverbsRDMAErrno('Failed to create comp mem action')
        self.action = &self.mem_action.comp_action
        self.ctx = ctx
        self.buf = attr.buf
        ctx.add_ref(self)

    def __dealloc__(self):
        self.close()

    cpdef close(self):
        if self.mem_action != NULL:
            rc = v.ibv_destroy_comp_action(&self.mem_action.comp_action)
            if rc:
                raise PyverbsRDMAError('Failed to destroy comp mem action', rc)
            self.mem_action = NULL
            self.action = NULL
            self.ctx = None
            self.pd = None
            self.buf = None
