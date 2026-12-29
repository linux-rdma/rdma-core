# SPDX-License-Identifier: (GPL-2.0 OR Linux-OpenIB)
# Copyright Amazon.com, Inc. or its affiliates. All rights reserved.

#cython: language_level=3

from pyverbs.base cimport PyverbsObject
from pyverbs.comp_action cimport CompAction
cimport pyverbs.libibverbs as v

cdef class CompMemActionInitAttr(PyverbsObject):
    cdef v.ibv_comp_mem_action_init_attr attr
    cdef object buf

cdef class CompMemAction(CompAction):
    cdef v.ibv_comp_mem_action *mem_action
    cdef object buf
    cpdef close(self)
