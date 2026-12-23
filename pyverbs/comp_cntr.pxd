# SPDX-License-Identifier: (GPL-2.0 OR Linux-OpenIB)
# Copyright Amazon.com, Inc. or its affiliates. All rights reserved.

#cython: language_level=3

from pyverbs.base cimport PyverbsObject
from pyverbs.comp_action cimport CompAction
from pyverbs.device cimport Context
cimport pyverbs.libibverbs as v

cdef class CompCntrInitAttr(PyverbsObject):
    cdef v.ibv_comp_cntr_init_attr attr

cdef class CompCntr(CompAction):
    cdef v.ibv_comp_cntr *comp_cntr
    cpdef close(self)
