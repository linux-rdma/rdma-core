# SPDX-License-Identifier: (GPL-2.0 OR Linux-OpenIB)
# Copyright Amazon.com, Inc. or its affiliates. All rights reserved.
"""
Test module for Completion Counters.
"""

import unittest
import errno
import time

from pyverbs.comp_cntr import CompCntr, CompCntrInitAttr
from pyverbs.qp import QPAttachCompActionAttr, QPAttachCompCntrAttr
from pyverbs.libibverbs_enums import ibv_comp_action_op, ibv_comp_action_type, \
    ibv_comp_cntr_init_attr_mask, ibv_qp_attach_comp_cntr_op, ibv_wr_opcode, ibv_wc_status
from pyverbs.pyverbs_error import PyverbsRDMAError
from pyverbs.wr import RecvWR, SGE
from pyverbs.pd import PD
import pyverbs.device as d

from tests.base import RDMATestCase, UDResources
import tests.utils as u


ALL_OPS = [
    ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND,
    ibv_comp_action_op.IBV_COMP_ACTION_OP_RECV,
    ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_READ,
    ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_READ,
    ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_WRITE,
    ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE,
    ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITHOUT_IMM,
    ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITH_IMM,
]
SPECIFIC_REMOTE_WRITE_OPS = \
    ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITHOUT_IMM | \
    ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITH_IMM
CNTR_POLL_TIMEOUT = 3


def cntr_attr():
    return CompCntrInitAttr(
        comp_mask=ibv_comp_cntr_init_attr_mask.IBV_COMP_CNTR_INIT_ATTR_COMP_ACTION)


def attachable_ops(ops):
    """
    Drop the specific remote write types when remote writes as a group are
    set, since a single attach can't select both.
    """
    if ops & ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE:
        ops &= ~SPECIFIC_REMOTE_WRITE_OPS
    return ops


def attach_cntr(qp, cc, op_mask):
    qp.attach_comp_action(cc, QPAttachCompActionAttr(op_mask=op_mask))


def poll_cntr_err(cc, expected):
    """Poll the error count until it reaches the expected value."""
    deadline = time.perf_counter() + CNTR_POLL_TIMEOUT
    val = cc.read_err()
    while val != expected and time.perf_counter() < deadline:
        time.sleep(0.01)
        val = cc.read_err()
    return val


class CompCntrTestCase(RDMATestCase):
    """Base class for completion counter tests. Skips if not supported."""
    def setUp(self):
        super().setUp()
        ctx = d.Context(name=self.dev_name)
        try:
            self.caps = ctx.query_comp_action_caps()
        except PyverbsRDMAError as ex:
            if ex.error_code in [errno.EOPNOTSUPP, errno.EPROTONOSUPPORT]:
                raise unittest.SkipTest('Completion counters not supported')
            raise
        finally:
            ctx.close()
        if self.caps.max_cntr_actions == 0:
            raise unittest.SkipTest('Completion counters not supported')
        self.cntrs = []

    def create_cntr(self, ctx, attr=None):
        """
        Create a counter the test holds until the contexts close, so that it
        outlives the QPs it is attached to.
        """
        cc = CompCntr(ctx, attr or cntr_attr())
        self.cntrs.append(cc)
        return cc

    def skip_unless_attachable(self, op):
        if not self.caps.cntr_supported_qp_attach_ops & op:
            raise unittest.SkipTest(f'Counter attach on op {op} not supported')


class CompCntrAPITest(CompCntrTestCase):
    """Test completion counter create/destroy and basic operations."""

    def setUp(self):
        super().setUp()
        self.ctx = d.Context(name=self.dev_name)

    def tearDown(self):
        self.ctx.close()
        super().tearDown()

    def test_create_destroy(self):
        """A counter created as an action has the counter action type."""
        cc = CompCntr(self.ctx, cntr_attr())
        self.assertEqual(cc.action_type, ibv_comp_action_type.IBV_COMP_ACTION_TYPE_CNTR)
        cc.close()

    def check_set_read(self, setter, getter, value):
        cc = CompCntr(self.ctx, cntr_attr())
        try:
            getattr(cc, setter)(value)
        except PyverbsRDMAError as ex:
            if ex.error_code == errno.EOPNOTSUPP:
                raise unittest.SkipTest(f'{setter}() not supported')
            raise
        val = getattr(cc, getter)()
        self.assertEqual(val, value, f'Expected {value}, got {val}')
        cc.close()

    def test_set_and_read(self):
        """Set counter value and read it back."""
        self.check_set_read('set', 'read', 42)

    def test_set_err_and_read_err(self):
        """Set error counter value and read it back."""
        self.check_set_read('set_err', 'read_err', 7)

    def test_inc_and_read(self):
        """Increment counter and read it back."""
        self.check_set_read('inc', 'read', 5)

    def test_inc_err_and_read_err(self):
        """Increment error counter and read it back."""
        self.check_set_read('inc_err', 'read_err', 3)

    def test_query_caps(self):
        """The counter action capabilities report a counter range."""
        self.assertGreater(self.caps.cntr_max_value, 0)

    def test_wr_trigger(self):
        """WR triggering of counters follows the reported capabilities."""
        cc = CompCntr(self.ctx, cntr_attr())
        pd = PD(self.ctx)
        try:
            if self.caps.cntr_supported_wr_trigger_ops:
                cc.enable_wr_trigger(pd)
            else:
                with self.assertRaises(PyverbsRDMAError) as ex:
                    cc.enable_wr_trigger(pd)
                self.assertIn(ex.exception.error_code, [errno.EOPNOTSUPP, errno.EPROTONOSUPPORT])
        finally:
            cc.close()
            pd.close()


class CompCntrLegacyAPITest(CompCntrTestCase):
    """The completion counter specific caps and attach verbs."""

    def test_caps_match(self):
        """Counter capabilities agree with the counter action capabilities."""
        ctx = d.Context(name=self.dev_name)
        try:
            cntr_caps = ctx.query_comp_cntr_caps()
        finally:
            ctx.close()
        self.assertEqual(cntr_caps.max_counters, self.caps.max_cntr_actions)
        self.assertEqual(cntr_caps.max_value, self.caps.cntr_max_value)
        self.assertEqual(cntr_caps.supported_qp_attach_ops,
                         self.caps.cntr_supported_qp_attach_ops & ~SPECIFIC_REMOTE_WRITE_OPS)

    def test_send_counter(self):
        """A counter created and attached without the action verbs counts sends."""
        self.skip_unless_attachable(ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND)
        self.create_players(UDResources, qp_count=1)
        cc = self.create_cntr(self.client.ctx, CompCntrInitAttr())
        attr = QPAttachCompCntrAttr(
            op_mask=ibv_qp_attach_comp_cntr_op.IBV_QP_ATTACH_COMP_CNTR_OP_SEND)
        self.client.qps[0].attach_comp_cntr(cc, attr)
        u.traffic(**self.traffic_args)
        val = cc.read()
        self.assertEqual(val, self.iters, f'expected {self.iters}, got {val}')


class CompCntrAttachTest(CompCntrTestCase):
    """Test attaching completion counters to QPs."""

    def setUp(self):
        super().setUp()
        self.supported = attachable_ops(self.caps.cntr_supported_qp_attach_ops)
        if not self.supported:
            raise unittest.SkipTest('Counter QP attach not supported')
        self.create_players(UDResources, qp_count=1)

    def attach(self, op_mask, cc=None):
        cc = cc or self.create_cntr(self.client.ctx)
        attach_cntr(self.client.qps[0], cc, op_mask)
        return cc

    def test_attach_supported_ops(self):
        """Attach a counter for each supported op individually."""
        for op in ALL_OPS:
            if self.supported & op:
                with self.subTest(op=op):
                    self.attach(op)

    def test_attach_multiple_ops_single_counter(self):
        """Attach one counter for multiple ops at once."""
        self.attach(self.supported)

    def test_destroy_while_attached(self):
        """Cannot destroy a counter that is still attached to a QP."""
        cc = self.attach(self.supported)
        with self.assertRaises(PyverbsRDMAError) as ex:
            cc.close()
        self.assertEqual(ex.exception.error_code, errno.EBUSY)

    def test_attach_same_event_twice(self):
        """Cannot attach a second counter to the same event on a QP."""
        self.attach(self.supported)
        with self.assertRaises(PyverbsRDMAError) as ex:
            self.attach(self.supported)
        self.assertEqual(ex.exception.error_code, errno.EBUSY)

    def test_detach_on_qp_destroy(self):
        """Destroying a QP detaches counters, allowing counter destruction."""
        cc = self.attach(self.supported)
        self.client.qps[0].close()
        self.client.qps.clear()
        cc.close()

    def test_attach_unsupported_op_rejected(self):
        """Attaching a counter for an op the device doesn't report fails."""
        unsupported = [op for op in ALL_OPS
                       if not self.caps.cntr_supported_qp_attach_ops & op]
        if not unsupported:
            raise unittest.SkipTest('All ops supported, cannot test rejection')
        for op in unsupported:
            with self.subTest(op=op):
                with self.assertRaises(PyverbsRDMAError) as ex:
                    self.attach(op)
                self.assertIn(ex.exception.error_code, [errno.EINVAL, errno.EOPNOTSUPP])

    def test_remote_write_conflicts_with_specific_types(self):
        """Remote writes as a group conflict with the specific remote write types."""
        self.skip_unless_attachable(ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE)
        self.attach(ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE)
        for op in [ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITHOUT_IMM,
                   ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITH_IMM]:
            # An op the device doesn't report may be rejected as unsupported first
            errnos = [errno.EBUSY]
            if not self.caps.cntr_supported_qp_attach_ops & op:
                errnos += [errno.EINVAL, errno.EOPNOTSUPP]
            with self.subTest(op=op):
                with self.assertRaises(PyverbsRDMAError) as ex:
                    self.attach(op)
                self.assertIn(ex.exception.error_code, errnos)


class CompCntrTrafficTest(CompCntrTestCase):
    """
    Test completion counters count correctly with traffic. The resources and
    the ops to run are class attributes so providers can run the tests on
    their own QP type and operations.
    """
    RESOURCES = UDResources
    RESOURCES_KWARGS = {'qp_count': 1}
    NEW_SEND = False
    SEND_OPS = {
        'send': {
            'wr_opcode': ibv_wr_opcode.IBV_WR_SEND,
            'comp_action_op': ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND,
            'use_rdma_traffic': False,
        },
    }

    def _run_traffic(self, client, server, op_name, iters):
        """Run traffic of the given type."""
        cfg = self.SEND_OPS[op_name]
        traffic_args = {'client': client, 'server': server, 'iters': iters,
                        'gid_idx': self.gid_index, 'port': self.ib_port}
        if cfg['use_rdma_traffic']:
            if op_name == 'rdma_read':
                server.mr.write('s' * server.msg_size, server.msg_size)
            u.rdma_traffic(**traffic_args, new_send=self.NEW_SEND,
                           send_op=cfg['wr_opcode'])
        else:
            u.traffic(**traffic_args, new_send=self.NEW_SEND,
                      send_op=cfg['wr_opcode'])

    def test_send_counter(self):
        """Attach SEND counter, run traffic, verify count."""
        op = ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND
        self.skip_unless_attachable(op)
        self.create_players(self.RESOURCES, **self.RESOURCES_KWARGS)
        cc = self.create_cntr(self.client.ctx)
        attach_cntr(self.client.qps[0], cc, op)
        self._run_traffic(self.client, self.server, 'send', self.iters)
        val = cc.read()
        self.assertEqual(val, self.iters, f'[send] expected {self.iters}, got {val}')

    def test_recv_counter(self):
        """Attach RECV counter, run traffic, verify count."""
        op = ibv_comp_action_op.IBV_COMP_ACTION_OP_RECV
        self.skip_unless_attachable(op)
        self.create_players(self.RESOURCES, **self.RESOURCES_KWARGS)
        cc = self.create_cntr(self.server.ctx)
        attach_cntr(self.server.qps[0], cc, op)
        self._run_traffic(self.client, self.server, 'send', self.iters)
        val = cc.read()
        self.assertEqual(val, self.iters, f'[recv] expected {self.iters}, got {val}')

    def test_count_all_ops_single_counter(self):
        """1 counter attached for all supported ops. Run each op type
        separately, verify cumulative count after each."""
        supported = self.caps.cntr_supported_qp_attach_ops
        self.create_players(self.RESOURCES, **self.RESOURCES_KWARGS)

        op_mask = 0
        for cfg in self.SEND_OPS.values():
            op_mask |= cfg['comp_action_op']
        op_mask &= supported
        if not op_mask:
            raise unittest.SkipTest('No supported ops to attach')
        cc = self.create_cntr(self.client.ctx)
        attach_cntr(self.client.qps[0], cc, op_mask)

        expected = 0
        for op_name, cfg in self.SEND_OPS.items():
            if not (supported & cfg['comp_action_op']):
                continue
            self._run_traffic(self.client, self.server, op_name, self.iters)
            expected += self.iters
            val = cc.read()
            self.assertEqual(val, expected,
                             f'[all_ops] After {op_name}: expected {expected}, got {val}')

    def test_count_all_ops_per_op_counters(self):
        """1 QP -> many counters (one per op). Verify each counts only its op."""
        supported = self.caps.cntr_supported_qp_attach_ops
        self.create_players(self.RESOURCES, **self.RESOURCES_KWARGS)

        # Attach a separate counter for each unique op in SEND_OPS
        self.counters = {}
        attached_ops = set()
        for op_name, cfg in self.SEND_OPS.items():
            op = cfg['comp_action_op']
            if not (supported & op) or op in attached_ops:
                continue
            cc = self.create_cntr(self.client.ctx)
            attach_cntr(self.client.qps[0], cc, op)
            self.counters[op_name] = cc
            attached_ops.add(op)
        if not self.counters:
            raise unittest.SkipTest('No supported ops to attach')

        for op_name, cfg in self.SEND_OPS.items():
            if supported & cfg['comp_action_op']:
                self._run_traffic(self.client, self.server, op_name, self.iters)

        # Each counter counts all traffic runs that share its op
        for cntr_name, cc in self.counters.items():
            cntr_op = self.SEND_OPS[cntr_name]['comp_action_op']
            expected = sum(self.iters for cfg in self.SEND_OPS.values()
                           if cfg['comp_action_op'] == cntr_op)
            val = cc.read()
            self.assertEqual(val, expected,
                             f'[per_op] {cntr_name}: expected {expected}, got {val}')

    def test_wraparound(self):
        """Set counter near max value, run traffic, verify wraparound."""
        op = ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND
        self.skip_unless_attachable(op)
        self.create_players(self.RESOURCES, **self.RESOURCES_KWARGS)
        cc = self.create_cntr(self.client.ctx)
        attach_cntr(self.client.qps[0], cc, op)

        max_val = self.caps.cntr_max_value
        near_max = max_val - 5
        cc.set(near_max)
        val = cc.read()
        self.assertEqual(val, near_max, f'[wraparound] set failed: expected {near_max}, got {val}')

        self._run_traffic(self.client, self.server, 'send', self.iters)
        val = cc.read()
        expected = (near_max + self.iters) % (max_val + 1)
        self.assertEqual(val, expected,
                         f'[wraparound] expected {expected}, got {val} '
                         f'(max={max_val}, set={near_max}, sent={self.iters})')

    def test_recv_err_counter(self):
        """A message landing in a receive buffer outside its MR counts as a recv error."""
        op = ibv_comp_action_op.IBV_COMP_ACTION_OP_RECV
        self.skip_unless_attachable(op)
        self.create_players(self.RESOURCES, **self.RESOURCES_KWARGS)
        cc = self.create_cntr(self.server.ctx)
        attach_cntr(self.server.qps[0], cc, op)
        cc.set(0)
        cc.set_err(0)

        server = self.server
        bad_addr = server.mr.buf + 1024 * 1024
        recv_wr = RecvWR(sg=[SGE(bad_addr, server.msg_size + u.GRH_SIZE, server.mr.lkey)],
                         num_sge=1)
        server.qps[0].post_recv(recv_wr, None)

        # The send completion isn't polled, its status depends on the QP type
        ah = u.get_global_ah(self.client, self.gid_index, self.ib_port) \
            if u.is_datagram_qp(self.client) else None
        send_wr, sge = u.get_send_elements(self.client, False)
        try:
            u.send(self.client, sge if self.NEW_SEND else send_wr, ibv_wr_opcode.IBV_WR_SEND,
                   new_send=self.NEW_SEND, ah=ah)
            wc = None
            deadline = time.perf_counter() + u.POLL_CQ_TIMEOUT
            while wc is None and time.perf_counter() < deadline:
                npolled, wcs = server.cq.poll(1)
                if npolled:
                    wc = wcs[0]
            self.assertIsNotNone(wc, 'No recv completion')
            self.assertNotEqual(wc.status, ibv_wc_status.IBV_WC_SUCCESS)
            val = poll_cntr_err(cc, 1)
            self.assertEqual(val, 1, f'[recv_err] expected err=1, got {val}')
        finally:
            if ah:
                ah.close()
