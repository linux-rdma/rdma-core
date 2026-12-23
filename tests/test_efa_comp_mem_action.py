# SPDX-License-Identifier: (GPL-2.0 OR Linux-OpenIB)
# Copyright Amazon.com, Inc. or its affiliates. All rights reserved.
"""
Test module for memory Completion Actions on EFA SRD QPs.
"""

import unittest

from pyverbs.libibverbs_enums import ibv_qp_create_send_ops_flags, ibv_wr_opcode, \
    ibv_wc_status, ibv_access_flags, ibv_comp_action_op

from tests.efa_base import EfaRDMATestCase, SRDResources
import tests.test_comp_mem_action as cma
import tests.utils as u


# Device completion statuses reported as the vendor error, see efa_io_defs.h
EFA_IO_COMP_STATUS_LOCAL_ERROR_UNSUPPORTED_OP = 3
EFA_IO_COMP_STATUS_LOCAL_ERROR_INVALID_ACTION = 16
EFA_IO_COMP_STATUS_REMOTE_ERROR_INVALID_ACTION = 17

SMOKE_WR_COUNT = 32

SEND_OPS = {
    'send': {
        'wr_opcode': ibv_wr_opcode.IBV_WR_SEND,
        'send_ops_flag': ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_SEND,
        'local_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND,
        'remote_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_RECV,
    },
    'rdma_read': {
        'wr_opcode': ibv_wr_opcode.IBV_WR_RDMA_READ,
        'send_ops_flag': ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_RDMA_READ,
        'local_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_READ,
        'remote_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_READ,
    },
    'rdma_write': {
        'wr_opcode': ibv_wr_opcode.IBV_WR_RDMA_WRITE,
        'send_ops_flag': ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_RDMA_WRITE,
        'local_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_WRITE,
        'remote_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE |
                      ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITHOUT_IMM,
    },
    'rdma_write_imm': {
        'wr_opcode': ibv_wr_opcode.IBV_WR_RDMA_WRITE_WITH_IMM,
        'send_ops_flag': ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_RDMA_WRITE_WITH_IMM,
        'local_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_WRITE,
        'remote_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE |
                      ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITH_IMM,
    },
}


class CompMemActionSRDResources(SRDResources):
    """SRD traffic resources with remote access to the MR."""
    QKEY = SRDResources.SRD_QKEY

    def create_mr(self):
        self.mr = u.create_custom_mr(self, ibv_access_flags.IBV_ACCESS_REMOTE_WRITE |
                                     ibv_access_flags.IBV_ACCESS_REMOTE_READ)


# The common base comes first so that its setUp runs after the EFA device check
class EfaCompMemActionTrafficBase(cma.CompMemActionTrafficBase, EfaRDMATestCase):
    """Memory completion action traffic over SRD."""
    RESOURCES = CompMemActionSRDResources
    SEND_OPS = SEND_OPS

    def check_unreported_wc(self, wc):
        self.assertEqual(wc.status, ibv_wc_status.IBV_WC_LOC_QP_OP_ERR,
                         f'status {wc.status}, vendor_err {wc.vendor_err}')
        self.assertEqual(wc.vendor_err, EFA_IO_COMP_STATUS_LOCAL_ERROR_UNSUPPORTED_OP)


class EfaCompMemActionTrafficTest(EfaCompMemActionTrafficBase, cma.CompMemActionTrafficTest):
    """Run the common traffic tests over SRD."""


class EfaCompMemActionNegativeTest(EfaCompMemActionTrafficBase):
    """Invalid actions fail the WR, valid traffic survives the failure."""
    OP = 'rdma_write'

    def setUp(self):
        super().setUp()
        if self.OP not in self.triggering_ops(local=True, remote=True):
            raise unittest.SkipTest(f'{self.OP} does not trigger local and remote actions')
        self.create_players()

    def assert_local_invalid(self, wc):
        self.assertEqual(wc.status, ibv_wc_status.IBV_WC_LOC_QP_OP_ERR,
                         f'status {wc.status}, vendor_err {wc.vendor_err}')
        self.assertEqual(wc.vendor_err, EFA_IO_COMP_STATUS_LOCAL_ERROR_INVALID_ACTION)

    def assert_remote_invalid(self, wc):
        self.assertEqual(wc.status, ibv_wc_status.IBV_WC_REM_INV_REQ_ERR,
                         f'status {wc.status}, vendor_err {wc.vendor_err}')
        self.assertEqual(wc.vendor_err, EFA_IO_COMP_STATUS_REMOTE_ERROR_INVALID_ACTION)

    def assert_invalid(self, wc, remote):
        if remote:
            self.assert_remote_invalid(wc)
        else:
            self.assert_local_invalid(wc)

    def assert_datapath_intact(self):
        """A freshly created action still fires on both sides."""
        local_id, local_buf = self.create_triggered_action(self.client)
        remote_id, remote_buf = self.create_triggered_action(self.server)
        self.post_with_actions(self.OP, local=local_id, remote=remote_id)
        cma.poll_action_target(local_buf, cma.action_target_value(cma.ACTION_DEFAULT_DATA))
        cma.poll_action_target(remote_buf, cma.action_target_value(cma.ACTION_DEFAULT_DATA))

    def post_with(self, trigger_id, remote):
        side = 'remote' if remote else 'local'
        return self.post_raw(self.OP, **{side: trigger_id})

    def stale_action(self, owner, remote):
        trigger_id, _ = self.create_triggered_action(owner)
        self.destroy_triggered_action(trigger_id)
        self.assert_invalid(self.post_with(trigger_id, remote), remote)
        self.assert_datapath_intact()

    def test_stale_local_action_rejected(self):
        """A destroyed local action fails the WR."""
        self.stale_action(self.client, remote=False)

    def test_stale_remote_action_rejected(self):
        """A destroyed remote action fails the WR."""
        self.stale_action(self.server, remote=True)

    def stale_action_after_slot_reuse(self, owner, remote):
        """
        Destroy an action and create another one, which recycles the slot
        with a new generation. The stale ID must fail and must not fire the
        new action.
        """
        stale_id, _ = self.create_triggered_action(owner)
        self.destroy_triggered_action(stale_id)
        new_id, new_buf = self.create_triggered_action(owner)
        self.assertNotEqual(new_id, stale_id)
        wc = self.post_with(stale_id, remote)
        self.assertEqual(cma.read_action_target(new_buf), cma.ACTION_TARGET_INIT,
                         f'stale ID {stale_id:#x} fired the action that recycled its slot '
                         f'({new_id:#x}); WR status {wc.status}, vendor_err {wc.vendor_err}')
        self.assert_invalid(wc, remote)
        side = 'remote' if remote else 'local'
        self.post_with_actions(self.OP, **{side: new_id})
        cma.poll_action_target(new_buf, cma.action_target_value(cma.ACTION_DEFAULT_DATA))

    def test_stale_local_action_rejected_after_slot_reuse(self):
        """A stale local ID fails even once its slot holds a new action."""
        self.stale_action_after_slot_reuse(self.client, remote=False)

    def test_stale_remote_action_rejected_after_slot_reuse(self):
        """A stale remote ID fails even once its slot holds a new action."""
        self.stale_action_after_slot_reuse(self.server, remote=True)

    def foreign_pd_action(self, owner, remote):
        trigger_id, buf = self.create_foreign_pd_action(owner)
        self.assert_invalid(self.post_with(trigger_id, remote), remote)
        self.assertEqual(cma.read_action_target(buf), cma.ACTION_TARGET_INIT)
        self.assert_datapath_intact()

    def test_foreign_pd_local_action_rejected(self):
        """A local action enabled on another PD than the QP's fails the WR."""
        self.foreign_pd_action(self.client, remote=False)

    def test_foreign_pd_remote_action_rejected(self):
        """A remote action enabled on another PD than the QP's fails the WR."""
        self.foreign_pd_action(self.server, remote=True)

    def unknown_trigger_ids(self, remote):
        """No action exists yet, so no trigger ID names one."""
        for trigger_id in [0, 1, self.caps.max_trigger_ids, 0xffffffff]:
            with self.subTest(trigger_id=hex(trigger_id)):
                self.assert_invalid(self.post_with(trigger_id, remote), remote)
        self.assert_datapath_intact()

    def test_unknown_local_trigger_ids_rejected(self):
        """Local trigger IDs that name no action fail the WR."""
        self.unknown_trigger_ids(remote=False)

    def test_unknown_remote_trigger_ids_rejected(self):
        """Remote trigger IDs that name no action fail the WR."""
        self.unknown_trigger_ids(remote=True)

    def destroy_under_traffic(self, owner, remote):
        """
        Post a burst of signaled WRs and destroy the action halfway. Each WR
        completes either successfully or with the invalid action error, and
        the QP is healthy afterwards.
        """
        trigger_id, _ = self.create_triggered_action(owner)
        side = 'remote' if remote else 'local'
        for i in range(SMOKE_WR_COUNT):
            if i == SMOKE_WR_COUNT // 2:
                self.destroy_triggered_action(trigger_id)
            qp = self.start_wr(self.OP, **{side: trigger_id})
            qp.wr_complete()
        outcomes = {}
        for _ in range(SMOKE_WR_COUNT):
            wc = cma.poll_raw_wc(self.client.cq)
            outcomes[wc.status] = outcomes.get(wc.status, 0) + 1
            if wc.status != ibv_wc_status.IBV_WC_SUCCESS:
                self.assert_invalid(wc, remote)
        self.assertGreater(outcomes.get(ibv_wc_status.IBV_WC_SUCCESS, 0), 0,
                           f'no WR completed before the destroy: {outcomes}')
        self.assert_datapath_intact()

    def test_destroy_local_action_under_traffic(self):
        """Destroying a local action with WRs in flight is survivable."""
        self.destroy_under_traffic(self.client, remote=False)

    def test_destroy_remote_action_under_traffic(self):
        """Destroying a remote action with WRs in flight is survivable."""
        self.destroy_under_traffic(self.server, remote=True)
