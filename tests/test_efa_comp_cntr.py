# SPDX-License-Identifier: (GPL-2.0 OR Linux-OpenIB)
# Copyright Amazon.com, Inc. or its affiliates. All rights reserved.
"""
Test module for EFA Completion Counters with traffic.
"""

import ctypes
import struct
import time

from pyverbs.libibverbs_enums import ibv_qp_create_send_ops_flags, ibv_wr_opcode, \
    ibv_comp_action_op, ibv_access_flags, ibv_send_flags
from pyverbs.wr import SGE
from pyverbs.addr import AHAttr, GlobalRoute, AH
import pyverbs.providers.efa.efadv as efa

from tests.efa_base import EfaRDMATestCase, SRDResources
import tests.test_comp_cntr as cct
import tests.utils as u


SEND_OPS = {
    'send': {
        'send_ops_flag': ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_SEND,
        'wr_opcode': ibv_wr_opcode.IBV_WR_SEND,
        'comp_action_op': ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND,
        'use_rdma_traffic': False,
    },
    'rdma_write': {
        'send_ops_flag': ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_RDMA_WRITE,
        'wr_opcode': ibv_wr_opcode.IBV_WR_RDMA_WRITE,
        'comp_action_op': ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_WRITE,
        'use_rdma_traffic': True,
    },
    'rdma_write_imm': {
        'send_ops_flag': ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_RDMA_WRITE_WITH_IMM,
        'wr_opcode': ibv_wr_opcode.IBV_WR_RDMA_WRITE_WITH_IMM,
        'comp_action_op': ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_WRITE,
        'use_rdma_traffic': False,
    },
    'rdma_read': {
        'send_ops_flag': ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_RDMA_READ,
        'wr_opcode': ibv_wr_opcode.IBV_WR_RDMA_READ,
        'comp_action_op': ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_READ,
        'use_rdma_traffic': True,
    },
}

CLIENT_OPS = (ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND |
              ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_READ |
              ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_WRITE)


class CompCntrAllOpsResources(SRDResources):
    """SRD resources with all send ops enabled for comp_cntr traffic tests."""
    def __init__(self, dev_name, ib_port, gid_index, qp_count=1):
        send_ops = (ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_SEND |
                    ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_RDMA_READ |
                    ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_RDMA_WRITE |
                    ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_RDMA_WRITE_WITH_IMM)
        super().__init__(dev_name, ib_port, gid_index,
                         send_ops_flags=send_ops, qp_count=qp_count)

    def create_mr(self):
        additional = (ibv_access_flags.IBV_ACCESS_REMOTE_READ |
                      ibv_access_flags.IBV_ACCESS_REMOTE_WRITE)
        self.mr = u.create_custom_mr(self, additional)


# The common base comes first so that its setUp runs after the EFA device check
class EfaCompCntrTestCase(cct.CompCntrTestCase, EfaRDMATestCase):
    """Base class for EFA completion counter tests. Skips if not supported."""


# The common base comes first so that its setUp runs after the EFA device check
class EfaCompCntrSRDTrafficTest(cct.CompCntrTrafficTest, EfaRDMATestCase):
    """Run common traffic tests with SRD resources including RDMA ops."""
    RESOURCES = CompCntrAllOpsResources
    RESOURCES_KWARGS = {'qp_count': 1}
    NEW_SEND = True
    SEND_OPS = SEND_OPS


class EfaCompCntrTrafficTest(EfaCompCntrTestCase):
    """Test completion counters count correctly with SRD traffic."""

    def _run_traffic(self, client, server, op_name, iters):
        """Run traffic of the given type."""
        cfg = SEND_OPS[op_name]
        traffic_args = {'client': client, 'server': server, 'iters': iters,
                        'gid_idx': self.gid_index, 'port': self.ib_port}
        if cfg['use_rdma_traffic']:
            if op_name == 'rdma_read':
                server.mr.write('s' * server.msg_size, server.msg_size)
            u.rdma_traffic(**traffic_args, new_send=True,
                           send_op=cfg['wr_opcode'])
        else:
            u.traffic(**traffic_args, new_send=True,
                      send_op=cfg['wr_opcode'])

    def test_count_all_ops_single_counter(self):
        """1 QP -> 1 counter (all ops). Verify cumulative count."""
        self.create_players(CompCntrAllOpsResources, qp_count=1)

        cc = self.create_cntr(self.client.ctx)
        cct.attach_cntr(self.client.qps[0], cc, CLIENT_OPS)
        cc.set(0)

        expected = 0
        for op_name in SEND_OPS:
            self._run_traffic(self.client, self.server, op_name, self.iters)
            expected += self.iters
            val = cc.read()
            self.assertEqual(val, expected,
                             f'[single_counter] After {op_name}: '
                             f'expected {expected}, got {val}')

    def test_count_all_ops_per_op_counters(self):
        """1 QP -> many counters (one per event type). Verify each counts
        only its op."""
        self.create_players(CompCntrAllOpsResources, qp_count=1)

        supported = self.caps.cntr_supported_qp_attach_ops
        client_ops = {
            'send': ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND,
            'rdma_read': ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_READ,
            'rdma_write': ibv_comp_action_op.IBV_COMP_ACTION_OP_RDMA_WRITE,
        }
        client_counters = {}
        for name, op_mask in client_ops.items():
            if not (supported & op_mask):
                continue
            cc = self.create_cntr(self.client.ctx)
            cct.attach_cntr(self.client.qps[0], cc, op_mask)
            cc.set(0)
            client_counters[name] = cc

        server_ops = {
            'recv': ibv_comp_action_op.IBV_COMP_ACTION_OP_RECV,
            'remote_rdma_write': ibv_comp_action_op.IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE,
        }
        server_counters = {}
        for name, op_mask in server_ops.items():
            if not (supported & op_mask):
                continue
            cc = self.create_cntr(self.server.ctx)
            cct.attach_cntr(self.server.qps[0], cc, op_mask)
            cc.set(0)
            server_counters[name] = cc

        for op_name in SEND_OPS:
            self._run_traffic(self.client, self.server, op_name, self.iters)

        expected_write = self.iters * 2
        expected = {
            'send': self.iters,
            'rdma_read': self.iters,
            'rdma_write': expected_write,
        }
        for name, cc in client_counters.items():
            val = cc.read()
            self.assertEqual(val, expected[name],
                             f'[per_op] client {name}: expected {expected[name]}, got {val}')
        expected = {
            'recv': self.iters,
            'remote_rdma_write': expected_write,
        }
        for name, cc in server_counters.items():
            val = cc.read()
            self.assertEqual(val, expected[name],
                             f'[per_op] server {name}: expected {expected[name]}, got {val}')

    def test_count_all_ops_multi_qp_single_counter(self):
        """Many QPs -> 1 counter. Verify counter accumulates across all QPs."""
        qp_count = 4
        self.create_players(CompCntrAllOpsResources, qp_count=qp_count)

        cc = self.create_cntr(self.client.ctx)
        for i in range(qp_count):
            cct.attach_cntr(self.client.qps[i], cc, CLIENT_OPS)
        cc.set(0)

        expected = 0
        for op_name, cfg in SEND_OPS.items():
            self._run_traffic(self.client, self.server, op_name, self.iters)
            if cfg['use_rdma_traffic']:
                expected += self.iters
            else:
                expected += self.iters * qp_count
            val = cc.read()
            self.assertEqual(val, expected,
                             f'[multi_qp] After {op_name}: expected '
                             f'{expected}, got {val}')


class EfaCompCntrErrorCounterTest(EfaCompCntrTestCase):
    """Test error counter increments on failed send completions."""

    def test_send_err_counter(self):
        """Send to bogus QP triggers send error counter."""
        self.create_players(
            SRDResources,
            send_ops_flags=ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_SEND,
            qp_count=1)

        cc = self.create_cntr(self.client.ctx)
        cct.attach_cntr(self.client.qps[0], cc, ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND)
        cc.set(0)
        cc.set_err(0)

        gr = self.client.ctx.query_gid(self.ib_port, self.gid_index)
        gro = GlobalRoute(dgid=gr, sgid_index=self.gid_index)
        ah_attr = AHAttr(gr=gro, is_global=1, port_num=self.ib_port)
        ah = AH(self.client.pd, attr=ah_attr)

        sge = SGE(self.client.mr.buf, self.client.msg_size,
                  self.client.mr.lkey)
        qp = self.client.qps[0]
        qp.wr_start()
        qp.wr_id = 1
        qp.wr_flags = ibv_send_flags.IBV_SEND_SIGNALED
        qp.wr_send()
        qp.wr_set_sge(sge)
        qp.wr_set_ud_addr(ah, 0xFFFF, SRDResources.SRD_QKEY)
        qp.wr_complete()

        time.sleep(2)
        self.client.cq.poll(1)

        self.assertEqual(cc.read_err(), 1,
                         f'[send_err] expected err=1, got {cc.read_err()}')


class CompCntrExternalMemTest(EfaCompCntrTestCase):
    """Test completion counter with EFA external memory (user-supplied VA)."""

    def test_ext_mem_counter_with_traffic(self):
        """Create counter with external memory VA, run traffic, verify both
        API read and direct memory read return the same value."""
        self.create_players(
            SRDResources,
            send_ops_flags=ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_SEND,
            qp_count=1)

        comp_buf = ctypes.create_string_buffer(64)
        comp_addr = ctypes.addressof(comp_buf)

        efa_attr = efa.EfaCompCntrInitAttr()
        efa_attr.set_comp_ext_mem_va(comp_addr)
        cc = efa.EfaCompCntr(self.client.ctx, cct.cntr_attr(), efa_attr)
        self.cntrs.append(cc)

        cct.attach_cntr(self.client.qps[0], cc, ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND)
        cc.set(0)

        u.traffic(**self.traffic_args, new_send=True,
                  send_op=ibv_wr_opcode.IBV_WR_SEND)

        api_val = cc.read()
        self.assertEqual(api_val, self.iters,
                         f'[ext_mem] api read: expected {self.iters}, '
                         f'got {api_val}')

        buf_val = struct.unpack_from('<I', comp_buf, 0)[0]
        self.assertEqual(buf_val, api_val,
                         f'[ext_mem] buffer should match api: buf={buf_val}, '
                         f'api={api_val}')
