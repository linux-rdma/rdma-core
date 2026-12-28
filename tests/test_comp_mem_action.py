# SPDX-License-Identifier: (GPL-2.0 OR Linux-OpenIB)
# Copyright Amazon.com, Inc. or its affiliates. All rights reserved.
"""
Test module for memory Completion Actions.
"""

import unittest
import ctypes
import struct
import errno
import time

from pyverbs.libibverbs_enums import ibv_qp_create_send_ops_flags, ibv_wr_opcode, \
    ibv_send_flags, ibv_qp_type, ibv_wc_status, ibv_comp_action_cap_flags, \
    ibv_comp_action_type, ibv_comp_action_op
from pyverbs.comp_mem_action import CompMemAction, CompMemActionInitAttr
from pyverbs.qp import QPAttachCompActionAttr
from pyverbs.pyverbs_error import PyverbsRDMAError
from pyverbs.mr import Buf
from pyverbs.pd import PD
import pyverbs.device as d

from tests.base import RDMATestCase, UDResources
import tests.utils as u


# Sizes in bytes a memory completion action can modify
MODIFY_SIZES = [1, 2, 4]
# Action targets are 8 bytes, so that a store wider than the modify size is caught
ACTION_TARGET_SIZE = 8
# Pattern the targets hold before an action fires
ACTION_TARGET_INIT = 0xa5a5a5a5a5a5a5a5
# Operand the setters without a data argument trigger the action with
ACTION_DEFAULT_DATA = 0
ACTION_POLL_TIMEOUT = 3
# Time an action that must not fire is given to show up
ACTION_NOT_FIRED_WAIT = 0.1
EXHAUSTION_TEST_LIMIT = 4096


def query_comp_action_caps(ctx):
    try:
        return ctx.query_comp_action_caps()
    except PyverbsRDMAError as ex:
        if ex.error_code in [errno.EOPNOTSUPP, errno.EPROTONOSUPPORT]:
            raise unittest.SkipTest('Completion actions not supported')
        raise


def read_action_target(buf):
    return struct.unpack('Q', ctypes.string_at(buf.addr, ACTION_TARGET_SIZE))[0]


def init_action_target(buf):
    ctypes.memmove(buf.addr, struct.pack('Q', ACTION_TARGET_INIT), ACTION_TARGET_SIZE)


def action_target_value(value, offset=0, modify_size=4):
    """Expected target content once an action fired with the given operand."""
    mask = ((1 << (modify_size * 8)) - 1) << (offset * 8)
    return (ACTION_TARGET_INIT & ~mask) | ((value << (offset * 8)) & mask)


def action_data(value, offset=0):
    """WR data operand: value in the low 32 bits, target offset in the high 32 bits."""
    return (offset << 32) | (value & 0xffffffff)


def poll_action_target(buf, expected):
    """
    Busy-poll an action target until it holds the expected value. The order
    between the action and the CQE is unspecified, so the target is polled
    independently with a timeout.
    """
    deadline = time.perf_counter() + ACTION_POLL_TIMEOUT
    val = None
    while time.perf_counter() < deadline:
        val = read_action_target(buf)
        if val == expected:
            return
        time.sleep(0.001)
    raise AssertionError(f'Action target holds {val:#x}, expected {expected:#x}')


def poll_raw_wc(cq):
    """Poll a single completion and return it whatever its status."""
    deadline = time.perf_counter() + u.POLL_CQ_TIMEOUT
    while time.perf_counter() < deadline:
        npolled, wcs = cq.poll(1)
        if npolled:
            return wcs[0]
    raise AssertionError('Timed out waiting for a completion')


class CompMemActionTestCase(RDMATestCase):
    """
    Base class for memory completion action tests. Skips if not supported and
    owns the actions and target buffers the test creates.
    """
    def setUp(self):
        super().setUp()
        ctx = d.Context(name=self.dev_name)
        try:
            self.caps = query_comp_action_caps(ctx)
        finally:
            ctx.close()
        if not self.caps.max_mem_actions or not self.caps.max_trigger_ids:
            raise unittest.SkipTest('Memory completion actions not supported')
        self.actions = []
        self.action_bufs = []
        self.pds = []

    def tearDown(self):
        self.release_actions()
        super().tearDown()

    def release_actions(self):
        for action in reversed(self.actions):
            action.close()
        self.actions = []
        for buf in self.action_bufs:
            buf.close()
        self.action_bufs = []
        for pd in self.pds:
            pd.close()
        self.pds = []

    def alloc_target(self, pd, size=ACTION_TARGET_SIZE):
        buf = Buf(pd, size)
        init_action_target(buf)
        self.action_bufs.append(buf)
        return buf

    def create_action(self, ctx, pd, buf=None, modify_size=4, length=None, **kwargs):
        if buf is None:
            buf = self.alloc_target(pd)
        attr = CompMemActionInitAttr(buf=buf, modify_size=modify_size, length=length,
                                     **kwargs)
        action = CompMemAction(ctx, attr)
        self.actions.append(action)
        return action

    def destroy_action(self, action):
        action.close()
        self.actions.remove(action)


class CompMemActionAPITest(CompMemActionTestCase):
    """Memory completion action create, WR trigger enable and destroy."""
    def setUp(self):
        super().setUp()
        self.ctx = d.Context(name=self.dev_name)
        self.pd = PD(self.ctx)

    def tearDown(self):
        self.release_actions()
        self.pd.close()
        self.ctx.close()
        super().tearDown()

    def test_create_destroy_modify_sizes(self):
        """Create, enable and destroy an action of each modify size."""
        for modify_size in MODIFY_SIZES:
            with self.subTest(modify_size=modify_size):
                action = self.create_action(self.ctx, self.pd, modify_size=modify_size)
                self.assertEqual(action.action_type,
                                 ibv_comp_action_type.IBV_COMP_ACTION_TYPE_MEM)
                action.enable_wr_trigger(self.pd)
                self.destroy_action(action)

    def test_distinct_trigger_ids(self):
        """Trigger IDs are distinct across live actions."""
        actions = [self.create_action(self.ctx, self.pd) for _ in range(2)]
        ids = [action.enable_wr_trigger(self.pd) for action in actions]
        self.assertNotEqual(ids[0], ids[1])

    def test_enable_wr_trigger_twice(self):
        """WR triggering can be enabled once per action."""
        action = self.create_action(self.ctx, self.pd)
        action.enable_wr_trigger(self.pd)
        with self.assertRaises(PyverbsRDMAError) as ex:
            action.enable_wr_trigger(self.pd)
        self.assertEqual(ex.exception.error_code, errno.EBUSY)

    def test_bad_modify_type(self):
        """Unsupported modify types are rejected."""
        with self.assertRaises(PyverbsRDMAError) as ex:
            self.create_action(self.ctx, self.pd, modify_type=0x7f)
        self.assertEqual(ex.exception.error_code, errno.EOPNOTSUPP)

    def test_unknown_flags_rejected(self):
        """The flags field is reserved and must be zero."""
        with self.assertRaises(PyverbsRDMAError) as ex:
            self.create_action(self.ctx, self.pd, flags=1)
        self.assertEqual(ex.exception.error_code, errno.EOPNOTSUPP)

    def test_unknown_comp_mask_rejected(self):
        """Unknown comp_mask bits are rejected."""
        with self.assertRaises(PyverbsRDMAError) as ex:
            self.create_action(self.ctx, self.pd, comp_mask=1)
        self.assertEqual(ex.exception.error_code, errno.EOPNOTSUPP)

    def test_missing_buf_rejected(self):
        """A memory action needs a target buffer."""
        with self.assertRaises(PyverbsRDMAError) as ex:
            CompMemAction(self.ctx, CompMemActionInitAttr())
        self.assertEqual(ex.exception.error_code, errno.EINVAL)

    def test_bad_modify_size_rejected(self):
        """Modify sizes other than 1, 2 and 4 are rejected."""
        for modify_size in [0, 3, 8]:
            with self.subTest(modify_size=modify_size):
                with self.assertRaises(PyverbsRDMAError) as ex:
                    self.create_action(self.ctx, self.pd, modify_size=modify_size, length=8)
                self.assertEqual(ex.exception.error_code, errno.EINVAL)

    def test_range_outside_buf_rejected(self):
        """The target range must lie within the buffer."""
        with self.assertRaises(PyverbsRDMAError) as ex:
            self.create_action(self.ctx, self.pd, offset=ACTION_TARGET_SIZE, length=4)
        self.assertEqual(ex.exception.error_code, errno.EINVAL)

    def test_exhaustion(self):
        """Enabling actions beyond the device limit fails cleanly."""
        max_ids = self.caps.max_trigger_ids
        if max_ids > EXHAUSTION_TEST_LIMIT:
            raise unittest.SkipTest(f'max_trigger_ids ({max_ids}) too large for exhaustion test')
        buf = self.alloc_target(self.pd)
        with self.assertRaises(PyverbsRDMAError) as ex:
            for _ in range(max_ids + 1):
                action = self.create_action(self.ctx, self.pd, buf=buf)
                action.enable_wr_trigger(self.pd)
        self.assertEqual(ex.exception.error_code, errno.ENOMEM)
        self.assertEqual(len(self.actions), max_ids + 1)

    def test_qp_attach_rejected(self):
        """Memory actions can't be attached to a QP."""
        self.create_players(UDResources, qp_count=1)
        action = self.create_action(self.client.ctx, self.client.pd)
        attr = QPAttachCompActionAttr(op_mask=ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND)
        with self.assertRaises(PyverbsRDMAError) as ex:
            self.client.qps[0].attach_comp_action(action, attr)
        self.assertEqual(ex.exception.error_code, errno.EOPNOTSUPP)


class CompMemActionUDResources(UDResources):
    """UD traffic resources on an extended QP with the requested send ops."""
    QKEY = UDResources.UD_QKEY

    def __init__(self, dev_name, ib_port, gid_index, send_ops_flags, qp_count=1):
        self.send_ops_flags = send_ops_flags
        super().__init__(dev_name, ib_port, gid_index, qp_count=qp_count)

    def create_qps(self):
        u.create_qp_ex(self, ibv_qp_type.IBV_QPT_UD, self.send_ops_flags)


class CompMemActionTrafficBase(CompMemActionTestCase):
    """
    Two players with memory completion action helpers. The resources and the
    operations to run are class attributes so providers can run the traffic
    tests on their own QP type and operations. Each operation names the QP send
    ops flag that enables it and the completion events that trigger a local
    and a remote action it carries, any one of them being enough.
    """
    RESOURCES = CompMemActionUDResources
    RESOURCES_KWARGS = {}
    SEND_OPS = {
        'send': {
            'wr_opcode': ibv_wr_opcode.IBV_WR_SEND,
            'send_ops_flag': ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_SEND,
            'local_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_SEND,
            'remote_ops': ibv_comp_action_op.IBV_COMP_ACTION_OP_RECV,
        },
    }

    def setUp(self):
        super().setUp()
        if not self.caps.cap_flags & ibv_comp_action_cap_flags.IBV_COMP_ACTION_CAP_WR_TRIGGER:
            raise unittest.SkipTest('WR triggered completion actions not supported')
        self.client_ah = None
        self.server_ah = None

    def tearDown(self):
        self.release_actions()
        self.release_ahs()
        super().tearDown()

    def release_ahs(self):
        for ah in [self.client_ah, self.server_ah]:
            if ah:
                ah.close()
        self.client_ah = None
        self.server_ah = None

    def skip_unless_with_data(self):
        if not self.caps.cap_flags & \
                ibv_comp_action_cap_flags.IBV_COMP_ACTION_CAP_WR_TRIGGER_WITH_DATA:
            raise unittest.SkipTest('WR triggered completion actions with data not supported')

    def triggers(self, op_name, remote):
        """Whether an action on a WR of the operation is reported to fire."""
        ops = self.SEND_OPS[op_name]['remote_ops' if remote else 'local_ops']
        return bool(self.caps.mem_supported_wr_trigger_ops & ops)

    def triggering_ops(self, local=False, remote=False):
        """Operations whose WRs can trigger the requested actions, skip if none."""
        names = [name for name in self.SEND_OPS
                 if (not local or self.triggers(name, False)) and
                 (not remote or self.triggers(name, True))]
        if not names:
            raise unittest.SkipTest('No operation can trigger the requested actions')
        return names

    def create_players(self, action_flags=ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_COMP_ACTION,
                       **resource_args):
        """Create players whose QPs run all the operations in SEND_OPS."""
        send_ops_flags = action_flags
        for cfg in self.SEND_OPS.values():
            send_ops_flags |= cfg['send_ops_flag']
        super().create_players(self.RESOURCES, send_ops_flags=send_ops_flags,
                               **self.RESOURCES_KWARGS, **resource_args)
        # The device may resolve an incoming request through an AH on the
        # receiving QP's PD as well, so both sides get one
        self.client_ah = u.get_global_ah(self.client, self.gid_index, self.ib_port)
        self.server_ah = u.get_global_ah(self.server, self.gid_index, self.ib_port)

    def close_players(self):
        """Destroy the players and everything the test created on them."""
        self.release_actions()
        self.release_ahs()
        for player in [self.client, self.server]:
            player.ctx.close()
        self.client = None
        self.server = None

    def create_triggered_action(self, player, modify_size=4, length=None, pd=None):
        """
        Create a memory completion action on a player, enabled for WR
        triggering on the player's PD unless another one is given. Returns the
        trigger ID to post and the target buffer.
        """
        pd = pd or player.pd
        buf = self.alloc_target(pd)
        action = self.create_action(player.ctx, pd, buf=buf, modify_size=modify_size,
                                    length=length)
        return action.enable_wr_trigger(pd), buf

    def create_foreign_pd_action(self, player):
        """Create an action on a PD other than the one the player's QP belongs to."""
        pd = PD(player.ctx)
        self.pds.append(pd)
        return self.create_triggered_action(player, pd=pd)

    def destroy_triggered_action(self, trigger_id):
        for action in self.actions:
            if action.trigger_id == trigger_id:
                self.destroy_action(action)
                return
        raise ValueError(f'Unknown trigger ID {trigger_id:#x}')

    def is_ud(self):
        return self.server.qp.qp_type == ibv_qp_type.IBV_QPT_UD

    def start_wr(self, op_name, local=None, remote=None, local_data=None, remote_data=None):
        """Build a signaled WR of the operation carrying the requested actions."""
        client = self.client
        opcode = self.SEND_OPS[op_name]['wr_opcode']
        u.prepare_validate_data(client=client, server=self.server)
        if opcode in [ibv_wr_opcode.IBV_WR_SEND, ibv_wr_opcode.IBV_WR_RDMA_WRITE_WITH_IMM]:
            u.post_recv(self.server, u.get_recv_wr(self.server))
        qp = client.qps[0]
        qp.wr_start()
        qp.wr_id = 0x123
        qp.wr_flags = ibv_send_flags.IBV_SEND_SIGNALED
        if opcode == ibv_wr_opcode.IBV_WR_SEND:
            qp.wr_send()
        elif opcode == ibv_wr_opcode.IBV_WR_RDMA_WRITE:
            qp.wr_rdma_write(client.rkey, client.raddr)
        elif opcode == ibv_wr_opcode.IBV_WR_RDMA_WRITE_WITH_IMM:
            qp.wr_rdma_write_imm(client.rkey, client.raddr, u.IMM_DATA)
        elif opcode == ibv_wr_opcode.IBV_WR_RDMA_READ:
            qp.wr_rdma_read(client.rkey, client.raddr)
        else:
            raise ValueError(f'Unexpected opcode {opcode}')
        qp.wr_set_ud_addr(self.client_ah, client.rqps_num[0], client.QKEY)
        _, sge = u.get_send_elements(client, False, opcode=opcode)
        qp.wr_set_sge(sge)
        if local is not None:
            if local_data is None:
                qp.wr_set_local_comp_action(local)
            else:
                qp.wr_set_local_comp_action_with_data(local, local_data)
        if remote is not None:
            if remote_data is None:
                qp.wr_set_remote_comp_action(remote)
            else:
                qp.wr_set_remote_comp_action_with_data(remote, remote_data)
        return qp

    def post_with_actions(self, op_name, **actions):
        """Post a WR with actions and wait for its successful completion."""
        qp = self.start_wr(op_name, **actions)
        qp.wr_complete()
        u.poll_cq(self.client.cq)
        opcode = self.SEND_OPS[op_name]['wr_opcode']
        if opcode in [ibv_wr_opcode.IBV_WR_SEND, ibv_wr_opcode.IBV_WR_RDMA_WRITE_WITH_IMM]:
            u.poll_cq(self.server.cq)
        if opcode == ibv_wr_opcode.IBV_WR_RDMA_READ:
            msg_received = self.client.mr.read(self.client.msg_size, 0)
            u.validate(msg_received, False, self.client.msg_size)
            return
        offset = u.GRH_SIZE if opcode == ibv_wr_opcode.IBV_WR_SEND and self.is_ud() else 0
        msg_received = self.server.mr.read(self.client.msg_size, offset)
        u.validate(msg_received, True, self.client.msg_size)

    def post_raw(self, op_name, **actions):
        """Post a WR with actions and return the raw initiator completion."""
        qp = self.start_wr(op_name, **actions)
        qp.wr_complete()
        return poll_raw_wc(self.client.cq)

    def check_unreported_wc(self, wc):
        """
        Check the completion of a WR carrying an action it can't trigger. The
        API doesn't define it, providers that do override this.
        """

    def check_action_follows_caps(self, op_name, remote):
        """
        Post a WR of the operation with a local or a remote action. The action
        fires if the device reports the operation's trigger event, and never
        fires otherwise.
        """
        owner = self.server if remote else self.client
        trigger_id, buf = self.create_triggered_action(owner)
        side = 'remote' if remote else 'local'
        wc = self.post_raw(op_name, **{side: trigger_id})
        if self.triggers(op_name, remote):
            self.assertEqual(wc.status, ibv_wc_status.IBV_WC_SUCCESS,
                             f'status {wc.status}, vendor_err {wc.vendor_err}')
            poll_action_target(buf, action_target_value(ACTION_DEFAULT_DATA))
            return
        self.check_unreported_wc(wc)
        time.sleep(ACTION_NOT_FIRED_WAIT)
        self.assertEqual(read_action_target(buf), ACTION_TARGET_INIT,
                         f'{side} action on {op_name} fired, the device does not report it')


class CompMemActionTrafficTest(CompMemActionTrafficBase):
    """Traffic with local and remote memory completion actions."""
    def test_local_comp_action(self):
        """A local action writes the default operand on WR completion."""
        ops = self.triggering_ops(local=True)
        self.create_players()
        for op_name in ops:
            with self.subTest(op=op_name):
                trigger_id, buf = self.create_triggered_action(self.client)
                self.post_with_actions(op_name, local=trigger_id)
                poll_action_target(buf, action_target_value(ACTION_DEFAULT_DATA))

    def test_remote_comp_action(self):
        """A remote action writes the default operand at the target."""
        ops = self.triggering_ops(remote=True)
        self.create_players()
        for op_name in ops:
            with self.subTest(op=op_name):
                trigger_id, buf = self.create_triggered_action(self.server)
                self.post_with_actions(op_name, remote=trigger_id)
                poll_action_target(buf, action_target_value(ACTION_DEFAULT_DATA))

    def test_local_comp_action_with_data(self):
        """A local action carries an explicit operand."""
        self.skip_unless_with_data()
        ops = self.triggering_ops(local=True)
        self.create_players(ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_COMP_ACTION_WITH_DATA)
        for op_name in ops:
            with self.subTest(op=op_name):
                trigger_id, buf = self.create_triggered_action(self.client)
                self.post_with_actions(op_name, local=trigger_id,
                                       local_data=action_data(0x0badcafe))
                poll_action_target(buf, action_target_value(0x0badcafe))

    def test_remote_comp_action_with_data(self):
        """A remote action carries an explicit operand."""
        self.skip_unless_with_data()
        ops = self.triggering_ops(remote=True)
        self.create_players(ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_COMP_ACTION_WITH_DATA)
        for op_name in ops:
            with self.subTest(op=op_name):
                trigger_id, buf = self.create_triggered_action(self.server)
                self.post_with_actions(op_name, remote=trigger_id,
                                       remote_data=action_data(0xabcd1234))
                poll_action_target(buf, action_target_value(0xabcd1234))

    def test_both_comp_actions_modify_sizes(self):
        """Local and remote actions on one WR, across modify sizes."""
        self.skip_unless_with_data()
        ops = self.triggering_ops(local=True, remote=True)
        self.create_players(ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_COMP_ACTION_WITH_DATA)
        value = 0x11223344
        for op_name in ops:
            for modify_size in MODIFY_SIZES:
                with self.subTest(op=op_name, modify_size=modify_size):
                    local_id, local_buf = self.create_triggered_action(self.client, modify_size)
                    remote_id, remote_buf = self.create_triggered_action(self.server,
                                                                         modify_size)
                    self.post_with_actions(op_name, local=local_id, remote=remote_id,
                                           local_data=action_data(value),
                                           remote_data=action_data(value))
                    expected = action_target_value(value, modify_size=modify_size)
                    poll_action_target(local_buf, expected)
                    poll_action_target(remote_buf, expected)

    def test_remote_comp_action_offset(self):
        """The operand's high 32 bits select the offset in the target memory."""
        self.skip_unless_with_data()
        ops = self.triggering_ops(remote=True)
        self.create_players(ibv_qp_create_send_ops_flags.IBV_QP_EX_WITH_COMP_ACTION_WITH_DATA)
        for op_name in ops:
            with self.subTest(op=op_name):
                try:
                    trigger_id, buf = self.create_triggered_action(self.server, modify_size=2,
                                                                   length=ACTION_TARGET_SIZE)
                except PyverbsRDMAError as ex:
                    raise unittest.SkipTest(f'Device rejects a multi-entry target: {ex}')
                self.post_with_actions(op_name, remote=trigger_id,
                                       remote_data=action_data(0xbeef, offset=4))
                poll_action_target(buf, action_target_value(0xbeef, offset=4, modify_size=2))

    def test_comp_actions_follow_caps(self):
        """Actions fire on the operations the device reports and only on them."""
        for op_name in self.SEND_OPS:
            for remote in [False, True]:
                with self.subTest(op=op_name, remote=remote):
                    # A WR whose action can't be triggered may leave the QP
                    # unusable, so every case gets its own players
                    self.create_players()
                    try:
                        self.check_action_follows_caps(op_name, remote)
                    finally:
                        self.close_players()
