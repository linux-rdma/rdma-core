// SPDX-License-Identifier: GPL-2.0 or Linux-OpenIB
/*
 * Copyright Amazon.com, Inc. or its affiliates. All rights reserved.
 */

#include <infiniband/cmd_write.h>

int ibv_cmd_create_comp_cntr(struct ibv_context *context,
			     struct ibv_comp_cntr *comp_cntr,
			     struct ibv_command_buffer *link)
{
	DECLARE_COMMAND_BUFFER_LINK(cmdb, UVERBS_OBJECT_COMP_ACTION,
				    UVERBS_METHOD_COMP_CNTR_CREATE, 1, link);
	struct ib_uverbs_attr *handle;
	int ret;

	comp_cntr->context = context;

	handle = fill_attr_out_obj(cmdb, UVERBS_ATTR_COMP_CNTR_CREATE_HANDLE);

	ret = execute_ioctl(context, cmdb);
	if (ret)
		return errno;

	comp_cntr->handle = read_attr_obj(UVERBS_ATTR_COMP_CNTR_CREATE_HANDLE, handle);
	comp_cntr->comp_action = (struct ibv_comp_action){
		.context = context,
		.handle = comp_cntr->handle,
		.type = IBV_COMP_ACTION_TYPE_CNTR,
	};
	return 0;
}

int ibv_cmd_destroy_comp_action(struct ibv_comp_action *comp_action)
{
	DECLARE_COMMAND_BUFFER(cmdb, UVERBS_OBJECT_COMP_ACTION,
			       UVERBS_METHOD_COMP_ACTION_DESTROY, 1);
	int ret;

	fill_attr_in_obj(cmdb, UVERBS_ATTR_COMP_ACTION_DESTROY_HANDLE, comp_action->handle);

	ret = execute_ioctl(comp_action->context, cmdb);
	if (verbs_is_destroy_err(&ret))
		return ret;

	return 0;
}

static int ibv_icmd_modify_comp_cntr(struct ibv_comp_cntr *comp_cntr,
				     uint8_t entry, uint8_t op, uint64_t value)
{
	DECLARE_COMMAND_BUFFER(cmdb, UVERBS_OBJECT_COMP_ACTION, UVERBS_METHOD_COMP_CNTR_MODIFY, 4);

	fill_attr_in_obj(cmdb, UVERBS_ATTR_COMP_CNTR_MODIFY_HANDLE, comp_cntr->handle);
	fill_attr_const_in(cmdb, UVERBS_ATTR_COMP_CNTR_MODIFY_ENTRY, entry);
	fill_attr_const_in(cmdb, UVERBS_ATTR_COMP_CNTR_MODIFY_OP, op);
	fill_attr_in_uint64(cmdb, UVERBS_ATTR_COMP_CNTR_MODIFY_VALUE, value);

	return execute_ioctl(comp_cntr->context, cmdb);
}

int ibv_cmd_set_comp_cntr(struct ibv_comp_cntr *comp_cntr, uint64_t value)
{
	return ibv_icmd_modify_comp_cntr(comp_cntr, IB_UVERBS_COMP_CNTR_ENTRY_COMP,
					 IB_UVERBS_COMP_CNTR_MODIFY_OP_SET, value);
}

int ibv_cmd_set_err_comp_cntr(struct ibv_comp_cntr *comp_cntr, uint64_t value)
{
	return ibv_icmd_modify_comp_cntr(comp_cntr, IB_UVERBS_COMP_CNTR_ENTRY_ERR,
					 IB_UVERBS_COMP_CNTR_MODIFY_OP_SET, value);
}

int ibv_cmd_inc_comp_cntr(struct ibv_comp_cntr *comp_cntr, uint64_t amount)
{
	return ibv_icmd_modify_comp_cntr(comp_cntr, IB_UVERBS_COMP_CNTR_ENTRY_COMP,
					 IB_UVERBS_COMP_CNTR_MODIFY_OP_INC, amount);
}

int ibv_cmd_inc_err_comp_cntr(struct ibv_comp_cntr *comp_cntr, uint64_t amount)
{
	return ibv_icmd_modify_comp_cntr(comp_cntr, IB_UVERBS_COMP_CNTR_ENTRY_ERR,
					 IB_UVERBS_COMP_CNTR_MODIFY_OP_INC, amount);
}

static int ibv_icmd_read_comp_cntr(struct ibv_comp_cntr *comp_cntr,
				   uint8_t entry, uint64_t *value)
{
	DECLARE_COMMAND_BUFFER(cmdb, UVERBS_OBJECT_COMP_ACTION, UVERBS_METHOD_COMP_CNTR_READ, 3);

	fill_attr_in_obj(cmdb, UVERBS_ATTR_COMP_CNTR_READ_HANDLE, comp_cntr->handle);
	fill_attr_const_in(cmdb, UVERBS_ATTR_COMP_CNTR_READ_ENTRY, entry);
	fill_attr_out_ptr(cmdb, UVERBS_ATTR_COMP_CNTR_READ_RESP_VALUE, value);

	return execute_ioctl(comp_cntr->context, cmdb);
}

int ibv_cmd_read_comp_cntr(struct ibv_comp_cntr *comp_cntr, uint64_t *value)
{
	return ibv_icmd_read_comp_cntr(comp_cntr, IB_UVERBS_COMP_CNTR_ENTRY_COMP, value);
}

int ibv_cmd_read_err_comp_cntr(struct ibv_comp_cntr *comp_cntr, uint64_t *value)
{
	return ibv_icmd_read_comp_cntr(comp_cntr, IB_UVERBS_COMP_CNTR_ENTRY_ERR, value);
}

int ibv_cmd_qp_attach_comp_action(struct ibv_qp *qp, struct ibv_comp_action *comp_action,
				  struct ibv_qp_attach_comp_action_attr *attr)
{
	DECLARE_COMMAND_BUFFER(cmdb, UVERBS_OBJECT_QP, UVERBS_METHOD_QP_ATTACH_COMP_ACTION, 3);
	uint32_t op_mask = 0;

	fill_attr_in_obj(cmdb, UVERBS_ATTR_QP_ATTACH_COMP_ACTION_HANDLE, qp->handle);
	fill_attr_in_obj(cmdb, UVERBS_ATTR_QP_ATTACH_COMP_ACTION_ACTION_HANDLE,
			 comp_action->handle);

	if (attr->op_mask & IBV_COMP_ACTION_OP_SEND)
		op_mask |= IB_UVERBS_COMP_ACTION_OP_SEND;
	if (attr->op_mask & IBV_COMP_ACTION_OP_RECV)
		op_mask |= IB_UVERBS_COMP_ACTION_OP_RECV;
	if (attr->op_mask & IBV_COMP_ACTION_OP_RDMA_READ)
		op_mask |= IB_UVERBS_COMP_ACTION_OP_RDMA_READ;
	if (attr->op_mask & IBV_COMP_ACTION_OP_REMOTE_RDMA_READ)
		op_mask |= IB_UVERBS_COMP_ACTION_OP_REMOTE_RDMA_READ;
	if (attr->op_mask & IBV_COMP_ACTION_OP_RDMA_WRITE)
		op_mask |= IB_UVERBS_COMP_ACTION_OP_RDMA_WRITE;
	if (attr->op_mask & IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE)
		op_mask |= IB_UVERBS_COMP_ACTION_OP_REMOTE_RDMA_WRITE;
	if (attr->op_mask & IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITHOUT_IMM)
		op_mask |= IB_UVERBS_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITHOUT_IMM;
	if (attr->op_mask & IBV_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITH_IMM)
		op_mask |= IB_UVERBS_COMP_ACTION_OP_REMOTE_RDMA_WRITE_WITH_IMM;

	fill_attr_in_uint32(cmdb, UVERBS_ATTR_QP_ATTACH_COMP_ACTION_OP_MASK, op_mask);

	return execute_ioctl(qp->context, cmdb);
}

int ibv_cmd_comp_action_wr_trigger_enable(struct ibv_comp_action *comp_action,
					  struct ibv_comp_action_wr_trigger_attr *attr)
{
	DECLARE_COMMAND_BUFFER(cmdb, UVERBS_OBJECT_COMP_ACTION,
			       UVERBS_METHOD_COMP_ACTION_WR_TRIGGER_ENABLE, 3);
	uint32_t trigger_id;
	int ret;

	fill_attr_in_obj(cmdb, UVERBS_ATTR_COMP_ACTION_WR_TRIGGER_ENABLE_HANDLE,
			 comp_action->handle);
	fill_attr_in_obj(cmdb, UVERBS_ATTR_COMP_ACTION_WR_TRIGGER_ENABLE_PD_HANDLE,
			 attr->pd->handle);
	fill_attr_out_ptr(cmdb, UVERBS_ATTR_COMP_ACTION_WR_TRIGGER_ENABLE_RESP_TRIGGER_ID,
			  &trigger_id);

	ret = execute_ioctl(comp_action->context, cmdb);
	if (ret)
		return ret;

	comp_action->trigger_pd = attr->pd;
	comp_action->trigger_id = trigger_id;
	return 0;
}

int ibv_cmd_create_comp_mem_action(struct ibv_context *context,
				   struct ibv_comp_mem_action *mem_action,
				   struct ibv_comp_mem_action_init_attr *attr,
				   struct ibv_command_buffer *link)
{
	DECLARE_COMMAND_BUFFER_LINK(cmdb, UVERBS_OBJECT_COMP_ACTION,
				    UVERBS_METHOD_COMP_MEM_ACTION_CREATE, 4, link);
	struct ib_uverbs_buffer_desc buf_desc;
	struct ib_uverbs_attr *handle;
	int ret;

	switch (attr->modify_type) {
	case IBV_COMP_MEM_ACTION_SET_INITIATOR_OFF_VAL:
		fill_attr_const_in(cmdb, UVERBS_ATTR_COMP_MEM_ACTION_CREATE_MODIFY_TYPE,
				   IB_UVERBS_COMP_MEM_ACTION_MODIFY_SET_INITIATOR_OFF_VAL);
		break;
	default:
		return EOPNOTSUPP;
	}

	if (attr->buf) {
		if (!attr->length || attr->offset > attr->buf->size ||
		    attr->length > attr->buf->size - attr->offset)
			return EINVAL;

		fill_attr_in_buf_umem_va(cmdb, UVERBS_ATTR_COMP_MEM_ACTION_CREATE_BUF_UMEM,
					 &buf_desc, attr->buf,
					 (uint8_t *)attr->buf->addr + attr->offset,
					 attr->length);
	}

	fill_attr_in_uint32(cmdb, UVERBS_ATTR_COMP_MEM_ACTION_CREATE_MODIFY_SIZE,
			    attr->modify_size);
	handle = fill_attr_out_obj(cmdb, UVERBS_ATTR_COMP_MEM_ACTION_CREATE_HANDLE);

	ret = execute_ioctl(context, cmdb);
	if (ret)
		return ret;

	mem_action->comp_action = (struct ibv_comp_action){
		.context = context,
		.handle = read_attr_obj(UVERBS_ATTR_COMP_MEM_ACTION_CREATE_HANDLE, handle),
		.type = IBV_COMP_ACTION_TYPE_MEM,
	};
	return 0;
}
