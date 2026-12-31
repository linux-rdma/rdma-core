// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/*
 * Copyright (c) 2022, Microsoft Corporation. All rights reserved.
 */

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <util/compiler.h>
#include <util/util.h>
#include <sys/mman.h>

#include <infiniband/driver.h>

#include <infiniband/kern-abi.h>
#include <rdma/mana-abi.h>
#include <kernel-abi/mana-abi.h>

#include "mana.h"
#include "rollback.h"
#include "doorbells.h"

DECLARE_DRV_CMD(mana_create_qp, IB_USER_VERBS_CMD_CREATE_QP, mana_ib_create_qp,
		mana_ib_create_qp_resp);

DECLARE_DRV_CMD(mana_create_qp_ex, IB_USER_VERBS_EX_CMD_CREATE_QP,
		mana_ib_create_qp_rss, mana_ib_create_qp_rss_resp);

DECLARE_DRV_CMD(mana_create_rc_qp, IB_USER_VERBS_CMD_CREATE_QP,
		mana_ib_create_rc_qp, mana_ib_create_rc_qp_resp);

DECLARE_DRV_CMD(mana_create_uc_qp, IB_USER_VERBS_CMD_CREATE_QP,
		mana_ib_create_uc_qp, mana_ib_create_uc_qp_resp);

DECLARE_DRV_CMD(mana_modify_qp_ex, IB_USER_VERBS_EX_CMD_MODIFY_QP,
		mana_ib_modify_qp, mana_ib_modify_qp_resp);

static struct ibv_qp *mana_create_qp_raw(struct ibv_pd *ibpd,
					 struct ibv_qp_init_attr *attr)
{
	int ret;
	struct mana_cq *cq;
	struct mana_qp *qp;
	struct mana_pd *pd = container_of(ibpd, struct mana_pd, ibv_pd);
	struct mana_parent_domain *mpd;
	uint32_t port, wqe_size;

	struct mana_create_qp qp_cmd = {};
	struct mana_create_qp_resp qp_resp = {};
	struct mana_ib_create_qp *qp_cmd_drv;
	struct mana_ib_create_qp_resp *qp_resp_drv;

	struct mana_context *ctx = to_mctx(ibpd->context);

	/* This is a RAW QP, pd is a parent domain with port number */
	if (!pd->mprotection_domain) {
		verbs_err(verbs_get_ctx(ibpd->context),
			  "Create RAW QP should use parent domain\n");
		errno = EINVAL;
		return NULL;
	}

	mpd = container_of(pd, struct mana_parent_domain, mpd);
	port = (uint32_t)(uintptr_t)mpd->pd_context;

	cq = container_of(attr->send_cq, struct mana_cq, ibcq);

	qp = calloc(1, sizeof(*qp));
	if (!qp)
		return NULL;

	/* The provider needs the long TX OOB when the vport offset, returned only
	 * after creation, exceeds 255. External buffers keep the short-OOB size
	 * to preserve the old behaviour for DPDK.
	 */
	if (ctx->extern_alloc.alloc && ctx->extern_alloc.free)
		wqe_size = get_wqe_size(attr->cap.max_send_sge);
	else
		wqe_size = get_large_wqe_size(attr->cap.max_send_sge, 0);
	qp->raw_qp.sq.size = align_hw_size(attr->cap.max_send_wr * wqe_size);
	qp->raw_qp.sq.buffer = mana_alloc_buf(ctx, qp->raw_qp.sq.size,
					      &qp->buf_external);
	if (!qp->raw_qp.sq.buffer) {
		errno = ENOMEM;
		goto free_qp;
	}

	qp->raw_qp.sq.db_page = ctx->db_page;

	if (create_shadow_queue(&qp->shadow_sq, attr->cap.max_send_wr,
				sizeof(struct shadow_wqe_header))) {
		errno = ENOMEM;
		goto free_buf;
	}

	pthread_spin_init(&qp->sq_lock, PTHREAD_PROCESS_PRIVATE);

	qp_cmd_drv = &qp_cmd.drv_payload;
	qp_resp_drv = &qp_resp.drv_payload;

	qp_cmd_drv->sq_buf_addr = (uintptr_t)qp->raw_qp.sq.buffer;
	qp_cmd_drv->sq_buf_size = qp->raw_qp.sq.size;
	qp_cmd_drv->port = port;

	ret = ibv_cmd_create_qp(ibpd, &qp->ibqp.qp, attr, &qp_cmd.ibv_cmd,
				sizeof(qp_cmd), &qp_resp.ibv_resp,
				sizeof(qp_resp));
	if (ret) {
		verbs_err(verbs_get_ctx(ibpd->context), "Create QP failed\n");
		errno = ret;
		goto destroy_shadow;
	}

	qp->raw_qp.sq.id = qp_resp_drv->sqid;
	qp->raw_qp.tx_vp_offset = qp_resp_drv->tx_vp_offset;
	qp->raw_qp.send_wqe_count = attr->cap.max_send_wr;
	qp->sq_sig_all = attr->sq_sig_all;
	/* The kernel does not number raw QPs, so the queue id names it, as for RNIC */
	qp->ibqp.qp.qp_num = qp->raw_qp.sq.id;

	cq->cqid = qp_resp_drv->cqid;
	mana_cq_set_owner(&cq->ibcq, qp, NULL);

	return &qp->ibqp.qp;

destroy_shadow:
	pthread_spin_destroy(&qp->sq_lock);
	destroy_shadow_queue(&qp->shadow_sq);
free_buf:
	mana_free_buf(ctx, qp->raw_qp.sq.buffer, qp->raw_qp.sq.size,
		      qp->buf_external);
free_qp:
	free(qp);
	return NULL;
}

static int mana_store_qid(struct mana_table *qp_table, struct mana_qp *qp, uint32_t qid)
{
	uint32_t tbl_idx, tbl_off;
	int ret = 0;

	tbl_idx = qid >> MANA_QP_TABLE_SHIFT;
	tbl_off = qid & MANA_QP_TABLE_MASK;

	if (qp_table[tbl_idx].refcnt == 0) {
		qp_table[tbl_idx].table =
			calloc(MANA_QP_TABLE_SIZE, sizeof(struct mana_qp *));
		if (!qp_table[tbl_idx].table) {
			ret = ENOMEM;
			goto out;
		}
	}

	if (qp_table[tbl_idx].table[tbl_off]) {
		ret = EBUSY;
		goto out;
	}

	qp_table[tbl_idx].table[tbl_off] = qp;
	qp_table[tbl_idx].refcnt++;

out:
	return ret;
}

static void mana_remove_qid(struct mana_table *qp_table, uint32_t qid)
{
	uint32_t tbl_idx, tbl_off;

	tbl_idx = qid >> MANA_QP_TABLE_SHIFT;
	tbl_off = qid & MANA_QP_TABLE_MASK;

	qp_table[tbl_idx].table[tbl_off] = NULL;
	qp_table[tbl_idx].refcnt--;

	if (qp_table[tbl_idx].refcnt == 0) {
		free(qp_table[tbl_idx].table);
		qp_table[tbl_idx].table = NULL;
	}
}

static int mana_store_qp(struct mana_context *ctx, struct mana_qp *qp)
{
	struct mana_gdma_queue *sq = mana_ib_get_sreq(qp);
	struct mana_gdma_queue *rq = mana_ib_get_rresp(qp);
	uint32_t sqid = sq->id & (~QUEUE_TYPE_MASK);
	uint32_t rqid = rq->id & (~QUEUE_TYPE_MASK);
	int ret;

	pthread_mutex_lock(&ctx->qp_table_mutex);
	ret = mana_store_qid(ctx->qp_stable, qp, sqid);
	if (ret)
		goto error;
	ret = mana_store_qid(ctx->qp_rtable, qp, rqid);
	if (ret)
		goto remove_sreq;

	pthread_mutex_unlock(&ctx->qp_table_mutex);
	return 0;

remove_sreq:
	mana_remove_qid(ctx->qp_stable, sqid);
error:
	pthread_mutex_unlock(&ctx->qp_table_mutex);
	return ret;
}

static void mana_remove_qp(struct mana_context *ctx, struct mana_qp *qp)
{
	struct mana_gdma_queue *sq = mana_ib_get_sreq(qp);
	struct mana_gdma_queue *rq = mana_ib_get_rresp(qp);
	uint32_t sqid = sq->id & (~QUEUE_TYPE_MASK);
	uint32_t rqid = rq->id & (~QUEUE_TYPE_MASK);

	pthread_mutex_lock(&ctx->qp_table_mutex);
	mana_remove_qid(ctx->qp_stable, sqid);
	mana_remove_qid(ctx->qp_rtable, rqid);
	pthread_mutex_unlock(&ctx->qp_table_mutex);
}

struct mana_qp *mana_get_qp(struct mana_context *ctx, uint32_t qid, bool is_sq)
{
	struct mana_table *qp_table = is_sq ? ctx->qp_stable : ctx->qp_rtable;
	uint32_t tbl_idx, tbl_off;

	tbl_idx = qid >> MANA_QP_TABLE_SHIFT;
	tbl_off = qid & MANA_QP_TABLE_MASK;

	if (!qp_table[tbl_idx].table)
		return NULL;

	return qp_table[tbl_idx].table[tbl_off];
}

static uint32_t get_queue_size(struct ibv_qp_init_attr *attr, enum user_queue_types type,
			       bool rollback_sq, bool has_darq)
{
	uint32_t size = 0;
	uint32_t sges = 0;

	switch (type) {
	case USER_RNIC_SEND_QUEUE_REQUESTER:
		/* WQE must have at least one SGE */
		sges = max(1U, attr->cap.max_send_sge);
		size = align_hw_size(attr->cap.max_send_wr * get_large_fixed_wqe_size(sges));
		break;
	case USER_RNIC_SEND_QUEUE_RESPONDER:
		if (attr->qp_type == IBV_QPT_RC)
			size = align_hw_size(MANA_PAGE_SIZE);
		break;
	case USER_RNIC_RECV_QUEUE_REQUESTER:
		sges = max(1U, attr->cap.max_send_sge);
		if (attr->qp_type == IBV_QPT_RC)
			size = align_hw_size(attr->cap.max_send_wr * get_wqe_size(sges));
		break;
	case USER_RNIC_RECV_QUEUE_RESPONDER:
		/* WQE must have at least one SGE */
		sges = max(1U, attr->cap.max_recv_sge);
		size = align_hw_size(attr->cap.max_recv_wr * get_wqe_size(sges));
		break;
	case USER_RNIC_SEND_QUEUE_MM:
		sges = 1;
		size = align_hw_size(attr->cap.max_send_wr * get_large_fixed_wqe_size(sges));
		break;
	default:
		return 0;
	}

	if (rollback_sq && type == USER_RNIC_SEND_QUEUE_REQUESTER)
		size += sizeof(struct mana_ib_rollback_shared_mem);

	if (has_darq && type == USER_RNIC_SEND_QUEUE_RESPONDER)
		size += MANA_IB_DARQ_SIZE;

	return size;
}

static void mana_reset_queue_darq(struct mana_qp *qp)
{
	struct mana_gdma_queue *sq = &qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_RESPONDER];

	if (qp->rnic_qp.atomic_mr)
		memset((uint8_t *)sq->buffer + MANA_IB_DARQ_OFFSET, 0, MANA_IB_DARQ_SIZE);
}

static int mana_create_cmd_qp_rc(struct mana_qp *qp, struct ibv_pd *ibpd,
				 struct ibv_qp_init_attr *attr)
{
	struct mana_context *ctx = to_mctx(ibpd->context);
	struct mana_ib_create_rc_qp_resp *qp_resp_drv;
	struct mana_create_rc_qp_resp qp_resp = {};
	struct mana_ib_create_rc_qp *qp_cmd_drv;
	struct mana_create_rc_qp qp_cmd = {};
	int ret, i;

	qp_cmd_drv = &qp_cmd.drv_payload;
	qp_resp_drv = &qp_resp.drv_payload;

	for (i = 0; i < USER_RNIC_QUEUE_TYPE_MAX; ++i) {
		if (i == USER_RNIC_SEND_QUEUE_MM)
			continue;
		qp_cmd_drv->queue_buf[i] = (uintptr_t)qp->rnic_qp.queues[i].buffer;
		qp_cmd_drv->queue_size[i] = qp->rnic_qp.queues[i].size;
	}

	if (ctx->comp_mask & MANA_IB_UCNTX_RC_EXT_SUPPORT) {
		qp_cmd_drv->comp_mask |= MANA_IB_RC_QP_FIXED_WQE | MANA_IB_RC_MMQ_CREATE;
		qp_cmd_drv->mmq_buf =
			(uintptr_t)qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_MM].buffer;
		qp_cmd_drv->mmq_size = qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_MM].size;
	}

	if (qp->rnic_qp.atomic_mr)
		qp_cmd_drv->comp_mask |= MANA_IB_RC_QP_DARQ;

	ret = ibv_cmd_create_qp(ibpd, &qp->ibqp.qp, attr, &qp_cmd.ibv_cmd,
				sizeof(qp_cmd), &qp_resp.ibv_resp,
				sizeof(qp_resp));
	if (ret) {
		verbs_err(verbs_get_ctx(ibpd->context), "Create QP failed\n");
		return ret;
	}

	for (i = 0; i < USER_RNIC_QUEUE_TYPE_MAX; ++i) {
		if (i == USER_RNIC_SEND_QUEUE_MM)
			continue;
		qp->rnic_qp.queues[i].id = qp_resp_drv->queue_id[i];
	}

	qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_MM].id = qp_resp_drv->mmq_id;

	qp->ece.supported = ctx->comp_mask & MANA_IB_UCNTX_ECE_SUPPORT;
	qp->ece.current = qp_resp_drv->ece_options;

	return 0;
}

enum {
	MANA_UC_UDATA_SQR = 0,
	MANA_UC_UDATA_RQR = 1,
	MANA_UC_UDATA_SMQ = 2,
};

static int mana_create_cmd_qp_uc(struct mana_qp *qp, struct ibv_pd *ibpd,
				 struct ibv_qp_init_attr *attr)
{
	struct mana_context *ctx = to_mctx(ibpd->context);
	struct mana_ib_create_uc_qp_resp *qp_resp_drv;
	struct mana_create_uc_qp_resp qp_resp = {};
	struct mana_ib_create_uc_qp *qp_cmd_drv;
	struct mana_create_uc_qp qp_cmd = {};
	int ret;

	qp_cmd_drv = &qp_cmd.drv_payload;
	qp_resp_drv = &qp_resp.drv_payload;

	qp_cmd_drv->queue_buf[MANA_UC_UDATA_SQR] =
		(uintptr_t)qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_REQUESTER].buffer;
	qp_cmd_drv->queue_size[MANA_UC_UDATA_SQR] =
		qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_REQUESTER].size;

	qp_cmd_drv->queue_buf[MANA_UC_UDATA_RQR] =
		(uintptr_t)qp->rnic_qp.queues[USER_RNIC_RECV_QUEUE_RESPONDER].buffer;
	qp_cmd_drv->queue_size[MANA_UC_UDATA_RQR] =
		qp->rnic_qp.queues[USER_RNIC_RECV_QUEUE_RESPONDER].size;

	qp_cmd_drv->queue_buf[MANA_UC_UDATA_SMQ] =
		(uintptr_t)qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_MM].buffer;
	qp_cmd_drv->queue_size[MANA_UC_UDATA_SMQ] =
		qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_MM].size;

	ret = ibv_cmd_create_qp(ibpd, &qp->ibqp.qp, attr, &qp_cmd.ibv_cmd,
				sizeof(qp_cmd), &qp_resp.ibv_resp,
				sizeof(qp_resp));
	if (ret) {
		verbs_err(verbs_get_ctx(ibpd->context), "Create QP failed\n");
		return ret;
	}

	qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_REQUESTER].id =
		qp_resp_drv->queue_id[MANA_UC_UDATA_SQR];
	qp->rnic_qp.queues[USER_RNIC_RECV_QUEUE_RESPONDER].id =
		qp_resp_drv->queue_id[MANA_UC_UDATA_RQR];
	qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_MM].id =
		qp_resp_drv->queue_id[MANA_UC_UDATA_SMQ];

	qp->ece.supported = ctx->comp_mask & MANA_IB_UCNTX_ECE_SUPPORT;
	qp->ece.current = qp_resp_drv->ece_options;

	return 0;
}

static int mana_create_cmd_qp(struct mana_qp *qp, struct ibv_pd *ibpd,
			      struct ibv_qp_init_attr *attr)
{
	if (attr->qp_type == IBV_QPT_RC)
		return mana_create_cmd_qp_rc(qp, ibpd, attr);
	else if (attr->qp_type == IBV_QPT_UC)
		return mana_create_cmd_qp_uc(qp, ibpd, attr);
	else
		return -EOPNOTSUPP;
}

static int mana_alloc_atomic_operands(struct mana_qp *qp, struct ibv_pd *pd)
{
	void *buffer;
	size_t size;
	int ret;

	size = (size_t)qp->shadow_sq.length *
	       sizeof(struct rdma_atomic_operands);
	if (size / sizeof(struct rdma_atomic_operands) != qp->shadow_sq.length)
		return ENOMEM;

	buffer = mana_alloc_mem(size);
	if (!buffer)
		return ENOMEM;
	/* Materialize the pages before registering them read-only for the RNIC. */
	memset(buffer, 0, size);
	qp->rnic_qp.atomic_mr = ibv_reg_mr(pd, buffer, size, 0);
	if (!qp->rnic_qp.atomic_mr) {
		ret = errno;
		mana_dealloc_mem(buffer, size);
		return ret;
	}
	mana_reset_queue_darq(qp);
	return 0;
}

static void mana_free_atomic_operands(struct ibv_mr *mr)
{
	void *buffer;
	size_t size;
	int ret;

	if (!mr)
		return;

	buffer = mr->addr;
	size = mr->length;
	ret = ibv_dereg_mr(mr);
	if (ret) {
		verbs_err(verbs_get_ctx(mr->context),
			  "Failed to deregister atomic operand MR: %d; retaining buffer\n", ret);
		/* The MR may still reference the buffer, so do not free it. */
		return;
	}

	mana_dealloc_mem(buffer, size);
}

static struct ibv_qp *mana_create_qp_rnic(struct ibv_pd *ibpd,
					  struct ibv_qp_init_attr *attr)
{
	struct mana_context *ctx = to_mctx(ibpd->context);
	uint8_t wqe_size_in_bu;
	struct mana_qp *qp;
	bool has_darq;
	int ret, i;

	qp = calloc(1, sizeof(*qp));
	if (!qp)
		return NULL;

	pthread_spin_init(&qp->sq_lock, PTHREAD_PROCESS_PRIVATE);
	pthread_spin_init(&qp->rq_lock, PTHREAD_PROCESS_PRIVATE);
	qp->sq_sig_all = attr->sq_sig_all;

	/* The software rollback region is only needed when fixed-size-WQE is unavailable */
	qp->rollback_sq = attr->qp_type == IBV_QPT_RC &&
			  !((ctx->comp_mask & MANA_IB_UCNTX_RC_SQ_POW2_SUPPORT) &&
			    (ctx->comp_mask & MANA_IB_UCNTX_RC_EXT_SUPPORT));
	has_darq = attr->qp_type == IBV_QPT_RC &&
		   (ctx->comp_mask & MANA_IB_UCNTX_ATOMIC_ENABLED);

	if (create_shadow_queue(&qp->shadow_sq, attr->cap.max_send_wr,
				sizeof(struct rnic_sq_shadow_wqe))) {
		verbs_err(verbs_get_ctx(ibpd->context), "Failed to alloc sq shadow queue\n");
		errno = ENOMEM;
		goto free_qp;
	}

	if (create_shadow_queue(&qp->shadow_rq, attr->cap.max_recv_wr,
				sizeof(struct rnic_rq_shadow_wqe))) {
		verbs_err(verbs_get_ctx(ibpd->context), "Failed to alloc rq shadow queue\n");
		errno = ENOMEM;
		goto destroy_shadow_sq;
	}

	for (i = 0; i < USER_RNIC_QUEUE_TYPE_MAX; ++i) {
		qp->rnic_qp.queues[i].db_page = ctx->db_page;
		qp->rnic_qp.queues[i].size =
			get_queue_size(attr, i, qp->rollback_sq, has_darq);
		qp->rnic_qp.queues[i].buffer = mana_alloc_buf(ctx, qp->rnic_qp.queues[i].size,
							      &qp->buf_external);

		if (qp->rnic_qp.queues[i].size != 0 && !qp->rnic_qp.queues[i].buffer) {
			verbs_err(verbs_get_ctx(ibpd->context),
				  "Failed to allocate memory for queue %d\n", i);
			errno = ENOMEM;
			goto destroy_queues;
		}
	}

	wqe_size_in_bu = get_large_fixed_wqe_size(max(1U, attr->cap.max_send_sge))
		/ GDMA_WQE_ALIGNMENT_UNIT_SIZE;
	qp->rnic_qp.queues[USER_RNIC_SEND_QUEUE_REQUESTER].wqe_size_in_bu = wqe_size_in_bu;

	if (has_darq) {
		ret = mana_alloc_atomic_operands(qp, ibpd);
		if (ret) {
			verbs_err(&ctx->ibv_ctx, "Failed to allocate atomic operands: %d\n", ret);
			errno = ret;
			goto destroy_queues;
		}
	}

	ret = mana_create_cmd_qp(qp, ibpd, attr);
	if (ret) {
		errno = ret;
		goto destroy_atomics;
	}

	qp->ibqp.qp.qp_num = qp->rnic_qp.queues[USER_RNIC_RECV_QUEUE_RESPONDER].id;

	ret = mana_store_qp(ctx, qp);
	if (ret) {
		errno = ret;
		goto destroy_qp;
	}

	mana_ib_init_rb_shmem(qp);

	return &qp->ibqp.qp;

destroy_qp:
	ibv_cmd_destroy_qp(&qp->ibqp.qp);
destroy_atomics:
	mana_free_atomic_operands(qp->rnic_qp.atomic_mr);
destroy_queues:
	while (i-- > 0)
		mana_free_buf(ctx, qp->rnic_qp.queues[i].buffer,
			      qp->rnic_qp.queues[i].size, qp->buf_external);
	destroy_shadow_queue(&qp->shadow_rq);
destroy_shadow_sq:
	destroy_shadow_queue(&qp->shadow_sq);
free_qp:
	free(qp);
	return NULL;
}

struct ibv_qp *mana_create_qp(struct ibv_pd *ibpd,
			      struct ibv_qp_init_attr *attr)
{
	switch (attr->qp_type) {
	case IBV_QPT_RAW_PACKET:
		return mana_create_qp_raw(ibpd, attr);
	case IBV_QPT_RC:
	case IBV_QPT_UC:
		return mana_create_qp_rnic(ibpd, attr);
	default:
		verbs_err(verbs_get_ctx(ibpd->context),
			  "QP type %u is not supported\n", attr->qp_type);
		errno = EOPNOTSUPP;
	}

	return NULL;
}

int mana_query_ece(struct ibv_qp *ibqp, struct ibv_ece *ece)
{
	struct mana_qp *qp = container_of(ibqp, struct mana_qp, ibqp.qp);

	if (!qp->ece.supported)
		return EOPNOTSUPP;

	pthread_spin_lock(&qp->sq_lock);
	ece->vendor_id = PCI_VENDOR_ID_MICROSOFT;
	ece->options = qp->ece.current;
	ece->comp_mask = 0;
	pthread_spin_unlock(&qp->sq_lock);
	return 0;
}

int mana_set_ece(struct ibv_qp *ibqp, struct ibv_ece *ece)
{
	struct mana_qp *qp = container_of(ibqp, struct mana_qp, ibqp.qp);

	if (!qp->ece.supported)
		return EOPNOTSUPP;
	if (ece->comp_mask || ece->vendor_id != PCI_VENDOR_ID_MICROSOFT)
		return EINVAL;

	pthread_spin_lock(&qp->sq_lock);
	qp->ece.pending = ece->options;
	pthread_spin_unlock(&qp->sq_lock);
	return 0;
}

static void mana_ib_modify_rnic_qp(struct mana_qp *qp, struct ibv_qp_attr *attr, int attr_mask)
{
	int i;

	if (attr_mask & IBV_QP_PATH_MTU)
		qp->mtu = attr->path_mtu;

	if (attr_mask & IBV_QP_STATE) {
		qp->ibqp.qp.state = attr->qp_state;
		switch (attr->qp_state) {
		case IBV_QPS_RESET:
			for (i = 0; i < USER_RNIC_QUEUE_TYPE_MAX; ++i) {
				qp->rnic_qp.queues[i].prod_idx = 0;
				qp->rnic_qp.queues[i].cons_idx = 0;
			}
			mana_reset_queue_darq(qp);
			mana_ib_reset_rb_shmem(qp);
			reset_shadow_queue(&qp->shadow_rq);
			reset_shadow_queue(&qp->shadow_sq);
		case IBV_QPS_INIT:
			break;
		case IBV_QPS_RTR:
			break;
		case IBV_QPS_RTS:
			if (attr_mask & IBV_QP_SQ_PSN) {
				qp->sq_ssn = 1;
				qp->sq_psn = attr->sq_psn;
				if (qp->ibqp.qp.qp_type == IBV_QPT_RC)
					gdma_arm_normal_cqe(mana_ib_get_rreq(qp), attr->sq_psn);
			}
			break;
		default:
			break;
		}
	}
}

int mana_modify_qp(struct ibv_qp *ibqp, struct ibv_qp_attr *attr, int attr_mask)
{
	struct mana_qp *qp = container_of(ibqp, struct mana_qp, ibqp.qp);
	struct ibv_modify_qp cmd = {};
	int err;

	if (ibqp->qp_type != IBV_QPT_RC && ibqp->qp_type != IBV_QPT_UC)
		return EOPNOTSUPP;

	pthread_spin_lock(&qp->sq_lock);
	pthread_spin_lock(&qp->rq_lock);

	/* With ECE, every modify returns the firmware's current options. */
	if (qp->ece.supported) {
		struct mana_modify_qp_ex_resp resp = {};
		struct mana_modify_qp_ex cmd_ex = {};

		cmd_ex.drv_payload.ece_options = qp->ece.pending;
		err = ibv_cmd_modify_qp_ex(ibqp, attr, attr_mask,
					   &cmd_ex.ibv_cmd, sizeof(cmd_ex),
					   &resp.ibv_resp, sizeof(resp));
		if (!err) {
			qp->ece.current = resp.drv_payload.ece_options;
			qp->ece.pending = 0;
		}
	} else {
		err = ibv_cmd_modify_qp(ibqp, attr, attr_mask, &cmd, sizeof(cmd));
	}
	if (err) {
		verbs_err(verbs_get_ctx(ibqp->context), "Failed to modify qp\n");
		goto cleanup;
	}

	mana_ib_modify_rnic_qp(qp, attr, attr_mask);

cleanup:
	pthread_spin_unlock(&qp->rq_lock);
	pthread_spin_unlock(&qp->sq_lock);
	return err;
}

static void mana_drain_cqes(struct mana_qp *qp)
{
	struct mana_cq *send_cq = container_of(qp->ibqp.qp.send_cq, struct mana_cq, ibcq);
	struct mana_cq *recv_cq = container_of(qp->ibqp.qp.recv_cq, struct mana_cq, ibcq);

	pthread_spin_lock(&send_cq->lock);
	if (qp->on_err_list_send) {
		list_del(&qp->send_err_node);
		qp->on_err_list_send = false;
	}
	pthread_spin_unlock(&send_cq->lock);

	pthread_spin_lock(&recv_cq->lock);
	if (qp->on_err_list_recv) {
		list_del(&qp->recv_err_node);
		qp->on_err_list_recv = false;
	}
	pthread_spin_unlock(&recv_cq->lock);
}

/* Unbinds the WQs whose receive queues the kernel destroyed with their RSS QP,
 * so that posting to one cannot ring a recycled queue id. Verbs keeps the WQs
 * alive until then.
 */
static void mana_unbind_rss_wqs(struct mana_rwq_ind_table *ind_tbl)
{
	uint32_t i;

	for (i = 0; i < ind_tbl->ind_tbl_size; i++) {
		struct mana_wq *wq = container_of(ind_tbl->ind_tbl[i], struct mana_wq, ibwq);

		mana_cq_set_owner(wq->ibwq.cq, NULL, NULL);
		wq->rq.id = MANA_INVALID_QUEUE_ID;
	}
}

int mana_destroy_qp(struct ibv_qp *ibqp)
{
	struct mana_qp *qp = container_of(ibqp, struct mana_qp, ibqp.qp);
	struct mana_context *ctx = to_mctx(ibqp->context);
	int ret, i;

	if (ibqp->qp_type == IBV_QPT_RC || ibqp->qp_type == IBV_QPT_UC) {
		mana_remove_qp(ctx, qp);
		mana_drain_cqes(qp);
	}

	ret = ibv_cmd_destroy_qp(ibqp);
	if (ret) {
		verbs_err(verbs_get_ctx(ibqp->context), "Destroy QP failed\n");
		return ret;
	}

	switch (ibqp->qp_type) {
	case IBV_QPT_RAW_PACKET:
		if (qp->raw_qp.ind_tbl)
			mana_unbind_rss_wqs(qp->raw_qp.ind_tbl);
		else
			mana_cq_set_owner(ibqp->send_cq, NULL, NULL);
		/* An RSS QP has no send queue, so these are no-ops for it. */
		pthread_spin_destroy(&qp->sq_lock);
		destroy_shadow_queue(&qp->shadow_sq);
		mana_free_buf(ctx, qp->raw_qp.sq.buffer, qp->raw_qp.sq.size,
			      qp->buf_external);
		break;
	case IBV_QPT_RC:
		mana_free_atomic_operands(qp->rnic_qp.atomic_mr);
		SWITCH_FALLTHROUGH;
	case IBV_QPT_UC:
		pthread_spin_destroy(&qp->sq_lock);
		pthread_spin_destroy(&qp->rq_lock);
		destroy_shadow_queue(&qp->shadow_sq);
		destroy_shadow_queue(&qp->shadow_rq);
		mana_ib_deinit_rb_shmem(qp);
		for (i = 0; i < USER_RNIC_QUEUE_TYPE_MAX; ++i)
			mana_free_buf(ctx, qp->rnic_qp.queues[i].buffer,
				      qp->rnic_qp.queues[i].size, qp->buf_external);
		break;
	default:
		verbs_err(verbs_get_ctx(ibqp->context),
			  "QP type %u is not supported\n", ibqp->qp_type);
		errno = EINVAL;
	}
	free(qp);

	return 0;
}

static struct ibv_qp *mana_create_qp_ex_raw(struct ibv_context *context,
					    struct ibv_qp_init_attr_ex *attr)
{
	struct mana_create_qp_ex cmd = {};
	struct mana_ib_create_qp_rss *cmd_drv;
	struct mana_create_qp_ex_resp resp = {};
	struct mana_ib_create_qp_rss_resp *cmd_resp;
	struct mana_rwq_ind_table *ind_table;
	struct mana_qp *qp;
	struct mana_pd *pd = container_of(attr->pd, struct mana_pd, ibv_pd);
	struct mana_parent_domain *mpd;
	uint32_t port, i;
	int ret;

	cmd_drv = &cmd.drv_payload;
	cmd_resp = &resp.drv_payload;

	/* For a RAW QP, pd is a parent domain with port number */
	if (!pd->mprotection_domain) {
		verbs_err(verbs_get_ctx(context),
			  "RAW QP needs to be on a parent domain\n");
		errno = EINVAL;
		return NULL;
	}

	/* Raw send QPs come through mana_create_qp(). */
	if (!(attr->comp_mask & IBV_QP_INIT_ATTR_IND_TABLE) || !attr->rwq_ind_tbl) {
		verbs_err(verbs_get_ctx(context),
			  "RAW QP EX needs an RWQ indirection table\n");
		errno = EINVAL;
		return NULL;
	}

	if (attr->rx_hash_conf.rx_hash_key_len !=
	    MANA_IB_TOEPLITZ_HASH_KEY_SIZE_IN_BYTES) {
		verbs_err(verbs_get_ctx(context),
			  "Invalid RX hash key length\n");
		errno = EINVAL;
		return NULL;
	}

	mpd = container_of(pd, struct mana_parent_domain, mpd);
	port = (uint32_t)(uintptr_t)mpd->pd_context;

	qp = calloc(1, sizeof(*qp));
	if (!qp)
		return NULL;

	/* Posting a send to an RSS QP fails on its empty shadow queue. */
	pthread_spin_init(&qp->sq_lock, PTHREAD_PROCESS_PRIVATE);

	cmd_drv->rx_hash_fields_mask = attr->rx_hash_conf.rx_hash_fields_mask;
	cmd_drv->rx_hash_function = attr->rx_hash_conf.rx_hash_function;
	cmd_drv->rx_hash_key_len = attr->rx_hash_conf.rx_hash_key_len;
	if (cmd_drv->rx_hash_key_len)
		memcpy(cmd_drv->rx_hash_key, attr->rx_hash_conf.rx_hash_key,
		       cmd_drv->rx_hash_key_len);

	cmd_drv->port = port;

	ret = ibv_cmd_create_qp_ex2(context, &qp->ibqp, attr, &cmd.ibv_cmd,
				    sizeof(cmd), &resp.ibv_resp, sizeof(resp), NULL);
	if (ret) {
		verbs_err(verbs_get_ctx(context), "Create QP EX failed\n");
		free(qp);
		errno = ret;
		return NULL;
	}

	/* The kernel creates the WQs' receive queues with the RSS QP, each bound
	 * to its WQ's CQ for good. The queue id also numbers the WQ.
	 */
	ind_table = container_of(attr->rwq_ind_tbl, struct mana_rwq_ind_table, ib_ind_table);
	for (i = 0; i < ind_table->ind_tbl_size; i++) {
		struct mana_wq *wq = container_of(ind_table->ind_tbl[i], struct mana_wq, ibwq);
		struct mana_cq *cq = container_of(wq->ibwq.cq, struct mana_cq, ibcq);

		wq->rq.id = cmd_resp->entries[i].wqid;
		wq->ibwq.wq_num = wq->rq.id;
		cq->cqid = cmd_resp->entries[i].cqid;
		mana_cq_set_owner(&cq->ibcq, NULL, wq);
	}
	qp->raw_qp.ind_tbl = ind_table;

	return &qp->ibqp.qp;
}

struct ibv_qp *mana_create_qp_ex(struct ibv_context *context,
				 struct ibv_qp_init_attr_ex *attr)
{
	switch (attr->qp_type) {
	case IBV_QPT_RAW_PACKET:
		return mana_create_qp_ex_raw(context, attr);
	default:
		verbs_err(verbs_get_ctx(context),
			  "QP type %u is not supported\n", attr->qp_type);
		errno = EOPNOTSUPP;
	}

	return NULL;
}

void mana_qp_move_flush_err(struct ibv_qp *ibqp)
{
	struct ibv_qp_attr attr = {};

	attr.qp_state = IBV_QPS_ERR;
	mana_modify_qp(ibqp, &attr, IBV_QP_STATE);
}
