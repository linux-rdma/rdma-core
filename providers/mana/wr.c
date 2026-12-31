// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/*
 * Copyright (c) 2024, Microsoft Corporation. All rights reserved.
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
#include "doorbells.h"
#include "rollback.h"
#include "gdma.h"

static inline void zero_wqe_content(struct gdma_wqe *wqe)
{
	memset(wqe->gdma_oob, 0, sizeof(union gdma_oob) + wqe->client_oob_size);
	memset(wqe->sgl1, 0, wqe->num_sge1 * sizeof(struct gdma_sge));
	if (wqe->sgl2)
		memset(wqe->sgl2, 0, wqe->num_sge2 * sizeof(struct gdma_sge));
}

static inline void gdma_advance_producer(struct mana_gdma_queue *wq, uint32_t size_in_bu)
{
	wq->prod_idx = (wq->prod_idx + size_in_bu) & GDMA_QUEUE_OFFSET_MASK;
}

static inline int
gdma_get_current_wqe(struct mana_gdma_queue *wq, uint32_t client_oob_size,
		     uint32_t wqe_size, struct gdma_wqe *wqe)
{
	uint32_t wq_size = wq->size;
	uint32_t used_entries = (wq->prod_idx - wq->cons_idx) & GDMA_QUEUE_OFFSET_MASK;
	uint32_t free_space = wq_size - (used_entries * GDMA_WQE_ALIGNMENT_UNIT_SIZE);

	if (wqe_size > free_space)
		return ENOMEM;

	uint32_t aligned_sgl_size = wqe_size - sizeof(union gdma_oob) - client_oob_size;
	uint32_t total_num_sges = aligned_sgl_size / sizeof(struct gdma_sge);
	uint32_t offset = (wq->prod_idx * GDMA_WQE_ALIGNMENT_UNIT_SIZE) & (wq_size - 1);

	wqe->unmasked_wqe_index = wq->prod_idx;
	wqe->size_in_bu = wqe_size / GDMA_WQE_ALIGNMENT_UNIT_SIZE;
	wqe->gdma_oob = (union gdma_oob *)((uint8_t *)wq->buffer + offset);
	wqe->client_oob = ((uint8_t *)wqe->gdma_oob) + sizeof(union gdma_oob);
	wqe->client_oob_size = client_oob_size;

	if (likely(wq_size - offset >= wqe_size)) {
		wqe->sgl1 = (struct gdma_sge *)((uint8_t *)wqe->client_oob + client_oob_size);
		wqe->num_sge1 = total_num_sges;
		wqe->sgl2 = NULL;
		wqe->num_sge2 = 0;
	} else {
		if (offset + sizeof(union gdma_oob) + client_oob_size == wq_size) {
			wqe->sgl1 = (struct gdma_sge *)wq->buffer;
			wqe->num_sge1 = total_num_sges;
			wqe->sgl2 = NULL;
			wqe->num_sge2 = 0;
		} else {
			wqe->sgl1 = (struct gdma_sge *)((uint8_t *)wqe->client_oob
							+ client_oob_size);
			wqe->num_sge1 = (wq_size - offset - sizeof(union gdma_oob)
					 - client_oob_size) / sizeof(struct gdma_sge);
			wqe->sgl2 = (struct gdma_sge *)wq->buffer;
			wqe->num_sge2 = total_num_sges - wqe->num_sge1;
		}
	}

	zero_wqe_content(wqe);
	return 0;
}

static inline void gdma_write_sge(struct gdma_wqe *wqe, void *oob_sge,
				  struct ibv_sge *sge, uint32_t num_sge)
{
	struct gdma_sge *gdma_sgl = wqe->sgl1;
	uint32_t num_sge1 = wqe->num_sge1;
	uint32_t i;

	if (oob_sge) {
		memcpy(gdma_sgl, oob_sge, sizeof(*gdma_sgl));
		gdma_sgl++;
		num_sge1--;
	}

	for (i = 0; i < num_sge; ++i, ++gdma_sgl, ++sge) {
		if (i == num_sge1)
			gdma_sgl = wqe->sgl2;

		gdma_sgl->address = sge->addr;
		gdma_sgl->size = sge->length;
		gdma_sgl->mem_key = sge->lkey;
	}
}

static inline int
gdma_post_rq_wqe(struct mana_gdma_queue *wq, struct ibv_sge *sgl,  struct rdma_recv_oob *recv_oob,
		 uint32_t num_sge, enum gdma_work_req_flags flags, struct gdma_wqe *wqe)
{
	struct ibv_sge dummy = {1, 0, 0};
	uint32_t wqe_size;
	int ret;

	if (num_sge == 0) {
		num_sge = 1;
		sgl = &dummy;
	}
	wqe_size = get_wqe_size(num_sge);
	ret = gdma_get_current_wqe(wq, INLINE_OOB_SMALL_SIZE, wqe_size, wqe);
	if (ret)
		return ret;

	wqe->gdma_oob->rx.num_sgl_entries = num_sge;
	wqe->gdma_oob->rx.inline_client_oob_size = INLINE_OOB_SMALL_SIZE / sizeof(uint32_t);
	wqe->gdma_oob->rx.check_sn = (flags & GDMA_WORK_REQ_CHECK_SN) != 0;
	if (recv_oob)
		memcpy(wqe->client_oob, recv_oob, INLINE_OOB_SMALL_SIZE);

	gdma_write_sge(wqe, NULL, sgl, num_sge);
	gdma_advance_producer(wq, wqe->size_in_bu);
	return 0;
}

static int mana_ib_post_recv(struct ibv_qp *ibqp, struct ibv_recv_wr *wr,
			     struct ibv_recv_wr **bad_wr)
{
	struct mana_context *mc = container_of(verbs_get_ctx(ibqp->context),
					struct mana_context, ibv_ctx);
	struct mana_qp *qp = container_of(ibqp, struct mana_qp, ibqp.qp);
	struct mana_gdma_queue *wq = mana_ib_get_rresp(qp);
	struct shadow_wqe_header *shadow_wqe;
	struct gdma_wqe wqe_info;
	uint8_t wqe_cnt = 0;
	int ret = 0;

	pthread_spin_lock(&qp->rq_lock);

	if (unlikely(ibqp->state == IBV_QPS_RESET || ibqp->state == IBV_QPS_ERR)) {
		verbs_err(verbs_get_ctx(ibqp->context), "Invalid QP state\n");
		ret = EINVAL;
		goto cleanup;
	}

	for (; wr; wr = wr->next) {
		if (shadow_queue_full(&qp->shadow_rq)) {
			verbs_err(&mc->ibv_ctx, "recv shadow queue full\n");
			ret = ENOMEM;
			goto cleanup;
		}

		ret = gdma_post_rq_wqe(wq, wr->sg_list, NULL, wr->num_sge,
				       GDMA_WORK_REQ_NONE, &wqe_info);
		if (ret) {
			verbs_err(&mc->ibv_ctx, "Failed to post RQ wqe , ret %d\n", ret);
			goto cleanup;
		}
		wqe_cnt++;

		shadow_wqe = shadow_queue_producer_entry(&qp->shadow_rq);
		memset(shadow_wqe, 0, sizeof(*shadow_wqe));
		shadow_wqe->opcode = IBV_WC_RECV;
		shadow_wqe->wr_id = wr->wr_id;
		shadow_wqe->unmasked_queue_offset = wqe_info.unmasked_wqe_index;
		shadow_wqe->posted_wqe_size_in_bu = wqe_info.size_in_bu;
		shadow_queue_advance_producer(&qp->shadow_rq);
	}

cleanup:
	if (wqe_cnt)
		gdma_ring_recv_doorbell(wq, wqe_cnt);
	pthread_spin_unlock(&qp->rq_lock);
	if (bad_wr && ret)
		*bad_wr = wr;
	return ret;
}

int mana_post_recv(struct ibv_qp *ibqp, struct ibv_recv_wr *wr,
		   struct ibv_recv_wr **bad)
{
	switch (ibqp->qp_type) {
	case IBV_QPT_RC:
	case IBV_QPT_UC:
		return mana_ib_post_recv(ibqp, wr, bad);
	default:
		verbs_err(verbs_get_ctx(ibqp->context), "QPT not supported %d\n", ibqp->qp_type);
		return EOPNOTSUPP;
	}
}

/* Raw packet queues carry whole Ethernet frames and complete in order, so a
 * FIFO of posted work requests is enough to build the completions.
 */
static void mana_raw_track_wqe(struct shadow_queue *shadow_queue, uint64_t wr_id,
			       enum ibv_wc_opcode opcode, uint64_t flags,
			       const struct gdma_wqe *wqe)
{
	struct shadow_wqe_header *shadow = shadow_queue_producer_entry(shadow_queue);

	memset(shadow, 0, sizeof(*shadow));
	shadow->opcode = opcode;
	shadow->wr_id = wr_id;
	shadow->flags = flags;
	shadow->posted_wqe_size_in_bu = wqe->size_in_bu;
	shadow->unmasked_queue_offset = wqe->unmasked_wqe_index;
	shadow_queue_advance_producer(shadow_queue);
}

static int mana_raw_post_send_one(struct mana_qp *qp, struct ibv_send_wr *wr)
{
	struct mana_cq *cq = container_of(qp->ibqp.qp.send_cq, struct mana_cq, ibcq);
	bool signaled = (wr->send_flags & IBV_SEND_SIGNALED) || qp->sq_sig_all;
	struct mana_gdma_queue *sq = &qp->raw_qp.sq;
	struct mana_tx_oob oob = {};
	uint32_t oob_size, wqe_size;
	struct gdma_wqe wqe = {};
	int ret;

	if (wr->opcode != IBV_WR_SEND || wr->num_sge < 1)
		return EINVAL;

	/* Offloads need metadata that ibv_send_wr does not carry. The device has
	 * no protocol auto-detect, and recovering it by reading the frame is not
	 * open to the provider: an SGE may be zero-based or in memory the CPU
	 * cannot map. A send attribute has to supply it instead.
	 */
	if (wr->send_flags & ~(unsigned int)IBV_SEND_SIGNALED)
		return EOPNOTSUPP;

	oob.s_oob.vcq_num = cq->cqid;
	oob.s_oob.vsq_frame = MANA_VSQ_FRAME(sq->id);
	oob.s_oob.supress_txcqe_gen = !signaled;

	if (qp->raw_qp.tx_vp_offset > MANA_SHORT_VPORT_OFFSET_MAX) {
		oob.s_oob.pkt_fmt = MANA_LONG_PKT_FMT;
		oob.l_oob.long_vp_offset = qp->raw_qp.tx_vp_offset;
		oob_size = INLINE_OOB_LARGE_SIZE;
	} else {
		oob.s_oob.pkt_fmt = MANA_SHORT_PKT_FMT;
		oob.s_oob.short_vp_offset = qp->raw_qp.tx_vp_offset;
		oob_size = INLINE_OOB_SMALL_SIZE;
	}

	wqe_size = align(DMA_OOB_SIZE + oob_size + wr->num_sge * SGE_SIZE,
			 GDMA_WQE_ALIGNMENT_UNIT_SIZE);
	if (wqe_size > GDMA_MAX_SQE_SIZE)
		return EINVAL;

	ret = gdma_get_current_wqe(sq, oob_size, wqe_size, &wqe);
	if (ret)
		return ret;

	wqe.gdma_oob->tx.num_sgl_entries = wr->num_sge;
	wqe.gdma_oob->tx.inline_client_oob_size = oob_size / sizeof(uint32_t);
	memcpy(wqe.client_oob, &oob, oob_size);

	gdma_write_sge(&wqe, NULL, wr->sg_list, wr->num_sge);
	gdma_advance_producer(sq, wqe.size_in_bu);

	mana_raw_track_wqe(&qp->shadow_sq, wr->wr_id, IBV_WC_SEND,
			   signaled ? 0 : MANA_NO_SIGNAL_WC, &wqe);
	return 0;
}

static int mana_raw_post_send(struct ibv_qp *ibqp, struct ibv_send_wr *wr,
			      struct ibv_send_wr **bad)
{
	struct mana_qp *qp = container_of(ibqp, struct mana_qp, ibqp.qp);
	bool ring = false;
	int ret = 0;

	pthread_spin_lock(&qp->sq_lock);

	for (; wr; wr = wr->next) {
		if (shadow_queue_full(&qp->shadow_sq)) {
			ret = ENOMEM;
			break;
		}

		ret = mana_raw_post_send_one(qp, wr);
		if (ret)
			break;

		ring = true;
	}

	if (ring)
		gdma_ring_send_doorbell(&qp->raw_qp.sq);

	pthread_spin_unlock(&qp->sq_lock);

	if (bad && ret)
		*bad = wr;

	return ret;
}

static int mana_raw_post_recv_one(struct mana_wq *wq, struct ibv_recv_wr *wr)
{
	struct gdma_wqe wqe = {};
	uint32_t wqe_size;
	int ret;

	if (wr->num_sge < 1)
		return EINVAL;

	wqe_size = align(DMA_OOB_SIZE + INLINE_OOB_SMALL_SIZE + wr->num_sge * SGE_SIZE,
			 GDMA_WQE_ALIGNMENT_UNIT_SIZE);
	if (wqe_size > GDMA_MAX_RQE_SIZE)
		return EINVAL;

	/* The receive client OOB carries no data and is already zeroed. */
	ret = gdma_get_current_wqe(&wq->rq, INLINE_OOB_SMALL_SIZE, wqe_size, &wqe);
	if (ret)
		return ret;

	wqe.gdma_oob->rx.num_sgl_entries = wr->num_sge;
	wqe.gdma_oob->rx.inline_client_oob_size = INLINE_OOB_SMALL_SIZE / sizeof(uint32_t);

	gdma_write_sge(&wqe, NULL, wr->sg_list, wr->num_sge);
	gdma_advance_producer(&wq->rq, wqe.size_in_bu);

	mana_raw_track_wqe(&wq->shadow, wr->wr_id, IBV_WC_RECV, 0, &wqe);
	return 0;
}

int mana_post_wq_recv(struct ibv_wq *ibwq, struct ibv_recv_wr *wr,
		      struct ibv_recv_wr **bad)
{
	struct mana_wq *wq = container_of(ibwq, struct mana_wq, ibwq);
	bool ring = false;
	int ret = 0;

	/* The receive queue exists only while an RSS QP holds this WQ. */
	if (wq->rq.id == MANA_INVALID_QUEUE_ID) {
		if (bad)
			*bad = wr;
		return EINVAL;
	}

	pthread_spin_lock(&wq->lock);

	for (; wr; wr = wr->next) {
		if (shadow_queue_full(&wq->shadow)) {
			ret = ENOMEM;
			break;
		}

		ret = mana_raw_post_recv_one(wq, wr);
		if (ret)
			break;

		ring = true;
	}

	/* The hardware requires a zero wqe_cnt on receive doorbells. */
	if (ring)
		gdma_ring_recv_doorbell(&wq->rq, 0);

	pthread_spin_unlock(&wq->lock);

	if (bad && ret)
		*bad = wr;

	return ret;
}

static inline bool is_opcode_supported(struct mana_qp *qp, enum ibv_wr_opcode opcode)
{
	switch (opcode) {
	case IBV_WR_ATOMIC_CMP_AND_SWP:
	case IBV_WR_ATOMIC_FETCH_AND_ADD:
		return qp->rnic_qp.atomic_mr;
	case IBV_WR_RDMA_READ:
	case IBV_WR_RDMA_WRITE:
	case IBV_WR_SEND:
	case IBV_WR_SEND_WITH_IMM:
	case IBV_WR_RDMA_WRITE_WITH_IMM:
		return true;
	default:
		return false;
	}
}

static inline enum ibv_wc_opcode
	convert_wr_to_wc(enum ibv_wr_opcode opcode)
{
	switch (opcode) {
	case IBV_WR_SEND_WITH_IMM:
	case IBV_WR_SEND:
		return IBV_WC_SEND;
	case IBV_WR_RDMA_WRITE_WITH_IMM:
	case IBV_WR_RDMA_WRITE:
		return IBV_WC_RDMA_WRITE;
	case IBV_WR_RDMA_READ:
		return IBV_WC_RDMA_READ;
	case IBV_WR_ATOMIC_CMP_AND_SWP:
		return IBV_WC_COMP_SWAP;
	case IBV_WR_ATOMIC_FETCH_AND_ADD:
		return IBV_WC_FETCH_ADD;
	default:
		return 0xFF;
	}
}

static inline int
gdma_post_sq_wqe(struct mana_gdma_queue *wq, struct ibv_sge *sgl, struct rdma_send_oob *send_oob,
		 void *oob_sge,  uint32_t num_sge, uint32_t mtu,
		 enum gdma_work_req_flags flags, struct gdma_wqe *wqe)
{
	struct ibv_sge dummy = {1, 0, 0};
	uint32_t total_sge, wqe_size;
	int ret;

	if (num_sge == 0) {
		num_sge = 1;
		sgl = &dummy;
	}

	total_sge = num_sge + (oob_sge ? 1 : 0);
	wqe_size = get_large_wqe_size(total_sge, wq->wqe_size_in_bu);

	ret = gdma_get_current_wqe(wq, INLINE_OOB_LARGE_SIZE, wqe_size, wqe);
	if (ret)
		return ret;

	wqe->gdma_oob->tx.num_padding_sgls = wqe->num_sge1 + wqe->num_sge2 - total_sge;
	wqe->gdma_oob->tx.num_sgl_entries = wqe->num_sge1 + wqe->num_sge2;
	wqe->gdma_oob->tx.inline_client_oob_size = INLINE_OOB_LARGE_SIZE / sizeof(uint32_t);
	if (flags & GDMA_WORK_REQ_EXTRA_LARGE_OOB) {
		/* the first SGE was a part of the extra large OOB */
		wqe->gdma_oob->tx.num_sgl_entries -= 1;
		wqe->gdma_oob->tx.inline_client_oob_size += 1;
	}
	wqe->gdma_oob->tx.client_oob_in_sgl = (flags & GDMA_WORK_REQ_OOB_IN_SGL) != 0;
	wqe->gdma_oob->tx.consume_credit = (flags & GDMA_WORK_REQ_CONSUME_CREDIT) != 0;
	wqe->gdma_oob->tx.fence = (flags & GDMA_WORK_REQ_FENCE) != 0;
	wqe->gdma_oob->tx.client_data_unit = mtu;
	wqe->gdma_oob->tx.check_sn = (flags & GDMA_WORK_REQ_CHECK_SN) != 0;
	wqe->gdma_oob->tx.sgl_direct = (flags & GDMA_WORK_REQ_SGL_DIRECT) != 0;

	memcpy(wqe->client_oob, send_oob, INLINE_OOB_LARGE_SIZE);

	gdma_write_sge(wqe, oob_sge, sgl, num_sge);
	gdma_advance_producer(wq, wqe->size_in_bu);
	return 0;
}

static inline int
mana_ib_post_send_request(struct mana_qp *qp, struct ibv_send_wr *wr,
			  struct rnic_sq_shadow_wqe *shadow_wqe)
{
	bool signaled = ((wr->send_flags & IBV_SEND_SIGNALED) != 0) || qp->sq_sig_all;
	bool rreq_required = wr->opcode == IBV_WR_RDMA_READ ||
			     wr->opcode == IBV_WR_ATOMIC_CMP_AND_SWP ||
			     wr->opcode == IBV_WR_ATOMIC_FETCH_AND_ADD;
	enum  gdma_work_req_flags flags = GDMA_WORK_REQ_NONE;
	struct mana_gdma_queue *wq = mana_ib_get_sreq(qp);
	struct ibv_sge operand_sge, *sgl = wr->sg_list;
	struct extra_large_wqe extra_wqe = {0};
	struct rdma_send_oob send_oob = {0};
	struct gdma_wqe gdma_wqe = {0};
	uint32_t num_sge = wr->num_sge;
	void *oob_sge = NULL;
	uint32_t msg_sz = 0;
	int i, ret;

	for (i = 0; i < num_sge; i++)
		msg_sz += wr->sg_list[i].length;

	if (rreq_required) {
		struct rdma_recv_oob recv_oob = {0};

		recv_oob.psn_start = qp->sq_psn;
		recv_oob.msn = qp->sq_ssn;
		ret = gdma_post_rq_wqe(mana_ib_get_rreq(qp), wr->sg_list,
				       &recv_oob, wr->num_sge, GDMA_WORK_REQ_CHECK_SN, &gdma_wqe);
		if (ret) {
			verbs_err(verbs_get_ctx(qp->ibqp.qp.context),
				  "rc post response WQE error, ret %d\n", ret);
			return ret;
		}
		shadow_wqe->read_posted_wqe_size_in_bu = gdma_wqe.size_in_bu;
		gdma_ring_recv_doorbell(mana_ib_get_rreq(qp), 1);
		// for reads no sge to use dummy sgl
		num_sge = 0;
	}

	send_oob.wqe_type = convert_wr_to_hw_opcode(wr->opcode);
	send_oob.fence = (wr->send_flags & IBV_SEND_FENCE) != 0;
	send_oob.signaled = signaled;
	send_oob.solicited = (wr->send_flags & IBV_SEND_SOLICITED) != 0;
	send_oob.psn = qp->sq_psn;
	send_oob.ssn = qp->sq_ssn;

	switch (wr->opcode) {
	case IBV_WR_ATOMIC_CMP_AND_SWP:
	case IBV_WR_ATOMIC_FETCH_AND_ADD: {
		struct ibv_mr *mr = qp->rnic_qp.atomic_mr;
		struct rdma_atomic_operands *operands = mr->addr;
		uint64_t index;

		index = atomic_load_explicit(producer(&qp->shadow_sq), memory_order_relaxed);
		operands += index & (qp->shadow_sq.length - 1);
		operands->swap_add = htole64(wr->opcode == IBV_WR_ATOMIC_CMP_AND_SWP ?
					   wr->wr.atomic.swap : wr->wr.atomic.compare_add);
		operands->compare = wr->opcode == IBV_WR_ATOMIC_CMP_AND_SWP ?
				    htole64(wr->wr.atomic.compare_add) : 0;
		operand_sge.addr = (uintptr_t)operands;
		operand_sge.length = sizeof(*operands);
		operand_sge.lkey = mr->lkey;
		sgl = &operand_sge;
		num_sge = 1;
		msg_sz = sizeof(uint64_t);
		flags |= GDMA_WORK_REQ_EXTRA_LARGE_OOB | GDMA_WORK_REQ_OOB_IN_SGL;
		oob_sge = &extra_wqe;
		send_oob.atomic.rkey = htole32(wr->wr.atomic.rkey);
		send_oob.atomic.address_low = htole32(wr->wr.atomic.remote_addr);
		send_oob.atomic.address_hi = htole32(wr->wr.atomic.remote_addr >> 32);
		break;
	}
	case IBV_WR_SEND_WITH_INV:
		flags |= GDMA_WORK_REQ_CHECK_SN;
		send_oob.send.invalidate_key = wr->invalidate_rkey;
		break;
	case IBV_WR_SEND_WITH_IMM:
		send_oob.send.immediate = htole32(be32toh(wr->imm_data));
		SWITCH_FALLTHROUGH;
	case IBV_WR_SEND:
		flags |= GDMA_WORK_REQ_CHECK_SN;
		break;
	case IBV_WR_RDMA_WRITE_WITH_IMM:
		flags |= GDMA_WORK_REQ_CHECK_SN;
		flags |= GDMA_WORK_REQ_EXTRA_LARGE_OOB;
		extra_wqe.immediate = htole32(be32toh(wr->imm_data));
		oob_sge = &extra_wqe;
		SWITCH_FALLTHROUGH;
	case IBV_WR_RDMA_WRITE:
	case IBV_WR_RDMA_READ:
		send_oob.rdma.address_hi = (uint32_t)(wr->wr.rdma.remote_addr >> 32);
		send_oob.rdma.address_low = (uint32_t)(wr->wr.rdma.remote_addr & 0xFFFFFFFF);
		send_oob.rdma.rkey = wr->wr.rdma.rkey;
		send_oob.rdma.dma_len = msg_sz;
		break;
	default:
		goto cleanup;
	}

	ret = gdma_post_sq_wqe(wq, sgl,
			       &send_oob, oob_sge, num_sge, MTU_SIZE(qp->mtu), flags, &gdma_wqe);
	if (ret) {
		verbs_err(verbs_get_ctx(qp->ibqp.qp.context),
			  "post send error, ret %d\n", ret);
		goto cleanup;
	}

	qp->sq_psn = PSN_ADD(qp->sq_psn, PSN_DELTA(msg_sz, qp->mtu));
	qp->sq_ssn = PSN_INC(qp->sq_ssn);

	shadow_wqe->header.wr_id = wr->wr_id;
	shadow_wqe->header.opcode = convert_wr_to_wc(wr->opcode);
	shadow_wqe->header.flags = signaled ? 0 : MANA_NO_SIGNAL_WC;
	shadow_wqe->header.posted_wqe_size_in_bu = gdma_wqe.size_in_bu;
	shadow_wqe->header.unmasked_queue_offset = gdma_wqe.unmasked_wqe_index;
	shadow_wqe->end_psn = PSN_DEC(qp->sq_psn);

	return 0;

cleanup:
	return EINVAL;
}

static int mana_ib_post_send(struct ibv_qp *ibqp, struct ibv_send_wr *wr,
			     struct ibv_send_wr **bad_wr)
{
	struct mana_qp *qp = container_of(ibqp, struct mana_qp, ibqp.qp);
	int ret = 0;
	bool ring = false;

	pthread_spin_lock(&qp->sq_lock);

	if (unlikely(ibqp->state != IBV_QPS_RTS)) {
		verbs_err(verbs_get_ctx(ibqp->context), "Invalid QP state\n");
		ret = EINVAL;
		goto cleanup;
	}

	for (; wr; wr = wr->next) {
		if (shadow_queue_full(&qp->shadow_sq)) {
			verbs_err(verbs_get_ctx(ibqp->context), "shadow queue full\n");
			ret = ENOMEM;
			goto cleanup;
		}

		if (!is_opcode_supported(qp, wr->opcode)) {
			ret = EINVAL;
			goto cleanup;
		}

		/* Fill shadow queue data */
		struct rnic_sq_shadow_wqe *shadow_wqe = (struct rnic_sq_shadow_wqe *)
			shadow_queue_producer_entry(&qp->shadow_sq);
		memset(shadow_wqe, 0, sizeof(struct rnic_sq_shadow_wqe));

		ret = mana_ib_post_send_request(qp, wr, shadow_wqe);
		if (ret) {
			verbs_err(verbs_get_ctx(qp->ibqp.qp.context),
				  "Failed to post send request ret %d\n", ret);
			goto cleanup;
		}
		ring = true;

		shadow_queue_advance_producer(&qp->shadow_sq);
		mana_ib_update_shared_mem_right_offset(qp,
						       shadow_wqe->header.unmasked_queue_offset);
	}

cleanup:
	if (ring)
		gdma_ring_send_doorbell(mana_ib_get_sreq(qp));
	pthread_spin_unlock(&qp->sq_lock);
	if (bad_wr && ret)
		*bad_wr = wr;

	return ret;
}

int mana_post_send(struct ibv_qp *ibqp, struct ibv_send_wr *wr,
		   struct ibv_send_wr **bad)
{
	switch (ibqp->qp_type) {
	case IBV_QPT_RC:
	case IBV_QPT_UC:
		return mana_ib_post_send(ibqp, wr, bad);
	case IBV_QPT_RAW_PACKET:
		return mana_raw_post_send(ibqp, wr, bad);
	default:
		verbs_err(verbs_get_ctx(ibqp->context), "QPT not supported %d\n", ibqp->qp_type);
		return EOPNOTSUPP;
	}
}
