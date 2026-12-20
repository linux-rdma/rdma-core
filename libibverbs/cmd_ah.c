/*
 * Copyright (c) 2018 Mellanox Technologies, Ltd.  All rights reserved.
 *
 * This software is available to you under a choice of one of two
 * licenses.  You may choose to be licensed under the terms of the GNU
 * General Public License (GPL) Version 2, available from the file
 * COPYING in the main directory of this source tree, or the
 * OpenIB.org BSD license below:
 *
 *     Redistribution and use in source and binary forms, with or
 *     without modification, are permitted provided that the following
 *     conditions are met:
 *
 *      - Redistributions of source code must retain the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer.
 *
 *      - Redistributions in binary form must reproduce the above
 *        copyright notice, this list of conditions and the following
 *        disclaimer in the documentation and/or other materials
 *        provided with the distribution.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include <string.h>
#include <infiniband/cmd_write.h>

int ibv_cmd_create_ah_ex(struct ibv_pd *pd, struct ibv_ah_ex *ah,
			 const struct ibv_ah_attr_ex *attr,
			 struct ibv_command_buffer *link)
{
	DECLARE_COMMAND_BUFFER_LINK(cmdb, UVERBS_OBJECT_AH,
				    UVERBS_METHOD_AH_CREATE, 4, link);
	const struct ibv_ah_attr *a = &attr->ah_attr;
	struct ib_uverbs_ah_attr uah = {
		.grh = {
			.flow_label = a->grh.flow_label,
			.sgid_index = a->grh.sgid_index,
			.hop_limit = a->grh.hop_limit,
			.traffic_class = a->grh.traffic_class,
		},
		.dlid = a->dlid,
		.sl = a->sl,
		.src_path_bits = a->src_path_bits,
		.static_rate = a->static_rate,
		.is_global = a->is_global,
		.port_num = a->port_num,
	};
	struct ib_uverbs_attr *handle;
	int ret;

	memcpy(uah.grh.dgid, a->grh.dgid.raw, sizeof(uah.grh.dgid));

	handle = fill_attr_out_obj(cmdb, UVERBS_ATTR_CREATE_AH_HANDLE);
	fill_attr_in_obj(cmdb, UVERBS_ATTR_CREATE_AH_PD_HANDLE, pd->handle);
	fill_attr_in_ptr(cmdb, UVERBS_ATTR_CREATE_AH_ATTR, &uah);
	fill_attr_in_uint32(cmdb, UVERBS_ATTR_CREATE_AH_REMOTE_QPN,
			    attr->remote_qpn);

	ret = execute_ioctl(pd->context, cmdb);
	if (ret)
		return ret;

	ah->ah_base.context = pd->context;
	ah->ah_base.pd = pd;
	ah->ah_base.handle = read_attr_obj(UVERBS_ATTR_CREATE_AH_HANDLE, handle);
	ah->remote_qpn = attr->remote_qpn;

	return 0;
}

int ibv_cmd_destroy_ah(struct ibv_ah *ah)
{
	DECLARE_FBCMD_BUFFER(cmdb, UVERBS_OBJECT_AH,
			     UVERBS_METHOD_AH_DESTROY, 1, NULL);
	int ret;

	fill_attr_in_obj(cmdb, UVERBS_ATTR_DESTROY_AH_HANDLE, ah->handle);

	switch (execute_ioctl_fallback(ah->context, destroy_ah, cmdb, &ret)) {
	case TRY_WRITE: {
		struct ibv_destroy_ah req;

		req.core_payload = (struct ib_uverbs_destroy_ah){
			.ah_handle = ah->handle,
		};
		ret = execute_cmd_write_req(ah->context,
					    IB_USER_VERBS_CMD_DESTROY_AH, &req,
					    sizeof(req));
		break;
	}

	default:
		break;
	}

	if (verbs_is_destroy_err(&ret))
		return ret;
	return 0;
}
