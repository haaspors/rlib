#include <rlib/rnet.h>

static const ruint8 pkt_wrong_msglen[] = {
  0x00, 0x01, 0x00, 0x08, 0x21, 0x12, 0xa4, 0x42, 0x78, 0x49, 0x61, 0x51, 0x33, 0x73, 0x6a, 0x33,
  0x77, 0x39, 0x74, 0x50
};
static const ruint8 pkt_wrong_magic[] = {
  0x00, 0x01, 0x00, 0x00, 0xa4, 0x42, 0x21, 0x00, 0x78, 0x49, 0x61, 0x51, 0x33, 0x73, 0x6a, 0x33,
  0x77, 0x39, 0x74, 0x50
};
static const ruint8 pkt_req_binding[] = {
  0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0x46, 0x76, 0x41, 0x31, 0x65, 0x6d, 0x75, 0x49,
  0x73, 0x6b, 0x4e, 0x59
};
static const ruint8 pkt_success_resp_binding[] = {
  0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42, 0x46, 0x76, 0x41, 0x31, 0x65, 0x6d, 0x75, 0x49,
  0x73, 0x6b, 0x4e, 0x59, 0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xfc, 0x72, 0x12, 0xbd, 0xc5, 0x84
};
static const ruint8 pkt_req_binding_attrib[] = {
  0x00, 0x01, 0x00, 0x68, 0x21, 0x12, 0xa4, 0x42, 0x78, 0x49, 0x61, 0x51, 0x33, 0x73, 0x6a, 0x33,
  0x77, 0x39, 0x74, 0x50, 0x00, 0x06, 0x00, 0x21, 0x34, 0x66, 0x35, 0x50, 0x71, 0x69, 0x74, 0x38,
  0x30, 0x49, 0x2f, 0x47, 0x57, 0x71, 0x6a, 0x70, 0x3a, 0x32, 0x31, 0x37, 0x6d, 0x62, 0x4b, 0x6f,
  0x4e, 0x54, 0x4a, 0x4b, 0x7a, 0x70, 0x45, 0x44, 0x70, 0x00, 0x00, 0x00, 0xc0, 0x57, 0x00, 0x04,
  0x00, 0x01, 0x00, 0x00, 0x80, 0x2a, 0x00, 0x08, 0x66, 0x9f, 0xb6, 0xf6, 0x5a, 0xf7, 0x69, 0x44,
  0x00, 0x25, 0x00, 0x00, 0x00, 0x24, 0x00, 0x04, 0x6e, 0x7f, 0x1e, 0xff, 0x00, 0x08, 0x00, 0x14,
  0x09, 0xa1, 0x66, 0x76, 0xde, 0x71, 0x19, 0x9d, 0x0b, 0x46, 0x36, 0xdf, 0xaa, 0x47, 0x35, 0xa9,
  0xbd, 0x91, 0xe1, 0x50, 0x80, 0x28, 0x00, 0x04, 0x93, 0x7c, 0xe8, 0xd8
};
/* Valid header (msglen 8) but the single attribute claims a 0xffff-byte
 * value that doesn't fit -- must be rejected by the TLV iterator. */
static const ruint8 pkt_oversized_attr[] = {
  0x00, 0x01, 0x00, 0x08, 0x21, 0x12, 0xa4, 0x42, 0x46, 0x76, 0x41, 0x31, 0x65, 0x6d, 0x75, 0x49,
  0x73, 0x6b, 0x4e, 0x59, 0x00, 0x01, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00
};
static const ruint8 pkt_req_alloc[] = {
  0x00, 0x03, 0x00, 0x08, 0x21, 0x12, 0xa4, 0x42, 0x4b, 0x49, 0x72, 0x72, 0x33, 0x58, 0x5a, 0x38,
  0x46, 0x59, 0x58, 0x64, 0x00, 0x19, 0x00, 0x04, 0x11, 0x00, 0x00, 0x00
};
static const ruint8 pkt_error_resp_alloc[] = {
  0x01, 0x13, 0x00, 0x34, 0x21, 0x12, 0xa4, 0x42, 0x4b, 0x49, 0x72, 0x72, 0x33, 0x58, 0x5a, 0x38,
  0x46, 0x59, 0x58, 0x64, 0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x04, 0x01, 0x00, 0x15, 0x00, 0x10,
  0x0c, 0x03, 0x5c, 0x43, 0x07, 0x8e, 0x94, 0x63, 0x9c, 0x0c, 0x0d, 0x04, 0x27, 0x25, 0x6e, 0x54,
  0x00, 0x14, 0x00, 0x11, 0x73, 0x74, 0x75, 0x6e, 0x2e, 0x6c, 0x2e, 0x67, 0x6f, 0x6f, 0x67, 0x6c,
  0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x00
};
static const ruint8 pkt_success_resp_alloc[] = {
  0x01, 0x03, 0x00, 0x38, 0x21, 0x12, 0xa4, 0x42, 0x43, 0x42, 0x46, 0x73, 0x55, 0x6f, 0x55, 0x55,
  0x6c, 0x57, 0x7a, 0x71, 0x00, 0x16, 0x00, 0x08, 0x00, 0x01, 0x55, 0xa5, 0x6b, 0x6f, 0x83, 0x40,
  0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xfd, 0x38, 0xb5, 0x68, 0x0b, 0x68, 0x00, 0x0d, 0x00, 0x04,
  0x00, 0x00, 0x00, 0x78, 0x00, 0x08, 0x00, 0x14, 0xb8, 0x89, 0xee, 0x67, 0x65, 0x03, 0x35, 0x30,
  0x34, 0x88, 0xc9, 0xe2, 0x40, 0x2f, 0x03, 0x1e, 0x8e, 0x68, 0x1d, 0xc4
};


RTEST (rstun, is_valid_msg, RTEST_FAST)
{
  r_assert (!r_stun_is_valid_msg (NULL, 0));
  r_assert (!r_stun_is_valid_msg (pkt_wrong_msglen, sizeof (pkt_wrong_msglen)));
  r_assert (!r_stun_is_valid_msg (pkt_wrong_magic, sizeof (pkt_wrong_magic)));

  r_assert (!r_stun_is_valid_msg (pkt_req_binding, 0));
  r_assert (!r_stun_is_valid_msg (pkt_req_binding_attrib, 20));
  r_assert (!r_stun_is_valid_msg (pkt_req_binding_attrib, sizeof (pkt_req_binding_attrib) - 1));

  r_assert (r_stun_is_valid_msg (pkt_req_binding, sizeof (pkt_req_binding)));
  r_assert_cmpuint (r_stun_msg_len (pkt_req_binding), ==, 0);
  r_assert (r_stun_is_valid_msg (pkt_req_binding_attrib, sizeof (pkt_req_binding_attrib)));
  r_assert_cmpuint (r_stun_msg_len (pkt_req_binding_attrib), ==, 104);
}
RTEST_END;

RTEST (rstun, oversized_attribute, RTEST_FAST)
{
  RStunAttrTLV tlv;

  /* Header validates, but the attribute's declared value length doesn't
   * fit in the message; the TLV iterator must reject it rather than let
   * the parse helpers read past the buffer. */
  r_assert (r_stun_is_valid_msg (pkt_oversized_attr, sizeof (pkt_oversized_attr)));
  r_assert (!r_stun_attr_tlv_first (pkt_oversized_attr, &tlv));
}
RTEST_END;

RTEST (rstun, request_binding, RTEST_FAST)
{
  static const ruint8 transaction_id[] = {
    0x46, 0x76, 0x41, 0x31, 0x65, 0x6d, 0x75, 0x49, 0x73, 0x6b, 0x4e, 0x59
  };

  r_assert (r_stun_is_valid_msg (pkt_req_binding, sizeof (pkt_req_binding)));
  r_assert (r_stun_msg_is_request (pkt_req_binding));
  r_assert (r_stun_msg_method_is_binding (pkt_req_binding));
  r_assert_cmpuint (r_stun_msg_len (pkt_req_binding), ==, 0);
  r_assert_cmpmem (r_stun_msg_transaction_id (pkt_req_binding), ==,
      transaction_id, sizeof (transaction_id));
  r_assert_cmpuint (r_stun_msg_attribute_count (pkt_req_binding), ==, 0);
}
RTEST_END;

RTEST (rstun, success_response_binding, RTEST_FAST)
{
  static const ruint8 transaction_id[] = {
    0x46, 0x76, 0x41, 0x31, 0x65, 0x6d, 0x75, 0x49, 0x73, 0x6b, 0x4e, 0x59
  };
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;

  r_assert (r_stun_is_valid_msg (pkt_success_resp_binding, sizeof (pkt_success_resp_binding)));
  r_assert (r_stun_msg_is_success_resp (pkt_success_resp_binding));
  r_assert (r_stun_msg_method_is_binding (pkt_success_resp_binding));
  r_assert_cmpuint (r_stun_msg_len (pkt_success_resp_binding), ==, 12);
  r_assert_cmpmem (r_stun_msg_transaction_id (pkt_success_resp_binding), ==,
      transaction_id, sizeof (transaction_id));
  r_assert_cmpuint (r_stun_msg_attribute_count (pkt_success_resp_binding), ==, 1);
  r_assert (r_stun_attr_tlv_first (pkt_success_resp_binding, &tlv));
  r_assert_cmpuint (tlv.type, ==, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS);
  r_assert_cmpuint (tlv.len, ==, 8);
}
RTEST_END;

RTEST (rstun, attributes, RTEST_FAST)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  RSocketAddress * addr;
  rchar * ipstr;

  r_assert (r_stun_is_valid_msg (pkt_req_binding_attrib, sizeof (pkt_req_binding_attrib)));
  r_assert_cmpuint (r_stun_msg_attribute_count (pkt_req_binding_attrib), ==, 7);

  r_assert (r_stun_attr_tlv_first (pkt_req_binding_attrib, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_USERNAME);
  r_assert_cmpuint (tlv.len, ==, 33);
  r_assert_cmpmem (tlv.value, ==, "4f5Pqit80I/GWqjp:217mbKoNTJKzpEDp", tlv.len);

  r_assert (r_stun_attr_tlv_next (pkt_req_binding_attrib, &tlv));
  r_assert_cmphex (tlv.type, ==, 0xc057);
  r_assert_cmpuint (tlv.len, ==, 4);

  r_assert (r_stun_attr_tlv_next (pkt_req_binding_attrib, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_ICE_CONTROLLING);
  r_assert_cmpuint (tlv.len, ==, 8);

  r_assert (r_stun_attr_tlv_next (pkt_req_binding_attrib, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_USE_CANDIDATE);
  r_assert_cmpuint (tlv.len, ==, 0);

  r_assert (r_stun_attr_tlv_next (pkt_req_binding_attrib, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_PRIORITY);
  r_assert_cmpuint (tlv.len, ==, 4);

  r_assert (r_stun_attr_tlv_next (pkt_req_binding_attrib, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY);
  r_assert_cmpuint (tlv.len, ==, 20);

  r_assert (r_stun_attr_tlv_next (pkt_req_binding_attrib, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_FINGERPRINT);
  r_assert_cmpuint (tlv.len, ==, 4);

  r_assert (!r_stun_attr_tlv_next (pkt_req_binding_attrib, &tlv));


  r_assert (r_stun_attr_tlv_first (pkt_success_resp_binding, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS);
  r_assert_cmpuint (tlv.len, ==, 8);
  r_assert_cmpptr ((addr = r_stun_attr_tlv_parse_xor_address (pkt_success_resp_binding, &tlv)), !=, NULL);
  r_assert_cmpuint (r_socket_address_get_family (addr), ==, R_SOCKET_FAMILY_IPV4);
  r_assert_cmpstr ((ipstr = r_socket_address_ipv4_to_str (addr, FALSE)), ==, "51.175.97.198");
  r_assert_cmpuint (r_socket_address_ipv4_get_port (addr), ==, 56672);

  r_free (ipstr);
  r_socket_address_unref (addr);
}
RTEST_END;

RTEST (rstun, req_alloc, RTEST_FAST)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;

  r_assert (r_stun_is_valid_msg (pkt_req_alloc, sizeof (pkt_req_alloc)));
  r_assert (r_stun_msg_is_request (pkt_req_alloc));
  r_assert (r_stun_msg_method_is_allocate (pkt_req_alloc));
  r_assert (r_stun_attr_tlv_first (pkt_req_alloc, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_REQUESTED_TRANSPORT);
  r_assert_cmphex (r_stun_attr_tlv_parse_requested_transport_protocol (pkt_req_alloc, &tlv), ==, 0x11); /* UDP */
  r_assert (!r_stun_attr_tlv_next (pkt_req_alloc, &tlv));

  r_assert (r_stun_is_valid_msg (pkt_error_resp_alloc, sizeof (pkt_error_resp_alloc)));
  r_assert (r_stun_msg_is_err_resp (pkt_error_resp_alloc));
  r_assert (r_stun_msg_method_is_allocate (pkt_error_resp_alloc));
  r_assert (r_stun_attr_tlv_first (pkt_error_resp_alloc, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_ERROR_CODE);
  r_assert_cmpuint (r_stun_attr_tlv_parse_error_code (pkt_error_resp_alloc, &tlv), ==, 401);
  r_assert (r_stun_attr_tlv_next (pkt_error_resp_alloc, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_NONCE);
  r_assert_cmphex (tlv.len, ==, 16);
  r_assert (r_stun_attr_tlv_next (pkt_error_resp_alloc, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_REALM);
  r_assert_cmphex (tlv.len, ==, 17);
  r_assert_cmpmem (tlv.value, ==, "stun.l.google.com", tlv.len);
  r_assert (!r_stun_attr_tlv_next (pkt_error_resp_alloc, &tlv));

  r_assert_cmpmem (r_stun_msg_transaction_id (pkt_req_alloc), ==,
      r_stun_msg_transaction_id (pkt_error_resp_alloc), R_STUN_TRANSACTION_ID_SIZE);

  r_assert (r_stun_is_valid_msg (pkt_success_resp_alloc, sizeof (pkt_success_resp_alloc)));
  r_assert (r_stun_msg_is_success_resp (pkt_success_resp_alloc));
  r_assert (r_stun_msg_method_is_allocate (pkt_success_resp_alloc));
  r_assert (r_stun_attr_tlv_first (pkt_success_resp_alloc, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS);
  r_assert (r_stun_attr_tlv_next (pkt_success_resp_alloc, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS);
  r_assert (r_stun_attr_tlv_next (pkt_success_resp_alloc, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_LIFETIME);
  r_assert_cmpuint (r_stun_attr_tlv_parse_lifetime (pkt_success_resp_alloc, &tlv), ==, 120);
  r_assert (r_stun_attr_tlv_next (pkt_success_resp_alloc, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY);
  r_assert (!r_stun_attr_tlv_next (pkt_success_resp_alloc, &tlv));
}
RTEST_END;

RTEST (rstun, message_integrity_fingerprint, RTEST_FAST)
{
  /* Software name:  "STUN test client" (without quotes)  */
  /* Username:  "evtj:h6vY" (without quotes)              */
  /* Password:  "VOkJxbRl1RmTxUk/WvJxBt" (without quotes) */
  const ruint8 pkt_rfc5769_2_1[] = {
    0x00, 0x01, 0x00, 0x58, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86,
    0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x10, 0x53, 0x54, 0x55, 0x4e, 0x20, 0x74, 0x65, 0x73,
    0x74, 0x20, 0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x00, 0x24, 0x00, 0x04, 0x6e, 0x00, 0x01, 0xff,
    0x80, 0x29, 0x00, 0x08, 0x93, 0x2f, 0xf9, 0xb1, 0x51, 0x26, 0x3b, 0x36, 0x00, 0x06, 0x00, 0x09,
    0x65, 0x76, 0x74, 0x6a, 0x3a, 0x68, 0x36, 0x76, 0x59, 0x20, 0x20, 0x20, 0x00, 0x08, 0x00, 0x14,
    0x9a, 0xea, 0xa7, 0x0c, 0xbf, 0xd8, 0xcb, 0x56, 0x78, 0x1e, 0xf2, 0xb5, 0xb2, 0xd3, 0xf2, 0x49,
    0xc1, 0xb5, 0x71, 0xa2, 0x80, 0x28, 0x00, 0x04, 0xe5, 0x7a, 0x3b, 0xcf
  };
  const rchar * pwd = "VOkJxbRl1RmTxUk/WvJxBt";
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;

  r_assert (r_stun_is_valid_msg (pkt_rfc5769_2_1, sizeof (pkt_rfc5769_2_1)));
  r_assert (r_stun_msg_is_request (pkt_rfc5769_2_1));
  r_assert (r_stun_msg_method_is_binding (pkt_rfc5769_2_1));

  r_assert (r_stun_attr_tlv_first (pkt_rfc5769_2_1, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_SOFTWARE);
  r_assert_cmpuint (r_strlen ("STUN test client"), ==, tlv.len);
  r_assert_cmpmem (tlv.value, ==, "STUN test client", tlv.len);
  r_assert (r_stun_attr_tlv_next (pkt_rfc5769_2_1, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_PRIORITY);
  r_assert_cmphex (r_stun_attr_tlv_parse_lifetime (pkt_rfc5769_2_1, &tlv), ==, 0x6e0001ff);
  r_assert (r_stun_attr_tlv_next (pkt_rfc5769_2_1, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_ICE_CONTROLLED);
  r_assert (r_stun_attr_tlv_next (pkt_rfc5769_2_1, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_USERNAME);
  r_assert_cmpuint (r_strlen ("evtj:h6vY"), ==, tlv.len);
  r_assert_cmpmem (tlv.value, ==, "evtj:h6vY", tlv.len);
  r_assert (r_stun_attr_tlv_next (pkt_rfc5769_2_1, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY);
  r_assert (r_stun_msg_check_integrity_short_cred (pkt_rfc5769_2_1, &tlv,
        pwd, r_strlen (pwd)));
  r_assert (r_stun_attr_tlv_next (pkt_rfc5769_2_1, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_FINGERPRINT);
  r_assert (r_stun_msg_check_fingerprint (pkt_rfc5769_2_1, &tlv));
  r_assert (!r_stun_attr_tlv_next (pkt_rfc5769_2_1, &tlv));
}
RTEST_END;

RTEST (rstun, build_empty_binding, RTEST_FAST)
{
  ruint8 buf[1024];
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] =
    { 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb };
  RStunMsgCtx ctx;
  rsize size;

  r_memclear (buf, sizeof (buf));
  r_assert (r_stun_msg_begin (&ctx, buf, sizeof (buf),
          R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, tid));
  r_assert_cmpuint ((size = r_stun_msg_end (&ctx, FALSE)), ==, R_STUN_HEADER_SIZE);

  r_assert (r_stun_is_valid_msg (buf, size));
  r_assert (r_stun_msg_is_request (buf));
  r_assert (r_stun_msg_method_is_binding (buf));
  r_assert_cmpuint (r_stun_msg_len (buf), ==, 0);
  r_assert_cmpmem (r_stun_msg_transaction_id (buf), ==, tid, sizeof (tid));
  r_assert_cmpuint (r_stun_msg_attribute_count (buf), ==, 0);
}
RTEST_END;

RTEST (rstun, build_success_resp_binding_with_xor_mapped_addr, RTEST_FAST)
{
  ruint8 buf[1024];
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] =
    { 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb };
  RStunMsgCtx ctx;
  rsize size;
  RSocketAddress * addr;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  rchar * ipstr;

  r_memclear (buf, sizeof (buf));
  r_assert (r_stun_msg_begin (&ctx, buf, sizeof (buf),
          R_STUN_CLASS_SUCCESS_RESPONSE, R_STUN_METHOD_BINDING, tid));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (1, 2, 3, 4, 0x4242)), !=, NULL);
  r_assert (r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, addr));
  r_socket_address_unref (addr);
  r_assert_cmpuint ((size = r_stun_msg_end (&ctx, FALSE)), ==,
      R_STUN_HEADER_SIZE + R_STUN_ATTR_TLV_HEADER_SIZE + 4 + sizeof (ruint32));

  r_assert (r_stun_is_valid_msg (buf, size));
  r_assert (r_stun_msg_is_success_resp (buf));
  r_assert (r_stun_msg_method_is_binding (buf));
  r_assert_cmpmem (r_stun_msg_transaction_id (buf), ==, tid, sizeof (tid));
  r_assert_cmpuint (r_stun_msg_len (buf), ==, R_STUN_ATTR_TLV_HEADER_SIZE + 4 + sizeof (ruint32));
  r_assert_cmpuint (r_stun_msg_attribute_count (buf), ==, 1);
  r_assert (r_stun_attr_tlv_first (buf, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS);
  r_assert_cmpuint (tlv.len, ==, 4 + sizeof (ruint32));
  r_assert_cmpptr ((addr = r_stun_attr_tlv_parse_xor_address (buf, &tlv)), !=, NULL);
  r_assert_cmpuint (r_socket_address_get_family (addr), ==, R_SOCKET_FAMILY_IPV4);
  r_assert_cmphex (r_socket_address_ipv4_get_port (addr), ==, 0x4242);
  r_assert_cmpstr ((ipstr = r_socket_address_ipv4_to_str (addr, FALSE)), ==, "1.2.3.4");

  r_free (ipstr);
  r_socket_address_unref (addr);
  r_assert (!r_stun_attr_tlv_next (buf, &tlv));
}
RTEST_END;

RTEST (rstun, build_with_message_integrity_fingerprint, RTEST_FAST)
{
  ruint8 buf[1024];
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] =
    { 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb };
  RStunMsgCtx ctx;
  rsize size;
  RSocketAddress * addr;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  rchar * ipstr;
  const rchar * pwd = "VSB0NGEgMTMzNyBoYVhYMHIK";

  r_memclear (buf, sizeof (buf));
  r_assert (r_stun_msg_begin (&ctx, buf, sizeof (buf),
          R_STUN_CLASS_SUCCESS_RESPONSE, R_STUN_METHOD_BINDING, tid));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (1, 2, 3, 4, 0x4242)), !=, NULL);
  r_assert (r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, addr));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (11, 22, 33, 44, 0x1234)), !=, NULL);
  r_assert (r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS, addr));
  r_socket_address_unref (addr);
  r_assert (r_stun_msg_add_message_integrity_short_cred (&ctx, pwd, r_strlen (pwd)));
  r_assert_cmpuint ((size = r_stun_msg_end (&ctx, TRUE)), ==,
      R_STUN_HEADER_SIZE + 4*4 + 8+8+R_STUN_MSG_INTEGRITY_SIZE+4);

  r_assert (r_stun_is_valid_msg (buf, size));
  r_assert (r_stun_msg_is_success_resp (buf));
  r_assert (r_stun_msg_method_is_binding (buf));
  r_assert_cmpmem (r_stun_msg_transaction_id (buf), ==, tid, sizeof (tid));
  r_assert_cmpuint (r_stun_msg_len (buf), >, R_STUN_ATTR_TLV_HEADER_SIZE * 4);
  r_assert_cmpuint (r_stun_msg_attribute_count (buf), ==, 4);

  r_assert (r_stun_attr_tlv_first (buf, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS);
  r_assert_cmpuint (tlv.len, ==, 4 + sizeof (ruint32));
  r_assert_cmpptr ((addr = r_stun_attr_tlv_parse_xor_address (buf, &tlv)), !=, NULL);
  r_assert_cmpuint (r_socket_address_get_family (addr), ==, R_SOCKET_FAMILY_IPV4);
  r_assert_cmphex (r_socket_address_ipv4_get_port (addr), ==, 0x4242);
  r_assert_cmpstr ((ipstr = r_socket_address_ipv4_to_str (addr, FALSE)), ==, "1.2.3.4");
  r_free (ipstr);
  r_socket_address_unref (addr);

  r_assert (r_stun_attr_tlv_next (buf, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS);
  r_assert_cmpuint (tlv.len, ==, 4 + sizeof (ruint32));
  r_assert_cmpptr ((addr = r_stun_attr_tlv_parse_xor_address (buf, &tlv)), !=, NULL);
  r_assert_cmpuint (r_socket_address_get_family (addr), ==, R_SOCKET_FAMILY_IPV4);
  r_assert_cmphex (r_socket_address_ipv4_get_port (addr), ==, 0x1234);
  r_assert_cmpstr ((ipstr = r_socket_address_ipv4_to_str (addr, FALSE)), ==, "11.22.33.44");
  r_free (ipstr);
  r_socket_address_unref (addr);

  r_assert (r_stun_attr_tlv_next (buf, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY);
  r_assert_cmpuint (tlv.len, ==, 20);
  r_assert (r_stun_msg_check_integrity_short_cred (buf, &tlv, pwd, r_strlen (pwd)));

  r_assert (r_stun_attr_tlv_next (buf, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_FINGERPRINT);
  r_assert_cmpuint (tlv.len, ==, 4);
  r_assert (r_stun_msg_check_fingerprint (buf, &tlv));

  r_assert (!r_stun_attr_tlv_next (buf, &tlv));
}
RTEST_END;

RTEST (rstun, recreate_binding_success_resp, RTEST_FAST)
{
  const rchar * pwd = "jdZU5MNMAUnq+FM5FHHArfdN1Ys9uw==";
  const ruint8 pkt_from_server[] = {
    0x01, 0x01, 0x00, 0x2c, 0x21, 0x12, 0xa4, 0x42, 0x6f, 0x67, 0x2f, 0x45, 0x4b, 0x78, 0x77, 0x64,
    0x38, 0x44, 0x61, 0x34, 0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xf2, 0xa4, 0xb5, 0x68, 0x0b, 0x68,
    0x00, 0x08, 0x00, 0x14, 0x27, 0x30, 0x9c, 0xa5, 0xfa, 0x82, 0xdc, 0x64, 0xcd, 0x4c, 0xe3, 0x6e,
    0xfa, 0xf6, 0x52, 0x4c, 0xf7, 0x11, 0xec, 0xcc, 0x80, 0x28, 0x00, 0x04, 0xc1, 0x21, 0x46, 0x9a,
  };
  ruint8 pkt_recreate[96];
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  RStunMsgCtx ctx;
  rsize size_pkt;
  RSocketAddress * addr;

  r_assert (r_stun_is_valid_msg (pkt_from_server, sizeof (pkt_from_server)));
  r_assert (r_stun_msg_is_success_resp (pkt_from_server));
  r_assert (r_stun_msg_method_is_binding (pkt_from_server));

  r_assert (r_stun_attr_tlv_first (pkt_from_server, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS);
  r_assert (r_stun_attr_tlv_next (pkt_from_server, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY);
  r_assert (r_stun_msg_check_integrity_short_cred (pkt_from_server, &tlv,
        pwd, r_strlen (pwd)));
  r_assert (r_stun_attr_tlv_next (pkt_from_server, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_FINGERPRINT);
  r_assert (r_stun_msg_check_fingerprint (pkt_from_server, &tlv));
  r_assert (!r_stun_attr_tlv_next (pkt_from_server, &tlv));

  r_assert (r_stun_msg_begin (&ctx, pkt_recreate, sizeof (pkt_recreate),
        R_STUN_CLASS_SUCCESS_RESPONSE, R_STUN_METHOD_BINDING,
        r_stun_msg_transaction_id (pkt_from_server)));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (148, 122, 175, 42, 54198)), !=, NULL);
  r_assert (r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, addr));
  r_socket_address_unref (addr);
  r_assert (r_stun_msg_add_message_integrity_short_cred (&ctx, pwd, r_strlen (pwd)));
  r_assert_cmpuint ((size_pkt = r_stun_msg_end (&ctx, TRUE)), ==, sizeof (pkt_from_server));
  r_assert_cmpmem (pkt_from_server, ==, pkt_recreate, sizeof (pkt_from_server));
}
RTEST_END;



RTEST (rstun, attr_tlv_next_oob_at_end, RTEST_FAST)
{
  /* Body length 9 with a length-4 TLV: the next-TLV pointer lands at
   * body offset 8, just one byte short of the four-byte header.  The
   * iterator must reject rather than read past the buffer. */
  static const ruint8 pkt[] = {
    0x00, 0x01, 0x00, 0x09,             /* msg type=binding, len=9 */
    0x21, 0x12, 0xa4, 0x42,             /* magic */
    0x00, 0x01, 0x02, 0x03,             /* transaction id (12 bytes) */
    0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b,
    /* body (9 bytes) */
    0x00, 0x01, 0x00, 0x04,             /* tlv type, len=4 */
    0x00, 0x00, 0x00, 0x00,             /* value */
    0x00                                /* trailing byte */
  };
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;

  r_assert (r_stun_is_valid_msg (pkt, sizeof (pkt)));
  r_assert (r_stun_attr_tlv_first (pkt, &tlv));
  r_assert_cmpuint (tlv.len, ==, 4);
  r_assert (!r_stun_attr_tlv_next (pkt, &tlv));
}
RTEST_END;

RTEST (rstun, mapped_address_ipv6_parse, RTEST_FAST)
{
  /* Hand-craft a STUN binding response with a MAPPED-ADDRESS (non-XOR)
   * attribute carrying an IPv6 address.  r_stun_attr_tlv_parse_address
   * previously had the IPv6 branch commented out and returned NULL. */
  static const ruint8 expected_ip[16] = {
    0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe
  };
  ruint8 buf[1024];
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = {
    0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb
  };
  ruint8 attr_val[4 + 16];
  RStunMsgCtx ctx;
  RStunAttrTLV attr = R_STUN_ATTR_TLV_INIT;
  RStunAttrTLV parsed = R_STUN_ATTR_TLV_INIT;
  RSocketAddress * addr;
  ruint8 recovered[16];
  rsize size;

  /* Build attribute body: reserved=0, family=2, port=0x4242, addr=expected_ip. */
  attr_val[0] = 0;
  attr_val[1] = 2;
  attr_val[2] = 0x42;
  attr_val[3] = 0x42;
  r_memcpy (&attr_val[4], expected_ip, sizeof (expected_ip));

  attr.start = NULL;
  attr.type  = R_STUN_ATTR_TYPE_MAPPED_ADDRESS;
  attr.len   = sizeof (attr_val);
  attr.value = attr_val;

  r_memclear (buf, sizeof (buf));
  r_assert (r_stun_msg_begin (&ctx, buf, sizeof (buf),
        R_STUN_CLASS_SUCCESS_RESPONSE, R_STUN_METHOD_BINDING, tid));
  r_assert (r_stun_msg_add_attribute (&ctx, &attr));
  size = r_stun_msg_end (&ctx, FALSE);

  r_assert (r_stun_is_valid_msg (buf, size));
  r_assert (r_stun_attr_tlv_first (buf, &parsed));
  r_assert_cmphex (parsed.type, ==, R_STUN_ATTR_TYPE_MAPPED_ADDRESS);

  r_assert_cmpptr ((addr = r_stun_attr_tlv_parse_address (buf, &parsed)),
      !=, NULL);
  r_assert_cmpuint (r_socket_address_get_family (addr), ==, R_SOCKET_FAMILY_IPV6);
  r_assert_cmphex (r_socket_address_ipv6_get_port (addr), ==, 0x4242);
  r_assert (r_socket_address_ipv6_get_ip_bytes (addr, recovered));
  r_assert_cmpmem (recovered, ==, expected_ip, 16);

  r_socket_address_unref (addr);
}
RTEST_END;

RTEST (rstun, xor_address_ipv6_roundtrip, RTEST_FAST)
{
  /* Build a STUN success response with an XOR-MAPPED-ADDRESS carrying an
   * IPv6 address, parse it back, and verify the recovered address and
   * port match the originals. */
  static const ruint8 expected_ip[16] = {
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
  };
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = {
    0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb
  };
  ruint8 buf[1024];
  RStunMsgCtx ctx;
  RSocketAddress * addr;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 recovered_ip[16];
  rsize size;

  r_memclear (buf, sizeof (buf));
  r_assert (r_stun_msg_begin (&ctx, buf, sizeof (buf),
        R_STUN_CLASS_SUCCESS_RESPONSE, R_STUN_METHOD_BINDING, tid));

  r_assert_cmpptr ((addr = r_socket_address_ipv6_new_from_bytes (expected_ip,
          0x4242)), !=, NULL);
  r_assert (r_stun_msg_add_xor_address (&ctx,
        R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, addr));
  r_socket_address_unref (addr);

  size = r_stun_msg_end (&ctx, FALSE);
  r_assert_cmpuint (size, ==, R_STUN_HEADER_SIZE +
      R_STUN_ATTR_TLV_HEADER_SIZE + 4 + 16);
  r_assert (r_stun_is_valid_msg (buf, size));

  r_assert (r_stun_attr_tlv_first (buf, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS);
  r_assert_cmpuint (tlv.len, ==, 4 + 16);

  r_assert_cmpptr ((addr = r_stun_attr_tlv_parse_xor_address (buf, &tlv)),
      !=, NULL);
  r_assert_cmpuint (r_socket_address_get_family (addr), ==, R_SOCKET_FAMILY_IPV6);
  r_assert_cmphex (r_socket_address_ipv6_get_port (addr), ==, 0x4242);
  r_assert (r_socket_address_ipv6_get_ip_bytes (addr, recovered_ip));
  r_assert_cmpmem (recovered_ip, ==, expected_ip, 16);

  r_socket_address_unref (addr);
}
RTEST_END;

RTEST (rstun, channel_data_roundtrip, RTEST_FAST)
{
  /* Encode a ChannelData frame and parse it back: the header, padding to a
   * 4-byte boundary, and the recovered channel / payload all match. */
  static const ruint8 payload[5] = { 'h', 'e', 'l', 'l', 'o' };
  ruint8 buf[64];
  rsize framed;
  ruint16 channel = 0;
  rconstpointer data = NULL;
  rsize dlen = 0;

  r_memclear (buf, sizeof (buf));
  framed = r_stun_channel_data_encode (buf, sizeof (buf), 0x4001, payload, sizeof (payload));
  /* 4-byte header + 5 bytes payload padded up to 8. */
  r_assert_cmpuint (framed, ==, R_STUN_CHANNEL_DATA_HEADER_SIZE + 8);
  r_assert (r_stun_is_channel_data (buf, framed));

  r_assert (r_stun_channel_data_parse (buf, framed, &channel, &data, &dlen));
  r_assert_cmphex (channel, ==, 0x4001);
  r_assert_cmpuint (dlen, ==, sizeof (payload));
  r_assert_cmpmem (data, ==, payload, sizeof (payload));

  /* A too-small buffer parses/encodes to failure. */
  r_assert (!r_stun_channel_data_parse (buf, 2, NULL, NULL, NULL));
  r_assert_cmpuint (r_stun_channel_data_encode (buf, 4, 0x4000, payload, sizeof (payload)), ==, 0);
}
RTEST_END;

/* With its header and padding, the attribute takes more than 16 bits can count. */
RTEST (rstun, add_attribute_too_large, RTEST_FAST)
{
  static const ruint8 txid[R_STUN_TRANSACTION_ID_SIZE] = { 0 };
  static const rsize bufsizes[] = { 128, 2 * RUINT16_MAX };
  static const rsize sizes[] = { RUINT16_MAX - 23, RUINT16_MAX - 6, RUINT16_MAX - 3, RUINT16_MAX };
  ruint8 * data, * buf;
  RStunMsgCtx ctx;
  rsize i, j;

  r_assert_cmpptr ((data = r_malloc0 (RUINT16_MAX)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (bufsizes); i++) {
    r_assert_cmpptr ((buf = r_malloc (bufsizes[i])), !=, NULL);
    for (j = 0; j < R_N_ELEMENTS (sizes); j++) {
      r_assert (r_stun_msg_begin (&ctx, buf, bufsizes[i], R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, txid));
      r_assert (!r_stun_msg_add_data (&ctx, data, sizes[j]));
      r_assert_cmpuint (ctx.used_size, ==, R_STUN_HEADER_SIZE);
    }
    r_free (buf);
  }
  r_free (data);
}
RTEST_END;

RTEST (rstun, turn_long_term_key, RTEST_FAST)
{
  /* The long-term credential key is MD5(username ":" realm ":" password). */
  static const ruint8 expected[16] = {
    0x84, 0x93, 0xfb, 0xc5, 0x3b, 0xa5, 0x82, 0xfb,
    0x4c, 0x04, 0x4c, 0x45, 0x6b, 0xdc, 0x40, 0xeb
  };
  ruint8 key[16];

  r_assert (r_stun_turn_long_term_key ("user", "realm", "pass", key));
  r_assert_cmpmem (key, ==, expected, sizeof (key));
  r_assert (!r_stun_turn_long_term_key (NULL, "realm", "pass", key));
}
RTEST_END;

RTEST (rstun, attribute_builders, RTEST_FAST)
{
  /* The convenience attribute builders produce attributes that parse back to
   * the values that were written. */
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = {
    0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8
  };
  static const ruint8 data[2] = { 'h', 'i' };
  ruint8 buf[256];
  RStunMsgCtx ctx;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  rsize size;
  rboolean seen_err = FALSE, seen_life = FALSE, seen_chan = FALSE;
  rboolean seen_data = FALSE, seen_realm = FALSE;

  r_memclear (buf, sizeof (buf));
  r_assert (r_stun_msg_begin (&ctx, buf, sizeof (buf),
        R_STUN_CLASS_ERROR_RESPONSE, R_STUN_METHOD_ALLOCATE, tid));
  r_assert (r_stun_msg_add_error_code (&ctx, 401, "Unauthorized"));
  r_assert (r_stun_msg_add_lifetime (&ctx, 600));
  r_assert (r_stun_msg_add_channel_number (&ctx, 0x4001));
  r_assert (r_stun_msg_add_data (&ctx, data, sizeof (data)));
  r_assert (r_stun_msg_add_string (&ctx, R_STUN_ATTR_TYPE_REALM, "rlib", -1));
  size = r_stun_msg_end (&ctx, FALSE);
  r_assert (r_stun_is_valid_msg (buf, size));

  r_assert (r_stun_attr_tlv_first (buf, &tlv));
  do {
    switch (tlv.type) {
      case R_STUN_ATTR_TYPE_ERROR_CODE:
        r_assert_cmpuint (r_stun_attr_tlv_parse_error_code (buf, &tlv), ==, 401);
        seen_err = TRUE;
        break;
      case R_STUN_ATTR_TYPE_LIFETIME:
        r_assert_cmpuint (r_stun_attr_tlv_parse_lifetime (buf, &tlv), ==, 600);
        seen_life = TRUE;
        break;
      case R_STUN_ATTR_TYPE_CHANNEL_NUMBER:
        r_assert_cmphex (RUINT16_FROM_BE (*(const ruint16 *) tlv.value), ==, 0x4001);
        seen_chan = TRUE;
        break;
      case R_STUN_ATTR_TYPE_DATA:
        r_assert_cmpuint (tlv.len, ==, sizeof (data));
        r_assert_cmpmem (tlv.value, ==, data, sizeof (data));
        seen_data = TRUE;
        break;
      case R_STUN_ATTR_TYPE_REALM:
        r_assert_cmpuint (tlv.len, ==, 4);
        r_assert_cmpmem (tlv.value, ==, "rlib", 4);
        seen_realm = TRUE;
        break;
      default:
        break;
    }
  } while (r_stun_attr_tlv_next (buf, &tlv));

  r_assert (seen_err && seen_life && seen_chan && seen_data && seen_realm);
}
RTEST_END;

/* Whatever follows an attribute that is too short isn't part of its value. */
RTEST (rstun, u32_attribute_length, RTEST_FAST)
{
  static const ruint8 zeros[8] = { 0 }, ones[8] = { 1, 1, 1, 1, 1, 1, 1, 1 };
  static const ruint16 lengths[] = { 0, 1, 3, 5, 8 };
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 msg[R_STUN_HEADER_SIZE + 16] = { 0 };
  rsize i;

  tlv.start = &msg[R_STUN_HEADER_SIZE];
  tlv.value = ones;
  tlv.len = 4;
  r_assert_cmphex (r_stun_attr_tlv_parse_lifetime (msg, &tlv), ==, 0x01010101);
  r_assert_cmphex (r_stun_attr_tlv_parse_priority (msg, &tlv), ==, 0x01010101);

  for (i = 0; i < R_N_ELEMENTS (lengths); i++) {
    tlv.len = lengths[i];
    tlv.value = ones;
    tlv.type = R_STUN_ATTR_TYPE_LIFETIME;
    r_assert_cmphex (r_stun_attr_tlv_parse_lifetime (msg, &tlv), ==, 0);
    tlv.type = R_STUN_ATTR_TYPE_PRIORITY;
    r_assert_cmphex (r_stun_attr_tlv_parse_priority (msg, &tlv), ==, 0);

    /* 0 is also what r_stun_msg_calc_fingerprint has for one it can't use. */
    tlv.value = zeros;
    tlv.type = R_STUN_ATTR_TYPE_FINGERPRINT;
    r_assert (!r_stun_msg_check_fingerprint (msg, &tlv));
  }

  tlv.len = 4;
  tlv.type = R_STUN_ATTR_TYPE_SOFTWARE;
  r_assert (!r_stun_msg_check_fingerprint (msg, &tlv));
}
RTEST_END;

RTEST (rstun, attribute_without_value, RTEST_FAST)
{
  /* The only attribute, and it has no value. */
  static const ruint8 pkt[] = {
    0x00, 0x01, 0x00, 0x04, 0x21, 0x12, 0xa4, 0x42, 0x46, 0x76, 0x41, 0x31, 0x65, 0x6d, 0x75, 0x49,
    0x73, 0x6b, 0x4e, 0x59, 0x00, 0x25, 0x00, 0x00
  };
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;

  r_assert (r_stun_is_valid_msg (pkt, sizeof (pkt)));
  r_assert_cmpuint (r_stun_msg_attribute_count (pkt), ==, 1);
  r_assert (r_stun_attr_tlv_first (pkt, &tlv));
  r_assert_cmphex (tlv.type, ==, R_STUN_ATTR_TYPE_USE_CANDIDATE);
  r_assert_cmpuint (tlv.len, ==, 0);
  r_assert (!r_stun_attr_tlv_next (pkt, &tlv));
}
RTEST_END;

RTEST (rstun, message_integrity_only, RTEST_FAST)
{
  static const ruint8 txid[R_STUN_TRANSACTION_ID_SIZE] = { 0 };
  static const rchar pwd[] = "jdZU5MNMAUnq+FM5FHHArfdN1Ys9uw==";
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  RStunMsgCtx ctx;
  ruint8 buf[64];

  r_assert (r_stun_msg_begin (&ctx, buf, sizeof (buf), R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, txid));
  r_assert (r_stun_msg_add_message_integrity_short_cred (&ctx, R_STR_WITH_SIZE_ARGS (pwd)));
  r_assert_cmpuint (r_stun_msg_end (&ctx, FALSE), ==, R_STUN_HEADER_SIZE + 24);
  r_assert (r_stun_attr_tlv_first (buf, &tlv));
  r_assert (r_stun_msg_check_integrity_short_cred (buf, &tlv, R_STR_WITH_SIZE_ARGS (pwd)));
  r_assert (!r_stun_msg_check_integrity_short_cred (buf, &tlv, "foo", 3));
}
RTEST_END;

RTEST (rstun, build_without_room, RTEST_FAST)
{
  static const ruint8 txid[R_STUN_TRANSACTION_ID_SIZE] = { 0 };
  RStunMsgCtx ctx;
  ruint8 buf[R_STUN_HEADER_SIZE + 8];
  rsize i;

  for (i = 0; i < R_STUN_HEADER_SIZE; i++)
    r_assert (!r_stun_msg_begin (&ctx, buf, i, R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, txid));
  for (i = R_STUN_HEADER_SIZE; i <= sizeof (buf); i++) {
    r_assert (r_stun_msg_begin (&ctx, buf, i, R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, txid));
    r_assert_cmpuint (r_stun_msg_end (&ctx, FALSE), ==, R_STUN_HEADER_SIZE);
    r_assert (r_stun_msg_begin (&ctx, buf, i, R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, txid));
    r_assert_cmpuint (r_stun_msg_end (&ctx, TRUE), ==, i < sizeof (buf) ? 0 : sizeof (buf));
  }
}
RTEST_END;
