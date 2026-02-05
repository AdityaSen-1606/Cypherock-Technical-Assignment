/* Automatically generated nanopb header */
/* Generated from messages.proto */

#ifndef PB_CYPHEROCK_MESSAGES_PB_H_INCLUDED
#define PB_CYPHEROCK_MESSAGES_PB_H_INCLUDED
#include <pb.h>

#if PB_PROTO_HEADER_VERSION != 40
#error Regenerate this file with the current version of nanopb generator.
#endif

/* Enum definitions */
typedef enum _cypherock_MessageType {
    cypherock_MessageType_MSG_UNKNOWN = 0,
    cypherock_MessageType_MSG_AUTH_REQUEST = 1,
    cypherock_MessageType_MSG_AUTH_CHALLENGE = 2,
    cypherock_MessageType_MSG_AUTH_RESPONSE = 3,
    cypherock_MessageType_MSG_AUTH_RESULT = 4,
    cypherock_MessageType_MSG_RANGE_PROOF_REQUEST = 5,
    cypherock_MessageType_MSG_RANGE_PROOF_RESPONSE = 6,
    cypherock_MessageType_MSG_ERROR = 7
} cypherock_MessageType;

#define _cypherock_MessageType_MIN cypherock_MessageType_MSG_UNKNOWN
#define _cypherock_MessageType_MAX cypherock_MessageType_MSG_ERROR

/* Bytes array types with static allocation */
typedef struct {
    pb_size_t size;
    pb_byte_t bytes[64];
} cypherock_bytes_64_t;

typedef struct {
    pb_size_t size;
    pb_byte_t bytes[32];
} cypherock_bytes_32_t;

typedef struct {
    pb_size_t size;
    pb_byte_t bytes[2048];
} cypherock_bytes_2048_t;

/* Struct definitions */
typedef struct _cypherock_AuthRequest {
    bool has_serial_id;
    cypherock_bytes_64_t serial_id;
    bool has_serial_id_hash;
    cypherock_bytes_32_t serial_id_hash;
    bool has_signature;
    cypherock_bytes_64_t signature;
} cypherock_AuthRequest;

typedef struct _cypherock_AuthChallenge {
    bool has_random_bytes;
    cypherock_bytes_32_t random_bytes;
    bool has_signature;
    cypherock_bytes_64_t signature;
} cypherock_AuthChallenge;

typedef struct _cypherock_AuthResponse {
    bool has_random_bytes;
    cypherock_bytes_32_t random_bytes;
    bool has_signature;
    cypherock_bytes_64_t signature;
} cypherock_AuthResponse;

typedef struct _cypherock_AuthResult {
    bool has_success;
    bool success;
    bool has_message;
    char message[128];
} cypherock_AuthResult;

typedef struct _cypherock_ECCPoint {
    bool has_x;
    cypherock_bytes_32_t x;
    bool has_y;
    cypherock_bytes_32_t y;
} cypherock_ECCPoint;

typedef struct _cypherock_PedersenCommitment {
    bool has_point;
    cypherock_ECCPoint point;
} cypherock_PedersenCommitment;

typedef struct _cypherock_FourSquareCommitments {
    bool has_c0;
    cypherock_PedersenCommitment c0;
    bool has_c1;
    cypherock_PedersenCommitment c1;
    bool has_c2;
    cypherock_PedersenCommitment c2;
    bool has_c3;
    cypherock_PedersenCommitment c3;
} cypherock_FourSquareCommitments;

typedef struct _cypherock_RangeBoundCommitments {
    bool has_c_upper;
    cypherock_PedersenCommitment c_upper;
    bool has_c_lower;
    cypherock_PedersenCommitment c_lower;
} cypherock_RangeBoundCommitments;

typedef struct _cypherock_RangeProofRequest {
    bool has_min_value;
    uint64_t min_value;
    bool has_max_value;
    uint64_t max_value;
    bool has_bit_length;
    uint32_t bit_length;
    bool has_value_commitment;
    cypherock_PedersenCommitment value_commitment;
    bool has_square_commitments;
    cypherock_FourSquareCommitments square_commitments;
    bool has_bound_commitments;
    cypherock_RangeBoundCommitments bound_commitments;
} cypherock_RangeProofRequest;

typedef struct _cypherock_RangeProofResponse {
    bool has_valid;
    bool valid;
    bool has_message;
    char message[128];
    bool has_verified_min;
    uint64_t verified_min;
    bool has_verified_max;
    uint64_t verified_max;
    bool has_verified_bit_length;
    uint32_t verified_bit_length;
} cypherock_RangeProofResponse;

typedef struct _cypherock_Envelope {
    bool has_type;
    cypherock_MessageType type;
    bool has_payload;
    cypherock_bytes_2048_t payload;
} cypherock_Envelope;

typedef struct _cypherock_ErrorMessage {
    bool has_code;
    uint32_t code;
    bool has_description;
    char description[128];
} cypherock_ErrorMessage;

#ifdef __cplusplus
extern "C" {
#endif

/* Initializer values for message structs */
#define cypherock_bytes_32_init_zero   {0, {0}}
#define cypherock_bytes_64_init_zero   {0, {0}}
#define cypherock_bytes_2048_init_zero {0, {0}}

#define cypherock_AuthRequest_init_default       {false, cypherock_bytes_64_init_zero, false, cypherock_bytes_32_init_zero, false, cypherock_bytes_64_init_zero}
#define cypherock_AuthChallenge_init_default     {false, cypherock_bytes_32_init_zero, false, cypherock_bytes_64_init_zero}
#define cypherock_AuthResponse_init_default      {false, cypherock_bytes_32_init_zero, false, cypherock_bytes_64_init_zero}
#define cypherock_AuthResult_init_default        {false, false, false, ""}
#define cypherock_ECCPoint_init_default          {false, cypherock_bytes_32_init_zero, false, cypherock_bytes_32_init_zero}
#define cypherock_PedersenCommitment_init_default {false, cypherock_ECCPoint_init_default}
#define cypherock_FourSquareCommitments_init_default {false, cypherock_PedersenCommitment_init_default, false, cypherock_PedersenCommitment_init_default, false, cypherock_PedersenCommitment_init_default, false, cypherock_PedersenCommitment_init_default}
#define cypherock_RangeBoundCommitments_init_default {false, cypherock_PedersenCommitment_init_default, false, cypherock_PedersenCommitment_init_default}
#define cypherock_RangeProofRequest_init_default {false, 0, false, 0, false, 0, false, cypherock_PedersenCommitment_init_default, false, cypherock_FourSquareCommitments_init_default, false, cypherock_RangeBoundCommitments_init_default}
#define cypherock_RangeProofResponse_init_default {false, false, false, "", false, 0, false, 0, false, 0}
#define cypherock_Envelope_init_default          {false, _cypherock_MessageType_MIN, false, cypherock_bytes_2048_init_zero}
#define cypherock_ErrorMessage_init_default      {false, 0, false, ""}

#define cypherock_AuthRequest_init_zero          {false, cypherock_bytes_64_init_zero, false, cypherock_bytes_32_init_zero, false, cypherock_bytes_64_init_zero}
#define cypherock_AuthChallenge_init_zero        {false, cypherock_bytes_32_init_zero, false, cypherock_bytes_64_init_zero}
#define cypherock_AuthResponse_init_zero         {false, cypherock_bytes_32_init_zero, false, cypherock_bytes_64_init_zero}
#define cypherock_AuthResult_init_zero           {false, false, false, ""}
#define cypherock_ECCPoint_init_zero             {false, cypherock_bytes_32_init_zero, false, cypherock_bytes_32_init_zero}
#define cypherock_PedersenCommitment_init_zero   {false, cypherock_ECCPoint_init_zero}
#define cypherock_FourSquareCommitments_init_zero {false, cypherock_PedersenCommitment_init_zero, false, cypherock_PedersenCommitment_init_zero, false, cypherock_PedersenCommitment_init_zero, false, cypherock_PedersenCommitment_init_zero}
#define cypherock_RangeBoundCommitments_init_zero {false, cypherock_PedersenCommitment_init_zero, false, cypherock_PedersenCommitment_init_zero}
#define cypherock_RangeProofRequest_init_zero    {false, 0, false, 0, false, 0, false, cypherock_PedersenCommitment_init_zero, false, cypherock_FourSquareCommitments_init_zero, false, cypherock_RangeBoundCommitments_init_zero}
#define cypherock_RangeProofResponse_init_zero   {false, false, false, "", false, 0, false, 0, false, 0}
#define cypherock_Envelope_init_zero             {false, _cypherock_MessageType_MIN, false, cypherock_bytes_2048_init_zero}
#define cypherock_ErrorMessage_init_zero         {false, 0, false, ""}

/* Field tags (for use in manual encoding/decoding) */
#define cypherock_AuthRequest_serial_id_tag      1
#define cypherock_AuthRequest_serial_id_hash_tag 2
#define cypherock_AuthRequest_signature_tag      3
#define cypherock_AuthChallenge_random_bytes_tag 1
#define cypherock_AuthChallenge_signature_tag    2
#define cypherock_AuthResponse_random_bytes_tag  1
#define cypherock_AuthResponse_signature_tag     2
#define cypherock_AuthResult_success_tag         1
#define cypherock_AuthResult_message_tag         2
#define cypherock_ECCPoint_x_tag                 1
#define cypherock_ECCPoint_y_tag                 2
#define cypherock_PedersenCommitment_point_tag   1
#define cypherock_FourSquareCommitments_c0_tag   1
#define cypherock_FourSquareCommitments_c1_tag   2
#define cypherock_FourSquareCommitments_c2_tag   3
#define cypherock_FourSquareCommitments_c3_tag   4
#define cypherock_RangeBoundCommitments_c_upper_tag 1
#define cypherock_RangeBoundCommitments_c_lower_tag 2
#define cypherock_RangeProofRequest_min_value_tag 1
#define cypherock_RangeProofRequest_max_value_tag 2
#define cypherock_RangeProofRequest_bit_length_tag 3
#define cypherock_RangeProofRequest_value_commitment_tag 4
#define cypherock_RangeProofRequest_square_commitments_tag 5
#define cypherock_RangeProofRequest_bound_commitments_tag 6
#define cypherock_RangeProofResponse_valid_tag   1
#define cypherock_RangeProofResponse_message_tag 2
#define cypherock_RangeProofResponse_verified_min_tag 3
#define cypherock_RangeProofResponse_verified_max_tag 4
#define cypherock_RangeProofResponse_verified_bit_length_tag 5
#define cypherock_Envelope_type_tag              1
#define cypherock_Envelope_payload_tag           2
#define cypherock_ErrorMessage_code_tag          1
#define cypherock_ErrorMessage_description_tag   2

/* Struct field encoding specification for nanopb */
#define cypherock_AuthRequest_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, BYTES,    serial_id,         1) \
X(a, STATIC,   OPTIONAL, BYTES,    serial_id_hash,    2) \
X(a, STATIC,   OPTIONAL, BYTES,    signature,         3)
#define cypherock_AuthRequest_CALLBACK NULL
#define cypherock_AuthRequest_DEFAULT NULL

#define cypherock_AuthChallenge_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, BYTES,    random_bytes,      1) \
X(a, STATIC,   OPTIONAL, BYTES,    signature,         2)
#define cypherock_AuthChallenge_CALLBACK NULL
#define cypherock_AuthChallenge_DEFAULT NULL

#define cypherock_AuthResponse_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, BYTES,    random_bytes,      1) \
X(a, STATIC,   OPTIONAL, BYTES,    signature,         2)
#define cypherock_AuthResponse_CALLBACK NULL
#define cypherock_AuthResponse_DEFAULT NULL

#define cypherock_AuthResult_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, BOOL,     success,           1) \
X(a, STATIC,   OPTIONAL, STRING,   message,           2)
#define cypherock_AuthResult_CALLBACK NULL
#define cypherock_AuthResult_DEFAULT NULL

#define cypherock_ECCPoint_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, BYTES,    x,                 1) \
X(a, STATIC,   OPTIONAL, BYTES,    y,                 2)
#define cypherock_ECCPoint_CALLBACK NULL
#define cypherock_ECCPoint_DEFAULT NULL

#define cypherock_PedersenCommitment_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, MESSAGE,  point,             1)
#define cypherock_PedersenCommitment_CALLBACK NULL
#define cypherock_PedersenCommitment_DEFAULT NULL
#define cypherock_PedersenCommitment_point_MSGTYPE cypherock_ECCPoint

#define cypherock_FourSquareCommitments_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, MESSAGE,  c0,                1) \
X(a, STATIC,   OPTIONAL, MESSAGE,  c1,                2) \
X(a, STATIC,   OPTIONAL, MESSAGE,  c2,                3) \
X(a, STATIC,   OPTIONAL, MESSAGE,  c3,                4)
#define cypherock_FourSquareCommitments_CALLBACK NULL
#define cypherock_FourSquareCommitments_DEFAULT NULL
#define cypherock_FourSquareCommitments_c0_MSGTYPE cypherock_PedersenCommitment
#define cypherock_FourSquareCommitments_c1_MSGTYPE cypherock_PedersenCommitment
#define cypherock_FourSquareCommitments_c2_MSGTYPE cypherock_PedersenCommitment
#define cypherock_FourSquareCommitments_c3_MSGTYPE cypherock_PedersenCommitment

#define cypherock_RangeBoundCommitments_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, MESSAGE,  c_upper,           1) \
X(a, STATIC,   OPTIONAL, MESSAGE,  c_lower,           2)
#define cypherock_RangeBoundCommitments_CALLBACK NULL
#define cypherock_RangeBoundCommitments_DEFAULT NULL
#define cypherock_RangeBoundCommitments_c_upper_MSGTYPE cypherock_PedersenCommitment
#define cypherock_RangeBoundCommitments_c_lower_MSGTYPE cypherock_PedersenCommitment

#define cypherock_RangeProofRequest_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, UINT64,   min_value,         1) \
X(a, STATIC,   OPTIONAL, UINT64,   max_value,         2) \
X(a, STATIC,   OPTIONAL, UINT32,   bit_length,        3) \
X(a, STATIC,   OPTIONAL, MESSAGE,  value_commitment,  4) \
X(a, STATIC,   OPTIONAL, MESSAGE,  square_commitments, 5) \
X(a, STATIC,   OPTIONAL, MESSAGE,  bound_commitments, 6)
#define cypherock_RangeProofRequest_CALLBACK NULL
#define cypherock_RangeProofRequest_DEFAULT NULL
#define cypherock_RangeProofRequest_value_commitment_MSGTYPE cypherock_PedersenCommitment
#define cypherock_RangeProofRequest_square_commitments_MSGTYPE cypherock_FourSquareCommitments
#define cypherock_RangeProofRequest_bound_commitments_MSGTYPE cypherock_RangeBoundCommitments

#define cypherock_RangeProofResponse_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, BOOL,     valid,             1) \
X(a, STATIC,   OPTIONAL, STRING,   message,           2) \
X(a, STATIC,   OPTIONAL, UINT64,   verified_min,      3) \
X(a, STATIC,   OPTIONAL, UINT64,   verified_max,      4) \
X(a, STATIC,   OPTIONAL, UINT32,   verified_bit_length, 5)
#define cypherock_RangeProofResponse_CALLBACK NULL
#define cypherock_RangeProofResponse_DEFAULT NULL

#define cypherock_Envelope_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, UENUM,    type,              1) \
X(a, STATIC,   OPTIONAL, BYTES,    payload,           2)
#define cypherock_Envelope_CALLBACK NULL
#define cypherock_Envelope_DEFAULT NULL

#define cypherock_ErrorMessage_FIELDLIST(X, a) \
X(a, STATIC,   OPTIONAL, UINT32,   code,              1) \
X(a, STATIC,   OPTIONAL, STRING,   description,       2)
#define cypherock_ErrorMessage_CALLBACK NULL
#define cypherock_ErrorMessage_DEFAULT NULL

extern const pb_msgdesc_t cypherock_AuthRequest_msg;
extern const pb_msgdesc_t cypherock_AuthChallenge_msg;
extern const pb_msgdesc_t cypherock_AuthResponse_msg;
extern const pb_msgdesc_t cypherock_AuthResult_msg;
extern const pb_msgdesc_t cypherock_ECCPoint_msg;
extern const pb_msgdesc_t cypherock_PedersenCommitment_msg;
extern const pb_msgdesc_t cypherock_FourSquareCommitments_msg;
extern const pb_msgdesc_t cypherock_RangeBoundCommitments_msg;
extern const pb_msgdesc_t cypherock_RangeProofRequest_msg;
extern const pb_msgdesc_t cypherock_RangeProofResponse_msg;
extern const pb_msgdesc_t cypherock_Envelope_msg;
extern const pb_msgdesc_t cypherock_ErrorMessage_msg;

/* Defines for backwards compatibility with code written before nanopb-0.4.0 */
#define cypherock_AuthRequest_fields &cypherock_AuthRequest_msg
#define cypherock_AuthChallenge_fields &cypherock_AuthChallenge_msg
#define cypherock_AuthResponse_fields &cypherock_AuthResponse_msg
#define cypherock_AuthResult_fields &cypherock_AuthResult_msg
#define cypherock_ECCPoint_fields &cypherock_ECCPoint_msg
#define cypherock_PedersenCommitment_fields &cypherock_PedersenCommitment_msg
#define cypherock_FourSquareCommitments_fields &cypherock_FourSquareCommitments_msg
#define cypherock_RangeBoundCommitments_fields &cypherock_RangeBoundCommitments_msg
#define cypherock_RangeProofRequest_fields &cypherock_RangeProofRequest_msg
#define cypherock_RangeProofResponse_fields &cypherock_RangeProofResponse_msg
#define cypherock_Envelope_fields &cypherock_Envelope_msg
#define cypherock_ErrorMessage_fields &cypherock_ErrorMessage_msg

/* Maximum encoded size of messages (where known) */
#define cypherock_AuthChallenge_size             102
#define cypherock_AuthRequest_size               202
#define cypherock_AuthResponse_size              102
#define cypherock_AuthResult_size                132
#define cypherock_ECCPoint_size                  70
#define cypherock_PedersenCommitment_size        72
#define cypherock_FourSquareCommitments_size     296
#define cypherock_RangeBoundCommitments_size     148
#define cypherock_RangeProofRequest_size         480
#define cypherock_RangeProofResponse_size        156
#define cypherock_Envelope_size                  2054
#define cypherock_ErrorMessage_size              134

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif
