/* RLIB - Convenience library for useful things
 * Copyright (C) 2018 Haakon Sporsheim <haakon.sporsheim@gmail.com>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3.0 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library.
 * See the COPYING file at the root of the source repository.
 */
#ifndef __R_JSON_PARSER_H__
#define __R_JSON_PARSER_H__

/**
 * @file rlib/format/rjsonparser.h
 * @brief Streaming JSON parser: cursor-style scanning of objects,
 * arrays, numbers and strings without building a full value tree.
 */

#include <rlib/rtypes.h>
#include <rlib/rref.h>

#include <rlib/format/rjson.h>

/**
 * @defgroup r_jsonparser Streaming JSON parser
 * @ingroup r_json
 *
 * @brief Cursor-style streaming parser; complementary to the
 * tree API in @ref r_json.
 *
 * Useful when the input is large, or only a few fields are needed.
 * Open a parser over a memory buffer / file / @c RBuffer, get the
 * top-level @ref RJsonScanCtx with @ref r_json_parser_scan_start,
 * and drill in with the per-type @c r_json_scan_ctx_* helpers.
 *
 * Numbers and strings are returned as @ref RStrChunk slices over the
 * original input — no copies and no per-value allocations.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief Opaque, refcounted parser handle. */
typedef struct RJsonParser RJsonParser;

/** @brief Construct a parser over a flat memory buffer, which must stay as it is
 *  until the parser is freed. */
R_API RJsonParser * r_json_parser_new (rconstpointer mem, rsize size);
/** @brief Construct a parser over a file (mapped on POSIX). */
R_API RJsonParser * r_json_parser_new_file (const rchar * file);
/** @brief Construct a parser over an @c RBuffer. */
R_API RJsonParser * r_json_parser_new_buffer (RBuffer * buf);
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_json_parser_ref   r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). */
#define r_json_parser_unref r_ref_unref

/**
 * @brief Parse the whole input into a tree (equivalent to @ref
 * r_json_parse over the parser's input).
 */
R_API RJsonValue * r_json_parser_parse_all (RJsonParser * parser, RJsonResult * res);

/**
 * @brief Cursor pointing at a JSON value in the input stream.
 *
 * @c type tells you what's at the cursor; @c data starts with the value and
 * goes on to the end of the input. @ref r_json_scan_ctx_endptr tells where
 * the value ends. Initialise with @ref R_JSON_SCAN_CTX_INIT.
 */
typedef struct {
  const RJsonParser * parser;   /**< Owning parser. */
  RJsonType type;               /**< Type at the cursor. */
  RStrChunk data;               /**< From the value to the end of the input. */
} RJsonScanCtx;
/** @brief Static initialiser for a fresh @ref RJsonScanCtx. */
#define R_JSON_SCAN_CTX_INIT    { NULL, R_JSON_TYPE_NONE, R_STR_CHUNK_INIT }

/** @brief Iterator return value; extends @ref RJsonResult. */
typedef enum {
  R_JSON_STOP = R_JSON_RESULT_LAST + 1, /**< Stop iteration early. */
  R_JSON_CONTINUE,                       /**< Continue iteration. */
} RJsonItResult;
/** @brief Convert an @ref RJsonResult to an @ref RJsonItResult. */
#define R_JSON_RESULT_AS_IT_RESULT(r) ((RJsonItResult)(r))

/**
 * @brief Iterator callback signature for object/array foreach helpers.
 *
 * @param parser  Owning parser.
 * @param key     Field key, or @c NULL when iterating arrays.
 * @param value   Cursor pointing at the entry's value.
 * @param endptr  Out-pointer that may be set to what follows the value. Left
 *                alone, the value is skipped.
 * @param user    Opaque user pointer passed through from the call site.
 * @return @ref R_JSON_CONTINUE to keep going, @ref R_JSON_STOP to break. Any
 *         other result ends it too, and is returned, also @ref R_JSON_OK.
 */
typedef RJsonItResult (*RJsonParserItFunc) (const RJsonParser * parser,
    const RStrChunk * key, const RJsonScanCtx * value, rchar ** endptr, rpointer user);

/** @brief Initialise @p ctx to point at the top-level value. Nothing is to be ended if it fails. */
R_API RJsonResult r_json_parser_scan_start (RJsonParser * parser, RJsonScanCtx * ctx);
/**
 * @brief End what @ref r_json_parser_scan_start began, and clear @p ctx.
 *
 * What follows the top-level value isn't looked at, other than by
 * @ref r_json_parser_parse_all. It is what is between the end of the value,
 * as @ref r_json_scan_ctx_endptr has it, and that of the @c data of @p ctx.
 */
R_API RJsonResult r_json_parser_scan_end (RJsonParser * parser, RJsonScanCtx * ctx);


/**
 * @brief Materialise the value at @p ctx into a full @ref RJsonValue tree.
 *
 * @param ctx    Cursor to materialise.
 * @param res    Optional out-pointer for the result code.
 * @param endptr Optional out-pointer: receives the end of the parsed
 *               value's byte range.
 */
R_API RJsonValue * r_json_scan_ctx_to_value (const RJsonScanCtx * ctx,
    RJsonResult * res, rchar ** endptr);
/** @brief Return a pointer to the byte just past the value at @p ctx, or @c NULL if it is broken. */
R_API rchar * r_json_scan_ctx_endptr (const RJsonScanCtx * ctx, RJsonResult * res);

/** @name Objects
 *  @{ */
/**
 * @brief Advance @p ctx to the next field; @p key and @p value are
 * filled with the field name and a cursor over its value.
 *
 * Returns @ref R_JSON_EMPTY when the object has no fields at all, and
 * @ref R_JSON_END when there are no more of them.
 */
R_API RJsonResult r_json_scan_ctx_scan_object_field (RJsonScanCtx * ctx,
    RStrChunk * key, RJsonScanCtx * value);
/** @brief Non-advancing variant of @ref r_json_scan_ctx_scan_object_field. */
R_API RJsonResult r_json_scan_ctx_parse_object_field (const RJsonScanCtx * ctx,
    RStrChunk * key, RJsonScanCtx * value, rchar ** endptr);
/**
 * @brief Iterate every field via @p func, or skip them all if it is @c NULL.
 *
 * @return @ref R_JSON_OK at the end of the object, also of an empty one, with
 *         what follows it in @p endptr. That is left alone otherwise:
 *         @ref R_JSON_ITERATION_STOPPED if @p func stopped it, what @p func
 *         returned, @ref R_JSON_OUT_OF_RANGE for an end pointer from it that
 *         is outside of the input, or what is wrong with the text.
 */
R_API RJsonResult r_json_scan_ctx_parse_object_foreach_field (const RJsonScanCtx * ctx,
    RJsonParserItFunc func, rpointer user, rchar ** endptr);
/** @} */

/** @name Arrays
 *  @{ */
/** @brief Advance @p ctx to the next array entry; @p value receives a cursor over it.
 *  Without one, it returns what @ref r_json_scan_ctx_scan_object_field does. */
R_API RJsonResult r_json_scan_ctx_scan_array_value (RJsonScanCtx * ctx,
    RJsonScanCtx * value);
/** @brief Non-advancing variant of @ref r_json_scan_ctx_scan_array_value. */
R_API RJsonResult r_json_scan_ctx_parse_array_value (const RJsonScanCtx * ctx,
    RJsonScanCtx * value, rchar ** endptr);
/** @brief Iterate every array entry via @p func, or skip them all if it is @c NULL.
 *  Returns what @ref r_json_scan_ctx_parse_object_foreach_field does. */
R_API RJsonResult r_json_scan_ctx_parse_array_foreach_value (const RJsonScanCtx * ctx,
    RJsonParserItFunc func, rpointer user, rchar ** endptr);
/** @} */

/** @name Numbers
 *  @{ */
/** @brief Return the raw number literal at @p ctx as an @ref RStrChunk slice. */
R_API RJsonResult r_json_scan_ctx_parse_number (const RJsonScanCtx * ctx,
    RStrChunk * number, rchar ** endptr);
/** @brief Parse the number at @p ctx as an @c int, without its fraction.
 *  If it is out of range @p number is the nearest one, and the result
 *  @ref R_JSON_NUMBER_NOT_PARSED. */
R_API RJsonResult r_json_scan_ctx_parse_number_int (const RJsonScanCtx * ctx,
    int * number, rchar ** endptr);
/** @brief Parse the number at @p ctx as @c double. */
R_API RJsonResult r_json_scan_ctx_parse_number_double (const RJsonScanCtx * ctx,
    rdouble * number, rchar ** endptr);
/** @} */

/** @name Strings
 *  @{ */
/** @brief Return the string at @p ctx as an @ref RStrChunk slice (raw, still escaped).
 *
 *  Whether its escape sequences are valid is only looked at when they are
 *  resolved: @ref r_json_string_new does that. */
R_API RJsonResult r_json_scan_ctx_parse_string (const RJsonScanCtx * ctx,
    RStrChunk * str, rchar ** endptr);
/** @} */

R_END_DECLS

/** @} */

#endif /* __R_JSON_PARSER_H__ */

