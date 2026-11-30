#include "postgres.h"
#include "access/htup_details.h"
#include "catalog/pg_type_d.h"
#include "fmgr.h"
#include "lib/stringinfo.h"
#include "utils/lsyscache.h"
#include "utils/uuid.h"
#include "utils/builtins.h"
#include "varatt.h"

#include <file/files.manager.h>

static void serialize_value(StringInfo out, Oid type, Datum value)
{
    switch (type)
    {
        case INT2OID:
        {
            int16 data = DatumGetInt16(value);
            appendBinaryStringInfo(out, (const char *)&data, sizeof(data));
            break;
        }
        case INT4OID:
        case DATEOID:
        {
            int32 data = DatumGetInt32(value);
            appendBinaryStringInfo(out, (const char *)&data, sizeof(data));
            break;
        }
        case OIDOID:
        {
            Oid data = DatumGetObjectId(value);
            appendBinaryStringInfo(out, (const char *)&data, sizeof(data));
            break;
        }
        case INT8OID:
        case TIMEOID:
        case TIMESTAMPOID:
        case TIMESTAMPTZOID:
        {
            int64 data = DatumGetInt64(value);
            appendBinaryStringInfo(out, (const char *)&data, sizeof(data));
            break;
        }
        case FLOAT4OID:
        {
            float4 data = DatumGetFloat4(value);
            appendBinaryStringInfo(out, (const char *)&data, sizeof(data));
            break;
        }
        case FLOAT8OID:
        {
            float8 data = DatumGetFloat8(value);
            appendBinaryStringInfo(out, (const char *)&data, sizeof(data));
            break;
        }
        case BOOLOID:
        {
            uint8 data = DatumGetBool(value) ? 1 : 0;
            appendBinaryStringInfo(out, (const char *)&data, sizeof(data));
            break;
        }
        case UUIDOID:
            appendBinaryStringInfo(out, (const char *)DatumGetUUIDP(value), UUID_LEN);
            break;
        case TEXTOID:
        case VARCHAROID:
        case BPCHAROID:
        case BYTEAOID:
        {
            struct varlena *data = PG_DETOAST_DATUM_PACKED(value);
            appendBinaryStringInfo(out, VARDATA_ANY(data), VARSIZE_ANY_EXHDR(data));
            if ((Pointer)data != DatumGetPointer(value))
                pfree(data);
            break;
        }
        case NUMERICOID:
        case JSONBOID:
        {
            struct varlena *data = PG_DETOAST_DATUM(value);
            appendBinaryStringInfo(out, (const char *)data, VARSIZE(data));
            if ((Pointer)data != DatumGetPointer(value))
                pfree(data);
            break;
        }
        default:
        {
            Oid send_function;
            bool is_varlena;
            getTypeBinaryOutputInfo(type, &send_function, &is_varlena);
            bytea *data = OidSendFunctionCall(send_function, value);
            appendBinaryStringInfo(out, VARDATA(data), VARSIZE(data) - VARHDRSZ);
            pfree(data);
            break;
        }
    }
}

SerializedRowBuffer serialize_table_row(TupleDesc desc, HeapTuple tuple)
{
    if (!desc || !tuple)
        ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("Tuple and descriptor must not be null")));
    if (desc->natts < 0 || desc->natts > UINT16_MAX)
        ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED), errmsg("Too many columns to serialize")));

    Datum *values = palloc(sizeof(*values) * desc->natts);
    bool *nulls = palloc(sizeof(*nulls) * desc->natts);
    heap_deform_tuple(tuple, desc, values, nulls);

    StringInfoData buffer;
    StringInfoData value_buffer;
    initStringInfo(&buffer);
    initStringInfo(&value_buffer);
    for (int i = 0; i < desc->natts; i++)
    {
        uint16 column = (uint16)i;
        Oid type = TupleDescAttr(desc, i)->atttypid;
        uint8 is_null = nulls[i] ? 1 : 0;
        resetStringInfo(&value_buffer);
        if (!is_null)
            serialize_value(&value_buffer, type, values[i]);
        uint32 length = (uint32)value_buffer.len;

        appendBinaryStringInfo(&buffer, (const char *)&column, sizeof(column));
        appendBinaryStringInfo(&buffer, (const char *)&type, sizeof(type));
        appendBinaryStringInfo(&buffer, (const char *)&is_null, sizeof(is_null));
        appendBinaryStringInfo(&buffer, (const char *)&length, sizeof(length));
        appendBinaryStringInfo(&buffer, value_buffer.data, value_buffer.len);
    }
    pfree(value_buffer.data);
    pfree(values);
    pfree(nulls);
    return (SerializedRowBuffer){(uint8_t *)buffer.data, (uint32)buffer.len};
}

static Datum deserialize_value(Form_pg_attribute attribute, const uint8 *data, uint32 length)
{
    Oid type = attribute->atttypid;
    size_t expected = 0;
    switch (type)
    {
        case INT2OID: expected = 2; break;
        case INT4OID: case OIDOID: case DATEOID: case FLOAT4OID: expected = 4; break;
        case INT8OID: case TIMEOID: case TIMESTAMPOID: case TIMESTAMPTZOID: case FLOAT8OID: expected = 8; break;
        case BOOLOID: expected = 1; break;
        case UUIDOID: expected = UUID_LEN; break;
    }
    if (expected && length != expected)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archived value length for type %u", type)));
    switch (type)
    {
        case INT2OID: {int16 value; memcpy(&value, data, 2); return Int16GetDatum(value);}
        case INT4OID: case DATEOID: {int32 value; memcpy(&value, data, 4); return Int32GetDatum(value);}
        case OIDOID: {Oid value; memcpy(&value, data, 4); return ObjectIdGetDatum(value);}
        case INT8OID: case TIMEOID: case TIMESTAMPOID: case TIMESTAMPTZOID:
        {int64 value; memcpy(&value, data, 8); return Int64GetDatum(value);}
        case FLOAT4OID: {float4 value; memcpy(&value, data, 4); return Float4GetDatum(value);}
        case FLOAT8OID: {float8 value; memcpy(&value, data, 8); return Float8GetDatum(value);}
        case BOOLOID:
            if (*data > 1) ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archived boolean")));
            return BoolGetDatum(*data);
        case UUIDOID:
        {
            pg_uuid_t *value = palloc(UUID_LEN); memcpy(value, data, UUID_LEN); return UUIDPGetDatum(value);
        }
        case TEXTOID: case VARCHAROID: case BPCHAROID: case BYTEAOID:
        {
            struct varlena *value = palloc(VARHDRSZ + (Size)length);
            SET_VARSIZE(value, VARHDRSZ + length); memcpy(VARDATA(value), data, length);
            return PointerGetDatum(value);
        }
        case NUMERICOID: case JSONBOID:
        {
            void *value = palloc(length); memcpy(value, data, length);
            if (length < VARHDRSZ || VARATT_IS_EXTENDED(value) || VARSIZE(value) != length)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archived varlena value")));
            return PointerGetDatum(value);
        }
        default:
        {
            Oid receive, parameter;
            getTypeBinaryInputInfo(type, &receive, &parameter);
            StringInfoData input = {.data = (char *)data, .len = length, .maxlen = length, .cursor = 0};
            Datum value = OidReceiveFunctionCall(receive, &input, parameter, attribute->atttypmod);
            if (input.cursor != input.len)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Archived value contains trailing bytes")));
            return value;
        }
    }
}

HeapTuple deserialize_table_row(TupleDesc desc, const SerializedRowBuffer *row)
{
    size_t position = 0;
    int fields = 0, live = 0;
    for (int i = 0; i < desc->natts; i++) if (!TupleDescAttr(desc, i)->attisdropped) live++;
    while (position < row->size)
    {
        if (row->size - position < 11)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Truncated archived field header")));
        uint16 column; uint32 size;
        memcpy(&column, row->data + position, 2); memcpy(&size, row->data + position + 7, 4);
        if (column != fields || size > row->size - position - 11 || row->data[position + 6] > 1)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archived field boundary")));
        position += 11 + size; fields++;
    }
    bool physical = fields == desc->natts;
    if (!physical && fields != live)
        ereport(ERROR, (errcode(ERRCODE_DATATYPE_MISMATCH), errmsg("Archived columns do not match the current table schema")));
    Datum *values = palloc0(sizeof(Datum) * desc->natts);
    bool *nulls = palloc(sizeof(bool) * desc->natts);
    memset(nulls, true, sizeof(bool) * desc->natts);
    position = 0;
    int index = 0;
    for (int field = 0; field < fields; field++)
    {
        if (!physical) while (index < desc->natts && TupleDescAttr(desc, index)->attisdropped) index++;
        Form_pg_attribute attribute = TupleDescAttr(desc, index);
        Oid type; uint32 size; bool is_null = row->data[position + 6];
        memcpy(&type, row->data + position + 2, 4); memcpy(&size, row->data + position + 7, 4);
        if (is_null && size)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Archived NULL contains a payload")));
        if (attribute->attisdropped)
        {
            if (!is_null) ereport(ERROR, (errcode(ERRCODE_DATATYPE_MISMATCH), errmsg("Archived dropped column contains data")));
        }
        else
        {
            if (type != attribute->atttypid)
                ereport(ERROR, (errcode(ERRCODE_DATATYPE_MISMATCH), errmsg("Archived type does not match column %s", NameStr(attribute->attname))));
            nulls[index] = is_null;
            if (!is_null) values[index] = deserialize_value(attribute, row->data + position + 11, size);
        }
        position += 11 + size; index++;
    }
    HeapTuple tuple = heap_form_tuple(desc, values, nulls);
    pfree(values); pfree(nulls);
    return tuple;
}
