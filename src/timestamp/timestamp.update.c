#include "postgres.h"
#include "utils/datetime.h"
#include "utils/timestamp.h"
#include <openssl/ts.h>
#include <timestamp/timestamp.h>

int64_t imex_anchor_day()
{
    TimestampTz now = GetCurrentTimestamp();
    int64_t day = now / USECS_PER_DAY;
    return now < 0 && now % USECS_PER_DAY ? day - 1 : day;
}

bool tsa_timestamp_day(const TsaBuffer *buffer, int64_t *day)
{
    if (!buffer || !buffer->data || !buffer->size || buffer->size > LONG_MAX || !day)
        return false;
    const unsigned char *position = buffer->data;
    TS_RESP *response = d2i_TS_RESP(nullptr, &position, buffer->size);
    TS_TST_INFO *info = response ? TS_RESP_get_tst_info(response) : nullptr;
    struct tm time;
    bool valid = info && position == buffer->data + buffer->size &&
        ASN1_TIME_to_tm((const ASN1_TIME *)TS_TST_INFO_get_time(info), &time) == 1;
    if (valid)
        *day = (int64_t)date2j(time.tm_year + 1900, time.tm_mon + 1, time.tm_mday) - POSTGRES_EPOCH_JDATE;
    TS_RESP_free(response);
    return valid;
}
