#include <stdlib.h>
#include <string.h>
#include "crypto_key.h"

static unsigned char key[32];
static int key_len = 0;

void load_crypto_key()
{
    char *env = getenv("APP_ENCRYPTION_KEY");
    if (!env) return;

    key_len = strlen(env);
    memcpy(key, env, key_len);
}
const unsigned char *get_crypto_key()
{
    return key;
}
int get_crypto_key_len()
{
    return key_len;
}


