#include "postgres.h"
#include "miscadmin.h"
#include "storage/latch.h"
#include "utils/memutils.h"
#include "utils/timestamp.h"
#include "utils/wait_event.h"
#include <openssl/crypto.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <key/key.manager.h>

struct ImexKeyChannel {int listener, peer; MemoryContextCallback cleanup;};

static void close_channel(void *argument)
{
    ImexKeyChannel *channel = argument;
    if (channel->listener >= 0) {close(channel->listener); channel->listener = -1;}
    if (channel->peer >= 0) {close(channel->peer); channel->peer = -1;}
}

static socklen_t address_of(struct sockaddr_un *address, const char *name)
{
    memset(address,0,sizeof(*address)); address->sun_family = AF_UNIX;
    Size size = strlen(name);
    if (!size || size >= IMEX_KEY_CHANNEL_SIZE) elog(ERROR, "Invalid recovery key channel");
    memcpy(address->sun_path+1,name,size);
    return offsetof(struct sockaddr_un,sun_path)+1+size;
}

static void wait_socket(int fd, bool reading, TimestampTz start)
{
    CHECK_FOR_INTERRUPTS();
    if (TimestampDifferenceExceeds(start,GetCurrentTimestamp(),30000))
        ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg("Recovery key handoff timed out")));
    ResetLatch(MyLatch);
    WaitLatchOrSocket(MyLatch,WL_LATCH_SET|WL_TIMEOUT|WL_EXIT_ON_PM_DEATH|(reading ? WL_SOCKET_READABLE : WL_SOCKET_WRITEABLE),
                      fd,100L,WaitEventExtensionNew("ImexRecoveryKeyHandoff"));
}

static void transfer(int fd, void *buffer, Size size, bool sending)
{
    uint8 *p = buffer; TimestampTz start = GetCurrentTimestamp();
    while (size)
    {
        CHECK_FOR_INTERRUPTS();
        ssize_t count = sending ? send(fd,p,size,MSG_NOSIGNAL) : recv(fd,p,size,0);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {wait_socket(fd,!sending,start); continue;}
        if (count <= 0) ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg("Recovery key handoff failed")));
        p += count; size -= count;
    }
}

static bool expected_peer(int fd, pid_t pid)
{
    struct ucred peer; socklen_t size = sizeof(peer);
    return getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size)==0 && size==sizeof(peer) && peer.pid==pid && peer.uid==geteuid();
}

ImexKeyChannel *imex_key_channel_open(char address[IMEX_KEY_CHANNEL_SIZE])
{
    uint8 random[16];
    if (!pg_strong_random(random,sizeof(random))) elog(ERROR, "Cannot create recovery key channel");
    char hex[33]; for (int i=0;i<16;i++) snprintf(hex+2*i,3,"%02x",random[i]);
    snprintf(address,IMEX_KEY_CHANNEL_SIZE,"imex-key-%d-%s",MyProcPid,hex);
    ImexKeyChannel *channel = palloc(sizeof(*channel));
    *channel = (ImexKeyChannel){.listener=-1,.peer=-1,.cleanup={.func=close_channel,.arg=channel}};
    MemoryContextRegisterResetCallback(CurrentMemoryContext,&channel->cleanup);
    channel->listener = socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    struct sockaddr_un path; socklen_t size = address_of(&path,address);
    if (channel->listener < 0 || bind(channel->listener,(struct sockaddr *)&path,size) || listen(channel->listener,4))
        ereport(ERROR, (errcode_for_socket_access(), errmsg("Cannot create in-memory recovery key channel: %m")));
    return channel;
}

void imex_key_channel_send(ImexKeyChannel *channel, pid_t worker, ImexPrivateKey *key, BackgroundWorkerHandle *handle)
{
    TimestampTz start = GetCurrentTimestamp(); uint8 raw[32] = {0};
    PG_TRY();
    {
        for (;;)
        {
            CHECK_FOR_INTERRUPTS();
            channel->peer = accept4(channel->listener,nullptr,nullptr,SOCK_NONBLOCK|SOCK_CLOEXEC);
            if (channel->peer >= 0)
            {
                if (expected_peer(channel->peer,worker)) break;
                close(channel->peer); channel->peer = -1;
            }
            else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
                ereport(ERROR, (errcode_for_socket_access(), errmsg("Cannot accept recovery worker: %m")));
            pid_t pid;
            if (GetBackgroundWorkerPid(handle,&pid) == BGWH_STOPPED)
                ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg("Recovery worker stopped before receiving its key")));
            wait_socket(channel->listener,true,start);
        }
        imex_private_export(key,raw); transfer(channel->peer,raw,sizeof(raw),true);
        uint8 ready = 0; transfer(channel->peer,&ready,1,false);
        if (ready != 1) elog(ERROR, "Recovery worker did not acknowledge the key handoff");
    }
    PG_FINALLY(); {OPENSSL_cleanse(raw,sizeof(raw)); close_channel(channel); imex_private_free(key);}
    PG_END_TRY();
}

void imex_key_channel_receive(const char *address, pid_t provider)
{
    volatile int fd = -1; uint8 raw[32] = {0};
    PG_TRY();
    {
        fd = socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
        struct sockaddr_un path; socklen_t size = address_of(&path,address);
        if (fd < 0) elog(ERROR, "Cannot open recovery key receiver");
        int connected = connect(fd,(struct sockaddr *)&path,size);
        if (connected < 0)
        {
            if (errno != EINPROGRESS) ereport(ERROR, (errcode_for_socket_access(), errmsg("Cannot connect recovery key receiver: %m")));
            wait_socket(fd,false,GetCurrentTimestamp());
            int error = 0; socklen_t length = sizeof(error);
            if (getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&length) || error) elog(ERROR, "Cannot connect recovery key receiver");
        }
        if (!expected_peer(fd,provider)) elog(ERROR, "Recovery key provider identity does not match");
        transfer(fd,raw,sizeof(raw),false); imex_set_recovery_private(raw);
        OPENSSL_cleanse(raw,sizeof(raw)); uint8 ready = 1; transfer(fd,&ready,1,true);
    }
    PG_FINALLY(); {OPENSSL_cleanse(raw,sizeof(raw)); if (fd >= 0) close(fd);}
    PG_END_TRY();
}
