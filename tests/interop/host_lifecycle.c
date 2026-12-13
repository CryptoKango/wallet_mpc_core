/* External C consumer. Synthetic credentials only. Pass a fresh, private directory. */
#include "cndt_mpc_host.h"
#ifdef NDEBUG
#error "This executable requires active test assertions"
#endif
#include <assert.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef uint8_t byte;
enum { LIMIT = 512 * 1024, PUBLIC_KEY_OFFSET = 137 };
enum Channel {
    CREATE, COMMIT_INITIAL, SIGN_INITIAL, RECONCILE_INITIAL, REFRESH,
    COMMIT_REFRESHED, CHECK_PAIR, SIGN_REFRESHED, RECONCILE_REFRESHED, CONTROL, CHANNEL_COUNT
};
typedef struct { byte *p; uint32_t n; } Buffer;

/** 遇到 SDK 错误时输出公开状态码并结束测试。
 * @param code SDK 返回的状态码。
 * @return 无；非零状态码使示例退出。
 */
static void ok(int code) {
    if (code != CNDT_HOST_OK) { fprintf(stderr, "host SDK error %d\n", code); exit(1); }
}
/** 按主机字节契约写入大端 64 位整数。
 * @param p 可写入 8 字节的目标地址。
 * @param n 待编码的无符号整数。
 * @return 无；编码结果写入 p。
 */
static void bytes64(byte *p, uint64_t n) {
    for (int i = 7; i >= 0; --i) { p[i] = (byte)n; n >>= 8; }
}
/** 循环写入直到完整交付测试消息。
 * @param fd 已连接的发送描述符。
 * @param data 含 n 字节的源缓冲区。
 * @param n 需要完整写出的字节数。
 * @return 无；短写后继续发送，错误触发断言。
 */
static void send_all(int fd, const void *data, size_t n) {
    const byte *p = data;
    while (n) { ssize_t count = write(fd,p,n); assert(count>0); p+=count; n-=(size_t)count; }
}
/** 读取精确字节数，提前断连视为测试失败。
 * @param fd 已连接的接收描述符。
 * @param data 至少可写入 n 字节的缓冲区。
 * @param n 必须收齐的字节数。
 * @return 无；接收结果写入 data。
 */
static void recv_all(int fd, void *data, size_t n) {
    byte *p = data;
    while (n) { ssize_t count = read(fd,p,n); assert(count>0); p+=count; n-=(size_t)count; }
}
/** 先查询所需容量，再读取句柄暂存的公开结果。
 * @param h 持有非空命令结果的端点句柄。
 * @return Buffer.p 指向调用方须 free 的结果，Buffer.n 为有效字节数。
 */
static Buffer read_result(uint64_t h) {
    Buffer b = {0};
    assert(cndt_host_read(h,NULL,0,&b.n)==CNDT_HOST_BUFFER && b.n && b.n<=LIMIT);
    b.p=malloc(b.n); assert(b.p);
    ok(cndt_host_read(h,b.p,b.n,&b.n)); return b;
}
/** The example forwards only SDK-generated diagnostic lines to the local console.
 * 入参：无。
 * @return 环境变量 CNDT_EXAMPLE_LOG 等于 1 时为真，否则为假。
 */
static int show_logs(void) {
    const char *flag = getenv("CNDT_EXAMPLE_LOG");
    return flag && strcmp(flag, "1") == 0;
}
/** 排空本端日志，按实际字节长度输出每条 SDK 诊断记录。
 * @param h 待读取的诊断端点句柄。
 * @return 无；启用示例日志时把可用记录写入 stderr。
 */
static void drain_logs(uint64_t h) {
    if (!show_logs()) return;
    for (;;) {
        uint32_t n = 0;
        int code = cndt_host_log_read(h, NULL, 0, &n);
        if (code == CNDT_HOST_OK && n == 0) return;
        assert(code == CNDT_HOST_BUFFER && n > 0 && n < 256);
        byte line[256];
        ok(cndt_host_log_read(h, line, sizeof(line), &n));
        fprintf(stderr, "%.*s\n", (int)n, (const char *)line);
    }
}
/** 调用 SDK 并在错误时报告 C 命令编号及已启用的诊断。
 * @param h 端点句柄。
 * @param cmd ABI 命令编号。
 * @param fd 连接描述符，本地操作传 -1。
 * @param p 请求，可为空。
 * @param n 请求字节数。
 * @return 无。命令失败后结束当前进程。
 */
static void call(uint64_t h,uint32_t cmd,int fd,const byte *p,uint32_t n) {
    int code=cndt_host_call(h,cmd,fd,p,n);
    if (code!=CNDT_HOST_OK) {
        fprintf(stderr,"command %u returned %d\n",cmd,code);
        drain_logs(h);
        ok(code);
    }
}
/** 执行命令并取走非空结果，供下一条命令复用句柄。
 * @param h 本端句柄。
 * @param cmd 主机 ABI 命令编号。
 * @param fd 双端命令的连接描述符；本地命令使用 -1。
 * @param p 输入缓冲区；空输入可为 NULL。
 * @param n 输入的字节数。
 * @return 命令的非空 Buffer 结果，调用方须 free 其中的 p。
 */
static Buffer query(uint64_t h,uint32_t cmd,int fd,const byte *p,uint32_t n) {
    call(h,cmd,fd,p,n); return read_result(h);
}
/** 用测试身份打开指定角色的钱包，并应用示例的日志开关。
 * @param dir 以 NUL 结尾的本地目录路径。
 * @param role 本端角色，1 为硬件、2 为手机。
 * @param marker 生成合成测试密钥的字节。
 * @param issuer 指向 32 字节受信签发公钥。
 * @return 新端点的非零句柄，使用后由调用方关闭。
 */
static uint64_t endpoint(const char *dir,int role,byte marker,const byte *issuer) {
    byte seed[32], device[32]; uint64_t h=0;
    memset(seed,marker,32); memset(device,marker+50,32);
    ok(cndt_host_open((const byte *)dir,(uint32_t)strlen(dir),(byte)role,seed,device,issuer,&h));
    if (show_logs()) ok(cndt_host_log_set_level(h, CNDT_HOST_LOG_DEBUG));
    return h;
}
/** 拼装本端恢复凭证与读回备份，通过一次性连接执行提交。
 * @param h 当前端点句柄。
 * @param fd 本次双端提交的专用连接。
 * @param key 本端 32 字节恢复凭证。
 * @param backup 从该端读回的备份密文及长度。
 * @param descriptor 本端该代的公开描述符。
 * @return 无；SDK 提交失败使示例退出。
 */
static void commit(uint64_t h,int fd,const byte key[32],Buffer backup,Buffer descriptor) {
    byte *input=malloc(32+backup.n); assert(input); memcpy(input,key,32);memcpy(input+32,backup.p,backup.n);
    Buffer validated=query(h,CNDT_HOST_VALIDATE_BACKUP,-1,input,32+backup.n);
    assert(validated.n==descriptor.n && memcmp(validated.p,descriptor.p,descriptor.n)==0);
    free(validated.p);
    call(h,CNDT_HOST_COMMIT,fd,input,32+backup.n); free(input);
}
/** 跨 C ABI 签名、验签并对账同一请求。Ed25519 另用 OpenSSL 验证。
 * @param h 已激活的签名端点。
 * @param fd 双方为本次签名使用的连接。
 * @param reconcile_fd 为结果对账使用的独立连接。
 * @param epoch 预期的活动份额代次。
 * @param descriptor 已核对长度与 profile 的公开描述符。
 * @return 无。签名格式、验签或对账结果有误时测试失败。
 */
static void sign_and_verify(uint64_t h,int fd,int reconcile_fd,uint64_t epoch,Buffer descriptor) {
    byte profile=descriptor.p[0];
    const byte *pk=descriptor.p+PUBLIC_KEY_OFFSET;
    uint32_t pk_len=descriptor.n-PUBLIC_KEY_OFFSET;
    byte request[48+32]={0};
    bytes64(request,epoch);
    bytes64(request+8,1);
    memset(request+16,17,32);
    uint32_t msg_len=32;
    if (profile==CNDT_HOST_PROFILE_SOL) {
        msg_len=5;
        memcpy(request+48,"hello",msg_len);
    } else {
        memset(request+48,19,msg_len);
    }
    uint32_t n=48+msg_len;
    call(h,CNDT_HOST_SIGN,fd,request,n);
    drain_logs(h);
    Buffer sig=read_result(h);
    assert(sig.n==65);
    assert(profile<=CNDT_HOST_PROFILE_BTC_ECDSA ? sig.p[64]<4 : sig.p[64]==255);
    ok(cndt_host_verify(profile,pk,pk_len,request+48,msg_len,sig.p));
    request[48]^=1;
    assert(cndt_host_verify(profile,pk,pk_len,request+48,msg_len,sig.p)==CNDT_HOST_PROTOCOL);
    request[48]^=1;
    if (profile==CNDT_HOST_PROFILE_SOL || profile==CNDT_HOST_PROFILE_SUI) {
        EVP_PKEY *pub=EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,NULL,pk,pk_len);
        EVP_MD_CTX *ctx=EVP_MD_CTX_new();
        assert(pub && ctx);
        assert(EVP_DigestVerifyInit(ctx,NULL,NULL,NULL,pub)==1);
        assert(EVP_DigestVerify(ctx,sig.p,64,request+48,msg_len)==1);
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pub);
    }
    Buffer progress=query(h,CNDT_HOST_SIGN_STATUS,-1,request,8);
    assert(progress.n==9 && progress.p[0]==CNDT_HOST_SIGN_COMPLETED && memcmp(progress.p+1,request+8,8)==0);
    free(progress.p);
    Buffer reconciled=query(h,CNDT_HOST_RECONCILE_SIGN,reconcile_fd,request,n);
    assert(reconciled.n==sig.n && memcmp(reconciled.p,sig.p,sig.n)==0);
    free(reconciled.p);
    free(sig.p);
}
/** 驱动本端创建、提交、签名和 R1 替换，借助控制连接交换公开工件。
 * @param root 本次实验的私有根目录。
 * @param role 当前进程代表的逻辑角色。
 * @param fds 分配给本角色的各操作的独立连接。
 * @param profile 本次创建的 ABI 配置编号。
 * @param lost 被替换的逻辑角色。
 * @param issuer 创建许可的 32 字节受信签发公钥。
 * @param issuer_key 测试签发私钥，仅签发侧使用。
 * @return 无；确保该角色完成创建、签名及 R1 恢复。
 */
static void run_role(const char *root,int role,int fds[CHANNEL_COUNT],byte profile,int lost,const byte issuer[32],EVP_PKEY *issuer_key) {
    int ctl=fds[CONTROL];
    char dir[4096]; assert(snprintf(dir,sizeof(dir),"%s/%d",root,role)<(int)sizeof(dir));
    uint64_t h=endpoint(dir,role,(byte)role,issuer);
    assert(cndt_host_cancel(h)==CNDT_HOST_STATE);
    assert(cndt_host_call(h,CNDT_HOST_ABORT_CREATION,-1,NULL,0)==CNDT_HOST_INVALID);
    assert(cndt_host_call(h,CNDT_HOST_ABANDON_SIGN,-1,NULL,0)==CNDT_HOST_INVALID);
    assert(cndt_host_set_timeout_ms(h,0)==CNDT_HOST_INVALID);
    ok(cndt_host_set_timeout_ms(h,300000));
    Buffer hello=query(h,CNDT_HOST_CHALLENGE,-1,NULL,0); assert(hello.n==64);
    byte remote[64];send_all(ctl,hello.p,64);recv_all(ctl,remote,64);
    byte cmd[137+64+32]={0};cmd[0]=profile;
    byte *a=(role==1)?hello.p:remote,*b=(role==2)?hello.p:remote;
    memcpy(cmd+1,a,32);memcpy(cmd+33,b,32);memcpy(cmd+65,a+32,32);memcpy(cmd+97,b+32,32);
    if (role==1) {
        bytes64(cmd+129,(uint64_t)time(NULL)+600);
        byte digest[32];ok(cndt_host_permit_digest(cmd,137,digest));
        size_t len=64;EVP_MD_CTX *ctx=EVP_MD_CTX_new();assert(ctx);
        assert(EVP_DigestSignInit(ctx,NULL,NULL,NULL,issuer_key)==1);
        assert(EVP_DigestSign(ctx,cmd+137,&len,digest,32)==1 && len==64);
        EVP_MD_CTX_free(ctx);send_all(ctl,cmd+129,72);
    } else {recv_all(ctl,cmd+129,72);}
    free(hello.p);
    byte key[32];memset(key,role+100,32);memcpy(cmd+201,key,32);
    Buffer descriptor=query(h,CNDT_HOST_CREATE,fds[CREATE],cmd,sizeof(cmd));
    size_t pk_len=(profile==CNDT_HOST_PROFILE_SOL || profile==CNDT_HOST_PROFILE_SUI) ? 32 : 33;
    assert(descriptor.n==PUBLIC_KEY_OFFSET+pk_len && descriptor.p[0]==profile);
    byte initial_epoch[8];
    bytes64(initial_epoch,1);
    assert(memcmp(descriptor.p+1,initial_epoch,8)==0);
    Buffer backup=query(h,CNDT_HOST_BACKUP,-1,NULL,0);
    commit(h,fds[COMMIT_INITIAL],key,backup,descriptor);
    sign_and_verify(h,fds[SIGN_INITIAL],fds[RECONCILE_INITIAL],1,descriptor);

    if (role==lost) {
        drain_logs(h); ok(cndt_host_close(h));assert(cndt_host_close(h)==CNDT_HOST_INVALID);
        assert(snprintf(dir,sizeof(dir),"%s/replacement",root)<(int)sizeof(dir));
        h=endpoint(dir,role,3,issuer);Buffer fresh=query(h,CNDT_HOST_CHALLENGE,-1,NULL,0);
        send_all(ctl,fresh.p,64);free(fresh.p);
        uint32_t len;recv_all(ctl,&len,sizeof(len));assert(len<=2048);
        byte *data=malloc(36+len+backup.n);assert(data);memcpy(data,key,32);
        data[32]=(byte)(len>>24);data[33]=(byte)(len>>16);data[34]=(byte)(len>>8);data[35]=(byte)len;
        recv_all(ctl,data+36,len);memcpy(data+36+len,backup.p,backup.n);
        call(h,CNDT_HOST_IMPORT_RECOVERY,-1,data,36+len+backup.n);free(data);
        memset(key,123,32);
    } else {
        byte auth[72];bytes64(auth,1);recv_all(ctl,auth+8,64);
        Buffer ticket=query(h,CNDT_HOST_AUTHORIZE_RECOVERY,-1,auth,sizeof(auth));
        Buffer rid=query(h,CNDT_HOST_RECOVERY_ID,-1,NULL,0);
        assert(rid.n==32);
        byte replacement[104];
        memcpy(replacement,auth,8);
        memcpy(replacement+8,rid.p,32);
        memcpy(replacement+40,auth+8,64);
        Buffer repeat=query(h,CNDT_HOST_REPLACE_RECOVERY,-1,replacement,sizeof(replacement));
        assert(repeat.n==ticket.n && memcmp(repeat.p,ticket.p,ticket.n)==0);
        free(repeat.p);
        free(rid.p);
        send_all(ctl,&ticket.n,sizeof(ticket.n));send_all(ctl,ticket.p,ticket.n);free(ticket.p);
    }
    free(backup.p);
    assert(cndt_host_call(h,CNDT_HOST_ABORT_CREATION,-1,descriptor.p+41,32)==CNDT_HOST_STATE);
    Buffer next=query(h,CNDT_HOST_REFRESH_RECOVERY,fds[REFRESH],key,32);
    byte epoch[8];
    bytes64(epoch,2);
    assert(next.n==descriptor.n && next.p[0]==profile && memcmp(next.p+1,epoch,8)==0);
    assert(memcmp(next.p+9,descriptor.p+9,32)==0);    /* group */
    assert(memcmp(next.p+41,descriptor.p+41,32)!=0);  /* generation */
    assert(memcmp(next.p+PUBLIC_KEY_OFFSET,descriptor.p+PUBLIC_KEY_OFFSET,pk_len)==0);
    free(descriptor.p);
    backup=query(h,CNDT_HOST_BACKUP,-1,NULL,0);
    commit(h,fds[COMMIT_REFRESHED],key,backup,next);
    free(backup.p);
    Buffer state=query(h,CNDT_HOST_STATUS,-1,NULL,0);
    assert(state.n==1+next.n && state.p[0]==3 && memcmp(state.p+1,next.p,next.n)==0);
    free(state.p);
    Buffer valid=query(h,CNDT_HOST_VALIDATE,-1,NULL,0);
    assert(valid.n==next.n && memcmp(valid.p,next.p,next.n)==0);
    free(valid.p);
    Buffer paired=query(h,CNDT_HOST_VALIDATE_PAIR,fds[CHECK_PAIR],epoch,sizeof(epoch));
    assert(paired.n==next.n && memcmp(paired.p,next.p,next.n)==0);
    free(paired.p);
    sign_and_verify(h,fds[SIGN_REFRESHED],fds[RECONCILE_REFRESHED],2,next);
    free(next.p);
    drain_logs(h);
    ok(cndt_host_close(h));
}
/** 建立相互隔离的父子进程并收集两种角色的实验结果。
 * @param argc 参数个数，包含程序名。
 * @param argv argv[1] 为本次实验的私有目录路径，可追加 profile（1–6）和丢失角色（1–2）。
 * @return 0 表示双端实验通过，非零表示参数、ABI 或实验失败。
 */
int main(int argc,char **argv) {
    byte profile=CNDT_HOST_PROFILE_SOL;
    int lost=2;
    if (argc==4 && strlen(argv[2])==1 && argv[2][0]>='1' && argv[2][0]<='6'
                && strlen(argv[3])==1 && argv[3][0]>='1' && argv[3][0]<='2') {
        profile=(byte)(argv[2][0]-'0');
        lost=argv[3][0]-'0';
    } else if (argc!=2) {
        fprintf(stderr,"usage: %s PRIVATE_DIR [PROFILE_1_TO_6 LOST_ROLE_1_OR_2]\n",argv[0]);
        return 1;
    }
    if(cndt_host_abi_version()!=1)return 1;
    assert(strlen(cndt_host_sdk_version())>=5);
    int pipes[CHANNEL_COUNT][2];for(size_t i=0;i<CHANNEL_COUNT;i++)assert(socketpair(AF_UNIX,SOCK_STREAM,0,pipes[i])==0);
    pid_t pid=fork();assert(pid>=0);int idx=pid==0?1:0,fd[CHANNEL_COUNT];
    for(size_t i=0;i<CHANNEL_COUNT;i++){fd[i]=pipes[i][idx];close(pipes[i][1-idx]);}
    byte issuer[32];EVP_PKEY *key=NULL;
    if(idx==0) {
        byte seed[32];memset(seed,99,32);size_t len=32;
        key=EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,NULL,seed,32);assert(key);
        assert(EVP_PKEY_get_raw_public_key(key,issuer,&len)==1);send_all(fd[CONTROL],issuer,32);
    } else {recv_all(fd[CONTROL],issuer,32);}
    run_role(argv[1],idx+1,fd,profile,lost,issuer,key);
    EVP_PKEY_free(key);for(size_t i=0;i<CHANNEL_COUNT;i++)close(fd[i]);
    if(idx==1)return 0;
    int status;assert(waitpid(pid,&status,0)==pid);
    if(!WIFEXITED(status)||WEXITSTATUS(status)!=0)return 1;
    printf("PASS profile=%u lost=%s DKG, backup, sign, R1, refresh and re-sign\n",
           (unsigned)profile,lost==1 ? "hardware" : "phone");
    return 0;
}
